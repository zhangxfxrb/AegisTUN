//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"aegis-vpn/internal/diaglog"
	"aegis-vpn/internal/tunnel"
	"aegis-vpn/internal/ui"

	"golang.org/x/sys/windows"
)

const (
	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmCommand       = 0x0111
	wmContextMenu   = 0x007B
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmApp           = 0x8000
	wmTrayIcon      = wmApp + 1
	wmRestoreWindow = wmApp + 2
	wmForceCloseApp = wmApp + 3

	swShow    = 5
	swRestore = 9

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	niifInfo = 0x00000001

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	menuIDShow           = 1001
	menuIDDisableAndExit = 1002
	menuIDExitKeepLock   = 1003

	trayIconID = 1

	supervisorMutexName = "Local\\AegisTUN_Supervisor_Mutex"
	coreMutexName       = "Local\\AegisTUN_Core_Mutex"
	uiWindowMutexName   = "Local\\AegisTUN_UIWindow_Mutex"

	trayHostClassName = "AegisTUN_Core_TrayHost_Class"
	trayHostTitleText = "AegisTUN_Core_TrayHost"
	windowTitleText   = "AegisTUN — Windows Global VPN"
)

type point struct {
	X int32
	Y int32
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	_pad0   uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
	_pad1   uint32
}

// notifyIconDataW matches Win32 NOTIFYICONDATAW (Vista+ / x64, 976 bytes).
type notifyIconDataW struct {
	cbSize            uint32
	hWnd              uintptr
	uID               uint32
	uFlags            uint32
	uCallbackMessage  uint32
	hIcon             uintptr
	szTip             [128]uint16
	dwState           uint32
	dwStateMask       uint32
	szInfo            [256]uint16
	uTimeoutOrVersion uint32
	szInfoTitle       [64]uint16
	dwInfoFlags       uint32
	guidItem          windows.GUID
	hBalloonIcon      uintptr
}

// Compile-time ABI checks for Windows amd64 structs.
var (
	_ [80]byte  = [unsafe.Sizeof(wndClassExW{})]byte{}
	_ [48]byte  = [unsafe.Sizeof(winMsg{})]byte{}
	_ [976]byte = [unsafe.Sizeof(notifyIconDataW{})]byte{}
)

var (
	kernel32DLL = windows.NewLazySystemDLL("kernel32.dll")
	user32DLL   = windows.NewLazySystemDLL("user32.dll")
	shell32DLL  = windows.NewLazySystemDLL("shell32.dll")

	procGetModuleHandleW       = kernel32DLL.NewProc("GetModuleHandleW")
	procRegisterClassExW       = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowExW        = user32DLL.NewProc("CreateWindowExW")
	procDestroyWindow          = user32DLL.NewProc("DestroyWindow")
	procDefWindowProcW         = user32DLL.NewProc("DefWindowProcW")
	procGetMessageW            = user32DLL.NewProc("GetMessageW")
	procTranslateMessage       = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW       = user32DLL.NewProc("DispatchMessageW")
	procPostQuitMessage        = user32DLL.NewProc("PostQuitMessage")
	procShowWindow             = user32DLL.NewProc("ShowWindow")
	procUpdateWindow           = user32DLL.NewProc("UpdateWindow")
	procSetForegroundWindow    = user32DLL.NewProc("SetForegroundWindow")
	procPostMessageW           = user32DLL.NewProc("PostMessageW")
	procFindWindowW            = user32DLL.NewProc("FindWindowW")
	procRegisterWindowMessageW = user32DLL.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu        = user32DLL.NewProc("CreatePopupMenu")
	procDestroyMenu            = user32DLL.NewProc("DestroyMenu")
	procAppendMenuW            = user32DLL.NewProc("AppendMenuW")
	procTrackPopupMenu         = user32DLL.NewProc("TrackPopupMenu")
	procGetCursorPos           = user32DLL.NewProc("GetCursorPos")
	procLoadIconW              = user32DLL.NewProc("LoadIconW")
	procShellNotifyIconW       = shell32DLL.NewProc("Shell_NotifyIconW")
)

type trayManager struct {
	hwnd             uintptr
	hIcon            uintptr
	taskbarCreatedId uintptr
	ctrl             *tunnel.Controller
	uiSrv            *ui.Server
	disablingExit    atomic.Bool
	removing         atomic.Bool
	mu               sync.Mutex
	tooltip          string
	uiProc           *os.Process
	uiStartTime      time.Time
}

var activeTray *trayManager

func acquireNamedMutex(name string) (windows.Handle, bool) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, true
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return 0, false
	}
	return h, true
}

func notifyExistingCoreShowUI() {
	if titlePtr, err := windows.UTF16PtrFromString(trayHostTitleText); err == nil {
		existing, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
		if existing != 0 {
			_, _, _ = procPostMessageW.Call(existing, wmRestoreWindow, 0, 0)
			return
		}
	}
	focusExistingUIWindow()
}

func focusExistingUIWindow() bool {
	if titlePtr, err := windows.UTF16PtrFromString(windowTitleText); err == nil {
		existing, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
		if existing != 0 {
			_, _, _ = procShowWindow.Call(existing, swShow)
			_, _, _ = procShowWindow.Call(existing, swRestore)
			_, _, _ = procUpdateWindow.Call(existing)
			_, _, _ = procSetForegroundWindow.Call(existing)
			return true
		}
	}
	return false
}

func createHiddenTrayHost(ctrl *tunnel.Controller, uiSrv *ui.Server) (*trayManager, error) {
	runtime.LockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hIcon := loadEmbeddedIcon(16)
	if hIcon == 0 {
		hIcon = loadEmbeddedIcon(32)
	}
	if hIcon == 0 {
		hIcon, _, _ = procLoadIconW.Call(0, 32512)
	}

	var taskbarMsg uintptr
	if msgName, err := windows.UTF16PtrFromString("TaskbarCreated"); err == nil {
		taskbarMsg, _, _ = procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(msgName)))
	}

	classPtr, _ := windows.UTF16PtrFromString(trayHostClassName)
	titlePtr, _ := windows.UTF16PtrFromString(trayHostTitleText)

	tm := &trayManager{
		hIcon:            hIcon,
		taskbarCreatedId: taskbarMsg,
		ctrl:             ctrl,
		uiSrv:            uiSrv,
		tooltip:          "AegisTUN — 已停用（本地直连）",
	}
	activeTray = tm

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(trayHostWndProc),
		hInstance:     hInst,
		hIcon:         hIcon,
		lpszClassName: classPtr,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	runtime.KeepAlive(classPtr)
	runtime.KeepAlive(titlePtr)
	if hwnd == 0 {
		return nil, fmt.Errorf("CreateWindowExW failed: %v", err)
	}

	tm.hwnd = hwnd
	tm.addIcon()
	diaglog.Infof("系统托盘宿主窗口已就绪 (hwnd=0x%x)", hwnd)
	return tm, nil
}

func runTrayMessageLoop() {
	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (tm *trayManager) openUIWindow() {
	if tm == nil || tm.uiSrv == nil {
		return
	}
	tm.mu.Lock()
	existingProc := tm.uiProc
	startedAt := tm.uiStartTime
	tm.mu.Unlock()

	if existingProc != nil {
		if focusExistingUIWindow() {
			return
		}
		// 若 UI 进程刚拉起不到 3.5 秒，给 WebView2 一点冷启动时间，避免重复双开
		if time.Since(startedAt) < 3500*time.Millisecond {
			return
		}
		// 超过 3.5 秒仍找不到窗口，说明旧 UI 进程卡死或被异常隐藏，回收后重新拉起新窗口
		diaglog.Warnf("检测到旧 UI 窗口进程 (pid=%d) 无可见窗口，正在重启独立 UI 窗口", existingProc.Pid)
		_ = existingProc.Kill()
		tm.mu.Lock()
		if tm.uiProc == existingProc {
			tm.uiProc = nil
		}
		tm.mu.Unlock()
	}

	exePath, err := os.Executable()
	if err != nil {
		diaglog.Warnf("定位可执行路径失败，无法打开 UI 窗口: %v", err)
		return
	}
	// 严禁设置 HideWindow: true！
	// Go 的 HideWindow 会向 CreateProcessW 注入 STARTF_USESHOWWINDOW + SW_HIDE，
	// 根据 Win32 ShowWindow 规范，进程首次 ShowWindow(SW_SHOW) 会被系统强制替换为 SW_HIDE 导致界面完全不可见。
	cmd := exec.Command(exePath, "--ui-window", tm.uiSrv.URL())
	if err := cmd.Start(); err != nil {
		diaglog.Warnf("启动独立 UI 窗口进程失败: %v", err)
		return
	}
	diaglog.Infof("已拉起独立 UI 窗口进程 (pid=%d)", cmd.Process.Pid)

	tm.mu.Lock()
	tm.uiProc = cmd.Process
	tm.uiStartTime = time.Now()
	tm.mu.Unlock()

	go func(p *os.Process) {
		_, _ = p.Wait()
		tm.mu.Lock()
		if tm.uiProc == p {
			tm.uiProc = nil
		}
		tm.mu.Unlock()
	}(cmd.Process)
}

func (tm *trayManager) closeUIWindow() {
	if tm == nil {
		return
	}
	tm.mu.Lock()
	p := tm.uiProc
	tm.uiProc = nil
	tm.mu.Unlock()
	if p != nil {
		_ = p.Kill()
	}
}

func (tm *trayManager) cleanup() {
	if tm == nil {
		return
	}
	tm.closeUIWindow()
	tm.removeIcon()
}

func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil || len(dst) == 0 {
		return
	}
	n := len(u)
	if n > len(dst) {
		n = len(dst) - 1
	}
	copy(dst[:n], u[:n])
	dst[len(dst)-1] = 0
}

func (tm *trayManager) addIcon() {
	tm.mu.Lock()
	tip := tm.tooltip
	tm.mu.Unlock()

	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = tm.hwnd
	nid.uID = trayIconID
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayIcon
	nid.hIcon = tm.hIcon
	copyUTF16(nid.szTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func (tm *trayManager) removeIcon() {
	if tm == nil || tm.removing.Swap(true) {
		return
	}
	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = tm.hwnd
	nid.uID = trayIconID
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func (tm *trayManager) UpdateStatus(st tunnel.Status) {
	if tm == nil || tm.removing.Load() {
		return
	}
	tip := "AegisTUN — 已停用（本地直连）"
	switch st.State {
	case tunnel.StateConnected:
		if st.UsingBackup {
			tip = "AegisTUN — 备用节点运行中（正监测主节点恢复）"
		} else if st.BypassCN {
			tip = "AegisTUN — 智能分流运行中（国内直连 · 海外走隧道）"
		} else {
			tip = "AegisTUN — 全局隧道运行中（WFP 防泄露保护）"
		}
	case tunnel.StateConnecting:
		tip = "AegisTUN — WFP 已锁定，正在建立隧道..."
	case tunnel.StateReconnecting:
		tip = "AegisTUN — 断网保护中（等待自动重连）"
	case tunnel.StateKillLocked:
		tip = "AegisTUN — WFP 全系统断网锁定中"
	}

	tm.mu.Lock()
	if tm.tooltip == tip {
		tm.mu.Unlock()
		return
	}
	tm.tooltip = tip
	tm.mu.Unlock()

	var nid notifyIconDataW
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = tm.hwnd
	nid.uID = trayIconID
	nid.uFlags = nifTip
	copyUTF16(nid.szTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (tm *trayManager) showContextMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendMenuItem(menu, mfString, menuIDShow, "打开 AegisTUN 控制面板")
	appendMenuItem(menu, mfSeparator, 0, "")
	appendMenuItem(menu, mfString, menuIDDisableAndExit, "停用并彻底退出（恢复本地直连）")
	appendMenuItem(menu, mfString, menuIDExitKeepLock, "仅退出程序（保持当前断网锁）")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(tm.hwnd)
	_, _, _ = procTrackPopupMenu.Call(
		menu,
		tpmRightButton|tpmBottomAlign,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		tm.hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(tm.hwnd, wmNull, 0, 0)
}

func appendMenuItem(menu uintptr, flags uintptr, id uintptr, text string) {
	if text == "" {
		_, _, _ = procAppendMenuW.Call(menu, flags, id, 0)
		return
	}
	ptr, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return
	}
	_, _, _ = procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(ptr)))
}

func trayHostWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	tm := activeTray
	if tm != nil && tm.taskbarCreatedId != 0 && msg == tm.taskbarCreatedId {
		tm.removing.Store(false)
		tm.addIcon()
		return 0
	}

	switch msg {
	case wmRestoreWindow:
		if tm != nil {
			tm.openUIWindow()
		}
		return 0

	case wmForceCloseApp:
		if tm != nil {
			tm.cleanup()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmTrayIcon:
		evt := lParam & 0xFFFF
		switch evt {
		case wmLButtonUp, wmLButtonDblClk:
			if tm != nil {
				tm.openUIWindow()
			}
			return 0
		case wmRButtonUp, wmContextMenu:
			if tm != nil {
				tm.showContextMenu()
			}
			return 0
		}

	case wmCommand:
		cmdID := wParam & 0xFFFF
		switch cmdID {
		case menuIDShow:
			if tm != nil {
				tm.openUIWindow()
			}
			return 0
		case menuIDDisableAndExit:
			if tm != nil && !tm.disablingExit.Swap(true) {
				go func() {
					if tm.uiSrv != nil {
						tm.uiSrv.MarkDisabled()
					}
					if tm.ctrl != nil {
						_ = tm.ctrl.DisconnectAndUnlock()
					}
					_, _, _ = procPostMessageW.Call(hwnd, wmForceCloseApp, 0, 0)
				}()
			}
			return 0
		case menuIDExitKeepLock:
			if tm != nil {
				tm.cleanup()
			}
			_, _, _ = procDestroyWindow.Call(hwnd)
			return 0
		}

	case wmClose:
		if tm != nil {
			tm.cleanup()
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		if tm != nil {
			tm.removeIcon()
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}
