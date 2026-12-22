//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"aegis-vpn/internal/diaglog"
	"aegis-vpn/internal/tunnel"
	"aegis-vpn/internal/ui"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

func main() {
	// 1. 独立 UI 窗口进程模式（仅托管 Edge WebView2，与 VPN 核心进程完全隔离）
	if len(os.Args) >= 3 && os.Args[1] == "--ui-window" {
		runUIWindowProcess(os.Args[2])
		return
	}

	// 2. 强校验管理员权限（Wintun 驱动加载、路由表写入与 WFP 内核规则均必须具备 Administrator 令牌）
	if !isElevated() {
		showMessageBox("AegisTUN 需要管理员权限",
			"请右键以“管理员身份运行”，或确保已使用 app.manifest 编译嵌入 UAC 提权清单。")
		os.Exit(1)
	}

	// 3. 纯原生 Win32 卸载模式（由控制面板卸载项调用，彻底不依赖 PowerShell / taskkill）
	if len(os.Args) >= 2 && os.Args[1] == "--uninstall" {
		runUninstallProcess()
		return
	}

	// 4. 独立 VPN 核心服务进程模式（绝不加载 WebView2，仅运行 sing-box + WFP + 托盘 + 本地加密控制 API）
	if len(os.Args) >= 2 && os.Args[1] == "--core" {
		autoResume := false
		for _, a := range os.Args[2:] {
			if a == "--auto-resume" {
				autoResume = true
			}
		}
		runCoreProcess(autoResume)
		return
	}

	// 4. 默认模式：崩溃守护父进程（监控 --core 进程，意外崩溃时自动拉起并恢复隧道）
	runSupervisorProcess()
}

// runSupervisorProcess 作为轻量级崩溃守护者运行：
// - 若已有实例在后台运行，直接向核心托盘宿主发消息唤起主窗口并退出；
// - 否则拉起 --core 子进程并持续监控；若核心异常崩溃（非 0 退出码），记录日志并在退避后自动拉起 --core --auto-resume 恢复隧道。
func runSupervisorProcess() {
	diaglog.Init("supervisor")
	defer func() {
		if r := recover(); r != nil {
			diaglog.LogPanic(r)
			os.Exit(2)
		}
	}()

	supMutex, isPrimary := acquireNamedMutex(supervisorMutexName)
	if !isPrimary {
		notifyExistingCoreShowUI()
		return
	}
	if supMutex != 0 {
		defer windows.CloseHandle(supMutex)
	}

	exePath, err := os.Executable()
	if err != nil {
		showMessageBox("AegisTUN 启动失败", fmt.Sprintf("无法定位程序路径: %v", err))
		os.Exit(1)
	}

	diaglog.Infof("AegisTUN 守护进程启动 (ver=%s, pid=%d, exe=%s)", tunnel.AppVersion, os.Getpid(), exePath)
	autoResume := false
	crashStreak := 0
	everStable := false

	for {
		args := []string{"--core"}
		if autoResume {
			args = append(args, "--auto-resume")
		}
		// 注意：AegisTUN.exe 本身使用 -H windowsgui 编译，绝不产生控制台窗口；
		// 严禁对 GUI 进程设置 HideWindow: true（否则会注入 STARTF_USESHOWWINDOW + SW_HIDE 导致子窗口无法显示）
		cmd := exec.Command(exePath, args...)

		startedAt := time.Now()
		if err := cmd.Start(); err != nil {
			diaglog.Errorf("拉起 VPN 核心进程失败: %v", err)
			crashStreak++
			if !everStable && crashStreak >= 3 {
				showMessageBox("AegisTUN 启动失败",
					fmt.Sprintf("无法启动 VPN 核心进程：%v\n\n详细日志：%s", err, diaglog.LogPath()))
				os.Exit(1)
			}
			time.Sleep(2 * time.Second)
			continue
		}
		diaglog.Infof("已拉起独立 VPN 核心进程 (pid=%d, autoResume=%v)", cmd.Process.Pid, autoResume)

		waitErr := cmd.Wait()
		if waitErr == nil {
			diaglog.Infof("VPN 核心进程已正常退出，守护进程随之安全退出")
			return
		}

		// 异常崩溃退出：记录错误并在退避后自动拉起并恢复隧道
		uptime := time.Since(startedAt)
		if uptime > 15*time.Second {
			everStable = true
		}
		if uptime > 60*time.Second {
			crashStreak = 0
		}
		crashStreak++

		diaglog.Errorf("检测到 VPN 核心进程异常退出 (err=%v, uptime=%s, streak=%d)",
			waitErr, uptime.Round(time.Second), crashStreak)

		// 若首次冷启动连续 3 次秒退，直接弹窗告知用户并给出日志路径，避免后台无声空转
		if !everStable && crashStreak >= 3 {
			showMessageBox("AegisTUN 启动异常",
				fmt.Sprintf("VPN 核心进程连续启动失败（%v）。\n\n请查看诊断日志排查原因：\n%s", waitErr, diaglog.LogPath()))
			os.Exit(1)
		}

		backoff := 1500 * time.Millisecond
		if crashStreak >= 3 {
			backoff = 4 * time.Second
		}
		if crashStreak >= 6 {
			backoff = 10 * time.Second
		}
		diaglog.Warnf("将在 %s 后自动拉起 VPN 核心进程并恢复上次隧道", backoff)
		autoResume = true
		time.Sleep(backoff)
	}
}

// runCoreProcess 运行独立 VPN 核心进程：绝不加载 WebView2，避免浏览器内核更新崩溃拖垮隧道。
func runCoreProcess(autoResume bool) {
	diaglog.Init("core")
	defer func() {
		if r := recover(); r != nil {
			diaglog.LogPanic(r)
			os.Exit(2)
		}
	}()

	coreMutex, isPrimary := acquireNamedMutex(coreMutexName)
	if !isPrimary {
		notifyExistingCoreShowUI()
		return
	}
	if coreMutex != 0 {
		defer windows.CloseHandle(coreMutex)
	}

	diaglog.Infof("VPN 核心进程启动 (pid=%d, autoResume=%v)", os.Getpid(), autoResume)

	var uiSrv *ui.Server
	var tray *trayManager
	ctrl := tunnel.NewController(func(st tunnel.Status) {
		if uiSrv != nil {
			uiSrv.Broadcast(st)
		}
		if tray != nil {
			tray.UpdateStatus(st)
		}
	})

	var err error
	uiSrv, err = ui.NewServer(ctrl)
	if err != nil {
		diaglog.Errorf("启动本机控制接口失败: %v", err)
		os.Exit(1)
	}
	diaglog.Infof("本机控制接口已就绪: %s", uiSrv.URL())

	// 启动隐藏 Win32 托盘宿主窗口（无 WebView2），点击托盘按需拉起独立 UI 进程
	tray, err = createHiddenTrayHost(ctrl, uiSrv)
	if err != nil {
		diaglog.Errorf("创建系统托盘宿主失败: %v", err)
		os.Exit(1)
	}
	defer tray.cleanup()
	tray.UpdateStatus(ctrl.GetStatus())

	if autoResume {
		diaglog.Infof("崩溃自愈模式：正在后台检查并恢复上次加密隧道连接")
		go uiSrv.AutoResumeIfNeeded()
	} else {
		tray.openUIWindow()
	}

	// 进入轻量级 Win32 消息循环，直到用户通过托盘菜单显式退出
	runTrayMessageLoop()
	diaglog.Infof("VPN 核心进程正常退出")
}

// runUIWindowProcess 运行独立 Edge WebView2 界面窗口进程：
// 关闭窗口或 WebView2 自身崩溃均不会对后台 VPN 核心隧道造成任何影响。
func runUIWindowProcess(targetURL string) {
	runtime.LockOSThread()
	diaglog.Init("ui")
	defer func() {
		if r := recover(); r != nil {
			diaglog.LogPanic(r)
		}
	}()

	if !strings.HasPrefix(targetURL, "http://127.0.0.1:") {
		diaglog.Errorf("拒绝非法 UI 目标地址: %s", targetURL)
		os.Exit(1)
	}

	uiMutex, isPrimary := acquireNamedMutex(uiWindowMutexName)
	if !isPrimary {
		focusExistingUIWindow()
		return
	}
	if uiMutex != 0 {
		defer windows.CloseHandle(uiMutex)
	}

	diaglog.Infof("独立 UI 窗口进程启动 (ver=%s, pid=%d, url=%s)", tunnel.AppVersion, os.Getpid(), targetURL)

	// 为 Edge WebView2 指定独立且可写的用户数据目录，避免写 Program Files 失败或与其他实例锁冲突
	webViewDataPath := ""
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		webViewDataPath = filepath.Join(cfgDir, "AegisTUN", "WebView2")
		_ = os.MkdirAll(webViewDataPath, 0o700)
	}

	// 根据当前屏幕逻辑分辨率裁剪初始窗口尺寸，宽屏默认采用 980x730 双栏仪表盘布局，小屏/高 DPI 自动安全收缩
	winW, winH := clampInitialWindowSize(980, 730)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  webViewDataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  windowTitleText,
			Width:  winW,
			Height: winH,
			Center: true,
		},
	})
	if w == nil {
		diaglog.Errorf("WebView2 初始化返回 nil (DataPath=%s)", webViewDataPath)
		showMessageBox("WebView2 初始化失败", "请确认系统已安装 Microsoft Edge WebView2 Runtime。后台 VPN 核心服务仍在正常运行。")
		os.Exit(1)
	}
	defer w.Destroy()

	hwnd := w.Window()
	applyWindowIcon(hwnd)
	// 二次强制显示并置顶焦点：确保即使被外部任务计划/启动器以 SW_HIDE 拉起，窗口也能 100% 可见
	ensureWindowVisible(hwnd)
	diaglog.Infof("WebView2 主窗口已显示 (hwnd=0x%x, size=%dx%d)", uintptr(hwnd), winW, winH)

	w.Navigate(targetURL)
	w.Run()
	diaglog.Infof("独立 UI 窗口已关闭（后台 VPN 核心继续守护）")
}

func clampInitialWindowSize(wantW, wantH uint) (uint, uint) {
	const (
		smCxScreen = 0
		smCyScreen = 1
	)
	getMetrics := user32DLL.NewProc("GetSystemMetrics")
	sw, _, _ := getMetrics.Call(smCxScreen)
	sh, _, _ := getMetrics.Call(smCyScreen)

	w, h := wantW, wantH
	if sw > 400 && uint(sw) <= w+40 {
		w = uint(sw) - 40
	}
	if sh > 400 && uint(sh) <= h+60 {
		h = uint(sh) - 60
	}
	if w < 520 {
		w = 520
	}
	if h < 520 {
		h = 520
	}
	return w, h
}

func ensureWindowVisible(hwnd unsafe.Pointer) {
	if hwnd == nil {
		return
	}
	h := uintptr(hwnd)
	_, _, _ = procShowWindow.Call(h, swShow)
	_, _, _ = procShowWindow.Call(h, swRestore)
	_, _, _ = procUpdateWindow.Call(h)
	_, _, _ = procSetForegroundWindow.Call(h)
}

func isElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func showMessageBox(title, body string) {
	user32 := windows.NewLazySystemDLL("user32.dll")
	msgBox := user32.NewProc("MessageBoxW")
	t, _ := windows.UTF16PtrFromString(title)
	b, _ := windows.UTF16PtrFromString(body)
	_, _, _ = msgBox.Call(0, uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(t)), 0x10)
}

func loadEmbeddedIcon(size int) uintptr {
	const (
		imageIcon   = 1
		lrDefaultSz = 0x00000040
		lrShared    = 0x00008000
	)
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	user32 := windows.NewLazySystemDLL("user32.dll")
	hInst, _, _ := kernel32.NewProc("GetModuleHandleW").Call(0)
	loadImg := user32.NewProc("LoadImageW")

	// rsrc 默认将主图标组写入资源 ID 1 或 2，依次尝试加载
	for _, resID := range []uintptr{1, 2} {
		hIcon, _, _ := loadImg.Call(hInst, resID, imageIcon, uintptr(size), uintptr(size), lrShared)
		if hIcon == 0 {
			hIcon, _, _ = loadImg.Call(hInst, resID, imageIcon, 0, 0, lrDefaultSz|lrShared)
		}
		if hIcon != 0 {
			return hIcon
		}
	}
	return 0
}

func applyWindowIcon(hwnd unsafe.Pointer) {
	if hwnd == nil {
		return
	}
	const (
		wmSetIcon = 0x0080
		iconSmall = 0
		iconBig   = 1
	)
	user32 := windows.NewLazySystemDLL("user32.dll")
	sendMsg := user32.NewProc("SendMessageW")

	hBig := loadEmbeddedIcon(48)
	hSmall := loadEmbeddedIcon(16)
	if hBig != 0 {
		_, _, _ = sendMsg.Call(uintptr(hwnd), wmSetIcon, iconBig, hBig)
		if hSmall != 0 {
			_, _, _ = sendMsg.Call(uintptr(hwnd), wmSetIcon, iconSmall, hSmall)
		} else {
			_, _, _ = sendMsg.Call(uintptr(hwnd), wmSetIcon, iconSmall, hBig)
		}
	}
}
