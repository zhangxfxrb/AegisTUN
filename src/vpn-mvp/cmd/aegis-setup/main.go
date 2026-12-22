//go:build windows && setup_embed

package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed payload.zip
var payloadZip []byte

const appDisplayVersion = "1.0.28"

var (
	modUser32                = syscall.NewLazyDLL("user32.dll")
	modOle32                 = syscall.NewLazyDLL("ole32.dll")
	modShell32               = syscall.NewLazyDLL("shell32.dll")
	procMessageBoxW          = modUser32.NewProc("MessageBoxW")
	procCoInitializeEx       = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize       = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance     = modOle32.NewProc("CoCreateInstance")
	procCoTaskMemFree        = modOle32.NewProc("CoTaskMemFree")
	procSHGetKnownFolderPath = modShell32.NewProc("SHGetKnownFolderPath")

	clsidShellLink         = windows.GUID{Data1: 0x00021401, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIShellLinkW         = windows.GUID{Data1: 0x000214F9, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIPersistFile        = windows.GUID{Data1: 0x0000010B, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	folderIDPublicDesktop  = windows.GUID{Data1: 0xC4AA340D, Data2: 0xF20F, Data3: 0x4863, Data4: [8]byte{0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25}}
	folderIDCommonPrograms = windows.GUID{Data1: 0x0139D44E, Data2: 0x6AFE, Data3: 0x49F2, Data4: [8]byte{0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8}}
)

type comObj struct {
	vtbl *[32]uintptr
}

func msgBox(title, text string, flags uintptr) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
}

func knownFolderPath(id *windows.GUID) string {
	var ptr *uint16
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(id)),
		0,
		0,
		uintptr(unsafe.Pointer(&ptr)),
	)
	if hr != 0 || ptr == nil {
		return ""
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(ptr)))
	return windows.UTF16PtrToString(ptr)
}

// stopExistingAegisProcesses 使用纯 Win32 Toolhelp32 API 停止已运行的旧版 AegisTUN.exe（不调用 taskkill / cmd / powershell）
func stopExistingAegisProcesses() {
	selfPID := uint32(os.Getpid())
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return
	}
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(name, "AegisTUN.exe") && entry.ProcessID != selfPID {
			if h, openErr := windows.OpenProcess(windows.PROCESS_TERMINATE, false, entry.ProcessID); openErr == nil {
				_ = windows.TerminateProcess(h, 0)
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
}

// createShortcutNative 使用纯 Windows COM IShellLinkW + IPersistFile 创建 .lnk 快捷方式（彻底零 PowerShell / 零 WScript）
func createShortcutNative(lnkPath, targetPath, workDir, iconPath, desc string) error {
	var sl *comObj
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidShellLink)),
		0,
		1, // CLSCTX_INPROC_SERVER
		uintptr(unsafe.Pointer(&iidIShellLinkW)),
		uintptr(unsafe.Pointer(&sl)),
	)
	if hr != 0 || sl == nil {
		return fmt.Errorf("CoCreateInstance(IShellLinkW) failed: 0x%08X", hr)
	}
	defer syscall.SyscallN(sl.vtbl[2], uintptr(unsafe.Pointer(sl))) // Release

	targetU16, _ := windows.UTF16PtrFromString(targetPath)
	workU16, _ := windows.UTF16PtrFromString(workDir)
	iconU16, _ := windows.UTF16PtrFromString(iconPath)
	descU16, _ := windows.UTF16PtrFromString(desc)
	lnkU16, _ := windows.UTF16PtrFromString(lnkPath)

	// IShellLinkW::SetPath (vtable[20])
	_, _, _ = syscall.SyscallN(sl.vtbl[20], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(targetU16)))
	// IShellLinkW::SetWorkingDirectory (vtable[9])
	_, _, _ = syscall.SyscallN(sl.vtbl[9], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(workU16)))
	// IShellLinkW::SetIconLocation (vtable[17])
	_, _, _ = syscall.SyscallN(sl.vtbl[17], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(iconU16)), 0)
	// IShellLinkW::SetDescription (vtable[7])
	_, _, _ = syscall.SyscallN(sl.vtbl[7], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(descU16)))

	// IUnknown::QueryInterface -> IPersistFile (vtable[0])
	var pf *comObj
	hr, _, _ = syscall.SyscallN(
		sl.vtbl[0],
		uintptr(unsafe.Pointer(sl)),
		uintptr(unsafe.Pointer(&iidIPersistFile)),
		uintptr(unsafe.Pointer(&pf)),
	)
	if hr != 0 || pf == nil {
		return fmt.Errorf("QueryInterface(IPersistFile) failed: 0x%08X", hr)
	}
	defer syscall.SyscallN(pf.vtbl[2], uintptr(unsafe.Pointer(pf))) // Release

	// IPersistFile::Save (vtable[6])
	hr, _, _ = syscall.SyscallN(pf.vtbl[6], uintptr(unsafe.Pointer(pf)), uintptr(unsafe.Pointer(lnkU16)), 1)
	if hr != 0 {
		return fmt.Errorf("IPersistFile::Save failed: 0x%08X", hr)
	}
	return nil
}

// registerUninstallEntry 使用原生 Windows 注册表 API 写入卸载项，卸载命令直接指向原生 AegisTUN.exe --uninstall
func registerUninstallEntry(installDir, exePath string) {
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AegisTUN`,
		registry.SET_VALUE,
	)
	if err != nil {
		return
	}
	defer key.Close()

	_ = key.SetStringValue("DisplayName", "AegisTUN Global VPN")
	_ = key.SetStringValue("DisplayVersion", appDisplayVersion)
	_ = key.SetStringValue("Publisher", "AegisTUN Open Source Project")
	_ = key.SetStringValue("InstallLocation", installDir)
	_ = key.SetStringValue("DisplayIcon", exePath+",0")
	_ = key.SetStringValue("UninstallString", fmt.Sprintf(`"%s" --uninstall`, exePath))
	_ = key.SetDWordValue("NoModify", 1)
	_ = key.SetDWordValue("NoRepair", 1)
}

func main() {
	installDir := filepath.Join(os.Getenv("ProgramFiles"), "AegisTUN")
	if os.Getenv("ProgramFiles") == "" {
		installDir = `C:\Program Files\AegisTUN`
	}

	stopExistingAegisProcesses()
	time.Sleep(500 * time.Millisecond)

	if err := os.MkdirAll(installDir, 0o755); err != nil {
		msgBox("AegisTUN 安装失败", fmt.Sprintf("无法创建安装目录 %s：\n%v", installDir, err), 0x10)
		os.Exit(1)
	}

	zr, err := zip.NewReader(bytes.NewReader(payloadZip), int64(len(payloadZip)))
	if err != nil {
		msgBox("AegisTUN 安装失败", fmt.Sprintf("安装包资源损坏：%v", err), 0x10)
		os.Exit(1)
	}

	for _, f := range zr.File {
		dstPath := filepath.Join(installDir, filepath.Base(f.Name))
		rc, err := f.Open()
		if err != nil {
			msgBox("AegisTUN 安装失败", fmt.Sprintf("解压 %s 失败：%v", f.Name, err), 0x10)
			os.Exit(1)
		}
		tmpPath := dstPath + ".new"
		out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = rc.Close()
			msgBox("AegisTUN 安装失败", fmt.Sprintf("写入 %s 失败（请确认杀毒软件未拦截）：%v", dstPath, err), 0x10)
			os.Exit(1)
		}
		_, copyErr := io.Copy(out, rc)
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			_ = os.Remove(tmpPath)
			msgBox("AegisTUN 安装失败", fmt.Sprintf("解压写入 %s 失败：%v", dstPath, copyErr), 0x10)
			os.Exit(1)
		}
		_ = os.Remove(dstPath)
		if err := os.Rename(tmpPath, dstPath); err != nil {
			msgBox("AegisTUN 安装失败", fmt.Sprintf("替换文件 %s 失败：%v", dstPath, err), 0x10)
			os.Exit(1)
		}
	}

	exePath := filepath.Join(installDir, "AegisTUN.exe")

	// 初始化 COM 并通过原生 IShellLinkW 创建桌面与开始菜单快捷方式
	hr, _, _ := procCoInitializeEx.Call(0, 2) // COINIT_APARTMENTTHREADED
	if hr == 0 || hr == 1 {
		defer procCoUninitialize.Call()
		if desktop := knownFolderPath(&folderIDPublicDesktop); desktop != "" {
			_ = createShortcutNative(filepath.Join(desktop, "AegisTUN.lnk"), exePath, installDir, exePath, "AegisTUN Global VPN")
		}
		if programs := knownFolderPath(&folderIDCommonPrograms); programs != "" {
			_ = createShortcutNative(filepath.Join(programs, "AegisTUN.lnk"), exePath, installDir, exePath, "AegisTUN Global VPN")
		}
	}

	registerUninstallEntry(installDir, exePath)

	// 直接拉起 AegisTUN.exe（注意：严禁设置 HideWindow: true，避免影响 WebView2 窗口显示）
	launch := exec.Command(exePath)
	launch.Dir = installDir
	if err := launch.Start(); err != nil {
		msgBox("AegisTUN 安装完成", fmt.Sprintf("已安装至 %s，请从桌面快捷方式启动 AegisTUN。", installDir), 0x40)
	}
}
