//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"aegis-vpn/internal/wfp"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modShell32Uninstall      = syscall.NewLazyDLL("shell32.dll")
	modOle32Uninstall        = syscall.NewLazyDLL("ole32.dll")
	procSHGetKnownFolderPath = modShell32Uninstall.NewProc("SHGetKnownFolderPath")
	procCoTaskMemFree        = modOle32Uninstall.NewProc("CoTaskMemFree")

	folderIDPublicDesktop  = windows.GUID{Data1: 0xC4AA340D, Data2: 0xF20F, Data3: 0x4863, Data4: [8]byte{0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25}}
	folderIDCommonPrograms = windows.GUID{Data1: 0x0139D44E, Data2: 0x6AFE, Data3: 0x49F2, Data4: [8]byte{0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8}}
)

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

func stopOtherAegisInstances() {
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

func scheduleDeleteOnReboot(path string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

// runUninstallProcess 使用纯 Windows 原生 API 完成卸载（无 PowerShell / 无 taskkill 命令行）：
// 1. 停止后台运行的 AegisTUN 实例并卸载 WFP 断网锁，确保卸载后网络畅通；
// 2. 移除桌面与开始菜单快捷方式；
// 3. 删除控制面板卸载注册表项；
// 4. 清理程序目录（当前运行中的 exe 通过 MOVEFILE_DELAY_UNTIL_REBOOT 标记自动清理）。
func runUninstallProcess() {
	stopOtherAegisInstances()
	time.Sleep(400 * time.Millisecond)

	// 确保 WFP 断网锁已完全释放，防止卸载后本机无法上网
	_ = wfp.NewKillSwitch().Disable()

	if desktop := knownFolderPath(&folderIDPublicDesktop); desktop != "" {
		_ = os.Remove(filepath.Join(desktop, "AegisTUN.lnk"))
	}
	if programs := knownFolderPath(&folderIDCommonPrograms); programs != "" {
		_ = os.Remove(filepath.Join(programs, "AegisTUN.lnk"))
	}

	_ = registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AegisTUN`)

	exePath, err := os.Executable()
	if err == nil && exePath != "" {
		installDir := filepath.Dir(exePath)
		_ = os.Remove(filepath.Join(installDir, "wintun.dll"))
		if rmErr := os.Remove(exePath); rmErr != nil {
			scheduleDeleteOnReboot(exePath)
		}
		if rmDirErr := os.Remove(installDir); rmDirErr != nil {
			scheduleDeleteOnReboot(installDir)
		}
		showMessageBox("AegisTUN 卸载完成",
			fmt.Sprintf("已卸载 AegisTUN 并释放 WFP 断网锁。\n若 %s 仍有残留主程序文件，将在下次重启系统后自动删除。", installDir))
		return
	}

	showMessageBox("AegisTUN 卸载完成", "已卸载 AegisTUN 并释放 WFP 断网锁。")
}
