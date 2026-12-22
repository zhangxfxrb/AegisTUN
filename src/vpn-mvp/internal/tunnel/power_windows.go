//go:build windows

package tunnel

import (
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"aegis-vpn/internal/diaglog"
	"golang.org/x/sys/windows"
)

const (
	esSystemRequired   = 0x00000001
	esAwaymodeRequired = 0x00000040
	esContinuous       = 0x80000000

	powerRequestContextVersion      = 0
	powerRequestContextSimpleString = 0x00000001

	powerRequestSystemRequired    = 1
	powerRequestAwayModeRequired  = 2
	powerRequestExecutionRequired = 3
)

type reasonContext struct {
	Version uint32
	Flags   uint32
	Reason  *uint16
}

var (
	modKernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procSetThreadExecutionState = modKernel32.NewProc("SetThreadExecutionState")
	procPowerCreateRequest      = modKernel32.NewProc("PowerCreateRequest")
	procPowerSetRequest         = modKernel32.NewProc("PowerSetRequest")
	procPowerClearRequest       = modKernel32.NewProc("PowerClearRequest")

	modDnsapi                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDnsapi.NewProc("DnsFlushResolverCache")

	powerOnce   sync.Once
	powerCh     chan bool
	acPowerOnce sync.Once
)

// setKeepSystemAwake 在隧道开启期间阻止 Windows 进入睡眠、离开模式与 S0 现代待机（仍允许息屏省电），
// 同时持有 PowerCreateRequest(SystemRequired + AwayModeRequired + ExecutionRequired) 与 SetThreadExecutionState，
// 避免 Win10/11 笔记本合盖或息屏后被现代待机切断物理网卡与加密隧道；断开隧道后立即释放所有电源请求。
func setKeepSystemAwake(active bool) {
	powerOnce.Do(func() {
		powerCh = make(chan bool, 4)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()

			var reqHandle windows.Handle
			reasonPtr, _ := windows.UTF16PtrFromString("AegisTUN Active VPN Tunnel Keep-Awake")
			ctx := reasonContext{
				Version: powerRequestContextVersion,
				Flags:   powerRequestContextSimpleString,
				Reason:  reasonPtr,
			}
			if h, _, _ := procPowerCreateRequest.Call(uintptr(unsafe.Pointer(&ctx))); h != 0 && windows.Handle(h) != windows.InvalidHandle {
				reqHandle = windows.Handle(h)
				diaglog.Infof("电源防休眠 PowerCreateRequest 初始化成功 (支持 S0 现代待机保持)")
			}
			runtime.KeepAlive(reasonPtr)

			keepAwake := false
			ticker := time.NewTicker(45 * time.Second)
			defer ticker.Stop()

			apply := func(on bool) {
				if on {
					_, _, _ = procSetThreadExecutionState.Call(uintptr(esContinuous | esSystemRequired | esAwaymodeRequired))
					if reqHandle != 0 {
						_, _, _ = procPowerSetRequest.Call(uintptr(reqHandle), uintptr(powerRequestSystemRequired))
						_, _, _ = procPowerSetRequest.Call(uintptr(reqHandle), uintptr(powerRequestAwayModeRequired))
						_, _, _ = procPowerSetRequest.Call(uintptr(reqHandle), uintptr(powerRequestExecutionRequired))
					}
				} else {
					_, _, _ = procSetThreadExecutionState.Call(uintptr(esContinuous))
					if reqHandle != 0 {
						_, _, _ = procPowerClearRequest.Call(uintptr(reqHandle), uintptr(powerRequestExecutionRequired))
						_, _, _ = procPowerClearRequest.Call(uintptr(reqHandle), uintptr(powerRequestAwayModeRequired))
						_, _, _ = procPowerClearRequest.Call(uintptr(reqHandle), uintptr(powerRequestSystemRequired))
					}
				}
			}

			for {
				select {
				case next := <-powerCh:
					if keepAwake != next {
						keepAwake = next
						apply(keepAwake)
						if keepAwake {
							diaglog.Infof("已启用防休眠/防 S0 现代待机保护")
						} else {
							diaglog.Infof("已释放防休眠电源保护")
						}
					} else if keepAwake {
						apply(true)
					}
				case <-ticker.C:
					if keepAwake {
						apply(true)
					}
				}
			}
		}()
	})

	if active {
		ensureACNetworkPerformanceOnce()
	}

	select {
	case powerCh <- active:
	default:
		select {
		case <-powerCh:
		default:
		}
		select {
		case powerCh <- active:
		default:
		}
	}
}

// ensureACNetworkPerformanceOnce 在插电状态下将当前电源计划的“无线网卡节能模式”设为最高性能 (0)，
// 防止笔记本/台式机息屏后网卡驱动自动降频或断电导致隧道假死。
func ensureACNetworkPerformanceOnce() {
	acPowerOnce.Do(func() {
		go func() {
			runHiddenPowerCfg := func(args ...string) error {
				cmd := exec.Command("powercfg", args...)
				cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
				return cmd.Run()
			}
			// 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 = 无线适配器设置
			// 12bbebe6-58d6-4636-95bb-3217ef867c1a = 节能模式 (0 = 最高性能)
			if err := runHiddenPowerCfg("/setacvalueindex", "SCHEME_CURRENT", "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1", "12bbebe6-58d6-4636-95bb-3217ef867c1a", "0"); err == nil {
				_ = runHiddenPowerCfg("/setactive", "SCHEME_CURRENT")
				diaglog.Infof("已将当前电源方案插电无线网卡设为最高性能 (防止网卡节能断流)")
			}
		}()
	})
}

// flushWindowsDNSCache 清空 Windows 系统 DNS 缓存，避免连接隧道前残留的 IPv6 AAAA 记录命中 WFP IPv6 阻断导致应用报 WSAEACCES (10013)
func flushWindowsDNSCache() {
	go func() {
		_, _, _ = procDnsFlushResolverCache.Call()
	}()
}
