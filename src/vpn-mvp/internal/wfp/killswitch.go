//go:build windows

package wfp

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modFwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineOpen0              = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0             = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0        = modFwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0       = modFwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0        = modFwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0             = modFwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0     = modFwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0             = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerDeleteByKey0     = modFwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0               = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0        = modFwpuclnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterCreateEnumHandle0  = modFwpuclnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0              = modFwpuclnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHandle0 = modFwpuclnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIdFromFileName0    = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0              = modFwpuclnt.NewProc("FwpmFreeMemory0")
)

type KillSwitch struct {
	mu                    sync.Mutex
	tunFilterIDs          []uint64
	primaryProbeFilterIDs []uint64
}

func NewKillSwitch() *KillSwitch {
	return &KillSwitch{}
}

func openEngine() (windows.Handle, error) {
	namePtr, _ := windows.UTF16PtrFromString("AegisTUN Persistent KillSwitch Session")
	session := FwpmSession0{
		DisplayData: FwpmDisplayData0{Name: namePtr},
		// Flags 设为 0（禁止使用 FWPM_SESSION_FLAG_DYNAMIC），保证进程被强杀后规则依然保留在 BFE 内核中
		Flags:                0,
		TxnWaitTimeoutInMSec: 15000,
	}
	var handle windows.Handle
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(RPC_C_AUTHN_WINNT),
		0,
		uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0 failed: 0x%08X", r1)
	}
	return handle, nil
}

func closeEngine(handle windows.Handle) {
	if handle != 0 {
		_, _, _ = procFwpmEngineClose0.Call(uintptr(handle))
	}
}

func ensureProviderAndSubLayer(handle windows.Handle) error {
	provName, _ := windows.UTF16PtrFromString("AegisTUN Firewall Provider")
	provDesc, _ := windows.UTF16PtrFromString("Persistent WFP Kill Switch Provider for AegisTUN")
	provider := FwpmProvider0{
		ProviderKey: AegisProviderKey,
		DisplayData: FwpmDisplayData0{Name: provName, Description: provDesc},
		Flags:       FWPM_PROVIDER_FLAG_PERSISTENT,
	}
	r1, _, _ := procFwpmProviderAdd0.Call(uintptr(handle), uintptr(unsafe.Pointer(&provider)), 0)
	if r1 != 0 && r1 != FWP_E_ALREADY_EXISTS {
		return fmt.Errorf("FwpmProviderAdd0 failed: 0x%08X", r1)
	}

	subName, _ := windows.UTF16PtrFromString("AegisTUN KillSwitch SubLayer")
	subDesc, _ := windows.UTF16PtrFromString("Blocks all non-tunnel traffic across IPv4 and IPv6")
	subLayer := FwpmSubLayer0{
		SubLayerKey: AegisSubLayerKey,
		DisplayData: FwpmDisplayData0{Name: subName, Description: subDesc},
		Flags:       FWPM_SUBLAYER_FLAG_PERSISTENT,
		ProviderKey: &AegisProviderKey,
		Weight:      0xFFFF, // 最高子层仲裁权重
	}
	r1, _, _ = procFwpmSubLayerAdd0.Call(uintptr(handle), uintptr(unsafe.Pointer(&subLayer)), 0)
	if r1 != 0 && r1 != FWP_E_ALREADY_EXISTS {
		return fmt.Errorf("FwpmSubLayerAdd0 failed: 0x%08X", r1)
	}
	return nil
}

func addPersistentFilter(
	handle windows.Handle,
	name string,
	layer windows.GUID,
	weight uint8,
	action uint32,
	conditions []FwpmFilterCondition0,
) (uint64, error) {
	namePtr, _ := windows.UTF16PtrFromString(name)
	var condPtr *FwpmFilterCondition0
	if len(conditions) > 0 {
		condPtr = &conditions[0]
	}
	filter := FwpmFilter0{
		DisplayData:         FwpmDisplayData0{Name: namePtr},
		Flags:               FWPM_FILTER_FLAG_PERSISTENT,
		ProviderKey:         &AegisProviderKey,
		LayerKey:            layer,
		SubLayerKey:         AegisSubLayerKey,
		Weight:              FwpValue0{Type: FWP_UINT8, Value: uintptr(weight)},
		NumFilterConditions: uint32(len(conditions)),
		FilterCondition:     condPtr,
		Action:              FwpmAction0{Type: action},
	}
	var filterID uint64
	r1, _, _ := procFwpmFilterAdd0.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&filter)),
		0,
		uintptr(unsafe.Pointer(&filterID)),
	)
	runtime.KeepAlive(conditions)
	runtime.KeepAlive(namePtr)
	if r1 != 0 {
		return 0, fmt.Errorf("FwpmFilterAdd0(%s) failed: 0x%08X", name, r1)
	}
	return filterID, nil
}

func getAppIDBlob(exePath string) (*FwpByteBlob, error) {
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil && resolved != "" {
		exePath = resolved
	}
	exeUTF16, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, fmt.Errorf("转换可执行路径编码失败: %w", err)
	}
	var appIdBlob *FwpByteBlob
	r1, _, _ := procFwpmGetAppIdFromFileName0.Call(
		uintptr(unsafe.Pointer(exeUTF16)),
		uintptr(unsafe.Pointer(&appIdBlob)),
	)
	runtime.KeepAlive(exeUTF16)
	if r1 != 0 || appIdBlob == nil {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%s) failed: 0x%08X", exePath, r1)
	}
	return appIdBlob, nil
}

func getSelfAppIDBlob() (*FwpByteBlob, error) {
	exePath, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("获取 AegisTUN 可执行路径失败: %w", err)
	}
	return getAppIDBlob(exePath)
}

func collectRemoteControlExecutables() []string {
	pf := os.Getenv("ProgramFiles")
	pf86 := os.Getenv("ProgramFiles(x86)")
	localApp := os.Getenv("LOCALAPPDATA")

	candidates := []string{
		filepath.Join(pf, "ToDesk", "ToDesk_Service.exe"),
		filepath.Join(pf, "ToDesk", "ToDesk.exe"),
		filepath.Join(pf86, "ToDesk", "ToDesk_Service.exe"),
		filepath.Join(pf86, "ToDesk", "ToDesk.exe"),
		filepath.Join(pf, "Oray", "SunLogin", "SunloginClient", "SunloginClient.exe"),
		filepath.Join(pf86, "Oray", "SunLogin", "SunloginClient", "SunloginClient.exe"),
		filepath.Join(pf, "RustDesk", "rustdesk.exe"),
		filepath.Join(pf86, "RustDesk", "rustdesk.exe"),
		filepath.Join(pf86, "AnyDesk", "AnyDesk.exe"),
		filepath.Join(pf, "AnyDesk", "AnyDesk.exe"),
		filepath.Join(pf, "TeamViewer", "TeamViewer_Service.exe"),
		filepath.Join(pf86, "TeamViewer", "TeamViewer_Service.exe"),
		filepath.Join(pf, "Parsec", "parsecd.exe"),
		filepath.Join(localApp, "RustDesk", "rustdesk.exe"),
	}

	seen := make(map[string]struct{})
	var found []string
	for _, p := range candidates {
		if p == "" || filepath.Dir(p) == "." {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				found = append(found, p)
			}
		}
	}
	return found
}

// EnablePreConnect 在启动 TUN 隧道之前即刻激活断网锁：
// 1. 放行 IPv4/IPv6 回环（保证 127.0.0.1 UI 通信与本机 IPC）
// 2. 放行 DHCP 续租（UDP 68 -> 67）
// 3. 精准放行仅限 AegisTUN.exe 本进程的出站 53 端口 DNS 查询（用于断线重连时重新解析 DDNS/中转域名的新 IP，绝不放行其他软件）
// 4. 若用户开启 allowLAN，放行局域网私有网段（RFC1918 + 链路本地）及本机已安装的远程控制客户端，避免单点断网锁死远程运维通道
// 5. 仅放行发往 VPN 服务器公网 IPv4（及端口）的握手与加密隧道流
// 6. 阻断物理网卡其他一切 IPv4 与 IPv6 出站流量（彻底杜绝握手前与 IPv6 泄露）
func (k *KillSwitch) EnablePreConnect(serverIP net.IP, serverPort uint16, allowLAN bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	ip4 := serverIP.To4()
	if ip4 == nil {
		return fmt.Errorf("invalid IPv4 server address: %v", serverIP)
	}
	// WFP 要求 IPv4 UINT32 使用主机字节序（例如 1.2.3.4 -> 0x01020304）
	serverIPHostOrder := binary.BigEndian.Uint32(ip4)

	handle, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(handle)

	if r1, _, _ := procFwpmTransactionBegin0.Call(uintptr(handle), 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0 failed: 0x%08X", r1)
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(uintptr(handle))
		}
	}()

	if err := ensureProviderAndSubLayer(handle); err != nil {
		return err
	}
	// 清理旧规则后再原子重建，防止重复堆积
	if err := deleteAllAegisFiltersInTxn(handle); err != nil {
		return err
	}
	k.tunFilterIDs = nil
	k.primaryProbeFilterIDs = nil

	// [权重 15] 放行 IPv4 Loopback（标识位 + 127.0.0.0/8）
	if _, err := addPersistentFilter(handle, "Aegis Permit Loopback Flag V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 15, FWP_ACTION_PERMIT,
		[]FwpmFilterCondition0{{
			FieldKey:       FWPM_CONDITION_FLAGS,
			MatchType:      FWP_MATCH_FLAGS_ALL_SET,
			ConditionValue: FwpValue0{Type: FWP_UINT32, Value: uintptr(FWP_CONDITION_FLAG_IS_LOOPBACK)},
		}},
	); err != nil {
		return err
	}
	loopbackMask := FwpV4AddrAndMask{Addr: 0x7F000000, Mask: 0xFF000000}
	if _, err := addPersistentFilter(handle, "Aegis Permit 127.0.0.0/8 V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 15, FWP_ACTION_PERMIT,
		[]FwpmFilterCondition0{{
			FieldKey:       FWPM_CONDITION_IP_REMOTE_ADDRESS,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_V4_ADDR_MASK, Value: uintptr(unsafe.Pointer(&loopbackMask))},
		}},
	); err != nil {
		return err
	}
	runtime.KeepAlive(&loopbackMask)

	// [权重 15] 放行 IPv6 Loopback (::1)
	if _, err := addPersistentFilter(handle, "Aegis Permit Loopback Flag V6",
		FWPM_LAYER_ALE_AUTH_CONNECT_V6, 15, FWP_ACTION_PERMIT,
		[]FwpmFilterCondition0{{
			FieldKey:       FWPM_CONDITION_FLAGS,
			MatchType:      FWP_MATCH_FLAGS_ALL_SET,
			ConditionValue: FwpValue0{Type: FWP_UINT32, Value: uintptr(FWP_CONDITION_FLAG_IS_LOOPBACK)},
		}},
	); err != nil {
		return err
	}

	// [权重 14] 放行 DHCP 续租（UDP 本地端口 68 -> 远端端口 67）
	if _, err := addPersistentFilter(handle, "Aegis Permit DHCP Renewal V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 14, FWP_ACTION_PERMIT,
		[]FwpmFilterCondition0{
			{
				FieldKey:       FWPM_CONDITION_IP_PROTOCOL,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: FwpValue0{Type: FWP_UINT8, Value: uintptr(IPPROTO_UDP)},
			},
			{
				FieldKey:       FWPM_CONDITION_IP_LOCAL_PORT,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: FwpValue0{Type: FWP_UINT16, Value: uintptr(68)},
			},
			{
				FieldKey:       FWPM_CONDITION_IP_REMOTE_PORT,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: FwpValue0{Type: FWP_UINT16, Value: uintptr(67)},
			},
		},
	); err != nil {
		return err
	}

	// [权重 14] 精准放行仅限 AegisTUN.exe 自身进程的 DNS 53 端口查询（用于断线重连时解析 DDNS/中转新 IP，杜绝换 IP 死锁）
	if selfBlob, blobErr := getSelfAppIDBlob(); blobErr == nil && selfBlob != nil {
		defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&selfBlob)))
		if _, err := addPersistentFilter(handle, "Aegis Permit Self DNS Lookup V4",
			FWPM_LAYER_ALE_AUTH_CONNECT_V4, 14, FWP_ACTION_PERMIT,
			[]FwpmFilterCondition0{
				{
					FieldKey:       FWPM_CONDITION_ALE_APP_ID,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: FwpValue0{Type: FWP_BYTE_BLOB_TYPE, Value: uintptr(unsafe.Pointer(selfBlob))},
				},
				{
					FieldKey:       FWPM_CONDITION_IP_REMOTE_PORT,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: FwpValue0{Type: FWP_UINT16, Value: uintptr(53)},
				},
			},
		); err != nil {
			return err
		}
		runtime.KeepAlive(selfBlob)
	}

	// [权重 14] 可选：允许局域网 (RFC1918 + 链路本地) 与本机远程控制工具直连（防止断网锁把远程运维通道一起锁死）
	if allowLAN {
		lanSubnets := []struct {
			name string
			mask FwpV4AddrAndMask
		}{
			{"Aegis Permit LAN 10.0.0.0/8", FwpV4AddrAndMask{Addr: 0x0A000000, Mask: 0xFF000000}},
			{"Aegis Permit LAN 172.16.0.0/12", FwpV4AddrAndMask{Addr: 0xAC100000, Mask: 0xFFF00000}},
			{"Aegis Permit LAN 192.168.0.0/16", FwpV4AddrAndMask{Addr: 0xC0A80000, Mask: 0xFFFF0000}},
			{"Aegis Permit LAN 169.254.0.0/16", FwpV4AddrAndMask{Addr: 0xA9FE0000, Mask: 0xFFFF0000}},
		}
		for i := range lanSubnets {
			m := lanSubnets[i].mask
			if _, err := addPersistentFilter(handle, lanSubnets[i].name,
				FWPM_LAYER_ALE_AUTH_CONNECT_V4, 14, FWP_ACTION_PERMIT,
				[]FwpmFilterCondition0{{
					FieldKey:       FWPM_CONDITION_IP_REMOTE_ADDRESS,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: FwpValue0{Type: FWP_V4_ADDR_MASK, Value: uintptr(unsafe.Pointer(&m))},
				}},
			); err != nil {
				return err
			}
			runtime.KeepAlive(&m)
		}

		for _, rcExe := range collectRemoteControlExecutables() {
			blob, bErr := getAppIDBlob(rcExe)
			if bErr != nil || blob == nil {
				continue
			}
			_, addErr := addPersistentFilter(handle, "Aegis Permit RemoteCtrl "+filepath.Base(rcExe),
				FWPM_LAYER_ALE_AUTH_CONNECT_V4, 14, FWP_ACTION_PERMIT,
				[]FwpmFilterCondition0{{
					FieldKey:       FWPM_CONDITION_ALE_APP_ID,
					MatchType:      FWP_MATCH_EQUAL,
					ConditionValue: FwpValue0{Type: FWP_BYTE_BLOB_TYPE, Value: uintptr(unsafe.Pointer(blob))},
				}},
			)
			runtime.KeepAlive(blob)
			_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blob)))
			if addErr != nil {
				return addErr
			}
		}
	}

	// [权重 13] 仅放行发往 VPN 服务器真实公网 IPv4（及节点端口）的出站流量
	serverConds := []FwpmFilterCondition0{
		{
			FieldKey:       FWPM_CONDITION_IP_REMOTE_ADDRESS,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_UINT32, Value: uintptr(serverIPHostOrder)},
		},
	}
	if serverPort > 0 {
		serverConds = append(serverConds, FwpmFilterCondition0{
			FieldKey:       FWPM_CONDITION_IP_REMOTE_PORT,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_UINT16, Value: uintptr(serverPort)},
		})
	}
	if _, err := addPersistentFilter(handle, "Aegis Permit VPN Server Endpoint",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 13, FWP_ACTION_PERMIT, serverConds,
	); err != nil {
		return err
	}

	// [权重 1] 兜底阻断物理网卡所有其他 IPv4 出站流量（含本地运营商 DNS UDP/TCP 53）
	if _, err := addPersistentFilter(handle, "Aegis Block All Other Outbound V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 1, FWP_ACTION_BLOCK, nil,
	); err != nil {
		return err
	}

	// [权重 1] 兜底彻底阻断所有非回环 IPv6 出站流量（杜绝双栈网站通过原生 IPv6 泄露真实 IP）
	if _, err := addPersistentFilter(handle, "Aegis Block All Outbound V6",
		FWPM_LAYER_ALE_AUTH_CONNECT_V6, 1, FWP_ACTION_BLOCK, nil,
	); err != nil {
		return err
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(uintptr(handle)); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0 failed: 0x%08X", r1)
	}
	committed = true
	return nil
}

// AllowTunInterface 在 Wintun 虚拟网卡创建成功后，按其 64 位 NET_LUID 与专属网段精准放行隧道接口流量；
// 当 allowSelfDirect=true（绕过中国大陆分流模式或局域网直连）时，同时仅放行本进程（AegisTUN.exe）经由物理网卡的直连出站，
// 使 sing-box 可将中国大陆域名/IP 与局域网直连发出，而电脑上其他所有软件仍 100% 受 WFP 强制约束走 AegisTUN 虚拟网卡；
// 隧道断线时 RevokeTunInterface 会将上述全部规则原子撤销，立即恢复全系统断网锁定。
func (k *KillSwitch) AllowTunInterface(tunLuid uint64, allowSelfDirect bool) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	handle, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(handle)

	if r1, _, _ := procFwpmTransactionBegin0.Call(uintptr(handle), 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0 failed: 0x%08X", r1)
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(uintptr(handle))
		}
	}()

	luidCopy := tunLuid
	// 1. 按 64 位 NET_LUID 精准放行 AegisTUN 虚拟网卡（注意 FWP_UINT64 需传指针）
	filterID1, err := addPersistentFilter(handle, "Aegis Permit Wintun Interface V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 12, FWP_ACTION_PERMIT,
		[]FwpmFilterCondition0{{
			FieldKey:       FWPM_CONDITION_IP_LOCAL_INTERFACE,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_UINT64, Value: uintptr(unsafe.Pointer(&luidCopy))},
		}},
	)
	runtime.KeepAlive(&luidCopy)
	if err != nil {
		return err
	}

	// 2. 同步放行源地址为 AegisTUN 专属网段 (172.19.0.0/30) 的出站连接，兼容所有 Windows 10/11 ALE 评估路径
	tunMask := FwpV4AddrAndMask{Addr: 0xAC130000, Mask: 0xFFFFFFFC}
	filterID2, err := addPersistentFilter(handle, "Aegis Permit Wintun Local Subnet V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 12, FWP_ACTION_PERMIT,
		[]FwpmFilterCondition0{{
			FieldKey:       FWPM_CONDITION_IP_LOCAL_ADDRESS,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_V4_ADDR_MASK, Value: uintptr(unsafe.Pointer(&tunMask))},
		}},
	)
	runtime.KeepAlive(&tunMask)
	if err != nil {
		return err
	}

	activeIDs := []uint64{filterID1, filterID2}

	// 3. 绕过中国大陆分流模式/局域网直连：仅放行 AegisTUN.exe 本身的物理网卡 IPv4 直连出站
	if allowSelfDirect {
		appIdBlob, err := getSelfAppIDBlob()
		if err != nil {
			return err
		}
		defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appIdBlob)))

		filterID3, err := addPersistentFilter(handle, "Aegis Permit Self Process CN Direct V4",
			FWPM_LAYER_ALE_AUTH_CONNECT_V4, 12, FWP_ACTION_PERMIT,
			[]FwpmFilterCondition0{{
				FieldKey:       FWPM_CONDITION_ALE_APP_ID,
				MatchType:      FWP_MATCH_EQUAL,
				ConditionValue: FwpValue0{Type: FWP_BYTE_BLOB_TYPE, Value: uintptr(unsafe.Pointer(appIdBlob))},
			}},
		)
		runtime.KeepAlive(appIdBlob)
		if err != nil {
			return err
		}
		activeIDs = append(activeIDs, filterID3)
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(uintptr(handle)); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0 failed: 0x%08X", r1)
	}
	committed = true
	k.tunFilterIDs = activeIDs
	return nil
}

// RevokeTunInterface 当隧道异常断开时立即撤销 TUN 放行规则，保留全局阻断规则以维持完全断网状态
func (k *KillSwitch) RevokeTunInterface() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.tunFilterIDs) == 0 {
		return nil
	}
	handle, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(handle)

	var firstErr error
	for _, id := range k.tunFilterIDs {
		r1, _, _ := procFwpmFilterDeleteById0.Call(uintptr(handle), uintptr(id))
		if r1 != 0 && r1 != FWP_E_NOT_FOUND && firstErr == nil {
			firstErr = fmt.Errorf("FwpmFilterDeleteById0(%d) failed: 0x%08X", id, r1)
		}
	}
	k.tunFilterIDs = nil
	return firstErr
}

// SetPrimaryProbePermit 在当前运行于备用节点时，仅对 AegisTUN.exe 本进程放行发往主节点 IP:Port 的出站探测（TCP & UDP 均适用），
// 使 Windows 全局代理模式下也能对 Hysteria2 / TUIC / WireGuard 等 UDP 主节点执行真实代理握手验证，同时绝不放行电脑上任何其他软件。
func (k *KillSwitch) SetPrimaryProbePermit(primaryIP net.IP, primaryPort uint16) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	ip4 := primaryIP.To4()
	if ip4 == nil {
		return fmt.Errorf("invalid IPv4 primary probe address: %v", primaryIP)
	}
	ipHostOrder := binary.BigEndian.Uint32(ip4)

	selfBlob, err := getSelfAppIDBlob()
	if err != nil {
		return err
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&selfBlob)))

	handle, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(handle)

	if r1, _, _ := procFwpmTransactionBegin0.Call(uintptr(handle), 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0 failed: 0x%08X", r1)
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(uintptr(handle))
		}
	}()

	// 先清理旧的主节点探测放行规则，避免主节点 DDNS 换 IP 后残留
	for _, oldID := range k.primaryProbeFilterIDs {
		_, _, _ = procFwpmFilterDeleteById0.Call(uintptr(handle), uintptr(oldID))
	}

	conds := []FwpmFilterCondition0{
		{
			FieldKey:       FWPM_CONDITION_ALE_APP_ID,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_BYTE_BLOB_TYPE, Value: uintptr(unsafe.Pointer(selfBlob))},
		},
		{
			FieldKey:       FWPM_CONDITION_IP_REMOTE_ADDRESS,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_UINT32, Value: uintptr(ipHostOrder)},
		},
	}
	if primaryPort > 0 {
		conds = append(conds, FwpmFilterCondition0{
			FieldKey:       FWPM_CONDITION_IP_REMOTE_PORT,
			MatchType:      FWP_MATCH_EQUAL,
			ConditionValue: FwpValue0{Type: FWP_UINT16, Value: uintptr(primaryPort)},
		})
	}
	fid, err := addPersistentFilter(handle, "Aegis Permit Self Primary Failback Probe V4",
		FWPM_LAYER_ALE_AUTH_CONNECT_V4, 13, FWP_ACTION_PERMIT, conds,
	)
	runtime.KeepAlive(selfBlob)
	if err != nil {
		return err
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(uintptr(handle)); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0 failed: 0x%08X", r1)
	}
	committed = true
	k.primaryProbeFilterIDs = []uint64{fid}
	return nil
}

// ClearPrimaryProbePermit 切回主节点或停用后移除临时的主节点探测放行规则
func (k *KillSwitch) ClearPrimaryProbePermit() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.primaryProbeFilterIDs) == 0 {
		return nil
	}
	handle, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(handle)

	var firstErr error
	for _, id := range k.primaryProbeFilterIDs {
		r1, _, _ := procFwpmFilterDeleteById0.Call(uintptr(handle), uintptr(id))
		if r1 != 0 && r1 != FWP_E_NOT_FOUND && firstErr == nil {
			firstErr = fmt.Errorf("FwpmFilterDeleteById0(%d) failed: 0x%08X", id, r1)
		}
	}
	k.primaryProbeFilterIDs = nil
	return firstErr
}

// Disable 仅在用户主动点击“停用此软件”时调用：彻底枚举并移除所有 AegisTUN 持久化规则、子层与 Provider
func (k *KillSwitch) Disable() error {
	k.mu.Lock()
	defer k.mu.Unlock()

	handle, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(handle)

	if r1, _, _ := procFwpmTransactionBegin0.Call(uintptr(handle), 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0 failed: 0x%08X", r1)
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procFwpmTransactionAbort0.Call(uintptr(handle))
		}
	}()

	if err := deleteAllAegisFiltersInTxn(handle); err != nil {
		return err
	}
	k.tunFilterIDs = nil
	k.primaryProbeFilterIDs = nil

	r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(uintptr(handle), uintptr(unsafe.Pointer(&AegisSubLayerKey)))
	if r1 != 0 && r1 != FWP_E_NOT_FOUND && r1 != FWP_E_SUBLAYER_NOT_FOUND {
		return fmt.Errorf("FwpmSubLayerDeleteByKey0 failed: 0x%08X", r1)
	}
	r1, _, _ = procFwpmProviderDeleteByKey0.Call(uintptr(handle), uintptr(unsafe.Pointer(&AegisProviderKey)))
	if r1 != 0 && r1 != FWP_E_NOT_FOUND && r1 != FWP_E_PROVIDER_NOT_FOUND {
		return fmt.Errorf("FwpmProviderDeleteByKey0 failed: 0x%08X", r1)
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(uintptr(handle)); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0 failed: 0x%08X", r1)
	}
	committed = true
	return nil
}

// IsLocked 查询 Windows BFE 内核中是否仍有 AegisTUN 的持久化过滤规则生效（用于进程崩溃重启后的状态恢复）
func (k *KillSwitch) IsLocked() (bool, error) {
	handle, err := openEngine()
	if err != nil {
		return false, err
	}
	defer closeEngine(handle)

	ids, err := listAegisFilterIDs(handle)
	if err != nil {
		return false, err
	}
	return len(ids) > 0, nil
}

func deleteAllAegisFiltersInTxn(handle windows.Handle) error {
	ids, err := listAegisFilterIDs(handle)
	if err != nil {
		return err
	}
	for _, id := range ids {
		r1, _, _ := procFwpmFilterDeleteById0.Call(uintptr(handle), uintptr(id))
		if r1 != 0 && r1 != FWP_E_NOT_FOUND {
			return fmt.Errorf("FwpmFilterDeleteById0(%d) failed: 0x%08X", id, r1)
		}
	}
	return nil
}

func listAegisFilterIDs(handle windows.Handle) ([]uint64, error) {
	var enumHandle windows.Handle
	// 传 nil 作为 enumTemplate 以跨 IPv4/IPv6 所有 Layer 完整枚举
	r1, _, _ := procFwpmFilterCreateEnumHandle0.Call(uintptr(handle), 0, uintptr(unsafe.Pointer(&enumHandle)))
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmFilterCreateEnumHandle0 failed: 0x%08X", r1)
	}
	defer procFwpmFilterDestroyEnumHandle0.Call(uintptr(handle), uintptr(enumHandle))

	var matched []uint64
	for {
		var entriesPtr **FwpmFilter0
		var numReturned uint32
		r1, _, _ := procFwpmFilterEnum0.Call(
			uintptr(handle),
			uintptr(enumHandle),
			256,
			uintptr(unsafe.Pointer(&entriesPtr)),
			uintptr(unsafe.Pointer(&numReturned)),
		)
		if r1 != 0 {
			return nil, fmt.Errorf("FwpmFilterEnum0 failed: 0x%08X", r1)
		}
		if numReturned == 0 {
			break
		}
		entries := unsafe.Slice(entriesPtr, numReturned)
		for _, f := range entries {
			if f != nil && f.SubLayerKey == AegisSubLayerKey {
				matched = append(matched, f.FilterId)
			}
		}
		_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entriesPtr)))
	}
	return matched, nil
}
