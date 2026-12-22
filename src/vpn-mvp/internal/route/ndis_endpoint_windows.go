//go:build windows

package route

import (
	"crypto/md5"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	cmLocateDevNodeNormal  = 0x00000000
	cmLocateDevNodePhantom = 0x00000001
	regDispositionOpenAlways = 0x00000000
	cmRegistrySoftware     = 0x00000001
	crSuccess              = 0

	swDeviceCapabilitiesSilentInstall  = 0x00000002
	swDeviceCapabilitiesDriverRequired = 0x00000008

	devpropStoreSystem = 0
	devpropTypeGuid    = 0x0000000D

	// NDIS_DEVICE_TYPE_ENDPOINT (1): 告知 Windows NDIS 与 NLA/NCSI 该虚拟网卡为端点接口，
	// 避免 Windows 11 任务栏/网络列表对 TUN 虚拟网卡误报“AegisTUN · 无法访问 Internet”或弹出公共网络识别警告。
	ndisDeviceTypeEndpoint = 1

	netAdapterClassRegPath = `SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}`
)

var (
	modCfgMgr32          = windows.NewLazySystemDLL("cfgmgr32.dll")
	procCMLocateDevNodeW = modCfgMgr32.NewProc("CM_Locate_DevNodeW")
	procCMGetDeviceIDW   = modCfgMgr32.NewProc("CM_Get_Device_IDW")
	procCMOpenDevNodeKey = modCfgMgr32.NewProc("CM_Open_DevNode_Key")
	procSwDeviceCreate   = modCfgMgr32.NewProc("SwDeviceCreate")
	procSwDeviceClose    = modCfgMgr32.NewProc("SwDeviceClose")

	guidDevClassNet = windows.GUID{
		Data1: 0x4d36e972,
		Data2: 0xe325,
		Data3: 0x11ce,
		Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18},
	}

	devpkeyDeviceClassGuid = devPropKey{
		fmtid: windows.GUID{
			Data1: 0xa45c254e,
			Data2: 0xdf1c,
			Data3: 0x4efd,
			Data4: [8]byte{0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0},
		},
		pid: 10,
	}

	swDeviceMu       sync.Mutex
	swCallbackOnce   sync.Once
	swCallbackPtr    uintptr
	activeSwCreate   *swDeviceCreateState
)

type swDeviceCreateState struct {
	event         windows.Handle
	createResult  int32
	devInstanceID string
}

type swDeviceCreateInfo struct {
	cbSize               uint32
	pszInstanceId        *uint16
	pszzHardwareIds      *uint16
	pszzCompatibleIds    *uint16
	pContainerId         *windows.GUID
	capabilityFlags      uint32
	pszDeviceDescription *uint16
	pszDeviceLocation    *uint16
	pSecurityDescriptor  uintptr
}

type devPropKey struct {
	fmtid windows.GUID
	pid   uint32
}

type devPropCompKey struct {
	key        devPropKey
	store      uint32
	localeName *uint16
}

type devProperty struct {
	compKey    devPropCompKey
	propType   uint32
	bufferSize uint32
	buffer     uintptr
}

func swDeviceCreateCallback(hSwDevice, createResult, pContext, pszDeviceInstanceId uintptr) uintptr {
	state := activeSwCreate
	if state != nil {
		state.createResult = int32(createResult)
		if pszDeviceInstanceId != 0 {
			state.devInstanceID = windows.UTF16PtrToString((*uint16)(unsafe.Pointer(pszDeviceInstanceId)))
		}
		if state.event != 0 {
			_ = windows.SetEvent(state.event)
		}
	}
	return 0
}

// generateWintunGUID 与 github.com/sagernet/sing-tun v0.6.1 的 generateGUIDByDeviceName 保持完全一致
func generateWintunGUID(name string) windows.GUID {
	hash := md5.New()
	hash.Write([]byte("wintun"))
	hash.Write([]byte(name))
	sum := hash.Sum(nil)
	return *(*windows.GUID)(unsafe.Pointer(&sum[0]))
}

// PreconfigureTunNdisEndpoint 在 sing-box 调用 WintunCreateAdapter 之前，
// 参照 Wintun 0.14.1 的 stub SwDevice 流程预先定位 SWD\Wintun\{AegisTUN-GUID} 的驱动软件键，
// 提前写入 *NdisDeviceType = 1 (NDIS_DEVICE_TYPE_ENDPOINT)。
// 这样 Wintun 安装驱动并触发首次 MiniportInitializeEx 时，ndis.sys 会直接以 Endpoint 类型初始化网卡，
// 既无需重启网卡（绝不破坏 sing-box 的 Wintun 环形会话），又能让 Windows 11 首次连接立即隐藏“无法访问 Internet”误报。
func PreconfigureTunNdisEndpoint(tunName string) error {
	if err := procSwDeviceCreate.Find(); err != nil {
		return nil
	}
	if err := procSwDeviceClose.Find(); err != nil {
		return nil
	}
	if err := procCMLocateDevNodeW.Find(); err != nil {
		return nil
	}
	if err := procCMGetDeviceIDW.Find(); err != nil {
		return nil
	}
	if err := procCMOpenDevNodeKey.Find(); err != nil {
		return nil
	}

	swDeviceMu.Lock()
	defer swDeviceMu.Unlock()

	swCallbackOnce.Do(func() {
		swCallbackPtr = windows.NewCallback(swDeviceCreateCallback)
	})

	var rootNode uint32
	if r, _, _ := procCMLocateDevNodeW.Call(uintptr(unsafe.Pointer(&rootNode)), 0, cmLocateDevNodeNormal); r != crSuccess {
		return fmt.Errorf("CM_Locate_DevNodeW(root) failed: cr=0x%x", r)
	}
	rootNodeBuf := make([]uint16, 200)
	if r, _, _ := procCMGetDeviceIDW.Call(uintptr(rootNode), uintptr(unsafe.Pointer(&rootNodeBuf[0])), uintptr(len(rootNodeBuf)), 0); r != crSuccess {
		return fmt.Errorf("CM_Get_Device_IDW(root) failed: cr=0x%x", r)
	}

	guid := generateWintunGUID(tunName)
	instanceIDStr := strings.ToUpper(guid.String())
	enumeratorUTF16, err := windows.UTF16PtrFromString("Wintun")
	if err != nil {
		return err
	}
	instanceIDUTF16, err := windows.UTF16PtrFromString(instanceIDStr)
	if err != nil {
		return err
	}
	descUTF16, err := windows.UTF16PtrFromString("sing-tun Tunnel")
	if err != nil {
		return err
	}
	// PCZZWSTR 必须以双 NUL 结尾
	emptyMultiSz := []uint16{0, 0}

	classGUID := guidDevClassNet
	stubProp := devProperty{
		compKey: devPropCompKey{
			key:   devpkeyDeviceClassGuid,
			store: devpropStoreSystem,
		},
		propType:   devpropTypeGuid,
		bufferSize: uint32(unsafe.Sizeof(classGUID)),
		buffer:     uintptr(unsafe.Pointer(&classGUID)),
	}
	createInfo := swDeviceCreateInfo{
		cbSize:               uint32(unsafe.Sizeof(swDeviceCreateInfo{})),
		pszInstanceId:        instanceIDUTF16,
		pszzHardwareIds:      &emptyMultiSz[0],
		capabilityFlags:      swDeviceCapabilitiesSilentInstall | swDeviceCapabilitiesDriverRequired,
		pszDeviceDescription: descUTF16,
	}

	evt, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return fmt.Errorf("CreateEvent failed: %w", err)
	}
	defer windows.CloseHandle(evt)

	state := &swDeviceCreateState{event: evt}
	activeSwCreate = state
	defer func() {
		activeSwCreate = nil
	}()

	var hSwDevice uintptr
	hr, _, _ := procSwDeviceCreate.Call(
		uintptr(unsafe.Pointer(enumeratorUTF16)),
		uintptr(unsafe.Pointer(&rootNodeBuf[0])),
		uintptr(unsafe.Pointer(&createInfo)),
		1,
		uintptr(unsafe.Pointer(&stubProp)),
		swCallbackPtr,
		0,
		uintptr(unsafe.Pointer(&hSwDevice)),
	)
	runtime.KeepAlive(enumeratorUTF16)
	runtime.KeepAlive(rootNodeBuf)
	runtime.KeepAlive(instanceIDUTF16)
	runtime.KeepAlive(descUTF16)
	runtime.KeepAlive(emptyMultiSz)
	runtime.KeepAlive(&classGUID)
	runtime.KeepAlive(&stubProp)
	runtime.KeepAlive(&createInfo)

	if int32(hr) < 0 {
		return fmt.Errorf("SwDeviceCreate(stub) failed: hr=0x%08x", uint32(hr))
	}
	defer func() {
		if hSwDevice != 0 {
			_, _, _ = procSwDeviceClose.Call(hSwDevice)
		}
	}()

	waitRes, err := windows.WaitForSingleObject(evt, 5000)
	if err != nil || waitRes != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("SwDeviceCreate(stub) callback wait failed: res=%d err=%v", waitRes, err)
	}
	if state.createResult < 0 {
		return fmt.Errorf("SwDeviceCreate(stub) callback result failed: hr=0x%08x", uint32(state.createResult))
	}
	if state.devInstanceID == "" {
		return fmt.Errorf("SwDeviceCreate(stub) returned empty device instance id")
	}

	devInstIDUTF16, err := windows.UTF16PtrFromString(state.devInstanceID)
	if err != nil {
		return err
	}
	var devInst uint32
	if r, _, _ := procCMLocateDevNodeW.Call(uintptr(unsafe.Pointer(&devInst)), uintptr(unsafe.Pointer(devInstIDUTF16)), cmLocateDevNodePhantom); r != crSuccess {
		return fmt.Errorf("CM_Locate_DevNodeW(%s) failed: cr=0x%x", state.devInstanceID, r)
	}
	runtime.KeepAlive(devInstIDUTF16)

	var hDriverKey uintptr
	if r, _, _ := procCMOpenDevNodeKey.Call(
		uintptr(devInst),
		windows.KEY_SET_VALUE|windows.KEY_QUERY_VALUE,
		0,
		regDispositionOpenAlways,
		uintptr(unsafe.Pointer(&hDriverKey)),
		cmRegistrySoftware,
	); r != crSuccess {
		return fmt.Errorf("CM_Open_DevNode_Key(software) failed: cr=0x%x", r)
	}

	driverKey := registry.Key(hDriverKey)
	setErr := driverKey.SetDWordValue("*NdisDeviceType", ndisDeviceTypeEndpoint)
	_ = driverKey.Close()
	if setErr != nil {
		return fmt.Errorf("set *NdisDeviceType=1 failed: %w", setErr)
	}
	return nil
}

// VerifyTunNdisEndpoint 校验指定 AegisTUN 网卡的驱动注册表项中 *NdisDeviceType 是否已生效为 1 (NDIS_DEVICE_TYPE_ENDPOINT)。
func VerifyTunNdisEndpoint(tunLuid winipcfg.LUID) (bool, error) {
	guid, err := tunLuid.GUID()
	if err != nil || guid == nil {
		return false, fmt.Errorf("resolve TUN GUID failed: %w", err)
	}
	targetGUID := strings.ToUpper(guid.String())

	classKey, err := registry.OpenKey(registry.LOCAL_MACHINE, netAdapterClassRegPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false, err
	}
	defer classKey.Close()

	subKeys, err := classKey.ReadSubKeyNames(-1)
	if err != nil {
		return false, err
	}
	for _, name := range subKeys {
		if len(name) != 4 {
			continue
		}
		subPath := netAdapterClassRegPath + `\` + name
		k, openErr := registry.OpenKey(registry.LOCAL_MACHINE, subPath, registry.QUERY_VALUE)
		if openErr != nil {
			continue
		}
		netCfgID, _, strErr := k.GetStringValue("NetCfgInstanceId")
		if strErr != nil || !strings.EqualFold(strings.TrimSpace(netCfgID), targetGUID) {
			_ = k.Close()
			continue
		}
		val, _, valErr := k.GetIntegerValue("*NdisDeviceType")
		_ = k.Close()
		if valErr == nil && val == ndisDeviceTypeEndpoint {
			return true, nil
		}
		// 兜底写入（供下次重载时参考）
		if wk, wErr := registry.OpenKey(registry.LOCAL_MACHINE, subPath, registry.SET_VALUE); wErr == nil {
			_ = wk.SetDWordValue("*NdisDeviceType", ndisDeviceTypeEndpoint)
			_ = wk.Close()
		}
		return false, nil
	}
	return false, fmt.Errorf("adapter class key for %s not found", targetGUID)
}
