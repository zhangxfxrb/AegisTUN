//go:build windows

package wfp

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// AegisTUN 固定的持久化 Provider 与 SubLayer GUID。
// 进程被 taskkill /F 强杀或异常崩溃后，重启时凭借这两个固定 GUID 即可枚举并清理内核中残留的持久规则。
var (
	AegisProviderKey = windows.GUID{
		Data1: 0x8a3f9c12,
		Data2: 0x4b7e,
		Data3: 0x49d1,
		Data4: [8]byte{0x91, 0x2c, 0x5f, 0x8e, 0x10, 0x44, 0xab, 0x01},
	}
	AegisSubLayerKey = windows.GUID{
		Data1: 0x8a3f9c12,
		Data2: 0x4b7e,
		Data3: 0x49d1,
		Data4: [8]byte{0x91, 0x2c, 0x5f, 0x8e, 0x10, 0x44, 0xab, 0x02},
	}

	// Windows SDK 官方 WFP Layer GUIDs (fwpmu.h)
	FWPM_LAYER_ALE_AUTH_CONNECT_V4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	FWPM_LAYER_ALE_AUTH_CONNECT_V6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}

	// Windows SDK 官方 WFP Condition GUIDs (fwpmu.h)
	FWPM_CONDITION_IP_LOCAL_ADDRESS = windows.GUID{
		Data1: 0xd9ee00de, Data2: 0xc1ef, Data3: 0x4617,
		Data4: [8]byte{0xbf, 0xe3, 0xff, 0xd8, 0xf5, 0xa0, 0x89, 0x57},
	}
	FWPM_CONDITION_IP_REMOTE_ADDRESS = windows.GUID{
		Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8,
		Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45},
	}
	FWPM_CONDITION_IP_REMOTE_PORT = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	FWPM_CONDITION_IP_LOCAL_PORT = windows.GUID{
		Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f,
		Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b},
	}
	FWPM_CONDITION_IP_PROTOCOL = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	FWPM_CONDITION_IP_LOCAL_INTERFACE = windows.GUID{
		Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969,
		Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4},
	}
	FWPM_CONDITION_FLAGS = windows.GUID{
		Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c,
		Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c},
	}
	FWPM_CONDITION_ALE_APP_ID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
)

const (
	RPC_C_AUTHN_WINNT = 10

	// 持久化标志：不使用 FWPM_SESSION_FLAG_DYNAMIC，确保进程崩溃后内核规则依然生效
	FWPM_PROVIDER_FLAG_PERSISTENT = 0x00000001
	FWPM_SUBLAYER_FLAG_PERSISTENT = 0x00000001
	FWPM_FILTER_FLAG_PERSISTENT   = 0x00000001

	// 常见 WFP 错误码
	FWP_E_ALREADY_EXISTS     = 0x80320009
	FWP_E_NOT_FOUND          = 0x80320003
	FWP_E_PROVIDER_NOT_FOUND = 0x80320005
	FWP_E_SUBLAYER_NOT_FOUND = 0x80320007

	// FWP_ACTION_TYPE
	FWP_ACTION_BLOCK  = 0x00001001
	FWP_ACTION_PERMIT = 0x00001002

	// FWP_DATA_TYPE
	FWP_UINT8          = 1
	FWP_UINT16         = 2
	FWP_UINT32         = 3
	FWP_UINT64         = 4
	FWP_BYTE_BLOB_TYPE = 12
	FWP_V4_ADDR_MASK   = 0x100

	// FWP_MATCH_TYPE
	FWP_MATCH_EQUAL         = 0
	FWP_MATCH_FLAGS_ALL_SET = 6

	// FWP_CONDITION_FLAG
	FWP_CONDITION_FLAG_IS_LOOPBACK = 0x00000001

	// IP 协议号
	IPPROTO_UDP = 17
)

type FwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type FwpByteBlob struct {
	Size uint32
	Data *byte
}

// FwpmSession0 严格对应 Windows x64 FWPM_SESSION0 (72 bytes)
type FwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          FwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessId            uint32
	Sid                  *windows.SID
	Username             *uint16
	KernelMode           int32
}

// FwpmProvider0 对应 FWPM_PROVIDER0 (64 bytes on amd64)
type FwpmProvider0 struct {
	ProviderKey  windows.GUID
	DisplayData  FwpmDisplayData0
	Flags        uint32
	ProviderData FwpByteBlob
	ServiceName  *uint16
}

// FwpmSubLayer0 对应 FWPM_SUBLAYER0 (72 bytes on amd64)
type FwpmSubLayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  FwpmDisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData FwpByteBlob
	Weight       uint16
}

// FwpValue0 对应 FWP_VALUE0 / FWP_CONDITION_VALUE0 (16 bytes on amd64)
type FwpValue0 struct {
	Type  uint32
	Value uintptr
}

// FwpV4AddrAndMask 对应 FWP_V4_ADDR_AND_MASK（注意：WFP 要求主机字节序！）
type FwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

// FwpmFilterCondition0 对应 FWPM_FILTER_CONDITION0 (40 bytes on amd64)
type FwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue FwpValue0
}

// FwpmAction0 对应 FWPM_ACTION0 (20 bytes, 4-byte aligned)
type FwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

// FwpmFilter0 严格对应 Windows x64 FWPM_FILTER0 (200 bytes)
type FwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         FwpmDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        FwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              FwpValue0
	NumFilterConditions uint32
	FilterCondition     *FwpmFilterCondition0
	Action              FwpmAction0
	ProviderContextKey  [2]uint64 // union { UINT64 rawContext; GUID providerContextKey; } (16 bytes, 8-byte aligned)
	Reserved            *windows.GUID
	FilterId            uint64
	EffectiveWeight     FwpValue0
}

func init() {
	if unsafe.Sizeof(FwpmSession0{}) != 72 || unsafe.Sizeof(FwpmFilter0{}) != 200 {
		panic(fmt.Sprintf("WFP struct ABI mismatch: session=%d filter=%d (requires windows/amd64)",
			unsafe.Sizeof(FwpmSession0{}), unsafe.Sizeof(FwpmFilter0{})))
	}
}
