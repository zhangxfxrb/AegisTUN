//go:build windows

package route

import (
	"fmt"
	"math"
	"net/netip"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	ifTypeSoftwareLoopback = 24
	ifTypeTunnel           = 131
)

func isLikelyVirtualAdapter(alias, desc string) bool {
	combined := strings.ToLower(alias + " " + desc)
	markers := []string{
		"vethernet", "wsl", "hyper-v", "docker", "tailscale", "zerotier",
		"wintun", "wireguard", "tap-windows", "vmware", "virtualbox",
		"radmin", "hamachi", "npcap", "sing-tun", "clash", "mihomo", "openvpn",
	}
	for _, m := range markers {
		if strings.Contains(combined, m) {
			return true
		}
	}
	return false
}

// PhysicalGateway 保存连接 VPN 前探测到的真实物理网卡出口信息
type PhysicalGateway struct {
	LUID           winipcfg.LUID
	InterfaceIndex uint32
	InterfaceName  string
	NextHop        netip.Addr
}

// DetectPhysicalGateway 查询当前系统 IPv4 默认路由（0.0.0.0/0），返回跃点数最低的非 TUN 物理网卡与默认网关
func DetectPhysicalGateway(excludeAlias string) (*PhysicalGateway, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("GetIPForwardTable2 failed: %w", err)
	}

	var bestRoute *winipcfg.MibIPforwardRow2
	bestScore := uint64(math.MaxUint64)

	for i := range routes {
		r := &routes[i]
		// 仅匹配默认路由 0.0.0.0/0
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		ifRow, err := r.InterfaceLUID.Interface()
		if err != nil || ifRow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		if ifRow.Type == ifTypeSoftwareLoopback || ifRow.Type == ifTypeTunnel {
			continue
		}
		alias := ifRow.Alias()
		if strings.EqualFold(alias, excludeAlias) {
			continue
		}
		ipIf, err := r.InterfaceLUID.IPInterface(windows.AF_INET)
		if err != nil {
			continue
		}
		// Windows 有效路由开销 = 路由跃点数 + 接口跃点数；对虚拟网卡施加高惩罚，确保优先选择真实物理网卡
		score := uint64(r.Metric) + uint64(ipIf.Metric)
		if isLikelyVirtualAdapter(alias, ifRow.Description()) {
			score += 100000
		}
		if score < bestScore {
			bestScore = score
			copyRow := *r
			bestRoute = &copyRow
		}
	}

	if bestRoute == nil {
		return nil, fmt.Errorf("no active physical IPv4 default gateway found")
	}

	ifRow, err := bestRoute.InterfaceLUID.Interface()
	if err != nil {
		return nil, err
	}

	return &PhysicalGateway{
		LUID:           bestRoute.InterfaceLUID,
		InterfaceIndex: ifRow.InterfaceIndex,
		InterfaceName:  ifRow.Alias(),
		NextHop:        bestRoute.NextHop.Addr(),
	}, nil
}

// AddServerBypassRoute 为 VPN 服务器真实公网 IP 写入 /32 高优先级静态主机路由，指向物理网关，彻底防止路由死循环
func AddServerBypassRoute(gw *PhysicalGateway, serverIP netip.Addr) error {
	prefix := netip.PrefixFrom(serverIP, 32)
	// 先尝试清理可能残留的旧路由
	_ = gw.LUID.DeleteRoute(prefix, gw.NextHop)
	if err := gw.LUID.AddRoute(prefix, gw.NextHop, 1); err != nil {
		return fmt.Errorf("add /32 anti-loop route (%s via %s) failed: %w", serverIP, gw.NextHop, err)
	}
	return nil
}

// RemoveServerBypassRoute 断开连接时删除 /32 主机静态路由
func RemoveServerBypassRoute(gw *PhysicalGateway, serverIP netip.Addr) error {
	if gw == nil || !serverIP.IsValid() {
		return nil
	}
	prefix := netip.PrefixFrom(serverIP, 32)
	return gw.LUID.DeleteRoute(prefix, gw.NextHop)
}

// DetectCompetingVirtualDefaultRoutes 扫描当前系统中是否还有其他处于活动状态的虚拟/VPN网卡持有 0.0.0.0/0 默认路由
// （例如 Tailscale、Clash/Mihomo、WireGuard、OpenVPN 等可能抢占路由表导致断连）
func DetectCompetingVirtualDefaultRoutes(excludeAlias string) []string {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var competing []string
	for i := range routes {
		r := &routes[i]
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		ifRow, err := r.InterfaceLUID.Interface()
		if err != nil || ifRow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		if ifRow.Type == ifTypeSoftwareLoopback {
			continue
		}
		alias := ifRow.Alias()
		if strings.EqualFold(alias, excludeAlias) {
			continue
		}
		if ifRow.Type == ifTypeTunnel || isLikelyVirtualAdapter(alias, ifRow.Description()) {
			label := alias
			if desc := strings.TrimSpace(ifRow.Description()); desc != "" && !strings.EqualFold(desc, alias) {
				label = fmt.Sprintf("%s (%s)", alias, desc)
			}
			if _, ok := seen[label]; !ok {
				seen[label] = struct{}{}
				competing = append(competing, label)
			}
		}
	}
	return competing
}
