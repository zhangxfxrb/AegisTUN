//go:build windows || linux

package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"aegis-vpn/internal/stats"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	AppVersion        = "v1.0.28"
	TunInterfaceAlias = "AegisTUN"
)

// NodeConfig 节点配置（支持 auto 自动匹配 + VLESS/Reality、VMess、Trojan、Shadowsocks、Hysteria2、TUIC、WireGuard）
type NodeConfig struct {
	ID               string `json:"id,omitempty"`
	Name             string `json:"name,omitempty"`
	Protocol         string `json:"protocol"`
	ProfileProtocol  string `json:"profile_protocol,omitempty"`
	Server           string `json:"server"`
	ServerPort       uint16 `json:"server_port"`
	UUID             string `json:"uuid,omitempty"`
	SNI              string `json:"sni,omitempty"`
	TLSEnabled       bool   `json:"tls_enabled,omitempty"`
	Insecure         bool   `json:"insecure,omitempty"`
	Network          string `json:"network,omitempty"`
	WSPath           string `json:"ws_path,omitempty"`
	WSHost           string `json:"ws_host,omitempty"`
	GRPCServiceName  string `json:"grpc_service_name,omitempty"`
	Flow             string `json:"flow,omitempty"`
	RealityPublicKey string `json:"reality_public_key,omitempty"`
	RealityShortID   string `json:"reality_short_id,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	Obfs             string `json:"obfs,omitempty"`
	ObfsPassword     string `json:"obfs_password,omitempty"`
	Method           string `json:"method,omitempty"`
	Password         string `json:"password,omitempty"`
	WGPrivateKey     string `json:"wg_private_key,omitempty"`
	WGPeerPublicKey  string `json:"wg_peer_public_key,omitempty"`
	WGPresharedKey   string `json:"wg_preshared_key,omitempty"`
	WGLocalAddress   string `json:"wg_local_address,omitempty"`
	RemoteDNS        string `json:"remote_dns,omitempty"`
}

func sameNodeEndpoint(a, b NodeConfig) bool {
	if a.ID != "" && b.ID != "" && a.ID == b.ID {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(a.Server), strings.TrimSpace(b.Server)) &&
		a.ServerPort == b.ServerPort &&
		ResolveNodeProtocol(a) == ResolveNodeProtocol(b)
}

func ResolveNodeProtocol(cfg NodeConfig) string {
	normalize := func(raw string) string {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "vless":
			return "vless"
		case "vmess":
			return "vmess"
		case "trojan":
			return "trojan"
		case "shadowsocks", "ss":
			return "shadowsocks"
		case "hysteria2", "hy2":
			return "hysteria2"
		case "tuic":
			return "tuic"
		case "wireguard", "wg":
			return "wireguard"
		default:
			return ""
		}
	}

	if explicit := normalize(cfg.Protocol); explicit != "" {
		return explicit
	}
	if fromProfile := normalize(cfg.ProfileProtocol); fromProfile != "" {
		return fromProfile
	}

	lowerName := strings.ToLower(cfg.Name)
	if strings.TrimSpace(cfg.WGPrivateKey) != "" || strings.TrimSpace(cfg.WGPeerPublicKey) != "" {
		return "wireguard"
	}
	if strings.TrimSpace(cfg.Method) != "" && strings.TrimSpace(cfg.Password) != "" {
		return "shadowsocks"
	}
	if strings.TrimSpace(cfg.UUID) != "" {
		if strings.Contains(lowerName, "vmess") {
			return "vmess"
		}
		if strings.Contains(lowerName, "vless") {
			return "vless"
		}
		if !cfg.TLSEnabled && (strings.EqualFold(cfg.Network, "ws") || (cfg.ServerPort != 443 && cfg.ServerPort != 0)) {
			return "vmess"
		}
		return "vless"
	}
	if strings.TrimSpace(cfg.Password) != "" {
		if strings.Contains(lowerName, "hy2") || strings.Contains(lowerName, "hysteria") {
			return "hysteria2"
		}
		return "trojan"
	}
	return "vless"
}

type State string

const (
	StateDisconnected State = "disconnected"
	StateConnecting   State = "connecting"
	StateConnected    State = "connected"
	StateReconnecting State = "reconnecting"
	StateKillLocked   State = "kill_locked"
)

type Status struct {
	Enabled           bool                `json:"enabled"`
	AutoReconnect     bool                `json:"auto_reconnect"`
	BypassCN          bool                `json:"bypass_cn"`
	AllowLAN          bool                `json:"allow_lan"`
	UsingBackup       bool                `json:"using_backup"`
	PrimaryNodeName   string              `json:"primary_node_name,omitempty"`
	BackupNodeCount   int                 `json:"backup_node_count"`
	ActiveDNS         string              `json:"active_dns,omitempty"`
	CompetingNICs     []string            `json:"competing_nics,omitempty"`
	ActiveProtocol    string              `json:"active_protocol,omitempty"`
	ActiveNodeName    string              `json:"active_node_name,omitempty"`
	ReconnectAttempts int                 `json:"reconnect_attempts"`
	State             State               `json:"state"`
	KillSwitchActive  bool                `json:"kill_switch_active"`
	ResolvedServerIP  string              `json:"resolved_server_ip"`
	PhysicalNIC       string              `json:"physical_nic"`
	TunInterface      string              `json:"tun_interface"`
	LastError         string              `json:"last_error,omitempty"`
	Speed             stats.SpeedSnapshot `json:"speed"`
}

func resolveIPv4(host string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4() {
			return addr, nil
		}
		return netip.Addr{}, fmt.Errorf("IPv6 server address is blocked by zero-leak policy")
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		if cached := lookupCachedIPv4(host); cached != "" {
			if addr, parseErr := netip.ParseAddr(cached); parseErr == nil && addr.Is4() {
				return addr, nil
			}
		}
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			if addr, ok := netip.AddrFromSlice(ip4); ok {
				cacheResolvedIPv4(host, addr.String())
				return addr, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 A record found for %s", host)
}

func resolveIPv4ForHotSwitch(host string, bindIfIndex uint32) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		if addr.Is4() {
			return addr, nil
		}
		return netip.Addr{}, fmt.Errorf("IPv6 server address is blocked by zero-leak policy")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	if ips := resolveHostIPv4ListForProbe(ctx, host, bindIfIndex); len(ips) > 0 {
		if addr, err := netip.ParseAddr(ips[0]); err == nil && addr.Is4() {
			return addr, nil
		}
	}
	if cached := lookupCachedIPv4(host); cached != "" {
		if addr, err := netip.ParseAddr(cached); err == nil && addr.Is4() {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv4 A record available for %s while tunnel is locked", host)
}

func selectRemoteDNS(cfg NodeConfig, useBackup bool) string {
	if useBackup {
		return "tcp://1.1.1.1"
	}
	remoteDNS := strings.TrimSpace(cfg.RemoteDNS)
	if remoteDNS == "" || remoteDNS == "https://1.1.1.1/dns-query" {
		return "tcp://8.8.8.8"
	}
	return remoteDNS
}

func selectCNDNS(useBackup bool) string {
	if useBackup {
		return "119.29.29.29"
	}
	return "223.5.5.5"
}

func buildProxyOutboundMap(cfg NodeConfig, serverIP string) map[string]any {
	sni := cfg.SNI
	if sni == "" {
		sni = cfg.Server
	}
	attachTransport := func(ob map[string]any) {
		switch strings.ToLower(strings.TrimSpace(cfg.Network)) {
		case "ws":
			ws := map[string]any{"type": "ws", "path": cfg.WSPath}
			if cfg.WSHost != "" {
				ws["headers"] = map[string]any{"Host": cfg.WSHost}
			}
			ob["transport"] = ws
		case "grpc":
			grpc := map[string]any{"type": "grpc"}
			if cfg.GRPCServiceName != "" {
				grpc["service_name"] = cfg.GRPCServiceName
			}
			ob["transport"] = grpc
		}
	}

	switch ResolveNodeProtocol(cfg) {
	case "vmess":
		ob := map[string]any{
			"type":        "vmess",
			"tag":         "proxy",
			"server":      serverIP,
			"server_port": cfg.ServerPort,
			"uuid":        cfg.UUID,
			"security":    "auto",
			"alter_id":    0,
		}
		if cfg.TLSEnabled {
			ob["tls"] = map[string]any{"enabled": true, "server_name": sni, "insecure": cfg.Insecure}
		}
		attachTransport(ob)
		return ob
	case "trojan":
		ob := map[string]any{
			"type":        "trojan",
			"tag":         "proxy",
			"server":      serverIP,
			"server_port": cfg.ServerPort,
			"password":    cfg.Password,
			"tls":         map[string]any{"enabled": true, "server_name": sni, "insecure": cfg.Insecure},
		}
		attachTransport(ob)
		return ob
	case "hysteria2":
		hy2Ob := map[string]any{
			"type":            "hysteria2",
			"tag":             "proxy",
			"server":          serverIP,
			"server_port":     cfg.ServerPort,
			"password":        cfg.Password,
			"connect_timeout": "8s",
			"tls":             map[string]any{"enabled": true, "server_name": sni, "insecure": cfg.Insecure},
		}
		if cfg.Obfs != "" {
			hy2Ob["obfs"] = map[string]any{
				"type":     cfg.Obfs,
				"password": cfg.ObfsPassword,
			}
		}
		return hy2Ob
	case "tuic":
		return map[string]any{
			"type":               "tuic",
			"tag":                "proxy",
			"server":             serverIP,
			"server_port":        cfg.ServerPort,
			"uuid":               cfg.UUID,
			"password":           cfg.Password,
			"congestion_control": "bbr",
			"heartbeat":          "10s",
			"tls":                map[string]any{"enabled": true, "server_name": sni, "insecure": cfg.Insecure, "alpn": []string{"h3"}},
		}
	case "shadowsocks":
		return map[string]any{
			"type":        "shadowsocks",
			"tag":         "proxy",
			"server":      serverIP,
			"server_port": cfg.ServerPort,
			"method":      cfg.Method,
			"password":    cfg.Password,
		}
	case "wireguard":
		localAddr := cfg.WGLocalAddress
		if localAddr == "" {
			localAddr = "10.66.66.2/32"
		}
		wgOb := map[string]any{
			"type":            "wireguard",
			"tag":             "proxy",
			"server":          serverIP,
			"server_port":     cfg.ServerPort,
			"local_address":   []string{localAddr},
			"private_key":     cfg.WGPrivateKey,
			"peer_public_key": cfg.WGPeerPublicKey,
			"mtu":             1280,
		}
		if cfg.WGPresharedKey != "" {
			wgOb["pre_shared_key"] = cfg.WGPresharedKey
		}
		return wgOb
	default:
		ob := map[string]any{
			"type":        "vless",
			"tag":         "proxy",
			"server":      serverIP,
			"server_port": cfg.ServerPort,
			"uuid":        cfg.UUID,
		}
		if cfg.Flow != "" {
			ob["flow"] = cfg.Flow
		}
		if cfg.TLSEnabled || cfg.RealityPublicKey != "" {
			tlsMap := map[string]any{
				"enabled":     true,
				"server_name": sni,
				"insecure":    cfg.Insecure,
			}
			if cfg.RealityPublicKey != "" {
				fp := cfg.Fingerprint
				if fp == "" {
					fp = "chrome"
				}
				tlsMap["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
				tlsMap["reality"] = map[string]any{
					"enabled":    true,
					"public_key": cfg.RealityPublicKey,
					"short_id":   cfg.RealityShortID,
				}
			} else if cfg.Fingerprint != "" {
				tlsMap["utls"] = map[string]any{"enabled": true, "fingerprint": cfg.Fingerprint}
			}
			ob["tls"] = tlsMap
		}
		attachTransport(ob)
		return ob
	}
}

func buildHeadlessProbeConfig(cfg NodeConfig, serverIP, physicalInterface string) ([]byte, error) {
	proxyOutbound := buildProxyOutboundMap(cfg, serverIP)
	routeConfig := map[string]any{
		"auto_detect_interface": false,
		"final":                 "proxy",
	}
	if physicalInterface != "" {
		routeConfig["default_interface"] = physicalInterface
	}
	doc := map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []map[string]any{},
		"outbounds": []map[string]any{proxyOutbound},
		"route":     routeConfig,
	}
	return json.Marshal(doc)
}

func buildSingBoxConfig(cfg NodeConfig, serverIP, physicalInterface string, bypassCN bool, allowLAN bool, useBackupRemoteDNS bool, useBackupCNDNS bool, geoipPath, geositePath string) ([]byte, error) {
	androidMode := physicalInterface == ""
	remoteDNS := selectRemoteDNS(cfg, useBackupRemoteDNS)
	cnDNS := selectCNDNS(useBackupCNDNS)

	proxyOutbound := buildProxyOutboundMap(cfg, serverIP)

	outbounds := []map[string]any{proxyOutbound}
	needDirectOutbound := (bypassCN && geoipPath != "" && geositePath != "") || allowLAN
	if needDirectOutbound {
		outbounds = append(outbounds, map[string]any{
			"type": "direct",
			"tag":  "direct",
		})
	}

	dnsServers := []map[string]any{
		{
			"tag":      "remote-dns",
			"address":  remoteDNS,
			"detour":   "proxy",
			"strategy": "ipv4_only",
		},
	}
	dnsConfig := map[string]any{
		"servers":           dnsServers,
		"final":             "remote-dns",
		"strategy":          "ipv4_only",
		"independent_cache": true,
	}
	routeRules := []map[string]any{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
		{"port": 53, "action": "hijack-dns"},
		{"ip_version": 6, "action": "reject"},
	}
	routeConfig := map[string]any{
		"auto_detect_interface": false,
		"rules":                 routeRules,
		"final":                 "proxy",
	}
	if !androidMode {
		routeConfig["default_interface"] = physicalInterface
	}

	if allowLAN && !(bypassCN && geoipPath != "" && geositePath != "") {
		routeRules = append(routeRules, map[string]any{"ip_is_private": true, "outbound": "direct"})
		routeConfig["rules"] = routeRules
	}

	if bypassCN && geoipPath != "" && geositePath != "" {
		// 仅当用户自定义了带域名的海外 DoH/DoT 地址时，才绑定 cn-dns 作为 address_resolver
		if !strings.HasPrefix(remoteDNS, "tcp://") && !strings.HasPrefix(remoteDNS, "udp://") {
			dnsServers[0]["address_resolver"] = "cn-dns"
		}
		// 国内分流支持主备双 DNS 自动切换（223.5.5.5 <-> 119.29.29.29）
		dnsServers = append(dnsServers, map[string]any{
			"tag":      "cn-dns",
			"address":  cnDNS,
			"detour":   "direct",
			"strategy": "ipv4_only",
		})
		dnsConfig["servers"] = dnsServers
		dnsConfig["rules"] = []map[string]any{
			{
				"rule_set": []string{"geosite-cn"},
				"server":   "cn-dns",
			},
		}

		routeConfig["rule_set"] = []map[string]any{
			{
				"tag":    "geosite-cn",
				"type":   "local",
				"format": "binary",
				"path":   geositePath,
			},
			{
				"tag":    "geoip-cn",
				"type":   "local",
				"format": "binary",
				"path":   geoipPath,
			},
		}
		routeRules = append(routeRules,
			map[string]any{"ip_is_private": true, "outbound": "direct"},
			map[string]any{"rule_set": []string{"geosite-cn", "geoip-cn"}, "outbound": "direct"},
		)
		routeConfig["rules"] = routeRules
	}

	// 1. MTU 1280 兼容 PPPoE / Wi-Fi / Hysteria2 QUIC / WireGuard 多重封装，防止大包分片黑洞；
	// 2. stack="gvisor" 在用户态完整托管 TCP/UDP，内置 15s TCP KeepAlive（相比 mixed/system 10 分钟默认保活可秒级清理僵尸 WebSocket 半开连接，避免“显示在线但远程超时”）。
	tunInbound := map[string]any{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": TunInterfaceAlias,
		"address":        []string{"172.19.0.1/30"},
		"mtu":            1280,
		"auto_route":     true,
		"strict_route":   false,
		"stack":          "gvisor",
	}
	if androidMode {
		tunInbound["interface_name"] = "tun0"
		tunInbound["address"] = []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
		tunInbound["auto_route"] = false
		tunInbound["stack"] = "gvisor"
	}

	doc := map[string]any{
		"log":       map[string]any{"level": "warn"},
		"dns":       dnsConfig,
		"inbounds":  []map[string]any{tunInbound},
		"outbounds": outbounds,
		"route":     routeConfig,
	}

	return json.Marshal(doc)
}

// probeTunnelAndDNS 端到端同时校验代理出站连通性与 sing-box 真实 DNS 解析能力：
// 1. 通过 4 个独立海外 80 端口 HTTP 目标 + 443 TLS 兜底轮换探测 proxy 出站（7s 超时容忍大流量上传拥塞）；
// 2. 直接调用 sing-box Router.LookupDefault 校验真实海外 DNS（以及分流模式下的国内 DNS）未卡死；
// 3. 兼顾轻量保活（刷新 QUIC/UDP/NAT 映射），不会产生海量无意义空 TCP 握手。
// probeTunnelAndDNSBounded 为端到端保活探测加上硬性的外层 goroutine 超时天花板（默认 10s），
// 防止 Hysteria2/QUIC 节点在 IP 漂移或黑洞丢包时内部锁/Close 阻塞导致看门狗卡顿。
func probeTunnelAndDNSBounded(parent context.Context, inst *box.Box, bypassCN bool, round int, maxWait time.Duration) (bool, string) {
	if maxWait <= 0 {
		maxWait = 10 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(parent, maxWait)
	defer cancel()

	type probeResult struct {
		ok     bool
		reason string
	}
	ch := make(chan probeResult, 1)
	go func() {
		ok, reason := probeTunnelAndDNS(probeCtx, inst, bypassCN, round)
		ch <- probeResult{ok: ok, reason: reason}
	}()

	select {
	case res := <-ch:
		return res.ok, res.reason
	case <-parent.Done():
		return false, "canceled"
	case <-probeCtx.Done():
		return false, "proxy-timeout"
	}
}

// probeProxyFastOnly 并发竞速 1 个轮换 HTTP 80 目标 + 1 个轮换 TLS 443 目标（默认 4.5s 超时）：
// - 健康节点 ~150-300ms 立即返回 true 并取消另一路；
// - 死节点 / 黑洞 IP 最多 4.5s 即准确判定 false（相比旧版 5 目标串行 18s 提速 3-4 倍）；
// - 同时用于重连阶段对 Hysteria2/TUIC/WireGuard 等 UDP 协议执行真实出口校验，彻底杜绝假成功。
func probeProxyFastOnly(parent context.Context, inst *box.Box, round int, maxWait time.Duration) bool {
	if inst == nil {
		return false
	}
	out, ok := inst.Outbound().Outbound("proxy")
	if !ok || out == nil {
		return false
	}
	if maxWait <= 0 {
		maxWait = 4500 * time.Millisecond
	}

	probeCtx, cancel := context.WithTimeout(parent, maxWait)
	defer cancel()

	closeAsync := func(c net.Conn) {
		if c != nil {
			go func() { _ = c.Close() }()
		}
	}

	httpTargets := []struct {
		addr string
		host string
		path string
	}{
		{addr: "www.gstatic.com:80", host: "www.gstatic.com", path: "/generate_204"},
		{addr: "cp.cloudflare.com:80", host: "cp.cloudflare.com", path: "/generate_204"},
		{addr: "1.1.1.1:80", host: "cp.cloudflare.com", path: "/generate_204"},
	}
	tlsTargets := []struct {
		addr string
		sni  string
	}{
		{addr: "1.1.1.1:443", sni: "one.one.one.one"},
		{addr: "www.gstatic.com:443", sni: "www.gstatic.com"},
	}

	ht := httpTargets[round%len(httpTargets)]
	tt := tlsTargets[round%len(tlsTargets)]

	resCh := make(chan bool, 2)

	// 并发路 1：HTTP 204 端到端探测
	go func() {
		conn, err := out.DialContext(probeCtx, "tcp", M.ParseSocksaddr(ht.addr))
		if err != nil {
			resCh <- false
			return
		}
		_ = conn.SetDeadline(time.Now().Add(maxWait))
		req := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", ht.path, ht.host)
		_, wErr := conn.Write([]byte(req))
		bufBytes := make([]byte, 32)
		n := 0
		var rErr error
		if wErr == nil {
			n, rErr = conn.Read(bufBytes)
		}
		closeAsync(conn)
		resCh <- (wErr == nil && rErr == nil && n > 0 && strings.HasPrefix(string(bufBytes[:n]), "HTTP/"))
	}()

	// 并发路 2：TLS 443 端到端加密握手探测（兼容过滤 80 端口的上游节点）
	go func() {
		rawConn, err := out.DialContext(probeCtx, "tcp", M.ParseSocksaddr(tt.addr))
		if err != nil {
			resCh <- false
			return
		}
		_ = rawConn.SetDeadline(time.Now().Add(maxWait))
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: tt.sni, MinVersion: tls.VersionTLS12})
		hsErr := tlsConn.HandshakeContext(probeCtx)
		closeAsync(tlsConn)
		resCh <- (hsErr == nil)
	}()

	failed := 0
	for failed < 2 {
		select {
		case ok := <-resCh:
			if ok {
				cancel()
				return true
			}
			failed++
		case <-probeCtx.Done():
			return false
		}
	}
	return false
}

type httpsPayloadTarget struct {
	host     string
	path     string
	minBytes int
}

var steadyHTTPSPayloadTargets = []httpsPayloadTarget{
	{host: "speed.cloudflare.com", path: "/__down?bytes=16384", minBytes: 8192},
	{host: "www.google.com", path: "/robots.txt", minBytes: 4096},
}

func hasLocalIPv4(want string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil && v4.String() == want {
			return true
		}
	}
	return false
}

// runHTTPSPayloadProbeOnConn 在已建立的 TCP 连接上完成真实 TLS 443 握手 + HTTP GET 多 KB 载荷下载，
// 强制穿透全 MTU 数据帧，彻底识别 Hysteria2/QUIC UDP QoS 限速与 MTU 黑洞（小包能通、大包 HTTPS 超时）。
func runHTTPSPayloadProbeOnConn(ctx context.Context, rawConn net.Conn, target httpsPayloadTarget, maxWait time.Duration) bool {
	if rawConn == nil {
		return false
	}
	defer func() {
		go func() { _ = rawConn.Close() }()
	}()
	_ = rawConn.SetDeadline(time.Now().Add(maxWait))
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: target.host,
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return false
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: AegisTUN-Probe/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
		target.path, target.host,
	)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return false
	}

	buf := make([]byte, 4096)
	total := 0
	headerChecked := false
	for total < target.minBytes {
		n, err := tlsConn.Read(buf)
		if n > 0 {
			if !headerChecked {
				headerChecked = true
				head := string(buf[:n])
				if !strings.HasPrefix(head, "HTTP/1.1 200") && !strings.HasPrefix(head, "HTTP/1.0 200") {
					return false
				}
			}
			total += n
			if total >= target.minBytes {
				return true
			}
		}
		if err != nil {
			return false
		}
	}
	return total >= target.minBytes
}

// probeHTTPSPayloadViaOutbound 经 sing-box proxy 出站直接并发竞速多 KB HTTPS 443 载荷下载
func probeHTTPSPayloadViaOutbound(parent context.Context, inst *box.Box, maxWait time.Duration) bool {
	if inst == nil {
		return false
	}
	out, ok := inst.Outbound().Outbound("proxy")
	if !ok || out == nil {
		return false
	}
	if maxWait <= 0 {
		maxWait = 6 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(parent, maxWait)
	defer cancel()

	resCh := make(chan bool, len(steadyHTTPSPayloadTargets))
	for _, t := range steadyHTTPSPayloadTargets {
		target := t
		go func() {
			conn, err := out.DialContext(probeCtx, "tcp", M.ParseSocksaddr(net.JoinHostPort(target.host, "443")))
			if err != nil {
				resCh <- false
				return
			}
			resCh <- runHTTPSPayloadProbeOnConn(probeCtx, conn, target, maxWait)
		}()
	}

	failed := 0
	for failed < len(steadyHTTPSPayloadTargets) {
		select {
		case ok := <-resCh:
			if ok {
				cancel()
				return true
			}
			failed++
		case <-probeCtx.Done():
			return false
		}
	}
	return false
}

// probeHTTPSPayloadViaTun 强制绑定 Wintun 本地地址 172.19.0.1 发起真实 HTTPS 443 多 KB 载荷下载：
// 1. 流量物理上必须穿过 Windows TCP/IP -> Wintun (AegisTUN) -> sing-box mixed 协议栈 -> proxy 出站，绝不绕过 TUN；
// 2. 强制传输 >= 4~8 KB 响应体，精准捕获 Hysteria2 UDP QoS 限速、MTU 黑洞与 Wintun 协议栈假活；
// 3. 并发竞速 Cloudflare + Google 两大独立节点，单站点偶发抖动绝不误报。
func probeHTTPSPayloadViaTun(parent context.Context, inst *box.Box, maxWait time.Duration) bool {
	if inst == nil || inst.Router() == nil {
		return false
	}
	if maxWait <= 0 {
		maxWait = 6500 * time.Millisecond
	}
	probeCtx, cancel := context.WithTimeout(parent, maxWait)
	defer cancel()

	tunLocal := &net.TCPAddr{IP: net.ParseIP("172.19.0.1")}
	router := inst.Router()
	resCh := make(chan bool, len(steadyHTTPSPayloadTargets))
	for _, t := range steadyHTTPSPayloadTargets {
		target := t
		go func() {
			lookupCtx, lookupCancel := context.WithTimeout(probeCtx, 3*time.Second)
			addrs, err := router.LookupDefault(lookupCtx, target.host)
			lookupCancel()
			if err != nil || len(addrs) == 0 {
				resCh <- false
				return
			}
			var ipv4 netip.Addr
			for _, a := range addrs {
				if a.Is4() {
					ipv4 = a
					break
				}
			}
			if !ipv4.IsValid() {
				resCh <- false
				return
			}
			d := &net.Dialer{
				Timeout:   maxWait,
				LocalAddr: tunLocal,
			}
			rawConn, dialErr := d.DialContext(probeCtx, "tcp4", net.JoinHostPort(ipv4.String(), "443"))
			if dialErr != nil {
				resCh <- false
				return
			}
			resCh <- runHTTPSPayloadProbeOnConn(probeCtx, rawConn, target, maxWait)
		}()
	}

	failed := 0
	for failed < len(steadyHTTPSPayloadTargets) {
		select {
		case ok := <-resCh:
			if ok {
				cancel()
				return true
			}
			failed++
		case <-probeCtx.Done():
			return false
		}
	}
	return false
}

// buildDNSAQueryPacket 构造最小 RFC 1035 DNS A 记录查询包（附带随机事务 ID）
func buildDNSAQueryPacket(domain string) (uint16, []byte) {
	var txBytes [2]byte
	_, _ = rand.Read(txBytes[:])
	txID := binary.BigEndian.Uint16(txBytes[:])

	pkt := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // 标准递归查询 RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1

	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0x00)       // 根标签结束
	pkt = append(pkt, 0x00, 0x01) // QTYPE=A
	pkt = append(pkt, 0x00, 0x01) // QCLASS=IN
	return txID, pkt
}

// probeLiveRemoteDNSOverProxy 绕过 sing-box 本地 DNS 缓存，直接经 proxy 出站向 8.8.8.8:53 / 1.1.1.1:53 发送真实 TCP DNS 查询，
// 彻底杜绝 independent_cache 本地缓存掩盖远端 DNS 卡死的问题。
func probeLiveRemoteDNSOverProxy(parent context.Context, inst *box.Box, round int, maxWait time.Duration) bool {
	if inst == nil {
		return false
	}
	out, ok := inst.Outbound().Outbound("proxy")
	if !ok || out == nil {
		return false
	}
	if maxWait <= 0 {
		maxWait = 4 * time.Second
	}
	dnsCtx, cancel := context.WithTimeout(parent, maxWait)
	defer cancel()

	domains := []string{"www.gstatic.com", "cp.cloudflare.com", "captive.apple.com", "www.google.com"}
	domain := domains[round%len(domains)]
	servers := []string{"8.8.8.8:53", "1.1.1.1:53"}

	resCh := make(chan bool, len(servers))
	for _, srv := range servers {
		addr := srv
		go func() {
			conn, err := out.DialContext(dnsCtx, "tcp", M.ParseSocksaddr(addr))
			if err != nil {
				resCh <- false
				return
			}
			defer func() {
				go func() { _ = conn.Close() }()
			}()
			_ = conn.SetDeadline(time.Now().Add(maxWait))

			txID, query := buildDNSAQueryPacket(domain)
			frame := make([]byte, 2+len(query))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
			copy(frame[2:], query)

			if _, err := conn.Write(frame); err != nil {
				resCh <- false
				return
			}
			var lenBuf [2]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				resCh <- false
				return
			}
			respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if respLen < 12 || respLen > 4096 {
				resCh <- false
				return
			}
			resp := make([]byte, respLen)
			if _, err := io.ReadFull(conn, resp); err != nil {
				resCh <- false
				return
			}
			gotID := binary.BigEndian.Uint16(resp[0:2])
			flags := binary.BigEndian.Uint16(resp[2:4])
			ancount := binary.BigEndian.Uint16(resp[6:8])
			isResp := (flags & 0x8000) != 0
			rcode := flags & 0x000F
			resCh <- (gotID == txID && isResp && rcode == 0 && ancount >= 1)
		}()
	}

	failed := 0
	for failed < len(servers) {
		select {
		case ok := <-resCh:
			if ok {
				cancel()
				return true
			}
			failed++
		case <-dnsCtx.Done():
			return false
		}
	}
	return false
}

// probeTunUDPDNSHijack 真实绑定 Wintun 本地地址 172.19.0.1 向 172.19.0.2:53 发送 UDP DNS A 查询：
// 流量完整穿过 Windows UDP -> Wintun (AegisTUN) -> gVisor UDP 栈 -> hijack-dns -> sing-box DNS 引擎，
// 彻底补齐旧版探活绕过 53 端口劫持链路的盲区（如 Codex/Windows NCSI 域名解析超时但内部探活误判正常的场景）。
func probeTunUDPDNSHijack(parent context.Context, round int, maxWait time.Duration) bool {
	if maxWait <= 0 {
		maxWait = 4 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(parent, maxWait)
	defer cancel()

	domains := []string{
		"www.msftconnecttest.com",
		"www.gstatic.com",
		"cp.cloudflare.com",
		"www.google.com",
		"captive.apple.com",
		"api.github.com",
	}
	d1 := domains[round%len(domains)]
	d2 := domains[(round+1)%len(domains)]
	targets := []string{d1, d2}

	resCh := make(chan bool, len(targets))
	for _, dom := range targets {
		domain := dom
		go func() {
			d := &net.Dialer{
				Timeout:   maxWait,
				LocalAddr: &net.UDPAddr{IP: net.ParseIP("172.19.0.1"), Port: 0},
			}
			conn, err := d.DialContext(probeCtx, "udp4", "172.19.0.2:53")
			if err != nil {
				resCh <- false
				return
			}
			defer func() {
				go func() { _ = conn.Close() }()
			}()
			_ = conn.SetDeadline(time.Now().Add(maxWait))

			txID, query := buildDNSAQueryPacket(domain)
			if _, err := conn.Write(query); err != nil {
				resCh <- false
				return
			}
			resp := make([]byte, 512)
			n, err := conn.Read(resp)
			if err != nil || n < 12 {
				resCh <- false
				return
			}
			gotID := binary.BigEndian.Uint16(resp[0:2])
			flags := binary.BigEndian.Uint16(resp[2:4])
			ancount := binary.BigEndian.Uint16(resp[6:8])
			isResp := (flags & 0x8000) != 0
			rcode := flags & 0x000F
			resCh <- (gotID == txID && isResp && rcode == 0 && ancount >= 1)
		}()
	}

	failed := 0
	for failed < len(targets) {
		select {
		case ok := <-resCh:
			if ok {
				cancel()
				return true
			}
			failed++
		case <-probeCtx.Done():
			return false
		}
	}
	return false
}

func probeTunnelAndDNS(parent context.Context, inst *box.Box, bypassCN bool, round int) (bool, string) {
	if inst == nil {
		return false, "nil-instance"
	}
	if out, ok := inst.Outbound().Outbound("proxy"); !ok || out == nil {
		return false, "no-proxy-outbound"
	}

	hasTun := hasLocalIPv4("172.19.0.1")

	// 1. 优先穿透真实 Wintun 虚拟网卡 (172.19.0.1) + gVisor 协议栈执行多 KB HTTPS 443 载荷探活；
	//    若失败则再快速直连 proxy 出站交叉诊断，区分 "tun-stack"（TUN 卡死）与 "proxy-payload"（QUIC/UDP 限速或大包黑洞）
	if hasTun {
		if !probeHTTPSPayloadViaTun(parent, inst, 6500*time.Millisecond) {
			if parent.Err() != nil {
				return false, "canceled"
			}
			if probeHTTPSPayloadViaOutbound(parent, inst, 3500*time.Millisecond) {
				return false, "tun-stack"
			}
			return false, "proxy-payload"
		}
	} else {
		if !probeHTTPSPayloadViaOutbound(parent, inst, 6500*time.Millisecond) {
			if parent.Err() != nil {
				return false, "canceled"
			}
			return false, "proxy-payload"
		}
	}

	// 2. 穿透 Wintun 校验真实 UDP 53 DNS 劫持链路 (172.19.0.1 -> 172.19.0.2:53 -> gVisor UDP -> hijack-dns)
	if hasTun {
		if !probeTunUDPDNSHijack(parent, round, 4*time.Second) {
			if parent.Err() != nil {
				return false, "canceled"
			}
			if probeLiveRemoteDNSOverProxy(parent, inst, round, 3500*time.Millisecond) {
				return false, "tun-dns"
			}
			return false, "remote-dns"
		}
	}

	router := inst.Router()
	if router == nil {
		return true, ""
	}

	// 3. 绕过本地 DNS 缓存，实时校验经 proxy 出站的海外上游 TCP DNS (8.8.8.8 / 1.1.1.1) 真实响应能力
	if !probeLiveRemoteDNSOverProxy(parent, inst, round, 4*time.Second) {
		if parent.Err() != nil {
			return false, "canceled"
		}
		return false, "remote-dns"
	}

	// 4. 绕过中国大陆模式下同步校验国内 DNS（cn-dns）未卡死
	if bypassCN {
		cnDomains := []string{"www.baidu.com", "dns.alidns.com"}
		if !lookupAnyDomainFast(parent, router, cnDomains, 4500*time.Millisecond) {
			if parent.Err() != nil {
				return false, "canceled"
			}
			return false, "cn-dns"
		}
	}

	return true, ""
}

func lookupAnyDomainFast(parent context.Context, router interface {
	LookupDefault(ctx context.Context, domain string) ([]netip.Addr, error)
}, domains []string, timeout time.Duration) bool {
	if len(domains) == 0 {
		return true
	}
	dnsCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	ch := make(chan bool, len(domains))
	for _, domain := range domains {
		go func(d string) {
			addrs, err := router.LookupDefault(dnsCtx, d)
			ch <- (err == nil && len(addrs) > 0)
		}(domain)
	}
	failed := 0
	for failed < len(domains) {
		select {
		case ok := <-ch:
			if ok {
				cancel()
				return true
			}
			failed++
		case <-dnsCtx.Done():
			return false
		}
	}
	return false
}

// failbackCooldownDuration 主节点出现“假恢复（中转端口通但代理不可用）”或回切后快速断线时的退避冷却时间，彻底防止主/备乒乓切换
func failbackCooldownDuration(streak int) time.Duration {
	switch {
	case streak <= 1:
		return 2 * time.Minute
	case streak == 2:
		return 5 * time.Minute
	case streak == 3:
		return 10 * time.Minute
	default:
		return 15 * time.Minute
	}
}

// verifyPrimaryNodeProxyHandshake 启动一个无 TUN、无监听端口的纯内存临时 sing-box 实例，
// 直接经物理网卡对主节点执行真实的端到端代理握手 + HTTP 204 / TLS 443 出口校验（对当前运行的备用隧道零干扰），
// 彻底识别“中转机端口通、但落地机挂了 / 认证或 TLS 握手失败”的假恢复场景。
func verifyPrimaryNodeProxyHandshake(parent context.Context, cfg NodeConfig, serverIP, physicalInterface string) bool {
	if strings.TrimSpace(serverIP) == "" {
		return false
	}
	rawJSON, err := buildHeadlessProbeConfig(cfg, serverIP, physicalInterface)
	if err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(parent, 6500*time.Millisecond)
	defer cancel()

	boxCtx := box.Context(
		probeCtx,
		include.InboundRegistry(),
		include.OutboundRegistry(),
		include.EndpointRegistry(),
	)
	var opts option.Options
	if err := opts.UnmarshalJSONContext(boxCtx, rawJSON); err != nil {
		return false
	}
	probeInst, err := box.New(box.Options{Context: boxCtx, Options: opts})
	if err != nil {
		return false
	}
	if err := probeInst.Start(); err != nil {
		go func() { _ = probeInst.Close() }()
		return false
	}
	defer func() {
		go func() { _ = probeInst.Close() }()
	}()

	return probeProxyFastOnly(probeCtx, probeInst, 0, 5*time.Second)
}

// probePrimaryNodeReachable 在当前运行于备用节点时，后台轻量探测主节点端口是否已恢复可达
func probePrimaryNodeReachable(parent context.Context, cfg NodeConfig, bindIfIndex uint32, inst *box.Box, bypassCN bool) bool {
	if strings.TrimSpace(cfg.Server) == "" {
		return false
	}
	probeCtx, cancel := context.WithTimeout(parent, 4500*time.Millisecond)
	defer cancel()

	proto := ResolveNodeProtocol(cfg)
	port := cfg.ServerPort
	if port == 0 {
		port = 443
	}

	ip, err := resolveIPv4ForHotSwitch(cfg.Server, bindIfIndex)
	if err != nil || !ip.IsValid() {
		return false
	}

	// 1. 优先经物理网卡直连探测（含 Windows 备用态下由 WFP 单独放行的本进程主节点 TCP/UDP 探测）
	if _, status := probeEndpointFastOnce(probeCtx, proto, []string{ip.String()}, port, bindIfIndex); status == "ok" {
		return true
	}

	// 2. 兜底：对 TCP 节点可通过当前活跃备用隧道探测主节点端口是否恢复
	if !bypassCN && inst != nil && proto != "wireguard" && proto != "hysteria2" && proto != "tuic" {
		if out, ok := inst.Outbound().Outbound("proxy"); ok && out != nil {
			conn, dialErr := out.DialContext(probeCtx, "tcp", M.ParseSocksaddr(net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))))
			if dialErr == nil {
				_ = conn.Close()
				return true
			}
		}
	}
	return false
}
