//go:build windows || linux

package tunnel

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

type ProbeTarget struct {
	ProfileID string
	Protocol  string
	Server    string
	Port      uint16
}

type ProbeOptions struct {
	ActiveServerHost         string
	ActiveServerIP           string
	WFPBlockingOthers        bool
	BindInterfaceIndex       uint32            // 非 0 时通过 IP_UNICAST_IF 直接绑定物理网卡测速，避免穿过 TUN 导致中转节点回环超时
	ActiveBindInterfaceIndex uint32            // 全局模式下也允许当前活跃节点（在 WFP Weight 13 白名单中）直接经物理网卡测速
	OnResult                 func(NodeLatency) // 可选实时回调：每完成一个节点立即推送，避免等待全部死节点超时
}

type NodeLatency struct {
	ProfileID string `json:"profile_id"`
	LatencyMs int64  `json:"latency_ms"`
	Status    string `json:"status"` // "ok" | "timeout" | "blocked" | "testing"
	UpdatedAt int64  `json:"updated_at"`
}

// resolvedIPv4Cache 记录已解析过的节点域名 -> IPv4 地址，确保在 WFP 断网锁定状态下也能零泄露热切换至已测速过的备用节点
var resolvedIPv4Cache sync.Map

func cacheResolvedIPv4(host, ip string) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || ip == "" {
		return
	}
	if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
		resolvedIPv4Cache.Store(h, parsed.To4().String())
	}
}

func lookupCachedIPv4(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if v, ok := resolvedIPv4Cache.Load(h); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

type uniqueProbeEndpoint struct {
	key        string
	protocol   string
	host       string
	port       uint16
	ips        []string
	profileIDs []string
}

// ProbeAll 稳定且实时地测量全部节点延迟：
// 1. 按唯一主机名去重解析全部 IPv4 A 记录并固定排序（避免多 A 记录轮询抖动及 IPv6 虚假超时）
// 2. 相同 (protocol, host, port) 节点合并去重，只测一次共享结果
// 3. 按目标 IP 分组：每个 IP 最多 3 并发（轻度 40ms 错峰，既防限流又不会因死端口串行卡死），全局最多 12 并发
// 4. 首次 2000ms 超时，失败间隔 150ms 自动重试（多 A 记录自动换备用 IPv4，2200ms），每个节点测完立刻回调实时推送
func ProbeAll(ctx context.Context, targets []ProbeTarget, opts ProbeOptions) map[string]NodeLatency {
	results := make(map[string]NodeLatency, len(targets))
	if len(targets) == 0 {
		return results
	}

	var mu sync.Mutex
	record := func(item NodeLatency) {
		mu.Lock()
		results[item.ProfileID] = item
		mu.Unlock()
		if opts.OnResult != nil {
			opts.OnResult(item)
		}
	}

	now := time.Now().UnixMilli()

	// 第一步：去重并发解析所有待探测节点的全部 IPv4 地址
	hostCache := make(map[string][]string)
	uniqueHosts := make([]string, 0, len(targets))
	seenHost := make(map[string]struct{})

	for _, t := range targets {
		host := strings.TrimSpace(t.Server)
		if host == "" {
			continue
		}
		isActive := isActiveTarget(host, opts)
		if opts.WFPBlockingOthers && !isActive {
			continue
		}
		lower := strings.ToLower(host)
		if opts.WFPBlockingOthers && isActive && opts.ActiveServerIP != "" {
			hostCache[lower] = []string{opts.ActiveServerIP}
			continue
		}
		if _, exists := seenHost[lower]; !exists {
			seenHost[lower] = struct{}{}
			uniqueHosts = append(uniqueHosts, host)
		}
	}

	var dnsMu sync.Mutex
	var dnsWg sync.WaitGroup
	dnsSem := make(chan struct{}, 8)
	for _, h := range uniqueHosts {
		host := h
		dnsWg.Add(1)
		go func() {
			defer dnsWg.Done()
			select {
			case dnsSem <- struct{}{}:
				defer func() { <-dnsSem }()
			case <-ctx.Done():
				return
			}
			if ips := resolveHostIPv4ListForProbe(ctx, host, opts.BindInterfaceIndex); len(ips) > 0 {
				dnsMu.Lock()
				hostCache[strings.ToLower(host)] = ips
				dnsMu.Unlock()
			}
		}()
	}
	dnsWg.Wait()

	// 第二步：按 (proto, host, port) 去重合并，并按目标 IP 分组
	endpointMap := make(map[string]*uniqueProbeEndpoint)
	hostGroups := make(map[string][]*uniqueProbeEndpoint)
	groupOrder := make([]string, 0)

	for _, t := range targets {
		host := strings.TrimSpace(t.Server)
		if host == "" {
			record(NodeLatency{
				ProfileID: t.ProfileID,
				LatencyMs: -1,
				Status:    "timeout",
				UpdatedAt: now,
			})
			continue
		}

		isActive := isActiveTarget(host, opts)
		if opts.WFPBlockingOthers && !isActive {
			record(NodeLatency{
				ProfileID: t.ProfileID,
				LatencyMs: -1,
				Status:    "blocked",
				UpdatedAt: now,
			})
			continue
		}

		proto := strings.ToLower(strings.TrimSpace(t.Protocol))
		port := t.Port
		if proto != "wireguard" && proto != "hysteria2" && proto != "tuic" && port == 0 {
			port = 443
		}

		lowerHost := strings.ToLower(host)
		epKey := fmt.Sprintf("%s|%s|%d", proto, lowerHost, port)
		if ep, exists := endpointMap[epKey]; exists {
			ep.profileIDs = append(ep.profileIDs, t.ProfileID)
			continue
		}

		ips := hostCache[lowerHost]
		if len(ips) == 0 {
			if opts.WFPBlockingOthers && isActive && opts.ActiveServerIP != "" {
				ips = []string{opts.ActiveServerIP}
			} else {
				ips = []string{host}
			}
		}

		ep := &uniqueProbeEndpoint{
			key:        epKey,
			protocol:   proto,
			host:       host,
			port:       port,
			ips:        ips,
			profileIDs: []string{t.ProfileID},
		}
		endpointMap[epKey] = ep

		groupKey := ips[0]
		if _, seenGroup := hostGroups[groupKey]; !seenGroup {
			groupOrder = append(groupOrder, groupKey)
		}
		hostGroups[groupKey] = append(hostGroups[groupKey], ep)
	}

	// 第三步：每个目标 IP 最多 3 并发（40ms 错峰启动），全局最多 12 并发，完成一个立刻回调推送
	globalSem := make(chan struct{}, 12)
	var wg sync.WaitGroup

	for _, gKey := range groupOrder {
		endpoints := hostGroups[gKey]
		perHostConc := 3
		if len(endpoints) < perHostConc {
			perHostConc = len(endpoints)
		}
		jobs := make(chan *uniqueProbeEndpoint, len(endpoints))
		for _, ep := range endpoints {
			jobs <- ep
		}
		close(jobs)

		for slot := 0; slot < perHostConc; slot++ {
			workerSlot := slot
			wg.Add(1)
			go func() {
				defer wg.Done()
				if workerSlot > 0 {
					if !sleepWithContext(ctx, time.Duration(workerSlot*40)*time.Millisecond) {
						return
					}
				}
				for ep := range jobs {
					if ctx.Err() != nil {
						return
					}
					select {
					case globalSem <- struct{}{}:
					case <-ctx.Done():
						return
					}

					bindIdx := opts.BindInterfaceIndex
					if bindIdx == 0 && opts.ActiveBindInterfaceIndex > 0 && isActiveTarget(ep.host, opts) {
						bindIdx = opts.ActiveBindInterfaceIndex
					}
					ms, status := probeEndpointWithRetry(ctx, ep.protocol, ep.ips, ep.port, bindIdx)
					if status != "ok" && bindIdx > 0 && !opts.WFPBlockingOthers && ctx.Err() == nil {
						// 绑定物理网卡失败时，尝试走默认路由快测一次（2200ms），不重复耗时
						if fallbackMs, fallbackStatus := probeEndpointFastOnce(ctx, ep.protocol, ep.ips, ep.port, 0); fallbackStatus == "ok" {
							ms, status = fallbackMs, fallbackStatus
						}
					}
					<-globalSem

					ts := time.Now().UnixMilli()
					for _, pid := range ep.profileIDs {
						record(NodeLatency{
							ProfileID: pid,
							LatencyMs: ms,
							Status:    status,
							UpdatedAt: ts,
						})
					}
				}
			}()
		}
	}

	wg.Wait()

	// 兜底：若整体上下文提前超时，将剩余未出结果的节点明确标记为 timeout，杜绝前端永久卡在“测速中...”
	finishTs := time.Now().UnixMilli()
	for _, t := range targets {
		mu.Lock()
		_, exists := results[t.ProfileID]
		mu.Unlock()
		if !exists {
			record(NodeLatency{
				ProfileID: t.ProfileID,
				LatencyMs: -1,
				Status:    "timeout",
				UpdatedAt: finishTs,
			})
		}
	}

	return results
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func isActiveTarget(host string, opts ProbeOptions) bool {
	return (opts.ActiveServerHost != "" && strings.EqualFold(host, opts.ActiveServerHost)) ||
		(opts.ActiveServerIP != "" && host == opts.ActiveServerIP)
}

func collectUniqueSortedIPv4(addrs []net.IP) []string {
	seen := make(map[string]struct{}, len(addrs))
	out := make([]string, 0, len(addrs))
	for _, ip := range addrs {
		if ip4 := ip.To4(); ip4 != nil {
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	sort.Strings(out)
	if len(out) > 2 {
		out = out[:2]
	}
	return out
}

func resolveHostIPv4ListForProbe(ctx context.Context, host string, bindIfIndex uint32) []string {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []string{ip4.String()}
		}
		return nil
	}

	// 1. 优先尝试指定物理网卡的国内公共 DNS（223.5.5.5 / 119.29.29.29），保证在隧道开启时中转节点域名也能秒级解析
	if bindIfIndex > 0 {
		for _, dnsAddr := range []string{"223.5.5.5:53", "119.29.29.29:53"} {
			if ips := lookupIPv4ListViaDNS(ctx, host, dnsAddr, bindIfIndex); len(ips) > 0 {
				cacheResolvedIPv4(host, ips[0])
				return ips
			}
		}
	}

	// 2. 系统默认 IPv4 解析器
	rCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	addrs, err := net.DefaultResolver.LookupIP(rCtx, "ip4", host)
	cancel()
	if err == nil {
		if ips := collectUniqueSortedIPv4(addrs); len(ips) > 0 {
			cacheResolvedIPv4(host, ips[0])
			return ips
		}
	}

	// 3. 兜底公共 IPv4 DNS（防止本地系统 DNS 异常或被缓存污染）
	for _, dnsAddr := range []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"} {
		if ips := lookupIPv4ListViaDNS(ctx, host, dnsAddr, bindIfIndex); len(ips) > 0 {
			cacheResolvedIPv4(host, ips[0])
			return ips
		}
	}
	return nil
}

func lookupIPv4ListViaDNS(ctx context.Context, host, dnsServer string, bindIfIndex uint32) []string {
	rCtx, cancel := context.WithTimeout(ctx, 2000*time.Millisecond)
	defer cancel()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 1800 * time.Millisecond,
				Control: bindSocketToInterfaceControl(bindIfIndex),
			}
			return d.DialContext(dctx, "udp4", dnsServer)
		},
	}
	addrs, err := resolver.LookupIP(rCtx, "ip4", host)
	if err != nil {
		return nil
	}
	return collectUniqueSortedIPv4(addrs)
}

type dnsCrossCheckResult struct {
	FreshIP         netip.Addr   // 得票最高且与 avoidIP 不同的候选 IPv4（若无则为零值）
	Candidates      []netip.Addr // 所有与 avoidIP 不同的候选 IPv4（按多 DNS 投票数降序排列）
	AllIPs          []string     // 所有应答 DNS 返回的去重 IPv4 并集
	AnsweredCount   int          // 成功应答的 DNS 数量
	AvoidVotes      int          // 仍返回 avoidIP 的 DNS 数量
	MultiIPDetected bool         // 是否存在单家 DNS 同时返回 >=2 个 IPv4（典型 Cloudflare/多 IP 负载均衡域名）
}

// resolveFreshIPv4AcrossDNS 并发交叉查询 223.5.5.5 / 119.29.29.29 / 1.1.1.1 三个公共 DNS：
// 1. 统计每个 IP 在各家 DNS 中的得票数，优先返回得票更高的候选新 IP（避免单家 DNS 残留旧缓存压过两家已更新的新 IP）；
// 2. 精确标记 MultiIPDetected（如 Cloudflare 同时返回 2 个 Anycast IP），彻底杜绝多 IP CDN 域名反复乒乓热切；
// 3. 记录 AvoidVotes，区分“旧 IP 已从所有 DNS 彻底下线”与“旧 IP 仍在 DNS 中”。
func resolveFreshIPv4AcrossDNS(ctx context.Context, host string, avoidIP netip.Addr, bindIfIndex uint32) dnsCrossCheckResult {
	var out dnsCrossCheckResult
	trimmed := strings.TrimSpace(host)
	if trimmed == "" {
		return out
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		if ip.Is4In6() {
			ip = ip.Unmap()
		}
		if ip.Is4() {
			out.AllIPs = []string{ip.String()}
			out.AnsweredCount = 1
			if avoidIP.IsValid() && ip == avoidIP {
				out.AvoidVotes = 1
			} else {
				out.FreshIP = ip
				out.Candidates = []netip.Addr{ip}
			}
		}
		return out
	}

	dnsServers := []string{"223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53"}
	type dnsRes struct {
		ips []string
	}
	results := make([]dnsRes, len(dnsServers))
	qCtx, qCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer qCancel()

	var wg sync.WaitGroup
	for idx, srv := range dnsServers {
		wg.Add(1)
		go func(i int, dnsAddr string) {
			defer wg.Done()
			results[i].ips = lookupIPv4ListViaDNS(qCtx, trimmed, dnsAddr, bindIfIndex)
		}(idx, srv)
	}
	wg.Wait()

	avoidStr := ""
	if avoidIP.IsValid() {
		avoidStr = avoidIP.String()
	}

	votes := make(map[string]int)
	seenAll := make(map[string]struct{})
	absorb := func(ips []string) {
		if len(ips) == 0 {
			return
		}
		out.AnsweredCount++
		if len(ips) >= 2 {
			out.MultiIPDetected = true
		}
		perSrvSeen := make(map[string]struct{}, len(ips))
		for _, ipStr := range ips {
			if _, dup := perSrvSeen[ipStr]; dup {
				continue
			}
			perSrvSeen[ipStr] = struct{}{}
			votes[ipStr]++
			if avoidStr != "" && ipStr == avoidStr {
				out.AvoidVotes++
			}
			if _, ok := seenAll[ipStr]; !ok {
				seenAll[ipStr] = struct{}{}
				out.AllIPs = append(out.AllIPs, ipStr)
			}
		}
	}

	for _, r := range results {
		absorb(r.ips)
	}

	// 若三个公共 UDP 53 DNS 均无应答（例如个别网络拦截直连 UDP 53），兜底系统默认解析器
	if out.AnsweredCount == 0 {
		rCtx, rCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		addrs, err := net.DefaultResolver.LookupIP(rCtx, "ip4", trimmed)
		rCancel()
		if err == nil {
			absorb(collectUniqueSortedIPv4(addrs))
		}
	}

	sort.Strings(out.AllIPs)

	type votedIP struct {
		addr  netip.Addr
		votes int
		raw   string
	}
	var allVoted []votedIP
	var otherVoted []votedIP
	for ipStr, v := range votes {
		parsed, err := netip.ParseAddr(ipStr)
		if err != nil || !parsed.Is4() {
			continue
		}
		item := votedIP{addr: parsed, votes: v, raw: ipStr}
		allVoted = append(allVoted, item)
		if !avoidIP.IsValid() || parsed != avoidIP {
			otherVoted = append(otherVoted, item)
		}
	}
	sortVoted := func(list []votedIP) {
		sort.Slice(list, func(i, j int) bool {
			if list[i].votes != list[j].votes {
				return list[i].votes > list[j].votes
			}
			return list[i].raw < list[j].raw
		})
	}
	sortVoted(allVoted)
	sortVoted(otherVoted)

	for _, item := range otherVoted {
		out.Candidates = append(out.Candidates, item.addr)
	}
	if len(out.Candidates) > 0 {
		out.FreshIP = out.Candidates[0]
		cacheResolvedIPv4(trimmed, out.FreshIP.String())
	} else if len(allVoted) > 0 {
		out.FreshIP = allVoted[0].addr
		cacheResolvedIPv4(trimmed, out.FreshIP.String())
	}
	return out
}

func probeEndpointFastOnce(ctx context.Context, protocol string, ips []string, port uint16, bindIfIndex uint32) (int64, string) {
	if len(ips) == 0 {
		return -1, "timeout"
	}
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p == "hysteria2" || p == "tuic" {
		if port == 0 {
			port = 443
		}
		if ms, ok := probeQUIC4(ctx, ips[0], port, bindIfIndex, 2200*time.Millisecond); ok {
			return ms, "ok"
		}
		if ms, ok := probeICMPWindows(ctx, ips[0]); ok {
			return ms, "ok"
		}
		if ms, ok := probeTCP4(ctx, ips[0], port, bindIfIndex, 2000*time.Millisecond); ok {
			return ms, "ok"
		}
		return -1, "timeout"
	}
	if p == "wireguard" {
		if ms, ok := probeICMPWindows(ctx, ips[0]); ok {
			return ms, "ok"
		}
		if port > 0 {
			if ms, ok := probeTCP4(ctx, ips[0], port, bindIfIndex, 2000*time.Millisecond); ok {
				return ms, "ok"
			}
		}
		return -1, "timeout"
	}
	if port == 0 {
		port = 443
	}
	if ms, ok := probeTCP4(ctx, ips[0], port, bindIfIndex, 2200*time.Millisecond); ok {
		return ms, "ok"
	}
	return -1, "timeout"
}

func probeEndpointWithRetry(ctx context.Context, protocol string, ips []string, port uint16, bindIfIndex uint32) (int64, string) {
	if len(ips) == 0 {
		return -1, "timeout"
	}
	p := strings.ToLower(strings.TrimSpace(protocol))
	if p == "hysteria2" || p == "tuic" {
		if port == 0 {
			port = 443
		}
		// 优先使用真实 RFC 9000 QUIC UDP Version Negotiation 探测（即使服务端禁 Ping 且无 TCP 端口也能精准测出延迟）
		if ms, ok := probeQUIC4(ctx, ips[0], port, bindIfIndex, 2200*time.Millisecond); ok {
			return ms, "ok"
		}
		if sleepWithContext(ctx, 120*time.Millisecond) {
			retryIP := ips[0]
			if len(ips) > 1 {
				retryIP = ips[1]
			}
			if ms, ok := probeQUIC4(ctx, retryIP, port, bindIfIndex, 2200*time.Millisecond); ok {
				return ms, "ok"
			}
		}
		// 若节点启用了 salamander 混淆不响应明文 QUIC，回退 ICMP 与 TCP 探测
		if ms, ok := probeICMPWindows(ctx, ips[0]); ok {
			return ms, "ok"
		}
		if ms, ok := probeTCP4(ctx, ips[0], port, bindIfIndex, 2000*time.Millisecond); ok {
			return ms, "ok"
		}
		return -1, "timeout"
	}
	if p == "wireguard" {
		if ms, ok := probeICMPWindows(ctx, ips[0]); ok {
			return ms, "ok"
		}
		if sleepWithContext(ctx, 150*time.Millisecond) {
			retryIP := ips[0]
			if len(ips) > 1 {
				retryIP = ips[1]
			}
			if ms, ok := probeICMPWindows(ctx, retryIP); ok {
				return ms, "ok"
			}
		}
		if port > 0 {
			if ms, ok := probeTCP4WithRetry(ctx, ips, port, bindIfIndex); ok {
				return ms, "ok"
			}
		}
		return -1, "timeout"
	}

	if port == 0 {
		port = 443
	}
	if ms, ok := probeTCP4WithRetry(ctx, ips, port, bindIfIndex); ok {
		return ms, "ok"
	}
	return -1, "timeout"
}

func probeQUIC4(ctx context.Context, host string, port uint16, bindIfIndex uint32, timeout time.Duration) (int64, bool) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := net.Dialer{
		Timeout: timeout,
		Control: bindSocketToInterfaceControl(bindIfIndex),
	}
	conn, err := d.DialContext(dialCtx, "udp4", endpoint)
	if err != nil {
		return -1, false
	}
	defer conn.Close()

	// 构造 1200 字节 RFC 9000 QUIC Long Header 探测包（保留版本 0x0a0a0a0a 触发服务端秒回 Version Negotiation）
	pkt := make([]byte, 1200)
	pkt[0] = 0xc0
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x0a, 0x0a, 0x0a, 0x0a
	pkt[5] = 0x08
	_, _ = rand.Read(pkt[6:14])
	pkt[14] = 0x08
	_, _ = rand.Read(pkt[15:23])

	_ = conn.SetDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return -1, false
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil || n <= 0 {
		return -1, false
	}
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

func probeTCP4WithRetry(ctx context.Context, ips []string, port uint16, bindIfIndex uint32) (int64, bool) {
	if ms, ok := probeTCP4(ctx, ips[0], port, bindIfIndex, 2500*time.Millisecond); ok {
		return ms, true
	}
	if !sleepWithContext(ctx, 150*time.Millisecond) {
		return -1, false
	}

	retryIP := ips[0]
	if len(ips) > 1 {
		retryIP = ips[1]
	}
	if ms, ok := probeTCP4(ctx, retryIP, port, bindIfIndex, 2500*time.Millisecond); ok {
		return ms, true
	}
	return -1, false
}

func probeTCP4(ctx context.Context, host string, port uint16, bindIfIndex uint32, timeout time.Duration) (int64, bool) {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()
	d := net.Dialer{
		Timeout: timeout,
		Control: bindSocketToInterfaceControl(bindIfIndex),
	}
	conn, err := d.DialContext(dialCtx, "tcp4", endpoint)
	if err != nil {
		return -1, false
	}
	ms := time.Since(start).Milliseconds()
	_ = conn.Close()
	if ms < 1 {
		ms = 1
	}
	return ms, true
}
