//go:build windows

package tunnel

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"aegis-vpn/internal/diaglog"
	"aegis-vpn/internal/route"
	"aegis-vpn/internal/stats"
	"aegis-vpn/internal/wfp"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type Controller struct {
	mu                 sync.Mutex
	opMu               sync.Mutex
	ks                 *wfp.KillSwitch
	monitor            *stats.Monitor
	instance           *box.Box
	gw                 *route.PhysicalGateway
	serverIP           netip.Addr
	primaryCfg         *NodeConfig
	activeCfg          *NodeConfig
	backupCfgs         []NodeConfig
	usingBackup        bool
	enabled            bool
	autoReconnect      bool
	bypassCN           bool
	allowLAN           bool
	useBackupRemoteDNS    bool
	useBackupCNDNS        bool
	failbackFailStreak    int
	failbackCooldownUntil time.Time
	lastFailbackAt        time.Time
	lastCNDNSReloadAt     time.Time
	recentDriftIPs        map[netip.Addr]time.Time
	competingNICs         []string
	reconnectAttempts     int
	state                 State
	lastErr               string
	loopCancel            context.CancelFunc
	onChange              func(Status)
}

func (c *Controller) markDriftFromIP(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	c.mu.Lock()
	if c.recentDriftIPs == nil {
		c.recentDriftIPs = make(map[netip.Addr]time.Time)
	}
	now := time.Now()
	c.recentDriftIPs[ip] = now
	for k, ts := range c.recentDriftIPs {
		if now.Sub(ts) > 10*time.Minute {
			delete(c.recentDriftIPs, k)
		}
	}
	c.mu.Unlock()
}

func (c *Controller) isIPInDriftCooldown(ip netip.Addr, cooldown time.Duration) bool {
	if !ip.IsValid() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recentDriftIPs == nil {
		return false
	}
	ts, ok := c.recentDriftIPs[ip]
	return ok && time.Since(ts) < cooldown
}

func NewController(onChange func(Status)) *Controller {
	ks := wfp.NewKillSwitch()
	c := &Controller{
		ks:             ks,
		monitor:        stats.NewMonitor(),
		enabled:        false,
		autoReconnect:  true,
		bypassCN:       true, // 默认启用绕过中国大陆：国内流量直连，除中国外全部走隧道
		allowLAN:       false,
		recentDriftIPs: make(map[netip.Addr]time.Time),
		state:          StateDisconnected,
		onChange:       onChange,
	}
	// 启动时检查内核 BFE 是否存在上次强杀遗留的持久化 WFP 断网锁规则
	if locked, err := ks.IsLocked(); err == nil && locked {
		c.state = StateKillLocked
		c.lastErr = "检测到上次异常退出遗留的 WFP 断网锁，系统当前处于完全断网状态；可重新启用软件或点击停用以恢复直连"
		diaglog.Warnf("启动时检测到内核 BFE 存在遗留的持久化 WFP 断网锁规则")
	}
	return c
}

// SetEnabled 软件总开关：
// enabled=true  -> 立即激活 WFP 断网锁、建立隧道并在断线时保持全系统断网 + 自动重连
// enabled=false -> 彻底停止重连守护、关闭 TUN 虚拟网卡、清理路由并卸载 WFP 断网锁恢复本地直连
func (c *Controller) SetEnabled(enabled bool, cfg *NodeConfig, autoReconnect *bool, bypassCN *bool) error {
	c.mu.Lock()
	if autoReconnect != nil {
		c.autoReconnect = *autoReconnect
	}
	if bypassCN != nil {
		c.bypassCN = *bypassCN
	}
	c.mu.Unlock()

	if !enabled {
		return c.DisconnectAndUnlock()
	}
	if cfg == nil || cfg.Server == "" {
		return fmt.Errorf("启用软件前请先选择或导入有效的 VPN 节点配置")
	}
	return c.Connect(*cfg)
}

func (c *Controller) SetAutoReconnect(auto bool) {
	c.mu.Lock()
	c.autoReconnect = auto
	c.emitLocked()
	c.mu.Unlock()
}

// SetBackupConfigs 更新用户手动指定的备用节点列表（按优先级顺序）
func (c *Controller) SetBackupConfigs(cfgs []NodeConfig) {
	copied := make([]NodeConfig, 0, len(cfgs))
	for _, cfg := range cfgs {
		if strings.TrimSpace(cfg.Server) != "" {
			copied = append(copied, cfg)
		}
	}
	c.mu.Lock()
	c.backupCfgs = copied
	c.emitLocked()
	c.mu.Unlock()
	diaglog.Infof("已更新用户备用节点列表，共 %d 个备用节点", len(copied))
}

// SetAllowLAN 切换“允许局域网 / 远程控制工具直连”开关
func (c *Controller) SetAllowLAN(allow bool) error {
	c.mu.Lock()
	changed := c.allowLAN != allow
	c.allowLAN = allow
	shouldReapply := changed && c.enabled && c.activeCfg != nil && (c.state == StateConnected || c.state == StateConnecting || c.state == StateReconnecting)
	var cfgCopy NodeConfig
	if shouldReapply {
		cfgCopy = *c.activeCfg
	}
	c.emitLocked()
	c.mu.Unlock()

	if changed {
		diaglog.Infof("局域网/远程控制直连开关已切换为: %v", allow)
	}
	if shouldReapply {
		return c.switchNodeInternal(cfgCopy, false, true)
	}
	return nil
}

// SetBypassCN 切换“绕过中国大陆（国内直连、海外走代理）”与“全局代理”模式；
// 若当前已连接或处于断网锁保护状态，走无泄露热切路径，并保留当前主/备状态。
func (c *Controller) SetBypassCN(bypass bool) error {
	c.mu.Lock()
	changed := c.bypassCN != bypass
	c.bypassCN = bypass
	shouldReconnect := changed && c.enabled && c.activeCfg != nil && (c.state == StateConnected || c.state == StateConnecting || c.state == StateReconnecting)
	var cfgCopy NodeConfig
	if shouldReconnect {
		cfgCopy = *c.activeCfg
	}
	c.emitLocked()
	c.mu.Unlock()

	if changed {
		diaglog.Infof("绕过中国大陆模式已切换为: %v", bypass)
	}
	if shouldReconnect {
		return c.switchNodeInternal(cfgCopy, false, true)
	}
	return nil
}

// ReloadCNRules 在中国大陆分流规则集（geoip-cn.srs / geosite-cn.srs）在线更新后，
// 若当前处于已连接且开启“绕过中国大陆”模式，则原地无泄露重载 sing-box 以立即应用新规则。
func (c *Controller) ReloadCNRules() error {
	c.mu.Lock()
	shouldReload := c.enabled && c.bypassCN && c.activeCfg != nil && c.state == StateConnected
	var cfgCopy NodeConfig
	if shouldReload {
		cfgCopy = *c.activeCfg
	}
	c.mu.Unlock()
	if !shouldReload {
		return nil
	}
	diaglog.Infof("中国分流规则集已更新，正在原地无泄露重载隧道以立即生效")
	return c.switchNodeInternal(cfgCopy, false, true)
}

// ActiveAndPrimaryConfigs 返回当前运行中节点与主节点快照及是否处于备用故障转移状态
func (c *Controller) ActiveAndPrimaryConfigs() (active *NodeConfig, primary *NodeConfig, usingBackup bool, state State) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeCfg != nil {
		cp := *c.activeCfg
		active = &cp
	}
	if c.primaryCfg != nil {
		cp := *c.primaryCfg
		primary = &cp
	}
	return active, primary, c.usingBackup, c.state
}

// UpdatePrimaryConfig 在订阅刷新后同步更新主节点参数（即使当前正运行在备用节点上，回切探测也会立即使用最新域名/端口）
func (c *Controller) UpdatePrimaryConfig(cfg NodeConfig) {
	c.mu.Lock()
	cp := cfg
	c.primaryCfg = &cp
	c.mu.Unlock()
}

// HotReloadPreservingRole 在订阅刷新检测到当前运行节点参数变更时，保留主/备身份并无泄露热切到最新配置
func (c *Controller) HotReloadPreservingRole(cfg NodeConfig, updatePrimary bool) error {
	return c.switchNodeInternal(cfg, updatePrimary, !updatePrimary)
}

func (c *Controller) ActiveServerHost() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeCfg == nil {
		return ""
	}
	return c.activeCfg.Server
}

// PhysicalInterfaceIndex 返回已探测到的物理出口网卡索引（用于测速时直接绑定物理网卡出站）
func (c *Controller) PhysicalInterfaceIndex() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gw == nil {
		return 0
	}
	return c.gw.InterfaceIndex
}

func (c *Controller) cancelLoopLocked() {
	if c.loopCancel != nil {
		c.loopCancel()
		c.loopCancel = nil
	}
}

// Connect 启用软件并严格按零泄露时序建立隧道（以 cfg 作为主节点）
func (c *Controller) Connect(cfg NodeConfig) error {
	c.mu.Lock()
	c.cancelLoopLocked()
	c.mu.Unlock()

	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.connectOpLocked(cfg)
}

func (c *Controller) connectOpLocked(cfg NodeConfig) error {
	opCtx, opCancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.cancelLoopLocked()
	c.loopCancel = opCancel
	cfgCopy := cfg
	primaryCopy := cfg
	c.primaryCfg = &primaryCopy
	c.activeCfg = &cfgCopy
	c.usingBackup = false
	c.useBackupRemoteDNS = false
	c.useBackupCNDNS = false
	c.failbackFailStreak = 0
	c.failbackCooldownUntil = time.Time{}
	c.lastFailbackAt = time.Time{}
	c.enabled = true
	c.reconnectAttempts = 0
	c.state = StateConnecting
	c.lastErr = ""
	allowLAN := c.allowLAN
	c.emitLocked()
	c.mu.Unlock()
	setKeepSystemAwake(true)

	diaglog.Infof("开始连接主节点: %s (%s:%d, protocol=%s, allowLAN=%v)", cfg.Name, cfg.Server, cfg.ServerPort, ResolveNodeProtocol(cfg), allowLAN)

	resolvedIP, err := resolveIPv4(cfg.Server)
	if err != nil {
		diaglog.Errorf("解析服务器 %q 失败: %v", cfg.Server, err)
		return c.abortBeforeLock(fmt.Errorf("解析服务器 %q 失败: %w", cfg.Server, err))
	}
	gw, err := route.DetectPhysicalGateway(TunInterfaceAlias)
	if err != nil {
		diaglog.Errorf("未检测到可用物理网卡默认网关: %v", err)
		return c.abortBeforeLock(fmt.Errorf("未检测到可用物理网卡默认网关: %w", err))
	}

	competing := route.DetectCompetingVirtualDefaultRoutes(TunInterfaceAlias)
	if len(competing) > 0 {
		diaglog.Warnf("检测到其他虚拟/VPN 网卡同时持有默认路由，可能抢占路由表: %s", strings.Join(competing, ", "))
	}

	if opCtx.Err() != nil {
		return nil
	}

	// 在隧道握手之前即刻激活持久化 WFP 断网锁（同时精准放行 AegisTUN.exe DNS 53 与可选局域网/远控白名单）
	if err := c.ks.EnablePreConnect(net.IP(resolvedIP.AsSlice()), cfg.ServerPort, allowLAN); err != nil {
		diaglog.Errorf("激活 WFP 断网锁失败: %v", err)
		return c.abortBeforeLock(fmt.Errorf("激活 WFP 断网锁失败: %w", err))
	}

	c.mu.Lock()
	c.serverIP = resolvedIP
	c.gw = gw
	c.competingNICs = competing
	c.emitLocked()
	c.mu.Unlock()

	if err := c.bringUpTunnelLockedFlow(opCtx, cfg, resolvedIP, gw); err != nil {
		if opCtx.Err() != nil {
			return nil
		}
		diaglog.Warnf("首次启动隧道失败 (%v)，保持 WFP 断网锁并进入自动重连/备用转移流程", err)
		c.enterOutageBlackoutOpLocked("隧道启动失败（" + err.Error() + "），WFP 已保持全系统断网并等待自动重连")
		return nil
	}
	return nil
}

// SwitchNode 用户手动切换到新的主节点（全程保持 WFP 持久化断网锁不松开）
func (c *Controller) SwitchNode(cfg NodeConfig) error {
	return c.switchNodeInternal(cfg, true, false)
}

// switchNodeInternal:
// updatePrimary=true 表示用户手动指定了新的主节点（清空 usingBackup）
// preserveRole=true 表示仅因参数变化（如切换分流/局域网直连）热重建当前节点，不改变主/备身份
func (c *Controller) switchNodeInternal(cfg NodeConfig, updatePrimary bool, preserveRole bool) error {
	return c.switchNodeInternalWithIP(cfg, updatePrimary, preserveRole, netip.Addr{})
}

func (c *Controller) switchNodeInternalWithIP(cfg NodeConfig, updatePrimary bool, preserveRole bool, preferredIP netip.Addr) error {
	if strings.TrimSpace(cfg.Server) == "" {
		return fmt.Errorf("切换节点失败：目标节点服务器地址为空")
	}

	c.mu.Lock()
	c.cancelLoopLocked()
	c.mu.Unlock()

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	curState := c.state
	wasLocked := c.enabled || curState == StateConnected || curState == StateConnecting || curState == StateReconnecting || curState == StateKillLocked
	oldGw := c.gw
	oldSrvIP := c.serverIP
	allowLAN := c.allowLAN
	c.mu.Unlock()

	if !wasLocked {
		return c.connectOpLocked(cfg)
	}

	// 1. 先解析新节点公网 IPv4（不提前断开旧隧道，避免域名无法解析时误伤当前连接）
	var bindIfIdx uint32
	if oldGw != nil {
		bindIfIdx = oldGw.InterfaceIndex
	}
	var newIP netip.Addr
	var err error
	if preferredIP.IsValid() {
		newIP = preferredIP
	} else {
		newIP, err = resolveIPv4ForHotSwitch(cfg.Server, bindIfIdx)
	}
	if err != nil {
		diaglog.Warnf("热切节点 %q 解析失败: %v", cfg.Server, err)
		return fmt.Errorf("热切节点失败，无法解析 %q（当前保护状态未受影响）: %w", cfg.Server, err)
	}

	gw, gwErr := route.DetectPhysicalGateway(TunInterfaceAlias)
	if gwErr != nil {
		if oldGw != nil {
			gw = oldGw
		} else {
			return fmt.Errorf("热切节点失败：未检测到可用物理默认网关: %w", gwErr)
		}
	}

	competing := route.DetectCompetingVirtualDefaultRoutes(TunInterfaceAlias)
	if len(competing) > 0 {
		diaglog.Warnf("热切时检测到竞争虚拟默认路由: %s", strings.Join(competing, ", "))
	}

	// 2. 切换状态为 Connecting，停止旧看门狗与旧 TUN，全程不卸载 WFP 断网锁
	opCtx, opCancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.cancelLoopLocked()
	c.loopCancel = opCancel
	prevInst := c.instance
	c.instance = nil
	cfgCopy := cfg
	c.activeCfg = &cfgCopy
	if updatePrimary {
		pCopy := cfg
		c.primaryCfg = &pCopy
		c.usingBackup = false
		c.useBackupRemoteDNS = false
		c.useBackupCNDNS = false
		c.failbackFailStreak = 0
		c.failbackCooldownUntil = time.Time{}
		c.lastFailbackAt = time.Time{}
		c.recentDriftIPs = make(map[netip.Addr]time.Time)
	} else if !preserveRole {
		// 切回主节点
		c.usingBackup = false
		c.lastFailbackAt = time.Now()
	}
	c.enabled = true
	c.reconnectAttempts = 0
	c.state = StateConnecting
	c.lastErr = ""
	c.competingNICs = competing
	c.emitLocked()
	c.mu.Unlock()
	setKeepSystemAwake(true)

	diaglog.Infof("热切隧道至节点: %s (%s:%d -> %s, updatePrimary=%v, preserveRole=%v)", cfg.Name, cfg.Server, cfg.ServerPort, newIP, updatePrimary, preserveRole)

	c.monitor.Stop()
	_ = c.ks.RevokeTunInterface()
	if prevInst != nil {
		_ = prevInst.Close()
	}
	if oldGw != nil && oldSrvIP.IsValid() && (oldSrvIP != newIP || oldGw.InterfaceIndex != gw.InterfaceIndex || oldGw.NextHop != gw.NextHop) {
		_ = route.RemoveServerBypassRoute(oldGw, oldSrvIP)
	}

	if opCtx.Err() != nil {
		return nil
	}

	// 3. 在单个 WFP 原子事务内替换目标服务器白名单（兜底阻断规则持续生效，零直连泄露窗口）
	if err := c.ks.EnablePreConnect(net.IP(newIP.AsSlice()), cfg.ServerPort, allowLAN); err != nil {
		diaglog.Errorf("热切节点更新 WFP 白名单失败: %v", err)
		c.enterOutageBlackoutOpLocked("热切节点更新 WFP 白名单失败（" + err.Error() + "），已维持断网锁定")
		return err
	}

	c.mu.Lock()
	c.serverIP = newIP
	c.gw = gw
	c.emitLocked()
	c.mu.Unlock()

	// 4. 在 WFP 锁定状态下写入新 /32 路由并拉起新节点隧道
	if err := c.bringUpTunnelLockedFlow(opCtx, cfg, newIP, gw); err != nil {
		if opCtx.Err() != nil {
			return nil
		}
		diaglog.Warnf("热切至节点 %s 失败: %v", cfg.Name, err)
		c.enterOutageBlackoutOpLocked("热切至新节点失败（" + err.Error() + "），WFP 已保持全系统断网并等待自动重连")
		return nil
	}
	return nil
}

func (c *Controller) failbackToPrimary() {
	c.mu.Lock()
	if !c.enabled || !c.usingBackup || c.primaryCfg == nil {
		c.mu.Unlock()
		return
	}
	primaryCopy := *c.primaryCfg
	c.mu.Unlock()

	_ = c.ks.ClearPrimaryProbePermit()
	diaglog.Infof("执行自动回切主节点: %s (%s:%d)", primaryCopy.Name, primaryCopy.Server, primaryCopy.ServerPort)
	if err := c.switchNodeInternal(primaryCopy, false, false); err != nil {
		c.mu.Lock()
		c.failbackFailStreak++
		cd := failbackCooldownDuration(c.failbackFailStreak)
		c.failbackCooldownUntil = time.Now().Add(cd)
		c.mu.Unlock()
		diaglog.Warnf("自动回切主节点失败 (%v)，已进入 %s 回切冷却以防反复抖动", err, cd)
	}
}

func (c *Controller) reloadForCNDNSSwitch(cfg NodeConfig) {
	if err := c.switchNodeInternal(cfg, false, true); err != nil {
		diaglog.Warnf("国内主备 DNS 热切换重载失败: %v", err)
	}
}

func (c *Controller) reloadForIPDrift(cfg NodeConfig, freshIP netip.Addr) {
	if err := c.switchNodeInternalWithIP(cfg, false, true, freshIP); err != nil {
		diaglog.Warnf("节点域名 IP 漂移热切失败 (%v)，交由看门狗重连兜底", err)
		c.HealTunnel("节点解析 IP 变更热切失败，正在重建加密隧道")
	}
}

// probePrimaryNodeVerifiedWindows 在备用节点运行期间：
// 1. 先动态向 WFP 写入仅限 AegisTUN.exe 本进程访问主节点 IP:Port 的放行规则（全局模式下也能直接探测 Hysteria2/TUIC/WireGuard 等 UDP 主节点）；
// 2. 临时添加主节点 /32 物理网关直连路由（探测结束后立即清理，不残留）；
// 3. 先测端口连通性，端口通后立即启动纯内存无 TUN 临时 sing-box 实例执行真实代理握手 + HTTP 204 / TLS 443 出口校验；
// 返回值："healthy"（真实可用）、"fake-recovery"（中转端口通但代理握手/落地不可用）、"unreachable"（端口不通或 DNS 解析失败）。
func (c *Controller) probePrimaryNodeVerifiedWindows(ctx context.Context, primary NodeConfig, gw *route.PhysicalGateway, activeSrvIP netip.Addr) string {
	if strings.TrimSpace(primary.Server) == "" || gw == nil {
		return "unreachable"
	}
	primaryIP, err := resolveIPv4ForHotSwitch(primary.Server, gw.InterfaceIndex)
	if err != nil || !primaryIP.IsValid() {
		return "unreachable"
	}
	port := primary.ServerPort
	if port == 0 {
		port = 443
	}

	// 放行本进程对主节点 IP:Port 的出站探测（TCP & UDP 均适用，全局模式下也可直接验证 UDP 主节点）
	if permErr := c.ks.SetPrimaryProbePermit(net.IP(primaryIP.AsSlice()), port); permErr != nil {
		diaglog.Warnf("写入主节点探测 WFP 本进程放行规则失败: %v", permErr)
	}

	// 若主节点与当前备用节点 IP 不同，临时加 /32 物理网关路由确保探测包 100% 走物理网卡
	addedTmpRoute := false
	if primaryIP != activeSrvIP {
		if rErr := route.AddServerBypassRoute(gw, primaryIP); rErr == nil {
			addedTmpRoute = true
			defer func() {
				_ = route.RemoveServerBypassRoute(gw, primaryIP)
			}()
		}
	}

	proto := ResolveNodeProtocol(primary)
	fastCtx, fastCancel := context.WithTimeout(ctx, 4*time.Second)
	_, fastStatus := probeEndpointFastOnce(fastCtx, proto, []string{primaryIP.String()}, port, gw.InterfaceIndex)
	fastCancel()
	if fastStatus != "ok" {
		_ = addedTmpRoute
		return "unreachable"
	}

	// 端口已通：必须再通过一次真实代理端到端握手校验（防中转机通、落地机断导致的假恢复乒乓切换）
	if verifyPrimaryNodeProxyHandshake(ctx, primary, primaryIP.String(), gw.InterfaceName) {
		return "healthy"
	}
	return "fake-recovery"
}

// verifyCandidateIPWindows 在不干扰当前在线隧道的前提下，通过 WFP 临时单进程放行 + 纯内存无 TUN 实例
// 校验 DDNS 漂移出的候选新 IP 是否已真实可握手放行海外流量，确保主动预切零闪断、零误切。
func (c *Controller) verifyCandidateIPWindows(ctx context.Context, cfg NodeConfig, candidateIP netip.Addr, gw *route.PhysicalGateway, activeSrvIP netip.Addr) bool {
	if !candidateIP.IsValid() || gw == nil {
		return false
	}
	port := cfg.ServerPort
	if port == 0 {
		port = 443
	}
	if err := c.ks.SetPrimaryProbePermit(net.IP(candidateIP.AsSlice()), port); err != nil {
		diaglog.Warnf("写入 DDNS 候选 IP 预检 WFP 放行规则失败: %v", err)
	}
	defer func() {
		_ = c.ks.ClearPrimaryProbePermit()
	}()

	if candidateIP != activeSrvIP {
		if rErr := route.AddServerBypassRoute(gw, candidateIP); rErr == nil {
			defer func() {
				_ = route.RemoveServerBypassRoute(gw, candidateIP)
			}()
		}
	}
	return verifyPrimaryNodeProxyHandshake(ctx, cfg, candidateIP.String(), gw.InterfaceName)
}

func (c *Controller) abortBeforeLock(err error) error {
	setKeepSystemAwake(false)
	c.mu.Lock()
	c.enabled = false
	c.usingBackup = false
	c.state = StateDisconnected
	c.lastErr = err.Error()
	c.emitLocked()
	c.mu.Unlock()
	return err
}

// bringUpTunnelLockedFlow 在 WFP 断网锁已经生效的前提下：写入 /32 防环路由 -> 启动 sing-box TUN -> 放行 TUN LUID -> 启动看门狗
func (c *Controller) bringUpTunnelLockedFlow(opCtx context.Context, cfg NodeConfig, resolvedIP netip.Addr, gw *route.PhysicalGateway) error {
	return c.bringUpTunnelLockedFlowOpts(opCtx, cfg, resolvedIP, gw, false)
}

func (c *Controller) bringUpTunnelLockedFlowOpts(opCtx context.Context, cfg NodeConfig, resolvedIP netip.Addr, gw *route.PhysicalGateway, verifyExit bool) error {
	if opCtx.Err() != nil {
		return opCtx.Err()
	}
	// 先写入 /32 防环静态路由，确保后续节点探测与加密隧道都严格走物理网卡网关
	if err := route.AddServerBypassRoute(gw, resolvedIP); err != nil {
		return err
	}

	resolvedProto := ResolveNodeProtocol(cfg)
	cfg.Protocol = resolvedProto

	// 对于 TCP 协议，先验证节点端口当前是否可达（避免节点离线时创建空隧道）
	if resolvedProto != "wireguard" && resolvedProto != "hysteria2" && resolvedProto != "tuic" {
		endpoint := net.JoinHostPort(resolvedIP.String(), fmt.Sprintf("%d", cfg.ServerPort))
		dialer := net.Dialer{Timeout: 4 * time.Second}
		conn, err := dialer.DialContext(opCtx, "tcp4", endpoint)
		if err != nil {
			return fmt.Errorf("VPN 节点 %s 不可达: %w", endpoint, err)
		}
		_ = conn.Close()
	}

	// 重连 / 故障转移阶段在创建 Wintun 前，先用纯内存无 TUN 实例校验真实海外代理握手与出口：
	// 1. 彻底消除 Hysteria2/TUIC/WireGuard 等 UDP 协议对已死旧 IP 的假成功；
	// 2. 校验不通过时绝不反复创建/销毁 Wintun 虚拟网卡，避免连续切换备用节点时出现网卡句柄竞争。
	if verifyExit {
		if !verifyPrimaryNodeProxyHandshake(opCtx, cfg, resolvedIP.String(), gw.InterfaceName) {
			return fmt.Errorf("节点 %s (%s:%d) 真实代理握手/出口校验未通过", cfg.Name, resolvedIP, cfg.ServerPort)
		}
	}

	if opCtx.Err() != nil {
		return opCtx.Err()
	}

	c.mu.Lock()
	bypassCN := c.bypassCN
	allowLAN := c.allowLAN
	useBackupRemoteDNS := c.useBackupRemoteDNS
	useBackupCNDNS := c.useBackupCNDNS
	prevInst := c.instance
	c.instance = nil
	c.mu.Unlock()

	if prevInst != nil {
		c.monitor.Stop()
		_ = c.ks.RevokeTunInterface()
		_ = prevInst.Close()
	}

	var geoipPath, geositePath string
	if bypassCN {
		var ruleErr error
		geoipPath, geositePath, ruleErr = EnsureCNRuleSets()
		if ruleErr != nil {
			return fmt.Errorf("加载中国大陆分流规则集失败: %w", ruleErr)
		}
	}

	rawJSON, err := buildSingBoxConfig(cfg, resolvedIP.String(), gw.InterfaceName, bypassCN, allowLAN, useBackupRemoteDNS, useBackupCNDNS, geoipPath, geositePath)
	if err != nil {
		return err
	}
	ctx := box.Context(
		context.Background(),
		include.InboundRegistry(),
		include.OutboundRegistry(),
		include.EndpointRegistry(),
	)
	var opts option.Options
	if err := opts.UnmarshalJSONContext(ctx, rawJSON); err != nil {
		return fmt.Errorf("解析 sing-box 配置失败: %w", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return fmt.Errorf("创建 sing-box 实例失败: %w", err)
	}
	if epErr := route.PreconfigureTunNdisEndpoint(TunInterfaceAlias); epErr != nil {
		diaglog.Warnf("预配置 AegisTUN *NdisDeviceType=1 失败（不影响隧道通信）: %v", epErr)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return fmt.Errorf("启动 Wintun TUN 失败: %w", err)
	}

	tunLuid, err := waitForTunLUID(TunInterfaceAlias, 6*time.Second)
	if err != nil {
		_ = instance.Close()
		return err
	}
	if err := c.ks.AllowTunInterface(uint64(tunLuid), bypassCN || allowLAN); err != nil {
		_ = instance.Close()
		return fmt.Errorf("WFP 放行 TUN LUID 失败: %w", err)
	}
	flushWindowsDNSCache()
	if applied, epErr := route.VerifyTunNdisEndpoint(tunLuid); epErr != nil {
		diaglog.Warnf("校验 AegisTUN *NdisDeviceType 状态失败: %v", epErr)
	} else if applied {
		diaglog.Infof("AegisTUN 虚拟网卡已启用 Endpoint 模式 (*NdisDeviceType=1)，已屏蔽任务栏“无法访问 Internet”误报")
	}

	loopCtx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	if !c.enabled {
		c.mu.Unlock()
		cancel()
		_ = c.ks.RevokeTunInterface()
		_ = instance.Close()
		return nil
	}
	if c.loopCancel != nil {
		c.loopCancel()
	}
	c.loopCancel = cancel
	c.instance = instance
	c.gw = gw
	c.serverIP = resolvedIP
	c.reconnectAttempts = 0
	c.state = StateConnected
	c.lastErr = ""
	usingBackup := c.usingBackup
	c.emitLocked()
	c.mu.Unlock()

	diaglog.Infof("加密隧道已建立: ver=%s node=%s ip=%s:%d nic=%s gw=%s dns=%s stack=gvisor mtu=1280 usingBackup=%v",
		AppVersion, cfg.Name, resolvedIP, cfg.ServerPort, gw.InterfaceName, gw.NextHop, selectRemoteDNS(cfg, useBackupRemoteDNS), usingBackup)

	c.monitor.Start(uint64(tunLuid), func(snap stats.SpeedSnapshot) {
		c.mu.Lock()
		c.emitLocked()
		c.mu.Unlock()
	})

	go c.runWatchdog(loopCtx, instance, tunLuid, gw, bypassCN)
	return nil
}

// DisconnectAndUnlock 停用软件：彻底停止自动重连与看门狗、关闭 TUN 隧道、删除 /32 路由并卸载 WFP 断网锁
func (c *Controller) DisconnectAndUnlock() error {
	setKeepSystemAwake(false)
	c.mu.Lock()
	c.enabled = false
	c.cancelLoopLocked()
	c.mu.Unlock()

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	c.enabled = false
	c.usingBackup = false
	c.cancelLoopLocked()
	inst := c.instance
	c.instance = nil
	gw := c.gw
	srvIP := c.serverIP
	c.mu.Unlock()

	diaglog.Infof("用户停用 AegisTUN，开始关闭隧道并卸载 WFP 断网锁")

	c.monitor.Stop()
	if inst != nil {
		_ = inst.Close()
	}
	_ = route.RemoveServerBypassRoute(gw, srvIP)

	if err := c.ks.Disable(); err != nil {
		diaglog.Errorf("停用软件关闭 WFP 断网锁失败: %v", err)
		c.mu.Lock()
		c.lastErr = fmt.Sprintf("停用软件关闭 WFP 断网锁失败: %v", err)
		c.emitLocked()
		c.mu.Unlock()
		return err
	}

	c.mu.Lock()
	c.gw = nil
	c.serverIP = netip.Addr{}
	c.reconnectAttempts = 0
	c.state = StateDisconnected
	c.lastErr = ""
	c.emitLocked()
	c.mu.Unlock()
	diaglog.Infof("AegisTUN 已安全停用，本机直连已恢复")
	return nil
}

// enterOutageBlackoutOpLocked 必须在持有 c.opMu 时调用：立即撤销 TUN 放行并关闭故障隧道，死守 WFP 持久化断网锁
func (c *Controller) enterOutageBlackoutOpLocked(reason string) {
	c.mu.Lock()
	c.cancelLoopLocked()
	inst := c.instance
	c.instance = nil
	shouldAutoReconnect := c.enabled && c.autoReconnect && c.activeCfg != nil && c.serverIP.IsValid()
	// 若刚切回主节点不到 60 秒就再次断线，记录回切失败并拉长冷却退避，彻底杜绝主/备乒乓切换
	if !c.usingBackup && !c.lastFailbackAt.IsZero() && time.Since(c.lastFailbackAt) < 60*time.Second {
		c.failbackFailStreak++
		cd := failbackCooldownDuration(c.failbackFailStreak)
		c.failbackCooldownUntil = time.Now().Add(cd)
		diaglog.Warnf("主节点回切后 %s 内再次异常断连，已触发防乒乓冷却 %s (streak=%d)", time.Since(c.lastFailbackAt).Round(time.Second), cd, c.failbackFailStreak)
	}
	c.mu.Unlock()

	diaglog.Warnf("进入断网锁保护态: %s (autoReconnect=%v)", reason, shouldAutoReconnect)

	c.monitor.Stop()
	_ = c.ks.ClearPrimaryProbePermit()
	_ = c.ks.RevokeTunInterface()
	if inst != nil {
		_ = inst.Close()
	}

	if !shouldAutoReconnect {
		c.mu.Lock()
		c.state = StateKillLocked
		c.lastErr = reason
		c.emitLocked()
		c.mu.Unlock()
		return
	}

	reconnCtx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.loopCancel = cancel
	c.state = StateReconnecting
	c.lastErr = reason
	c.emitLocked()
	c.mu.Unlock()

	go c.runAutoReconnectLoop(reconnCtx)
}

func (c *Controller) enterOutageBlackoutFromWatchdog(ctx context.Context, expectInst *box.Box, reason string) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	sameInst := c.enabled && c.instance == expectInst
	c.mu.Unlock()
	if !sameInst {
		return
	}
	c.enterOutageBlackoutOpLocked(reason)
}

func (c *Controller) HealTunnel(reason string) {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	active := c.enabled && c.activeCfg != nil && (c.state == StateConnected || c.state == StateReconnecting)
	c.mu.Unlock()
	if !active {
		return
	}
	if strings.TrimSpace(reason) == "" {
		reason = "正在刷新加密隧道以保持持续连通"
	}
	c.enterOutageBlackoutOpLocked(reason)
}

// runWatchdog 低误报稳定守卫：
// 1. 休眠唤醒先原地软自愈，不轻拆 Wintun；
// 2. Wintun 与物理网关抖动均采用 2 秒二次复检去抖；若同一物理网卡仅网关 IP 变化（宽带 PPPoE 重拨 / DHCP 续租），先原地替换 /32 路由 + ResetNetwork，零闪断恢复；
// 3. 端到端代理 + 双 DNS 校验，海外 DNS 异常多次未恢复自动切换主备 DNS (8.8.8.8 <-> 1.1.1.1)；
// 4. 若当前运行在备用节点，每 20 秒后台监测主节点健康状态，连续 2 次恢复后立即自动切回主节点。
func (c *Controller) runWatchdog(ctx context.Context, inst *box.Box, tunLuid winipcfg.LUID, initialGw *route.PhysicalGateway, bypassCN bool) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	failCount := 0
	proxyBusySkips := 0
	cnDNSFailCount := 0
	tickCount := 0
	probeRound := 0
	primaryHealthyStreak := 0
	lastWallSec := time.Now().Unix()
	lastRxBytes := c.monitor.Latest().TotalRx
	lastProactiveDriftAt := time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tickCount++

			// 0. 休眠/合盖唤醒检测：先原地软刷新 sing-box 会话与 DNS（不卸载 Wintun）
			nowWallSec := time.Now().Unix()
			wallDelta := nowWallSec - lastWallSec
			lastWallSec = nowWallSec
			if wallDelta > 20 {
				diaglog.Warnf("检测到系统时间跳变 %ds（疑似休眠/现代待机唤醒），执行原地软自愈", wallDelta)
				if r := inst.Router(); r != nil {
					r.ClearDNSCache()
					r.ResetNetwork()
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(1500 * time.Millisecond):
				}
				probeRound++
				ok, reason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 15*time.Second)
				lastWallSec = time.Now().Unix()
				if ok || reason == "cn-dns" {
					diaglog.Infof("唤醒后原地软自愈成功，Wintun 零闪断恢复")
					failCount = 0
					proxyBusySkips = 0
					lastRxBytes = c.monitor.Latest().TotalRx
					continue
				}
				if ctx.Err() == nil {
					c.enterOutageBlackoutFromWatchdog(ctx, inst, "检测到电脑从休眠/待机唤醒且隧道已失效，正在自动重建加密隧道")
					return
				}
				return
			}

			// 1. 检测 Wintun 虚拟网卡自身是否真实离线（2 秒二次复检去抖）
			ifRow, err := tunLuid.Interface()
			if err != nil || ifRow.OperStatus != winipcfg.IfOperStatusUp {
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				lastWallSec = time.Now().Unix()
				ifRow2, err2 := tunLuid.Interface()
				if err2 != nil || ifRow2.OperStatus != winipcfg.IfOperStatusUp {
					diaglog.Warnf("Wintun 虚拟网卡连续 2 次检测离线 (err=%v)", err2)
					c.enterOutageBlackoutFromWatchdog(ctx, inst, "Wintun 虚拟网卡离线：已保持全系统断网，正在等待链路恢复自动重连")
					return
				}
			}

			// 2. 检测物理默认网关是否断网或切换（2 秒二次复检去抖 + 同网卡网关变化原地热修路由）
			curGw, err := route.DetectPhysicalGateway(TunInterfaceAlias)
			gwChanged := err != nil || (initialGw != nil && (curGw.InterfaceIndex != initialGw.InterfaceIndex || curGw.NextHop != initialGw.NextHop))
			if gwChanged {
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				lastWallSec = time.Now().Unix()
				curGw2, err2 := route.DetectPhysicalGateway(TunInterfaceAlias)
				if err2 != nil {
					diaglog.Warnf("物理网卡默认网关持续丢失 (err=%v)", err2)
					c.enterOutageBlackoutFromWatchdog(ctx, inst, "物理网络连接中断：已保持全系统断网，等待网络恢复后自动重连")
					return
				}
				if initialGw != nil && curGw2.InterfaceIndex == initialGw.InterfaceIndex && curGw2.NextHop != initialGw.NextHop {
					// 同一物理网卡仅网关 IP 变化（典型宽带 PPPoE 重拨 / DHCP 租期换网关）：先原地更新 /32 路由 + ResetNetwork
					c.mu.Lock()
					srvIP := c.serverIP
					c.mu.Unlock()
					diaglog.Warnf("同一物理网卡 (%s) 网关变更 %s -> %s，尝试原地更新 /32 路由并软刷新", initialGw.InterfaceName, initialGw.NextHop, curGw2.NextHop)
					_ = route.RemoveServerBypassRoute(initialGw, srvIP)
					if addErr := route.AddServerBypassRoute(curGw2, srvIP); addErr == nil {
						initialGw = curGw2
						c.mu.Lock()
						c.gw = curGw2
						c.emitLocked()
						c.mu.Unlock()
						if r := inst.Router(); r != nil {
							r.ClearDNSCache()
							r.ResetNetwork()
						}
						select {
						case <-ctx.Done():
							return
						case <-time.After(2 * time.Second):
						}
						probeRound++
						ok, recReason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 15*time.Second)
						lastWallSec = time.Now().Unix()
						if ok || recReason == "cn-dns" {
							diaglog.Infof("网关变更原地热恢复成功，Wintun 零闪断继续运行")
							failCount = 0
							proxyBusySkips = 0
							continue
						}
					}
					c.enterOutageBlackoutFromWatchdog(ctx, inst, "检测到物理网关变更（PPPoE/DHCP），正在自动重建加密隧道")
					return
				}
				if initialGw != nil && curGw2.InterfaceIndex != initialGw.InterfaceIndex {
					diaglog.Warnf("物理出口网卡切换: %s -> %s", initialGw.InterfaceName, curGw2.InterfaceName)
					c.enterOutageBlackoutFromWatchdog(ctx, inst, "检测到物理网络出口变化，正在自动重建加密隧道")
					return
				}
			}

			// 3. 若当前正运行在用户备用节点上，后台精准校验主节点真实恢复：
			//    - 支持全局模式下的 UDP 主节点（Hysteria2/TUIC/WireGuard）探测；
			//    - 端口通后必须通过纯内存临时 sing-box 真实代理端到端握手校验（防中转通、落地断的假恢复）；
			//    - 假恢复或回切闪断自动触发指数冷却退避（2m -> 5m -> 10m -> 15m），彻底杜绝乒乓切换；
			//    - 连续 2 次真实代理握手通过后立即自动切回主节点。
			c.mu.Lock()
			onBackup := c.usingBackup && c.primaryCfg != nil
			var primaryCopy NodeConfig
			if onBackup {
				primaryCopy = *c.primaryCfg
			} else if c.failbackFailStreak > 0 && !c.lastFailbackAt.IsZero() && time.Since(c.lastFailbackAt) > 60*time.Second {
				// 主节点稳定在线超过 60 秒后清零回切冷却计数
				c.failbackFailStreak = 0
				c.failbackCooldownUntil = time.Time{}
			}
			cooldownUntil := c.failbackCooldownUntil
			curSrvIP := c.serverIP
			c.mu.Unlock()

			if onBackup && (tickCount%4 == 0 || primaryHealthyStreak > 0) {
				if !cooldownUntil.IsZero() && time.Now().Before(cooldownUntil) {
					primaryHealthyStreak = 0
				} else {
					res := c.probePrimaryNodeVerifiedWindows(ctx, primaryCopy, initialGw, curSrvIP)
					lastWallSec = time.Now().Unix()
					switch res {
					case "healthy":
						primaryHealthyStreak++
						diaglog.Infof("后台监测主节点 %s 真实代理端到端握手通过 (%d/2)", primaryCopy.Name, primaryHealthyStreak)
						if primaryHealthyStreak >= 2 {
							diaglog.Infof("主节点 %s 已连续 2 次通过真实代理握手校验，立即自动切回主节点！", primaryCopy.Name)
							go c.failbackToPrimary()
							return
						}
					case "fake-recovery":
						c.mu.Lock()
						c.failbackFailStreak++
						cd := failbackCooldownDuration(c.failbackFailStreak)
						c.failbackCooldownUntil = time.Now().Add(cd)
						c.mu.Unlock()
						primaryHealthyStreak = 0
						diaglog.Warnf("主节点 %s 端口可达但真实代理握手失败（疑似中转通、落地断），已抑制误切回并冷却 %s", primaryCopy.Name, cd)
					default:
						if primaryHealthyStreak > 0 {
							diaglog.Warnf("主节点 %s 二次复检未通过，继续保持在当前备用节点", primaryCopy.Name)
						}
						primaryHealthyStreak = 0
					}
				}
			}

			// 3.5 主动 DDNS 漂移预检（每 60 秒一次，仅在线健康态触发，5 分钟冷却防抖）：
			// 并发交叉比对 223.5.5.5 / 119.29.29.29 / 1.1.1.1：
			// - 仅对单 IP DDNS 域名生效（自动跳过 Cloudflare 等多 IP 负载均衡域名，绝不打断 WebSocket 长连接）；
			// - 必须至少 2 家 DNS 应答且旧 IP 已从所有应答 DNS 彻底消失（AvoidVotes == 0），同时新 IP 通过真实代理握手且不在防回弹冷却期内，才提前无感热切！
			if failCount == 0 && tickCount%12 == 0 && initialGw != nil && (lastProactiveDriftAt.IsZero() || time.Since(lastProactiveDriftAt) >= 5*time.Minute) {
				c.mu.Lock()
				var activeCopy NodeConfig
				hasActive := c.activeCfg != nil
				if hasActive {
					activeCopy = *c.activeCfg
				}
				lockedIP := c.serverIP
				c.mu.Unlock()
				if hasActive && lockedIP.IsValid() && net.ParseIP(strings.TrimSpace(activeCopy.Server)) == nil {
					dnsRes := resolveFreshIPv4AcrossDNS(ctx, activeCopy.Server, lockedIP, initialGw.InterfaceIndex)
					lastWallSec = time.Now().Unix()
					if !dnsRes.MultiIPDetected && dnsRes.AnsweredCount >= 2 && dnsRes.AvoidVotes == 0 && len(dnsRes.Candidates) > 0 {
						for _, cand := range dnsRes.Candidates {
							if cand == lockedIP || c.isIPInDriftCooldown(cand, 5*time.Minute) {
								continue
							}
							if c.verifyCandidateIPWindows(ctx, activeCopy, cand, initialGw, lockedIP) {
								lastProactiveDriftAt = time.Now()
								c.markDriftFromIP(lockedIP)
								diaglog.Warnf("主动 DDNS 预检发现 %s 旧 IP %s 已从全部 %d 家 DNS 消失且新 IP %s 真实握手通过，提前无泄露热切", activeCopy.Server, lockedIP, dnsRes.AnsweredCount, cand)
								go c.reloadForIPDrift(activeCopy, cand)
								return
							}
						}
						// 新 IP 尚未完全就绪，1 分钟后再次复检，期间保持当前可用隧道
						lastProactiveDriftAt = time.Now().Add(-4 * time.Minute)
					}
				}
			}

			// 4. 定时端到端保活与 DNS 健康检查：正常每 25 秒一次，异常时每 5 秒快速复检
			shouldProbe := (tickCount%5 == 0) || (failCount > 0)
			if !shouldProbe {
				continue
			}

			curRxBytes := c.monitor.Latest().TotalRx
			rxDelta := uint64(0)
			if curRxBytes >= lastRxBytes {
				rxDelta = curRxBytes - lastRxBytes
			}
			lastRxBytes = curRxBytes

			probeRound++
			ok, reason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 15*time.Second)
			lastWallSec = time.Now().Unix()
			if ok {
				failCount = 0
				proxyBusySkips = 0
				cnDNSFailCount = 0
				continue
			}
			if ctx.Err() != nil {
				return
			}

			// 仅国内公共 DNS 异常时：先清缓存；若连续 3 次异常则立即翻转国内主备 DNS (223.5.5.5 <-> 119.29.29.29) 并无泄露热重载生效
			if reason == "cn-dns" {
				cnDNSFailCount++
				if r := inst.Router(); r != nil {
					r.ClearDNSCache()
				}
				diaglog.Warnf("国内 DNS (cn-dns) 探测异常 (%d 次)，已清理缓存", cnDNSFailCount)
				if cnDNSFailCount >= 3 {
					cnDNSFailCount = 0
					c.mu.Lock()
					canReload := c.lastCNDNSReloadAt.IsZero() || time.Since(c.lastCNDNSReloadAt) >= 90*time.Second
					var cfgCopy NodeConfig
					hasCfg := c.activeCfg != nil
					if canReload && hasCfg {
						c.useBackupCNDNS = !c.useBackupCNDNS
						c.lastCNDNSReloadAt = time.Now()
						cfgCopy = *c.activeCfg
					}
					nextCN := selectCNDNS(c.useBackupCNDNS)
					c.mu.Unlock()
					if canReload && hasCfg {
						diaglog.Warnf("国内 DNS 连续 3 次异常，立即热切换国内 DNS 至 %s 并无泄露重载隧道使其立刻生效", nextCN)
						go c.reloadForCNDNSSwitch(cfgCopy)
						return
					}
					diaglog.Warnf("国内 DNS 仍异常但处于 90s 热切冷却窗口内，保持当前隧道继续观察")
				}
				failCount = 0
				continue
			}

			// 仅在【全局模式】且连续未跳过过、且不是 TUN 协议栈卡死时，允许将大流量下行 (>=64KB) 视为拥塞抖动并仅宽容 1 次；
			// 在【绕过中国大陆】模式下 Wintun 下行混有国内直连流量（如远程控制/微信），绝不可用来掩盖海外代理失活！
			isProxyFail := reason == "proxy" || reason == "proxy-timeout" || reason == "proxy-payload"
			if !bypassCN && isProxyFail && rxDelta >= 65536 && proxyBusySkips < 1 {
				proxyBusySkips++
				diaglog.Infof("全局模式代理探活偶发超时但下行活跃 (%d B, reason=%s)，宽容 1 次并在 5 秒后复检", rxDelta, reason)
				failCount = 1
				continue
			}

			// 仅当代理隧道本身失活（proxy / proxy-timeout / proxy-payload）时才检测节点域名 IP 漂移；
			// 绝不因单次 remote-dns 偶发抖动就拆隧道（避免打断 Codex WebSocket 长连接并触发 WFP 10013）；
			// 且任何候选新 IP 必须通过真实代理握手校验 + 3 分钟防回弹冷却，彻底杜绝 Cloudflare 多 IP 乒乓和切回旧缓存死 IP！
			if isProxyFail {
				c.mu.Lock()
				var activeCopy NodeConfig
				hasActive := c.activeCfg != nil
				if hasActive {
					activeCopy = *c.activeCfg
				}
				lockedIP := c.serverIP
				c.mu.Unlock()
				if hasActive && net.ParseIP(strings.TrimSpace(activeCopy.Server)) == nil && initialGw != nil {
					dnsRes := resolveFreshIPv4AcrossDNS(ctx, activeCopy.Server, lockedIP, initialGw.InterfaceIndex)
					lastWallSec = time.Now().Unix()
					// 旧 IP 已从全部 DNS 下线时首轮即可切；若旧 IP 仍在 DNS 中（多 IP CDN 或单家缓存差异），至少等到第 2 次代理失败再评估
					if len(dnsRes.Candidates) > 0 && (dnsRes.AvoidVotes == 0 || failCount >= 1) {
						for _, cand := range dnsRes.Candidates {
							if cand == lockedIP {
								continue
							}
							if c.isIPInDriftCooldown(cand, 3*time.Minute) {
								continue
							}
							if c.verifyCandidateIPWindows(ctx, activeCopy, cand, initialGw, lockedIP) {
								c.markDriftFromIP(lockedIP)
								diaglog.Warnf("多 DNS 交叉检测发现 %s 新 IP %s 通过真实代理握手校验 (%s -> %s)，立即无泄露热切", activeCopy.Server, cand, lockedIP, cand)
								go c.reloadForIPDrift(activeCopy, cand)
								return
							}
						}
					}
				}
			}

			failCount++
			if failCount == 1 {
				diaglog.Warnf("健康检查第 1 次失败 (reason=%s)，清理 DNS 缓存并在 5 秒后复检", reason)
				if r := inst.Router(); r != nil {
					r.ClearDNSCache()
				}
				continue
			}

			if failCount == 2 {
				diaglog.Warnf("健康检查第 2 次失败 (reason=%s)，执行原地软自愈 ResetNetwork", reason)
				if r := inst.Router(); r != nil {
					r.ClearDNSCache()
					r.ResetNetwork()
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				probeRound++
				recovered, recReason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 15*time.Second)
				lastWallSec = time.Now().Unix()
				if recovered || recReason == "cn-dns" {
					diaglog.Infof("原地软自愈成功，Wintun 未发生闪断")
					failCount = 0
					proxyBusySkips = 0
					lastRxBytes = c.monitor.Latest().TotalRx
					continue
				}
				continue
			}

			// 连续 3 次失败且软自愈未恢复：若为海外 DNS 持续故障，自动翻转主备海外 DNS (8.8.8.8 <-> 1.1.1.1) 后重建
			msg := "检测到加密隧道持续中断，正在后台自动重建"
			if reason == "remote-dns" {
				c.mu.Lock()
				c.useBackupRemoteDNS = !c.useBackupRemoteDNS
				nextDNS := selectRemoteDNS(*c.activeCfg, c.useBackupRemoteDNS)
				c.mu.Unlock()
				diaglog.Warnf("海外 DNS 持续异常，自动切换海外 DNS 至 %s 并重建隧道", nextDNS)
				msg = fmt.Sprintf("检测到海外 DNS 解析持续异常，已自动切换至 %s 并重建隧道", nextDNS)
			}
			c.enterOutageBlackoutFromWatchdog(ctx, inst, msg)
			return
		}
	}
}

// runAutoReconnectLoop 在 WFP 断网锁持续生效（全系统断网）状态下重连：
// 1. 前 2 次优先抢修当前节点（同时支持 WFP Weight 14 精准放行本进程 DNS 53，自动刷新 DDNS/中转新 IP）；
// 2. 连续 3 次失败且用户配置了备用节点时，按用户设定顺序自动故障转移至可用备用节点（绝不乱选未授权节点）；
// 3. 切到备用节点后保留 primaryCfg，由 watchdog 持续监测主节点并在其恢复后立即秒切回主节点。
func (c *Controller) runAutoReconnectLoop(ctx context.Context) {
	tryBringUpNode := func(target NodeConfig, gw *route.PhysicalGateway, allowLAN bool, oldGw *route.PhysicalGateway, oldSrvIP netip.Addr, markBackup bool) bool {
		dnsRes := resolveFreshIPv4AcrossDNS(ctx, target.Server, netip.Addr{}, gw.InterfaceIndex)
		freshIP := dnsRes.FreshIP
		if !freshIP.IsValid() {
			return false
		}
		if ksErr := c.ks.EnablePreConnect(net.IP(freshIP.AsSlice()), target.ServerPort, allowLAN); ksErr != nil {
			return false
		}
		c.mu.Lock()
		prevActive := c.activeCfg
		prevSrvIP := c.serverIP
		prevUsingBackup := c.usingBackup
		cp := target
		c.activeCfg = &cp
		c.serverIP = freshIP
		c.usingBackup = markBackup
		c.mu.Unlock()

		if err := c.bringUpTunnelLockedFlowOpts(ctx, target, freshIP, gw, true); err == nil {
			if oldGw != nil && oldSrvIP.IsValid() && (oldSrvIP != freshIP || oldGw.InterfaceIndex != gw.InterfaceIndex || oldGw.NextHop != gw.NextHop) {
				_ = route.RemoveServerBypassRoute(oldGw, oldSrvIP)
			}
			return true
		} else {
			diaglog.Warnf("重连候选节点 %s (%s) 真实代理校验未通过: %v", target.Name, freshIP, err)
			if freshIP != oldSrvIP {
				_ = route.RemoveServerBypassRoute(gw, freshIP)
			}
			c.mu.Lock()
			c.activeCfg = prevActive
			c.serverIP = prevSrvIP
			c.usingBackup = prevUsingBackup
			c.mu.Unlock()
		}
		return false
	}

	failedIPs := make(map[netip.Addr]bool)
	tryOnce := func() bool {
		c.opMu.Lock()
		defer c.opMu.Unlock()
		if ctx.Err() != nil {
			return true
		}

		c.mu.Lock()
		if !c.enabled || !c.autoReconnect || c.activeCfg == nil {
			c.mu.Unlock()
			return true
		}
		cfg := *c.activeCfg
		var primaryCopy NodeConfig
		hasPrimary := c.primaryCfg != nil
		if hasPrimary {
			primaryCopy = *c.primaryCfg
		}
		backups := make([]NodeConfig, len(c.backupCfgs))
		copy(backups, c.backupCfgs)
		srvIP := c.serverIP
		oldGw := c.gw
		allowLAN := c.allowLAN
		usingBackup := c.usingBackup
		c.reconnectAttempts++
		attempts := c.reconnectAttempts
		c.emitLocked()
		c.mu.Unlock()

		// 1. 检查物理网卡与默认网关是否已恢复（WFP 允许 DHCP 68->67 自动重新拿 IP）
		gw, err := route.DetectPhysicalGateway(TunInterfaceAlias)
		if err != nil {
			return false
		}

		// 2. 每次重连都通过多 DNS 并发交叉刷新 DDNS 域名 IPv4，并优先跳过刚验证失败过的坏 IP，遍历多 IP 池的其他可用地址
		if net.ParseIP(strings.TrimSpace(cfg.Server)) == nil {
			dnsRes := resolveFreshIPv4AcrossDNS(ctx, cfg.Server, srvIP, gw.InterfaceIndex)
			var picked netip.Addr
			for _, cand := range dnsRes.Candidates {
				if cand.IsValid() && !failedIPs[cand] {
					picked = cand
					break
				}
			}
			if !picked.IsValid() {
				picked = dnsRes.FreshIP
			}
			if picked.IsValid() && picked != srvIP {
				diaglog.Infof("重连期间多 DNS 刷新节点 %s IPv4: %s -> %s", cfg.Server, srvIP, picked)
				if oldGw != nil && srvIP.IsValid() {
					_ = route.RemoveServerBypassRoute(oldGw, srvIP)
				}
				if ksErr := c.ks.EnablePreConnect(net.IP(picked.AsSlice()), cfg.ServerPort, allowLAN); ksErr == nil {
					srvIP = picked
					c.mu.Lock()
					c.serverIP = picked
					c.mu.Unlock()
				}
			}
		}

		// 3. 若当前处于备用节点断线，优先检查主节点是否已经恢复！
		triedPrimary := false
		if usingBackup && hasPrimary {
			triedPrimary = true
			if tryBringUpNode(primaryCopy, gw, allowLAN, oldGw, srvIP, false) {
				diaglog.Infof("重连阶段主节点 %s 已恢复并通过真实代理校验，直接切回主节点成功", primaryCopy.Name)
				return true
			}
		}

		// 4. 尝试重连当前节点（强制校验真实代理出口，彻底消除 UDP/Hysteria2 死 IP 假成功）
		if triedPrimary && srvIP.IsValid() {
			_ = c.ks.EnablePreConnect(net.IP(srvIP.AsSlice()), cfg.ServerPort, allowLAN)
		}
		if oldGw != nil && srvIP.IsValid() && (oldGw.InterfaceIndex != gw.InterfaceIndex || oldGw.NextHop != gw.NextHop) {
			_ = route.RemoveServerBypassRoute(oldGw, srvIP)
		}
		if err := c.bringUpTunnelLockedFlowOpts(ctx, cfg, srvIP, gw, true); err == nil {
			return true
		} else {
			if srvIP.IsValid() {
				failedIPs[srvIP] = true
			}
			diaglog.Warnf("重连当前节点 %s (%s) 未通过真实代理校验 (attempt=%d): %v", cfg.Name, srvIP, attempts, err)
		}

		// 5. 连续重连失败 >= 2 次：立即按用户手动配置的备用节点顺序执行故障转移（不再原地干等旧 DNS 缓存过期）
		if attempts >= 2 && len(backups) > 0 {
			diaglog.Warnf("节点 %s 已连续重连失败 %d 次，立即按用户顺序尝试 %d 个备用节点", cfg.Name, attempts, len(backups))
			for _, bCfg := range backups {
				if ctx.Err() != nil {
					return true
				}
				if hasPrimary && sameNodeEndpoint(bCfg, primaryCopy) {
					continue
				}
				if sameNodeEndpoint(bCfg, cfg) {
					continue
				}
				c.mu.Lock()
				curSrv := c.serverIP
				c.mu.Unlock()
				if tryBringUpNode(bCfg, gw, allowLAN, oldGw, curSrv, true) {
					diaglog.Warnf("自动故障转移成功：已切换至备用节点 %s (%s:%d)；后台将持续监测主节点并在恢复后立即切回", bCfg.Name, bCfg.Server, bCfg.ServerPort)
					return true
				}
			}
		}

		return false
	}

	// 短暂等待旧 TUN 资源释放后立刻进行首次重连
	select {
	case <-ctx.Done():
		return
	case <-time.After(350 * time.Millisecond):
		if tryOnce() {
			return
		}
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if tryOnce() {
				return
			}
		}
	}
}

func (c *Controller) GetStatus() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buildStatusLocked()
}

func (c *Controller) buildStatusLocked() Status {
	ksActive := c.state == StateConnecting ||
		c.state == StateConnected ||
		c.state == StateReconnecting ||
		c.state == StateKillLocked
	nic := ""
	if c.gw != nil {
		nic = c.gw.InterfaceName
	}
	srv := ""
	if c.serverIP.IsValid() {
		srv = c.serverIP.String()
	}
	activeProto := ""
	activeName := ""
	activeDNS := ""
	if c.activeCfg != nil {
		activeProto = ResolveNodeProtocol(*c.activeCfg)
		activeName = c.activeCfg.Name
		activeDNS = selectRemoteDNS(*c.activeCfg, c.useBackupRemoteDNS)
		if c.bypassCN {
			activeDNS = activeDNS + " / CN:" + selectCNDNS(c.useBackupCNDNS)
		}
	}
	primaryName := ""
	if c.primaryCfg != nil {
		primaryName = c.primaryCfg.Name
		if primaryName == "" {
			primaryName = c.primaryCfg.Server
		}
	}
	competingCopy := make([]string, len(c.competingNICs))
	copy(competingCopy, c.competingNICs)

	return Status{
		Enabled:           c.enabled,
		AutoReconnect:     c.autoReconnect,
		BypassCN:          c.bypassCN,
		AllowLAN:          c.allowLAN,
		UsingBackup:       c.usingBackup,
		PrimaryNodeName:   primaryName,
		BackupNodeCount:   len(c.backupCfgs),
		ActiveDNS:         activeDNS,
		CompetingNICs:     competingCopy,
		ActiveProtocol:    activeProto,
		ActiveNodeName:    activeName,
		ReconnectAttempts: c.reconnectAttempts,
		State:             c.state,
		KillSwitchActive:  ksActive,
		ResolvedServerIP:  srv,
		PhysicalNIC:       nic,
		TunInterface:      TunInterfaceAlias,
		LastError:         c.lastErr,
		Speed:             c.monitor.Latest(),
	}
}

func (c *Controller) emitLocked() {
	if c.onChange != nil {
		snap := c.buildStatusLocked()
		go c.onChange(snap)
	}
}

func waitForTunLUID(alias string, timeout time.Duration) (winipcfg.LUID, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormal); err == nil {
			for i := range rows {
				if rows[i].Alias() == alias {
					return rows[i].InterfaceLUID, nil
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return 0, fmt.Errorf("timed out waiting for Wintun adapter %q", alias)
}
