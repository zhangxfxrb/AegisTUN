//go:build linux

package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"aegis-vpn/internal/diaglog"
	"aegis-vpn/internal/stats"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing-box/experimental/libbox/platform"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
)

var (
	_ tun.GVisorTun           = (*countingTun)(nil)
	_ stack.LinkEndpoint      = (*countingLinkEndpoint)(nil)
	_ stack.NetworkDispatcher = (*countingDispatcher)(nil)
)

type countingLinkEndpoint struct {
	stack.LinkEndpoint
	mon *stats.Monitor
}

func (e *countingLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher == nil {
		e.LinkEndpoint.Attach(nil)
		return
	}
	e.LinkEndpoint.Attach(&countingDispatcher{
		NetworkDispatcher: dispatcher,
		mon:               e.mon,
	})
}

func (e *countingLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	if e.mon != nil {
		var total uint64
		for _, pkt := range pkts.AsSlice() {
			if pkt != nil {
				total += uint64(pkt.Size())
			}
		}
		if total > 0 {
			e.mon.AddRx(total)
		}
	}
	return e.LinkEndpoint.WritePackets(pkts)
}

type countingDispatcher struct {
	stack.NetworkDispatcher
	mon *stats.Monitor
}

func (d *countingDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	if d.mon != nil && pkt != nil {
		if sz := pkt.Size(); sz > 0 {
			d.mon.AddTx(uint64(sz))
		}
	}
	if d.NetworkDispatcher != nil {
		d.NetworkDispatcher.DeliverNetworkPacket(protocol, pkt)
	}
}

type countingTun struct {
	tun.Tun
	mon *stats.Monitor
}

func (t *countingTun) NewEndpoint() (stack.LinkEndpoint, error) {
	gTun, ok := t.Tun.(tun.GVisorTun)
	if !ok {
		return nil, errors.New("gVisor stack is unsupported on underlying TUN")
	}
	ep, err := gTun.NewEndpoint()
	if err != nil {
		return nil, err
	}
	return &countingLinkEndpoint{LinkEndpoint: ep, mon: t.mon}, nil
}

func (t *countingTun) Read(p []byte) (int, error) {
	n, err := t.Tun.Read(p)
	if n > 0 && t.mon != nil {
		t.mon.AddTx(uint64(n))
	}
	return n, err
}

func (t *countingTun) Write(p []byte) (int, error) {
	n, err := t.Tun.Write(p)
	if n > 0 && t.mon != nil {
		t.mon.AddRx(uint64(n))
	}
	return n, err
}

func (t *countingTun) WriteVectorised(buffers []*buf.Buffer) error {
	var total uint64
	for _, b := range buffers {
		if b != nil {
			total += uint64(b.Len())
		}
	}
	err := t.Tun.WriteVectorised(buffers)
	if err == nil && total > 0 && t.mon != nil {
		t.mon.AddRx(total)
	}
	return err
}

type noopInterfaceMonitor struct{}

func (m *noopInterfaceMonitor) Start() error                         { return nil }
func (m *noopInterfaceMonitor) Close() error                         { return nil }
func (m *noopInterfaceMonitor) DefaultInterface() *control.Interface { return nil }
func (m *noopInterfaceMonitor) OverrideAndroidVPN() bool             { return false }
func (m *noopInterfaceMonitor) AndroidVPNEnabled() bool              { return true }
func (m *noopInterfaceMonitor) RegisterCallback(_ tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	return nil
}
func (m *noopInterfaceMonitor) UnregisterCallback(_ *list.Element[tun.DefaultInterfaceUpdateCallback]) {}

type androidPlatform struct {
	tunFd int
	mon   *stats.Monitor
}

func (p *androidPlatform) Initialize(_ adapter.NetworkManager) error { return nil }
func (p *androidPlatform) UsePlatformAutoDetectInterfaceControl() bool {
	return false
}
func (p *androidPlatform) AutoDetectInterfaceControl(_ int) error { return nil }
func (p *androidPlatform) OpenTun(options *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	if p.tunFd <= 0 {
		return nil, errors.New("invalid Android VpnService TUN file descriptor")
	}
	dupFd, err := syscall.Dup(p.tunFd)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd failed: %w", err)
	}
	options.FileDescriptor = dupFd
	options.Name = "tun0"
	options.AutoRoute = false
	inner, err := tun.New(*options)
	if err != nil {
		_ = syscall.Close(dupFd)
		return nil, err
	}
	if name, nameErr := inner.Name(); nameErr == nil && name != "" {
		options.Name = name
	}
	return &countingTun{Tun: inner, mon: p.mon}, nil
}
func (p *androidPlatform) CreateDefaultInterfaceMonitor(_ logger.Logger) tun.DefaultInterfaceMonitor {
	return &noopInterfaceMonitor{}
}
func (p *androidPlatform) Interfaces() ([]adapter.NetworkInterface, error) { return nil, nil }
func (p *androidPlatform) UnderNetworkExtension() bool                     { return false }
func (p *androidPlatform) IncludeAllNetworks() bool                        { return false }
func (p *androidPlatform) ClearDNSCache()                                  {}
func (p *androidPlatform) ReadWIFIState() adapter.WIFIState                { return adapter.WIFIState{} }
func (p *androidPlatform) FindProcessInfo(_ context.Context, _ string, _ netip.AddrPort, _ netip.AddrPort) (*process.Info, error) {
	return nil, process.ErrNotFound
}
func (p *androidPlatform) SendNotification(_ *platform.Notification) error { return nil }

type Controller struct {
	mu                 sync.Mutex
	monitor            *stats.Monitor
	instance           *box.Box
	tunFd              int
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
	reconnectAttempts     int
	state                 State
	lastErr               string
	loopCancel            context.CancelFunc
	onChange              func(Status)
	ctrlSockName          string
	lastHealAt            time.Time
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
	return &Controller{
		monitor:        stats.NewMonitor(),
		enabled:        false,
		autoReconnect:  true,
		bypassCN:       true,
		allowLAN:       false,
		recentDriftIPs: make(map[netip.Addr]time.Time),
		state:          StateDisconnected,
		onChange:       onChange,
		ctrlSockName:   strings.TrimSpace(os.Getenv("AEGIS_CTRL_SOCK")),
	}
}

func (c *Controller) requestOpenTun(nodeName, protocol string, bypassCN bool) (int, error) {
	if c.ctrlSockName == "" {
		return 0, errors.New("未检测到 Android VpnService 控制通道")
	}
	addr := &net.UnixAddr{Name: "@" + c.ctrlSockName, Net: "unix"}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return 0, fmt.Errorf("连接 Android VpnService 失败: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))

	reqBytes, _ := json.Marshal(map[string]any{
		"cmd":       "open_tun",
		"node":      nodeName,
		"protocol":  protocol,
		"bypass_cn": bypassCN,
	})
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return 0, fmt.Errorf("发送 open_tun 请求失败: %w", err)
	}

	bufBytes := make([]byte, 4096)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(bufBytes, oob)
	if err != nil {
		return 0, fmt.Errorf("读取 Android VpnService 响应失败: %w", err)
	}
	var resp struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(bufBytes[:n]))), &resp); err != nil {
		return 0, fmt.Errorf("解析 VpnService 响应失败: %w", err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "建立 Android TUN 失败"
		}
		return 0, errors.New(resp.Error)
	}
	cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return 0, fmt.Errorf("解析 TUN 文件描述符失败: %w", err)
	}
	for _, cm := range cmsgs {
		fds, err := syscall.ParseUnixRights(&cm)
		if err == nil && len(fds) > 0 && fds[0] > 0 {
			return fds[0], nil
		}
	}
	return 0, errors.New("Android VpnService 未返回有效的 TUN 文件描述符")
}

func (c *Controller) requestCloseTun() {
	if c.ctrlSockName == "" {
		return
	}
	addr := &net.UnixAddr{Name: "@" + c.ctrlSockName, Net: "unix"}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("{\"cmd\":\"close_tun\"}\n"))
	tmp := make([]byte, 256)
	_, _ = conn.Read(tmp)
}

func (c *Controller) SetEnabled(enabled bool, cfg *NodeConfig, autoReconnect *bool, bypassCN *bool) error {
	if !enabled {
		return c.DisconnectAndUnlock()
	}

	c.mu.Lock()
	if autoReconnect != nil {
		c.autoReconnect = *autoReconnect
	}
	if bypassCN != nil {
		c.bypassCN = *bypassCN
	}
	if cfg != nil && cfg.Server != "" {
		cp := *cfg
		pCopy := *cfg
		c.activeCfg = &cp
		c.primaryCfg = &pCopy
		c.usingBackup = false
		c.useBackupRemoteDNS = false
		c.useBackupCNDNS = false
	}
	if c.activeCfg == nil || c.activeCfg.Server == "" {
		c.mu.Unlock()
		return errors.New("启用前请先选择或导入有效节点配置")
	}
	targetCfg := *c.activeCfg
	c.enabled = true
	c.reconnectAttempts = 0
	c.mu.Unlock()

	return c.connectInternal(targetCfg)
}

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
	diaglog.Infof("Android 已更新用户备用节点列表，共 %d 个备用节点", len(copied))
}

func (c *Controller) SetAllowLAN(allow bool) error {
	c.mu.Lock()
	if c.allowLAN == allow {
		c.mu.Unlock()
		return nil
	}
	c.allowLAN = allow
	needRestart := c.enabled && c.activeCfg != nil && (c.state == StateConnected || c.state == StateReconnecting)
	var activeCopy NodeConfig
	if c.activeCfg != nil {
		activeCopy = *c.activeCfg
	}
	c.emitLocked()
	c.mu.Unlock()
	diaglog.Infof("Android 局域网直连开关已切换为: %v", allow)

	if needRestart {
		return c.switchNodeInternal(activeCopy, false, true)
	}
	return nil
}

func (c *Controller) SetBypassCN(bypass bool) error {
	c.mu.Lock()
	if c.bypassCN == bypass {
		c.mu.Unlock()
		return nil
	}
	c.bypassCN = bypass
	needRestart := c.enabled && c.activeCfg != nil && (c.state == StateConnected || c.state == StateReconnecting)
	var activeCopy NodeConfig
	if c.activeCfg != nil {
		activeCopy = *c.activeCfg
	}
	c.emitLocked()
	c.mu.Unlock()

	if needRestart {
		return c.switchNodeInternal(activeCopy, false, true)
	}
	return nil
}

func (c *Controller) ReloadCNRules() error {
	c.mu.Lock()
	shouldReload := c.enabled && c.bypassCN && c.activeCfg != nil && c.state == StateConnected
	var activeCopy NodeConfig
	if shouldReload {
		activeCopy = *c.activeCfg
	}
	c.mu.Unlock()
	if !shouldReload {
		return nil
	}
	diaglog.Infof("中国分流规则集已更新，正在原地重载隧道以立即生效")
	return c.switchNodeInternal(activeCopy, false, true)
}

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

func (c *Controller) UpdatePrimaryConfig(cfg NodeConfig) {
	c.mu.Lock()
	cp := cfg
	c.primaryCfg = &cp
	c.mu.Unlock()
}

func (c *Controller) HotReloadPreservingRole(cfg NodeConfig, updatePrimary bool) error {
	return c.switchNodeInternal(cfg, updatePrimary, !updatePrimary)
}

func (c *Controller) Connect(cfg NodeConfig) error {
	c.mu.Lock()
	cp := cfg
	pCopy := cfg
	c.activeCfg = &cp
	c.primaryCfg = &pCopy
	c.usingBackup = false
	c.useBackupRemoteDNS = false
	c.useBackupCNDNS = false
	c.enabled = true
	c.reconnectAttempts = 0
	c.mu.Unlock()
	return c.connectInternal(cfg)
}

func (c *Controller) SwitchNode(cfg NodeConfig) error {
	return c.switchNodeInternal(cfg, true, false)
}

func (c *Controller) switchNodeInternal(cfg NodeConfig, updatePrimary bool, preserveRole bool) error {
	return c.switchNodeInternalWithIP(cfg, updatePrimary, preserveRole, netip.Addr{})
}

func (c *Controller) switchNodeInternalWithIP(cfg NodeConfig, updatePrimary bool, preserveRole bool, preferredIP netip.Addr) error {
	c.mu.Lock()
	if c.state == StateConnecting {
		c.mu.Unlock()
		return errors.New("正在建立连接，请稍候再切换节点")
	}
	if !c.enabled && c.state == StateDisconnected {
		cp := cfg
		pCopy := cfg
		c.activeCfg = &cp
		c.primaryCfg = &pCopy
		c.usingBackup = false
		c.enabled = true
		c.reconnectAttempts = 0
		c.mu.Unlock()
		return c.connectInternal(cfg)
	}

	if c.loopCancel != nil {
		c.loopCancel()
		c.loopCancel = nil
	}

	prevState := c.state
	var newIP netip.Addr
	var err error
	if preferredIP.IsValid() {
		newIP = preferredIP
	} else {
		newIP, err = resolveIPv4ForHotSwitch(cfg.Server, 0)
	}
	if err != nil {
		if prevState == StateConnected && c.instance != nil {
			c.lastErr = fmt.Sprintf("热切换失败（保留当前隧道）: 无法解析 %s (%v)", cfg.Server, err)
			c.emitLocked()
			c.mu.Unlock()
			return fmt.Errorf("热切换失败，已保持当前节点在线：%w", err)
		}
		c.mu.Unlock()
		return fmt.Errorf("无法解析目标节点 %s：%w", cfg.Server, err)
	}

	cp := cfg
	c.activeCfg = &cp
	if updatePrimary {
		pCopy := cfg
		c.primaryCfg = &pCopy
		c.usingBackup = false
		c.useBackupRemoteDNS = false
		c.useBackupCNDNS = false
		c.recentDriftIPs = make(map[netip.Addr]time.Time)
	} else if !preserveRole {
		c.usingBackup = false
	}
	c.enabled = true
	c.serverIP = newIP
	c.reconnectAttempts = 0
	c.state = StateConnecting
	c.lastErr = ""
	c.emitLocked()

	c.stopInstanceLocked(false)
	err = c.bringUpLocked(cfg, newIP)
	c.mu.Unlock()
	return err
}

func (c *Controller) failbackToPrimary() {
	c.mu.Lock()
	if !c.enabled || !c.usingBackup || c.primaryCfg == nil {
		c.mu.Unlock()
		return
	}
	primaryCopy := *c.primaryCfg
	c.lastFailbackAt = time.Now()
	c.mu.Unlock()
	diaglog.Infof("Android 自动回切主节点: %s", primaryCopy.Name)
	if err := c.switchNodeInternal(primaryCopy, false, false); err != nil {
		c.mu.Lock()
		c.failbackFailStreak++
		cd := failbackCooldownDuration(c.failbackFailStreak)
		c.failbackCooldownUntil = time.Now().Add(cd)
		c.mu.Unlock()
		diaglog.Warnf("Android 自动回切主节点失败 (%v)，已进入 %s 冷却", err, cd)
	}
}

func (c *Controller) reloadForCNDNSSwitch(cfg NodeConfig) {
	if err := c.switchNodeInternal(cfg, false, true); err != nil {
		diaglog.Warnf("Android 国内主备 DNS 热切换重载失败: %v", err)
	}
}

func (c *Controller) reloadForIPDrift(cfg NodeConfig, freshIP netip.Addr) {
	if err := c.switchNodeInternalWithIP(cfg, false, true, freshIP); err != nil {
		diaglog.Warnf("Android 节点域名 IP 漂移热切失败 (%v)，交由自动重连兜底", err)
		c.HealTunnel("节点解析 IP 变更热切失败，正在重建隧道")
	}
}

func (c *Controller) connectInternal(cfg NodeConfig) error {
	c.mu.Lock()
	if c.loopCancel != nil {
		c.loopCancel()
		c.loopCancel = nil
	}
	c.stopInstanceLocked(false)

	ip, err := resolveIPv4(cfg.Server)
	if err != nil {
		c.state = StateDisconnected
		c.enabled = false
		c.lastErr = "节点域名解析失败: " + err.Error()
		c.emitLocked()
		c.mu.Unlock()
		diaglog.Errorf("Android 解析节点 %s 失败: %v", cfg.Server, err)
		return err
	}

	c.serverIP = ip
	c.state = StateConnecting
	c.lastErr = ""
	c.emitLocked()

	err = c.bringUpLocked(cfg, ip)
	c.mu.Unlock()
	return err
}

func (c *Controller) bringUpLocked(cfg NodeConfig, ip netip.Addr) error {
	nodeLabel := cfg.Name
	if nodeLabel == "" {
		nodeLabel = cfg.Server
	}
	proto := ResolveNodeProtocol(cfg)

	var geoipPath, geositePath string
	if c.bypassCN {
		gp, gs, ruleErr := EnsureCNRuleSets()
		if ruleErr != nil {
			c.lastErr = "分流规则初始化失败: " + ruleErr.Error()
			c.state = StateDisconnected
			c.enabled = false
			c.emitLocked()
			return ruleErr
		}
		geoipPath, geositePath = gp, gs
	}

	fd, err := c.requestOpenTun(nodeLabel, proto, c.bypassCN)
	if err != nil {
		c.lastErr = err.Error()
		if err.Error() == "NEED_VPN_PERMISSION" {
			c.state = StateDisconnected
			c.enabled = false
		} else {
			c.state = StateReconnecting
		}
		c.emitLocked()
		return err
	}

	rawJSON, err := buildSingBoxConfig(cfg, ip.String(), "", c.bypassCN, c.allowLAN, c.useBackupRemoteDNS, c.useBackupCNDNS, geoipPath, geositePath)
	if err != nil {
		_ = syscall.Close(fd)
		c.lastErr = err.Error()
		c.state = StateDisconnected
		c.enabled = false
		c.emitLocked()
		return err
	}

	ctx := box.Context(
		context.Background(),
		include.InboundRegistry(),
		include.OutboundRegistry(),
		include.EndpointRegistry(),
	)
	plat := &androidPlatform{tunFd: fd, mon: c.monitor}
	ctx = service.ContextWith[platform.Interface](ctx, plat)

	var opts option.Options
	if err := opts.UnmarshalJSONContext(ctx, rawJSON); err != nil {
		_ = syscall.Close(fd)
		c.lastErr = "sing-box 配置解析失败: " + err.Error()
		c.state = StateDisconnected
		c.enabled = false
		c.emitLocked()
		return err
	}

	inst, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		_ = syscall.Close(fd)
		c.lastErr = "sing-box 初始化失败: " + err.Error()
		c.state = StateDisconnected
		c.enabled = false
		c.emitLocked()
		return err
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		_ = syscall.Close(fd)
		c.lastErr = "启动隧道失败: " + err.Error()
		c.state = StateReconnecting
		c.emitLocked()
		return err
	}

	_ = syscall.Close(fd)

	loopCtx, cancel := context.WithCancel(context.Background())
	if c.loopCancel != nil {
		c.loopCancel()
	}
	c.loopCancel = cancel
	c.instance = inst
	c.tunFd = 0
	c.state = StateConnected
	c.lastErr = ""
	c.reconnectAttempts = 0

	diaglog.Infof("Android 加密隧道已建立: node=%s ip=%s:%d dns=%s usingBackup=%v",
		nodeLabel, ip, cfg.ServerPort, selectRemoteDNS(cfg, c.useBackupRemoteDNS), c.usingBackup)

	c.monitor.Start(0, func(snap stats.SpeedSnapshot) {
		c.mu.Lock()
		if c.state == StateConnected {
			st := c.buildStatusLocked()
			st.Speed = snap
			if c.onChange != nil {
				go c.onChange(st)
			}
		}
		c.mu.Unlock()
	})
	c.emitLocked()

	go c.runAndroidWatchdog(loopCtx, inst, c.bypassCN)
	return nil
}

func (c *Controller) runAndroidWatchdog(ctx context.Context, inst *box.Box, bypassCN bool) {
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

			// 1. 手机深度息屏/Doze 唤醒检测：先原地软刷新 sing-box 会话与 DNS，未恢复再重建
			nowWallSec := time.Now().Unix()
			wallDelta := nowWallSec - lastWallSec
			lastWallSec = nowWallSec
			if wallDelta > 20 {
				diaglog.Warnf("Android 检测到 Doze 唤醒 (跳变 %ds)，执行原地软自愈", wallDelta)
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
				ok, reason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 10*time.Second)
				lastWallSec = time.Now().Unix()
				if ok || reason == "cn-dns" {
					failCount = 0
					proxyBusySkips = 0
					lastRxBytes = c.monitor.Latest().TotalRx
					continue
				}
				if ctx.Err() == nil {
					c.enterAndroidOutageFromWatchdog(ctx, inst, "检测到手机从深度休眠唤醒且隧道失效，正在自动刷新加密隧道")
					return
				}
				return
			}

			// 2. 若运行在备用节点，后台真实代理握手验证主节点恢复后立即回切（带防乒乓退避冷却）
			c.mu.Lock()
			onBackup := c.usingBackup && c.primaryCfg != nil
			var primaryCopy NodeConfig
			if onBackup {
				primaryCopy = *c.primaryCfg
			} else if c.failbackFailStreak > 0 && !c.lastFailbackAt.IsZero() && time.Since(c.lastFailbackAt) > 60*time.Second {
				c.failbackFailStreak = 0
				c.failbackCooldownUntil = time.Time{}
			}
			cooldownUntil := c.failbackCooldownUntil
			c.mu.Unlock()

			if onBackup && (tickCount%4 == 0 || primaryHealthyStreak > 0) {
				if !cooldownUntil.IsZero() && time.Now().Before(cooldownUntil) {
					primaryHealthyStreak = 0
				} else if probePrimaryNodeReachable(ctx, primaryCopy, 0, inst, bypassCN) {
					primaryIP, rErr := resolveIPv4ForHotSwitch(primaryCopy.Server, 0)
					if rErr == nil && primaryIP.IsValid() && verifyPrimaryNodeProxyHandshake(ctx, primaryCopy, primaryIP.String(), "") {
						primaryHealthyStreak++
						if primaryHealthyStreak >= 2 {
							diaglog.Infof("Android 主节点 %s 已连续 2 次通过真实代理握手校验，立即自动切回主节点", primaryCopy.Name)
							go c.failbackToPrimary()
							return
						}
					} else {
						c.mu.Lock()
						c.failbackFailStreak++
						cd := failbackCooldownDuration(c.failbackFailStreak)
						c.failbackCooldownUntil = time.Now().Add(cd)
						c.mu.Unlock()
						primaryHealthyStreak = 0
						diaglog.Warnf("Android 主节点 %s 端口可达但真实代理握手失败，已抑制误切回并冷却 %s", primaryCopy.Name, cd)
					}
				} else {
					primaryHealthyStreak = 0
				}
			}

			// 2.5 主动 DDNS 漂移预检（每 60 秒一次，仅健康态触发，5 分钟冷却；跳过多 IP 负载均衡域名）
			if failCount == 0 && tickCount%12 == 0 && (lastProactiveDriftAt.IsZero() || time.Since(lastProactiveDriftAt) >= 5*time.Minute) {
				c.mu.Lock()
				var activeCopy NodeConfig
				hasActive := c.activeCfg != nil
				if hasActive {
					activeCopy = *c.activeCfg
				}
				lockedIP := c.serverIP
				c.mu.Unlock()
				if hasActive && lockedIP.IsValid() && net.ParseIP(strings.TrimSpace(activeCopy.Server)) == nil {
					dnsRes := resolveFreshIPv4AcrossDNS(ctx, activeCopy.Server, lockedIP, 0)
					lastWallSec = time.Now().Unix()
					if !dnsRes.MultiIPDetected && dnsRes.AnsweredCount >= 2 && dnsRes.AvoidVotes == 0 && len(dnsRes.Candidates) > 0 {
						for _, cand := range dnsRes.Candidates {
							if cand == lockedIP || c.isIPInDriftCooldown(cand, 5*time.Minute) {
								continue
							}
							if verifyPrimaryNodeProxyHandshake(ctx, activeCopy, cand.String(), "") {
								lastProactiveDriftAt = time.Now()
								c.markDriftFromIP(lockedIP)
								diaglog.Warnf("Android 主动 DDNS 预检发现 %s 旧 IP %s 已从全部 %d 家 DNS 消失且新 IP %s 握手通过，提前热切", activeCopy.Server, lockedIP, dnsRes.AnsweredCount, cand)
								go c.reloadForIPDrift(activeCopy, cand)
								return
							}
						}
						lastProactiveDriftAt = time.Now().Add(-4 * time.Minute)
					}
				}
			}

			// 3. 端到端代理 + DNS 健康检查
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
			ok, reason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 10*time.Second)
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

			if reason == "cn-dns" {
				cnDNSFailCount++
				if r := inst.Router(); r != nil {
					r.ClearDNSCache()
				}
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
						diaglog.Warnf("Android 国内 DNS 连续 3 次异常，立即热切换国内 DNS 至 %s 并重载隧道", nextCN)
						go c.reloadForCNDNSSwitch(cfgCopy)
						return
					}
				}
				failCount = 0
				continue
			}

			if !bypassCN && (reason == "proxy" || reason == "proxy-timeout") && rxDelta >= 65536 && proxyBusySkips < 1 {
				proxyBusySkips++
				failCount = 1
				continue
			}

			// 仅当代理隧道本身失活时才评估 IP 漂移，且候选新 IP 必须通过真实代理握手 + 3 分钟防回弹冷却
			if reason == "proxy" || reason == "proxy-timeout" {
				c.mu.Lock()
				var activeCopy NodeConfig
				hasActive := c.activeCfg != nil
				if hasActive {
					activeCopy = *c.activeCfg
				}
				lockedIP := c.serverIP
				c.mu.Unlock()
				if hasActive && net.ParseIP(strings.TrimSpace(activeCopy.Server)) == nil {
					dnsRes := resolveFreshIPv4AcrossDNS(ctx, activeCopy.Server, lockedIP, 0)
					lastWallSec = time.Now().Unix()
					if len(dnsRes.Candidates) > 0 && (dnsRes.AvoidVotes == 0 || failCount >= 1) {
						for _, cand := range dnsRes.Candidates {
							if cand == lockedIP || c.isIPInDriftCooldown(cand, 3*time.Minute) {
								continue
							}
							if verifyPrimaryNodeProxyHandshake(ctx, activeCopy, cand.String(), "") {
								c.markDriftFromIP(lockedIP)
								diaglog.Warnf("Android 多 DNS 交叉检测发现 %s 新 IP %s 通过真实代理握手 (%s -> %s)，立即热切", activeCopy.Server, cand, lockedIP, cand)
								go c.reloadForIPDrift(activeCopy, cand)
								return
							}
						}
					}
				}
			}

			failCount++
			if failCount == 1 {
				if r := inst.Router(); r != nil {
					r.ClearDNSCache()
				}
				continue
			}
			if failCount == 2 {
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
				recovered, recReason := probeTunnelAndDNSBounded(ctx, inst, bypassCN, probeRound, 10*time.Second)
				lastWallSec = time.Now().Unix()
				if recovered || recReason == "cn-dns" {
					failCount = 0
					proxyBusySkips = 0
					lastRxBytes = c.monitor.Latest().TotalRx
					continue
				}
				continue
			}

			msg := "检测到海外隧道持续中断，正在后台自动重连"
			if reason == "remote-dns" {
				c.mu.Lock()
				c.useBackupRemoteDNS = !c.useBackupRemoteDNS
				nextDNS := selectRemoteDNS(*c.activeCfg, c.useBackupRemoteDNS)
				c.mu.Unlock()
				msg = fmt.Sprintf("检测到海外 DNS 持续异常，已切换至 %s 并重建隧道", nextDNS)
			}
			c.enterAndroidOutageFromWatchdog(ctx, inst, msg)
			return
		}
	}
}

func (c *Controller) HealTunnel(reason string) {
	c.mu.Lock()
	active := c.enabled && c.activeCfg != nil && (c.state == StateConnected || c.state == StateReconnecting)
	now := time.Now()
	if !active || now.Sub(c.lastHealAt) < 3*time.Second {
		c.mu.Unlock()
		return
	}
	c.lastHealAt = now
	c.mu.Unlock()

	if strings.TrimSpace(reason) == "" {
		reason = "检测到手机网络变化，正在自动刷新加密隧道"
	}
	c.enterAndroidOutage(reason)
}

func (c *Controller) enterAndroidOutageFromWatchdog(ctx context.Context, expectInst *box.Box, reason string) {
	c.mu.Lock()
	if ctx.Err() != nil || !c.enabled || c.instance != expectInst {
		c.mu.Unlock()
		return
	}
	c.enterAndroidOutageLocked(reason)
}

func (c *Controller) enterAndroidOutage(reason string) {
	c.mu.Lock()
	c.enterAndroidOutageLocked(reason)
}

func (c *Controller) enterAndroidOutageLocked(reason string) {
	if c.loopCancel != nil {
		c.loopCancel()
		c.loopCancel = nil
	}
	diaglog.Warnf("Android 隧道进入重连态: %s", reason)
	c.stopInstanceLocked(false)
	shouldReconnect := c.enabled && c.autoReconnect && c.activeCfg != nil
	if !shouldReconnect {
		c.state = StateDisconnected
		c.lastErr = reason
		c.emitLocked()
		c.mu.Unlock()
		return
	}
	reconnCtx, cancel := context.WithCancel(context.Background())
	c.loopCancel = cancel
	c.state = StateReconnecting
	c.lastErr = reason
	c.emitLocked()
	c.mu.Unlock()

	go c.runAndroidAutoReconnectLoop(reconnCtx)
}

func (c *Controller) runAndroidAutoReconnectLoop(ctx context.Context) {
	tryOnce := func() bool {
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
		usingBackup := c.usingBackup
		srvIP := c.serverIP
		c.reconnectAttempts++
		attempts := c.reconnectAttempts
		c.emitLocked()
		c.mu.Unlock()

		// 若在备用节点上断线，优先尝试直接回切主节点（须先通过真实代理握手校验，防 UDP 死 IP 假成功）
		if usingBackup && hasPrimary {
			if pRes := resolveFreshIPv4AcrossDNS(ctx, primaryCopy.Server, netip.Addr{}, 0); pRes.FreshIP.IsValid() && verifyPrimaryNodeProxyHandshake(ctx, primaryCopy, pRes.FreshIP.String(), "") {
				c.mu.Lock()
				if ctx.Err() == nil && c.enabled && c.autoReconnect {
					cp := primaryCopy
					c.activeCfg = &cp
					c.serverIP = pRes.FreshIP
					c.usingBackup = false
					err := c.bringUpLocked(primaryCopy, pRes.FreshIP)
					c.mu.Unlock()
					if err == nil {
						return true
					}
				} else {
					c.mu.Unlock()
					return true
				}
			}
		}

		// 每次重连都通过多 DNS 并发交叉刷新目标节点公网 IPv4（按多 DNS 投票优先选择最新 IP）
		if net.ParseIP(strings.TrimSpace(cfg.Server)) == nil {
			if dRes := resolveFreshIPv4AcrossDNS(ctx, cfg.Server, srvIP, 0); dRes.FreshIP.IsValid() {
				if dRes.FreshIP != srvIP {
					diaglog.Infof("Android 重连期间多 DNS 刷新 %s IPv4: %s -> %s", cfg.Server, srvIP, dRes.FreshIP)
				}
				srvIP = dRes.FreshIP
			}
		}
		// 拉起前强制做真实代理端到端握手校验（彻底杜绝 Hysteria2/TUIC/WireGuard 对死 IP 假成功）
		if srvIP.IsValid() && verifyPrimaryNodeProxyHandshake(ctx, cfg, srvIP.String(), "") {
			c.mu.Lock()
			if ctx.Err() != nil || !c.enabled || !c.autoReconnect {
				c.mu.Unlock()
				return true
			}
			c.serverIP = srvIP
			err := c.bringUpLocked(cfg, srvIP)
			c.mu.Unlock()
			if err == nil {
				return true
			}
		} else if srvIP.IsValid() {
			diaglog.Warnf("Android 重连当前节点 %s (%s) 真实代理握手未通过 (attempt=%d)", cfg.Name, srvIP, attempts)
		}

		// 连续失败 >= 2 次：立即按用户配置顺序切换真实可用的备用节点
		if attempts >= 2 && len(backups) > 0 {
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
				bIP := resolveFreshIPv4AcrossDNS(ctx, bCfg.Server, netip.Addr{}, 0).FreshIP
				if !bIP.IsValid() || !verifyPrimaryNodeProxyHandshake(ctx, bCfg, bIP.String(), "") {
					continue
				}
				c.mu.Lock()
				if ctx.Err() != nil || !c.enabled || !c.autoReconnect {
					c.mu.Unlock()
					return true
				}
				cp := bCfg
				c.activeCfg = &cp
				c.serverIP = bIP
				c.usingBackup = true
				err := c.bringUpLocked(bCfg, bIP)
				c.mu.Unlock()
				if err == nil {
					diaglog.Warnf("Android 已自动转移至备用节点 %s，后台持续监测主节点恢复", bCfg.Name)
					return true
				}
			}
		}
		return false
	}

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

func (c *Controller) stopInstanceLocked(closeAndroidTun bool) {
	c.monitor.Stop()
	if c.instance != nil {
		_ = c.instance.Close()
		c.instance = nil
	}
	if c.tunFd > 0 {
		_ = syscall.Close(c.tunFd)
		c.tunFd = 0
	}
	if closeAndroidTun {
		c.requestCloseTun()
	}
}

func (c *Controller) DisconnectAndUnlock() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.loopCancel != nil {
		c.loopCancel()
		c.loopCancel = nil
	}
	c.stopInstanceLocked(true)
	c.enabled = false
	c.usingBackup = false
	c.reconnectAttempts = 0
	c.state = StateDisconnected
	c.lastErr = ""
	c.emitLocked()
	diaglog.Infof("Android AegisTUN 已断开")
	return nil
}

func (c *Controller) ActiveServerHost() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeCfg == nil {
		return ""
	}
	return c.activeCfg.Server
}

func (c *Controller) PhysicalInterfaceIndex() uint32 {
	return 0
}

func (c *Controller) GetStatus() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buildStatusLocked()
}

func (c *Controller) buildStatusLocked() Status {
	var proto, nodeName, activeDNS string
	if c.activeCfg != nil {
		proto = ResolveNodeProtocol(*c.activeCfg)
		nodeName = c.activeCfg.Name
		if nodeName == "" {
			nodeName = c.activeCfg.Server
		}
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
	ipStr := ""
	if c.serverIP.IsValid() {
		ipStr = c.serverIP.String()
	}
	return Status{
		Enabled:           c.enabled,
		AutoReconnect:     c.autoReconnect,
		BypassCN:          c.bypassCN,
		AllowLAN:          c.allowLAN,
		UsingBackup:       c.usingBackup,
		PrimaryNodeName:   primaryName,
		BackupNodeCount:   len(c.backupCfgs),
		ActiveDNS:         activeDNS,
		ActiveProtocol:    proto,
		ActiveNodeName:    nodeName,
		ReconnectAttempts: c.reconnectAttempts,
		State:             c.state,
		KillSwitchActive:  c.enabled && c.state != StateDisconnected,
		ResolvedServerIP:  ipStr,
		PhysicalNIC:       "Android VpnService",
		TunInterface:      "tun0 (gVisor)",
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
