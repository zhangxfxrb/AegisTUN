//go:build windows || linux

package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"aegis-vpn/internal/config"
	"aegis-vpn/internal/diaglog"
	"aegis-vpn/internal/tunnel"
)

//go:embed assets/index.html assets/icon.png
var uiAssets embed.FS

type Server struct {
	ctrl           *tunnel.Controller
	token          string
	mu             sync.Mutex
	clients        map[chan tunnel.Status]struct{}
	latClients     map[chan map[string]tunnel.NodeLatency]struct{}
	storeClients   map[chan config.StoreData]struct{}
	latencies      map[string]tunnel.NodeLatency
	failStreak     map[string]int
	subAttemptAt   map[string]time.Time
	rulesAttemptAt time.Time
	autoPing       bool
	probing        bool
	probeSeq       uint64
	probeCancel    context.CancelFunc
	store          config.StoreData
	listener       net.Listener
	httpSrv        *http.Server
}

func profileToNodeConfig(p config.Profile) tunnel.NodeConfig {
	return tunnel.NodeConfig{
		ID:               p.ID,
		Name:             p.Name,
		Protocol:         p.Protocol,
		ProfileProtocol:  p.Protocol,
		Server:           p.Server,
		ServerPort:       p.ServerPort,
		UUID:             p.UUID,
		SNI:              p.SNI,
		TLSEnabled:       p.TLSEnabled,
		Insecure:         p.Insecure,
		Network:          p.Network,
		WSPath:           p.WSPath,
		WSHost:           p.WSHost,
		GRPCServiceName:  p.GRPCServiceName,
		Flow:             p.Flow,
		RealityPublicKey: p.RealityPublicKey,
		RealityShortID:   p.RealityShortID,
		Fingerprint:      p.Fingerprint,
		Obfs:             p.Obfs,
		ObfsPassword:     p.ObfsPassword,
		Method:           p.Method,
		Password:         p.Password,
		WGPrivateKey:     p.WGPrivateKey,
		WGPeerPublicKey:  p.WGPeerPublicKey,
		WGPresharedKey:   p.WGPresharedKey,
		WGLocalAddress:   p.WGLocalAddress,
		RemoteDNS:        p.RemoteDNS,
	}
}

func buildBackupNodeConfigs(store config.StoreData) []tunnel.NodeConfig {
	if len(store.BackupNodeIDs) == 0 {
		return nil
	}
	byID := make(map[string]config.Profile, len(store.Profiles))
	for _, p := range store.Profiles {
		byID[p.ID] = p
	}
	out := make([]tunnel.NodeConfig, 0, len(store.BackupNodeIDs))
	seen := make(map[string]struct{})
	for _, id := range store.BackupNodeIDs {
		if _, dup := seen[id]; dup {
			continue
		}
		if p, ok := byID[id]; ok {
			seen[id] = struct{}{}
			out = append(out, profileToNodeConfig(p))
		}
	}
	return out
}

func NewServer(ctrl *tunnel.Controller) (*Server, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	saved, _ := config.LoadStore()
	if saved.BypassCN != nil {
		_ = ctrl.SetBypassCN(*saved.BypassCN)
	}
	if saved.AllowLAN != nil {
		_ = ctrl.SetAllowLAN(*saved.AllowLAN)
	}
	ctrl.SetBackupConfigs(buildBackupNodeConfigs(saved))

	s := &Server{
		ctrl:         ctrl,
		token:        hex.EncodeToString(buf),
		clients:      make(map[chan tunnel.Status]struct{}),
		latClients:   make(map[chan map[string]tunnel.NodeLatency]struct{}),
		storeClients: make(map[chan config.StoreData]struct{}),
		latencies:    make(map[string]tunnel.NodeLatency),
		failStreak:   make(map[string]int),
		subAttemptAt: make(map[string]time.Time),
		autoPing:     true,
		store:        saved,
		listener:     ln,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/icon.png", s.handleIcon)
	mux.HandleFunc("/api/status", s.requireToken(s.handleStatus))
	mux.HandleFunc("/api/toggle", s.requireToken(s.handleToggle))
	mux.HandleFunc("/api/route-mode", s.requireToken(s.handleRouteMode))
	mux.HandleFunc("/api/allow-lan", s.requireToken(s.handleAllowLAN))
	mux.HandleFunc("/api/backup-nodes", s.requireToken(s.handleBackupNodes))
	mux.HandleFunc("/api/logs", s.requireToken(s.handleLogs))
	mux.HandleFunc("/api/switch-node", s.requireToken(s.handleSwitchNode))
	mux.HandleFunc("/api/connect", s.requireToken(s.handleConnect))
	mux.HandleFunc("/api/disconnect", s.requireToken(s.handleDisconnect))
	mux.HandleFunc("/api/heal", s.requireToken(s.handleHeal))
	mux.HandleFunc("/api/profiles", s.requireToken(s.handleProfiles))
	mux.HandleFunc("/api/import", s.requireToken(s.handleImport))
	mux.HandleFunc("/api/import-url", s.requireToken(s.handleImportURL))
	mux.HandleFunc("/api/subscriptions", s.requireToken(s.handleSubscriptions))
	mux.HandleFunc("/api/subscriptions/settings", s.requireToken(s.handleSubscriptionSettings))
	mux.HandleFunc("/api/subscriptions/refresh-all", s.requireToken(s.handleRefreshAllSubscriptions))
	mux.HandleFunc("/api/rules/status", s.requireToken(s.handleRulesStatus))
	mux.HandleFunc("/api/rules/update", s.requireToken(s.handleRulesUpdate))
	mux.HandleFunc("/api/rules/settings", s.requireToken(s.handleRulesSettings))
	mux.HandleFunc("/api/latency", s.requireToken(s.handleLatency))
	mux.HandleFunc("/api/latency/test", s.requireToken(s.handleLatencyTest))
	mux.HandleFunc("/api/latency/auto", s.requireToken(s.handleLatencyAuto))
	mux.HandleFunc("/api/events", s.handleEvents)

	s.httpSrv = &http.Server{
		Handler:           s.guardLocalRequest(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = s.httpSrv.Serve(ln) }()
	go s.startLatencyLoop()
	go s.startMaintenanceLoop()
	return s, nil
}

func (s *Server) URL() string {
	return fmt.Sprintf("http://%s/", s.listener.Addr().String())
}

func (s *Server) Token() string {
	return s.token
}

// MarkDisabled 在用户从系统托盘点击“停用并彻底退出”时清除自动恢复标记
func (s *Server) MarkDisabled() {
	s.mu.Lock()
	s.store.WasEnabled = false
	_ = config.SaveStore(s.store)
	s.mu.Unlock()
}

// AutoResumeIfNeeded 当核心进程因崩溃被守护进程拉起时，若崩溃前处于启用态，自动重连上次主节点
func (s *Server) AutoResumeIfNeeded() {
	s.mu.Lock()
	shouldResume := s.store.WasEnabled
	lastID := s.store.LastActiveNodeID
	var target *config.Profile
	for i := range s.store.Profiles {
		if s.store.Profiles[i].ID == lastID {
			p := s.store.Profiles[i]
			target = &p
			break
		}
	}
	if target == nil && len(s.store.Profiles) > 0 {
		p := s.store.Profiles[0]
		target = &p
	}
	s.mu.Unlock()

	if !shouldResume || target == nil {
		return
	}
	diaglog.Infof("正在自动恢复崩溃前的主节点连接: %s (%s:%d)", target.Name, target.Server, target.ServerPort)
	_ = s.ctrl.Connect(profileToNodeConfig(*target))
}

func (s *Server) recordActiveSelection(cfg *tunnel.NodeConfig, enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store.WasEnabled = enabled
	if enabled && cfg != nil {
		if cfg.ID != "" {
			s.store.LastActiveNodeID = cfg.ID
		} else {
			for _, p := range s.store.Profiles {
				if strings.EqualFold(p.Server, cfg.Server) && p.ServerPort == cfg.ServerPort {
					s.store.LastActiveNodeID = p.ID
					break
				}
			}
		}
	}
	_ = config.SaveStore(s.store)
}

func (s *Server) syncBackupsLocked() {
	// 清理已不存在的备用节点 ID 并同步到隧道控制器
	validSet := make(map[string]struct{}, len(s.store.Profiles))
	for _, p := range s.store.Profiles {
		validSet[p.ID] = struct{}{}
	}
	cleaned := make([]string, 0, len(s.store.BackupNodeIDs))
	seen := make(map[string]struct{})
	for _, id := range s.store.BackupNodeIDs {
		if _, ok := validSet[id]; !ok {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleaned = append(cleaned, id)
	}
	s.store.BackupNodeIDs = cleaned
	cfgs := buildBackupNodeConfigs(s.store)
	go s.ctrl.SetBackupConfigs(cfgs)
}

func (s *Server) handleIcon(w http.ResponseWriter, r *http.Request) {
	raw, err := uiAssets.ReadFile("assets/icon.png")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(raw)
}

func (s *Server) Broadcast(st tunnel.Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.clients {
		select {
		case ch <- st:
		default:
		}
	}
}

func (s *Server) tokenMatches(candidate string) bool {
	if len(candidate) != len(s.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.token)) == 1
}

// guardLocalRequest 严格校验 Host 与 Origin，防御 DNS Rebinding 与跨站请求窃取高权限本地控制接口
func (s *Server) guardLocalRequest(next http.Handler) http.Handler {
	expectedHost := s.listener.Addr().String()
	expectedOrigin := "http://" + expectedHost
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if origin := r.Header.Get("Origin"); origin != "" && origin != expectedOrigin {
				http.Error(w, "forbidden origin", http.StatusForbidden)
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.tokenMatches(r.Header.Get("X-Aegis-Token")) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	raw, err := uiAssets.ReadFile("assets/index.html")
	if err != nil {
		http.Error(w, "ui asset missing", http.StatusInternalServerError)
		return
	}
	html := strings.ReplaceAll(string(raw), "__AEGIS_TOKEN__", s.token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(html))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

// handleToggle 软件总开关：启用（锁定 WFP + 启动隧道 + 断线自动重连）或停用（卸载 WFP 恢复本地直连）
func (s *Server) handleToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled       bool               `json:"enabled"`
		AutoReconnect *bool              `json:"auto_reconnect,omitempty"`
		BypassCN      *bool              `json:"bypass_cn,omitempty"`
		Config        *tunnel.NodeConfig `json:"config,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if req.BypassCN != nil {
		val := *req.BypassCN
		s.mu.Lock()
		s.store.BypassCN = &val
		_ = config.SaveStore(s.store)
		s.mu.Unlock()
	}
	if err := s.ctrl.SetEnabled(req.Enabled, req.Config, req.AutoReconnect, req.BypassCN); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.recordActiveSelection(req.Config, req.Enabled)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

// handleRouteMode 切换绕过中国大陆（国内直连，海外走代理）或全局代理模式，并持久化保存
func (s *Server) handleRouteMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		BypassCN bool `json:"bypass_cn"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	val := req.BypassCN
	s.mu.Lock()
	s.store.BypassCN = &val
	_ = config.SaveStore(s.store)
	s.mu.Unlock()

	if err := s.ctrl.SetBypassCN(req.BypassCN); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

// handleAllowLAN 切换“允许局域网 / 远程控制直连”开关并持久化
func (s *Server) handleAllowLAN(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AllowLAN bool `json:"allow_lan"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	val := req.AllowLAN
	s.mu.Lock()
	s.store.AllowLAN = &val
	_ = config.SaveStore(s.store)
	s.mu.Unlock()

	if err := s.ctrl.SetAllowLAN(req.AllowLAN); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

// handleBackupNodes 保存用户手动指定的备用节点顺序列表（供断线自动故障转移使用）
func (s *Server) handleBackupNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.mu.Lock()
		ids := make([]string, len(s.store.BackupNodeIDs))
		copy(ids, s.store.BackupNodeIDs)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"backup_node_ids": ids})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		BackupNodeIDs []string `json:"backup_node_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.store.BackupNodeIDs = req.BackupNodeIDs
	s.syncBackupsLocked()
	_ = config.SaveStore(s.store)
	ids := make([]string, len(s.store.BackupNodeIDs))
	copy(ids, s.store.BackupNodeIDs)
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"backup_node_ids": ids,
		"status":          s.ctrl.GetStatus(),
	})
}

// handleLogs 返回本地轮转诊断日志的最近 180 行及文件路径
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines, path := diaglog.TailLines(180)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"path":  path,
		"lines": lines,
	})
}

func (s *Server) handleSwitchNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg tunnel.NodeConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&cfg); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if err := s.ctrl.SwitchNode(cfg); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.recordActiveSelection(&cfg, true)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg tunnel.NodeConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&cfg); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.ctrl.Connect(cfg); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.recordActiveSelection(&cfg, true)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := s.ctrl.DisconnectAndUnlock(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.recordActiveSelection(nil, false)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.ctrl.GetStatus())
}

func (s *Server) handleHeal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body)
	go s.ctrl.HealTunnel(body.Reason)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.Method == http.MethodDelete {
		id := r.URL.Query().Get("id")
		filtered := make([]config.Profile, 0, len(s.store.Profiles))
		for _, p := range s.store.Profiles {
			if p.ID != id {
				filtered = append(filtered, p)
			}
		}
		s.store.Profiles = filtered
		s.syncBackupsLocked()
		_ = config.SaveStore(s.store)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.store)
}

func (s *Server) handleSubscriptions(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if r.Method == http.MethodDelete {
		id := r.URL.Query().Get("id")
		var removedURL string
		nextSubs := make([]config.Subscription, 0, len(s.store.Subscriptions))
		for _, sub := range s.store.Subscriptions {
			if sub.ID == id {
				removedURL = sub.URL
				continue
			}
			nextSubs = append(nextSubs, sub)
		}
		s.store.Subscriptions = nextSubs
		if removedURL != "" {
			nextProfiles := make([]config.Profile, 0, len(s.store.Profiles))
			for _, p := range s.store.Profiles {
				if p.SourceURL != removedURL {
					nextProfiles = append(nextProfiles, p)
				}
			}
			s.store.Profiles = nextProfiles
		}
		s.syncBackupsLocked()
		_ = config.SaveStore(s.store)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.store)
}

// handleImport 支持粘贴文本/文件导入；若文本本身是单条 https:// 链接，自动转交远程 HTTPS 拉取
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Raw string `json:"raw"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 5<<20)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	trimmed := strings.TrimSpace(req.Raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "https://") && !strings.ContainsAny(trimmed, "\r\n ") {
		s.importURLAndRespond(w, r, trimmed)
		return
	}

	imported, err := config.ImportRaw(trimmed)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	s.mu.Lock()
	s.store.Profiles = append(imported, s.store.Profiles...)
	_ = config.SaveStore(s.store)
	snapshot := s.store
	s.mu.Unlock()

	go s.runLatencyProbe(context.Background(), true)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"imported":        imported,
		"profiles":        snapshot.Profiles,
		"subscriptions":   snapshot.Subscriptions,
		"backup_node_ids": snapshot.BackupNodeIDs,
	})
}

// handleImportURL 专门处理 https:// 订阅或远程配置链接的拉取与一键刷新
func (s *Server) handleImportURL(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.importURLAndRespond(w, r, strings.TrimSpace(req.URL))
}

func (s *Server) autoRefreshSubEnabledLocked() bool {
	if s.store.AutoRefreshSub == nil {
		return true
	}
	return *s.store.AutoRefreshSub
}

func (s *Server) subRefreshIntervalHoursLocked() int {
	h := s.store.SubRefreshIntervalH
	if h <= 0 {
		return 12
	}
	if h < 1 {
		return 1
	}
	if h > 168 {
		return 168
	}
	return h
}

func (s *Server) autoUpdateRulesEnabledLocked() bool {
	if s.store.AutoUpdateRules == nil {
		return true
	}
	return *s.store.AutoUpdateRules
}

func (s *Server) rulesUpdateIntervalDaysLocked() int {
	d := s.store.RulesUpdateIntervalD
	if d <= 0 {
		return 7
	}
	if d < 1 {
		return 1
	}
	if d > 90 {
		return 90
	}
	return d
}

func (s *Server) broadcastStoreLocked(snap config.StoreData) {
	for ch := range s.storeClients {
		select {
		case ch <- snap:
		default:
		}
	}
}

func nodeEndpointChanged(a, b tunnel.NodeConfig) bool {
	return !strings.EqualFold(a.Protocol, b.Protocol) ||
		!strings.EqualFold(strings.TrimSpace(a.Server), strings.TrimSpace(b.Server)) ||
		a.ServerPort != b.ServerPort ||
		a.UUID != b.UUID ||
		a.Password != b.Password ||
		a.SNI != b.SNI ||
		a.TLSEnabled != b.TLSEnabled ||
		a.Insecure != b.Insecure ||
		a.Network != b.Network ||
		a.WSPath != b.WSPath ||
		a.WSHost != b.WSHost ||
		a.GRPCServiceName != b.GRPCServiceName ||
		a.Flow != b.Flow ||
		a.RealityPublicKey != b.RealityPublicKey ||
		a.RealityShortID != b.RealityShortID ||
		a.Fingerprint != b.Fingerprint ||
		a.Obfs != b.Obfs ||
		a.ObfsPassword != b.ObfsPassword ||
		a.Method != b.Method ||
		a.WGPrivateKey != b.WGPrivateKey ||
		a.WGPeerPublicKey != b.WGPeerPublicKey ||
		a.WGPresharedKey != b.WGPresharedKey ||
		a.WGLocalAddress != b.WGLocalAddress
}

// refreshSubscriptionURL 拉取指定 HTTPS 订阅并原子同步节点池、备用节点顺序与当前主/备节点参数
func (s *Server) refreshSubscriptionURL(ctx context.Context, targetURL string, sourceLabel string) ([]config.Profile, config.StoreData, bool, error) {
	st := s.ctrl.GetStatus().State
	if st == tunnel.StateConnecting || st == tunnel.StateKillLocked || st == tunnel.StateReconnecting {
		return nil, config.StoreData{}, false, fmt.Errorf("WFP 断网锁正在锁定本地网卡，请先等待隧道连接成功，或点击右上角“停用此软件”恢复本地网络后再拉取/刷新 HTTPS 订阅。")
	}

	imported, subName, err := config.ImportFromHTTPS(ctx, targetURL)
	if err != nil {
		s.mu.Lock()
		for i := range s.store.Subscriptions {
			if s.store.Subscriptions[i].URL == targetURL {
				s.store.Subscriptions[i].LastError = err.Error()
				_ = config.SaveStore(s.store)
				s.broadcastStoreLocked(s.store)
				break
			}
		}
		s.mu.Unlock()
		return nil, config.StoreData{}, false, err
	}

	importedByName := make(map[string]config.Profile, len(imported))
	for _, p := range imported {
		if _, exists := importedByName[p.Name]; !exists {
			importedByName[p.Name] = p
		}
	}

	s.mu.Lock()
	byOldID := make(map[string]config.Profile, len(s.store.Profiles))
	for _, p := range s.store.Profiles {
		byOldID[p.ID] = p
	}
	oldActiveName := ""
	if p, ok := byOldID[s.store.LastActiveNodeID]; ok {
		oldActiveName = p.Name
	}

	// 按原有备用优先级顺序映射新生成的节点 ID，确保定时刷新订阅后备用池顺序与标记不丢失
	nextBackupIDs := make([]string, 0, len(s.store.BackupNodeIDs))
	for _, bid := range s.store.BackupNodeIDs {
		oldP, ok := byOldID[bid]
		if !ok {
			continue
		}
		if oldP.SourceURL != targetURL {
			nextBackupIDs = append(nextBackupIDs, bid)
			continue
		}
		if refreshed, matched := importedByName[oldP.Name]; matched {
			nextBackupIDs = append(nextBackupIDs, refreshed.ID)
		}
	}

	keptProfiles := make([]config.Profile, 0, len(s.store.Profiles))
	for _, p := range s.store.Profiles {
		if p.SourceURL != targetURL {
			keptProfiles = append(keptProfiles, p)
		}
	}
	s.store.Profiles = append(imported, keptProfiles...)
	s.store.BackupNodeIDs = nextBackupIDs

	if oldActiveName != "" {
		if refreshed, matched := importedByName[oldActiveName]; matched {
			s.store.LastActiveNodeID = refreshed.ID
		}
	}
	s.syncBackupsLocked()

	now := time.Now().UnixMilli()
	updatedExisting := false
	for i := range s.store.Subscriptions {
		if s.store.Subscriptions[i].URL == targetURL {
			s.store.Subscriptions[i].Name = subName
			s.store.Subscriptions[i].NodeCount = len(imported)
			s.store.Subscriptions[i].UpdatedAt = now
			s.store.Subscriptions[i].LastError = ""
			updatedExisting = true
			break
		}
	}
	if !updatedExisting {
		s.store.Subscriptions = append([]config.Subscription{{
			ID:        fmt.Sprintf("sub-%d", now),
			Name:      subName,
			URL:       targetURL,
			NodeCount: len(imported),
			UpdatedAt: now,
		}}, s.store.Subscriptions...)
	}
	_ = config.SaveStore(s.store)
	snapshot := s.store
	s.broadcastStoreLocked(snapshot)
	s.mu.Unlock()

	// 同步检查运行中主节点 / 备用节点的域名或端口是否已在订阅中更新
	activeReloaded := false
	activeCfg, primaryCfg, usingBackup, curState := s.ctrl.ActiveAndPrimaryConfigs()
	if primaryCfg != nil {
		if np, ok := importedByName[primaryCfg.Name]; ok {
			newPrimary := profileToNodeConfig(np)
			if nodeEndpointChanged(*primaryCfg, newPrimary) {
				s.ctrl.UpdatePrimaryConfig(newPrimary)
				diaglog.Infof("订阅刷新(%s)检测到主节点 %s 参数已更新 (%s:%d -> %s:%d)",
					sourceLabel, primaryCfg.Name, primaryCfg.Server, primaryCfg.ServerPort, newPrimary.Server, newPrimary.ServerPort)
				if !usingBackup && curState == tunnel.StateConnected {
					activeReloaded = true
					go func(cfg tunnel.NodeConfig) {
						if rErr := s.ctrl.HotReloadPreservingRole(cfg, true); rErr != nil {
							diaglog.Warnf("订阅更新后热切主节点 %s 失败: %v", cfg.Name, rErr)
						}
					}(newPrimary)
				}
			}
		}
	}
	if !activeReloaded && usingBackup && activeCfg != nil && curState == tunnel.StateConnected {
		if np, ok := importedByName[activeCfg.Name]; ok {
			newActive := profileToNodeConfig(np)
			if nodeEndpointChanged(*activeCfg, newActive) {
				activeReloaded = true
				diaglog.Infof("订阅刷新(%s)检测到当前备用节点 %s 参数已更新 (%s:%d -> %s:%d)，正在无泄露热切",
					sourceLabel, activeCfg.Name, activeCfg.Server, activeCfg.ServerPort, newActive.Server, newActive.ServerPort)
				go func(cfg tunnel.NodeConfig) {
					if rErr := s.ctrl.HotReloadPreservingRole(cfg, false); rErr != nil {
						diaglog.Warnf("订阅更新后热切备用节点 %s 失败: %v", cfg.Name, rErr)
					}
				}(newActive)
			}
		}
	}

	diaglog.Infof("HTTPS 订阅刷新完成(%s): name=%s nodes=%d backups=%d activeReloaded=%v",
		sourceLabel, subName, len(imported), len(snapshot.BackupNodeIDs), activeReloaded)
	go s.runLatencyProbe(context.Background(), sourceLabel == "manual")
	return imported, snapshot, activeReloaded, nil
}

func (s *Server) importURLAndRespond(w http.ResponseWriter, r *http.Request, targetURL string) {
	imported, snapshot, activeReloaded, err := s.refreshSubscriptionURL(r.Context(), targetURL, "manual")
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "WFP 断网锁正在锁定") {
			status = http.StatusConflict
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"imported":        imported,
		"profiles":        snapshot.Profiles,
		"subscriptions":   snapshot.Subscriptions,
		"backup_node_ids": snapshot.BackupNodeIDs,
		"active_reloaded": activeReloaded,
	})
}

func (s *Server) handleSubscriptionSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.mu.Lock()
		resp := map[string]any{
			"auto_refresh_sub":       s.autoRefreshSubEnabledLocked(),
			"sub_refresh_interval_h": s.subRefreshIntervalHoursLocked(),
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AutoRefreshSub      *bool `json:"auto_refresh_sub,omitempty"`
		SubRefreshIntervalH int   `json:"sub_refresh_interval_h,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	if req.AutoRefreshSub != nil {
		v := *req.AutoRefreshSub
		s.store.AutoRefreshSub = &v
	}
	if req.SubRefreshIntervalH > 0 {
		h := req.SubRefreshIntervalH
		if h < 1 {
			h = 1
		}
		if h > 168 {
			h = 168
		}
		s.store.SubRefreshIntervalH = h
	}
	_ = config.SaveStore(s.store)
	resp := map[string]any{
		"auto_refresh_sub":       s.autoRefreshSubEnabledLocked(),
		"sub_refresh_interval_h": s.subRefreshIntervalHoursLocked(),
	}
	s.mu.Unlock()
	diaglog.Infof("订阅定时自动刷新设置已更新: enabled=%v interval=%dh", resp["auto_refresh_sub"], resp["sub_refresh_interval_h"])
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleRefreshAllSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := s.ctrl.GetStatus().State
	if st == tunnel.StateConnecting || st == tunnel.StateKillLocked || st == tunnel.StateReconnecting {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "WFP 断网锁正在锁定本地网卡，请先等待隧道连接成功或停用软件后再刷新订阅。",
		})
		return
	}

	s.mu.Lock()
	urls := make([]string, 0, len(s.store.Subscriptions))
	for _, sub := range s.store.Subscriptions {
		if strings.TrimSpace(sub.URL) != "" {
			urls = append(urls, sub.URL)
		}
	}
	s.mu.Unlock()

	if len(urls) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "当前尚未导入任何 HTTPS 订阅链接"})
		return
	}

	updatedCount := 0
	totalNodes := 0
	anyReloaded := false
	var errs []string
	for _, u := range urls {
		imp, _, reloaded, err := s.refreshSubscriptionURL(r.Context(), u, "manual-all")
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		updatedCount++
		totalNodes += len(imp)
		if reloaded {
			anyReloaded = true
		}
	}

	s.mu.Lock()
	snap := s.store
	s.mu.Unlock()

	if updatedCount == 0 && len(errs) > 0 {
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": errs[0]})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"updated_count":   updatedCount,
		"failed_count":    len(errs),
		"total_nodes":     totalNodes,
		"active_reloaded": anyReloaded,
		"profiles":        snap.Profiles,
		"subscriptions":   snap.Subscriptions,
		"backup_node_ids": snap.BackupNodeIDs,
	})
}

func (s *Server) handleRulesStatus(w http.ResponseWriter, r *http.Request) {
	info := tunnel.GetCNRulesInfo()
	s.mu.Lock()
	auto := s.autoUpdateRulesEnabledLocked()
	days := s.rulesUpdateIntervalDaysLocked()
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"rules":                   info,
		"auto_update_rules":       auto,
		"rules_update_interval_d": days,
	})
}

func (s *Server) handleRulesSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AutoUpdateRules      *bool `json:"auto_update_rules,omitempty"`
		RulesUpdateIntervalD int   `json:"rules_update_interval_d,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	if req.AutoUpdateRules != nil {
		v := *req.AutoUpdateRules
		s.store.AutoUpdateRules = &v
	}
	if req.RulesUpdateIntervalD > 0 {
		d := req.RulesUpdateIntervalD
		if d < 1 {
			d = 1
		}
		if d > 90 {
			d = 90
		}
		s.store.RulesUpdateIntervalD = d
	}
	_ = config.SaveStore(s.store)
	auto := s.autoUpdateRulesEnabledLocked()
	days := s.rulesUpdateIntervalDaysLocked()
	s.mu.Unlock()

	diaglog.Infof("中国分流规则定期更新设置已更新: enabled=%v interval=%dd", auto, days)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"rules":                   tunnel.GetCNRulesInfo(),
		"auto_update_rules":       auto,
		"rules_update_interval_d": days,
	})
}

func (s *Server) handleRulesUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	st := s.ctrl.GetStatus().State
	if st == tunnel.StateConnecting || st == tunnel.StateKillLocked || st == tunnel.StateReconnecting {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "WFP 断网锁正在锁定本地网卡，请先等待隧道连接成功或停用软件后再更新分流规则。",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	info, changed, err := tunnel.UpdateCNRuleSets(ctx)
	if err != nil {
		diaglog.Warnf("手动更新中国大陆分流规则失败: %v", err)
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": err.Error(),
			"rules": info,
		})
		return
	}

	reloaded := false
	if changed {
		cur := s.ctrl.GetStatus()
		if cur.State == tunnel.StateConnected && cur.BypassCN {
			reloaded = true
			go func() {
				if rErr := s.ctrl.ReloadCNRules(); rErr != nil {
					diaglog.Warnf("更新中国分流规则后重载隧道失败: %v", rErr)
				}
			}()
		}
	}
	diaglog.Infof("手动更新中国大陆分流规则完成: changed=%v reloaded=%v mirror=%s geoip=%dB geosite=%dB",
		changed, reloaded, info.Mirror, info.GeoIPSize, info.GeoSiteSize)

	s.mu.Lock()
	auto := s.autoUpdateRulesEnabledLocked()
	days := s.rulesUpdateIntervalDaysLocked()
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"rules":                   info,
		"changed":                 changed,
		"reloaded":                reloaded,
		"auto_update_rules":       auto,
		"rules_update_interval_d": days,
	})
}

// startMaintenanceLoop 后台维护调度器：
// 1. 定期自动刷新已保存的 HTTPS 订阅并同步主/备节点列表；
// 2. 定期自动检查并更新中国大陆分流规则集（geoip-cn.srs / geosite-cn.srs）。
func (s *Server) startMaintenanceLoop() {
	time.Sleep(45 * time.Second)
	s.runMaintenanceTick()

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.runMaintenanceTick()
	}
}

func (s *Server) runMaintenanceTick() {
	st := s.ctrl.GetStatus().State
	if st != tunnel.StateConnected && st != tunnel.StateDisconnected {
		return
	}

	now := time.Now()

	// 1. 订阅定时自动刷新
	s.mu.Lock()
	subAuto := s.autoRefreshSubEnabledLocked()
	subInterval := time.Duration(s.subRefreshIntervalHoursLocked()) * time.Hour
	var dueSubs []string
	if subAuto {
		for _, sub := range s.store.Subscriptions {
			if strings.TrimSpace(sub.URL) == "" {
				continue
			}
			if lastTry, ok := s.subAttemptAt[sub.URL]; ok && now.Sub(lastTry) < 30*time.Minute {
				continue
			}
			if sub.UpdatedAt == 0 || now.Sub(time.UnixMilli(sub.UpdatedAt)) >= subInterval {
				dueSubs = append(dueSubs, sub.URL)
				s.subAttemptAt[sub.URL] = now
			}
		}
	}
	rulesAuto := s.autoUpdateRulesEnabledLocked()
	rulesInterval := time.Duration(s.rulesUpdateIntervalDaysLocked()) * 24 * time.Hour
	lastRulesTry := s.rulesAttemptAt
	s.mu.Unlock()

	for _, u := range dueSubs {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		_, _, _, err := s.refreshSubscriptionURL(ctx, u, "auto")
		cancel()
		if err != nil {
			diaglog.Warnf("定时自动刷新订阅失败 (%s): %v", config.MaskURLForLog(u), err)
		}
	}

	// 2. 中国大陆分流规则集定期自动更新
	if rulesAuto && now.Sub(lastRulesTry) >= 60*time.Minute {
		info := tunnel.GetCNRulesInfo()
		due := info.UpdatedAt == 0 || now.Sub(time.UnixMilli(info.UpdatedAt)) >= rulesInterval
		if due {
			s.mu.Lock()
			s.rulesAttemptAt = now
			s.mu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
			updatedInfo, changed, err := tunnel.UpdateCNRuleSets(ctx)
			cancel()
			if err != nil {
				diaglog.Warnf("定期自动更新中国分流规则失败（保持现有规则）: %v", err)
			} else {
				diaglog.Infof("定期自动更新中国分流规则完成: changed=%v mirror=%s geoip=%dB geosite=%dB",
					changed, updatedInfo.Mirror, updatedInfo.GeoIPSize, updatedInfo.GeoSiteSize)
				if changed {
					if rErr := s.ctrl.ReloadCNRules(); rErr != nil {
						diaglog.Warnf("自动更新中国分流规则后重载隧道失败: %v", rErr)
					}
				}
			}
		}
	}
}

func (s *Server) cloneLatenciesLocked() map[string]tunnel.NodeLatency {
	out := make(map[string]tunnel.NodeLatency, len(s.latencies))
	for k, v := range s.latencies {
		out[k] = v
	}
	return out
}

func (s *Server) broadcastLatencyLocked(snap map[string]tunnel.NodeLatency) {
	for ch := range s.latClients {
		select {
		case ch <- snap:
		default:
		}
	}
}

func (s *Server) applyLatencyResultLocked(v tunnel.NodeLatency, isManual bool) {
	if v.Status == "ok" || v.Status == "blocked" {
		s.failStreak[v.ProfileID] = 0
		s.latencies[v.ProfileID] = v
		return
	}
	streak := s.failStreak[v.ProfileID] + 1
	s.failStreak[v.ProfileID] = streak
	prev, hasPrev := s.latencies[v.ProfileID]
	if !isManual && hasPrev && prev.Status == "ok" && streak < 2 {
		return
	}
	s.latencies[v.ProfileID] = v
}

func (s *Server) runLatencyProbe(ctx context.Context, isManual bool) map[string]tunnel.NodeLatency {
	st := s.ctrl.GetStatus()
	activeHost := s.ctrl.ActiveServerHost()

	if !isManual && st.State == tunnel.StateConnected && !st.BypassCN {
		s.mu.Lock()
		snap := s.cloneLatenciesLocked()
		s.mu.Unlock()
		return snap
	}

	s.mu.Lock()
	if s.probing {
		if !isManual {
			snap := s.cloneLatenciesLocked()
			s.mu.Unlock()
			return snap
		}
		if s.probeCancel != nil {
			s.probeCancel()
		}
	}
	s.probeSeq++
	mySeq := s.probeSeq
	s.probing = true
	probeCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	s.probeCancel = cancel
	targets := make([]tunnel.ProbeTarget, 0, len(s.store.Profiles))
	for _, p := range s.store.Profiles {
		if !isManual && st.State == tunnel.StateConnected && activeHost != "" && strings.EqualFold(strings.TrimSpace(p.Server), activeHost) {
			continue
		}
		targets = append(targets, tunnel.ProbeTarget{
			ProfileID: p.ID,
			Protocol:  p.Protocol,
			Server:    p.Server,
			Port:      p.ServerPort,
		})
	}
	s.mu.Unlock()
	defer cancel()

	wfpBlockingOthers := st.State == tunnel.StateConnecting || st.State == tunnel.StateReconnecting || st.State == tunnel.StateKillLocked

	physIdx := s.ctrl.PhysicalInterfaceIndex()
	var bindIfIdx uint32
	if st.State == tunnel.StateConnected && st.BypassCN {
		bindIfIdx = physIdx
	}

	var lastBroadcast time.Time
	res := tunnel.ProbeAll(probeCtx, targets, tunnel.ProbeOptions{
		ActiveServerHost:         activeHost,
		ActiveServerIP:           st.ResolvedServerIP,
		WFPBlockingOthers:        wfpBlockingOthers,
		BindInterfaceIndex:       bindIfIdx,
		ActiveBindInterfaceIndex: physIdx,
		OnResult: func(item tunnel.NodeLatency) {
			s.mu.Lock()
			if s.probeSeq == mySeq {
				s.applyLatencyResultLocked(item, isManual)
				if time.Since(lastBroadcast) >= 200*time.Millisecond {
					lastBroadcast = time.Now()
					snap := s.cloneLatenciesLocked()
					s.broadcastLatencyLocked(snap)
				}
			}
			s.mu.Unlock()
		},
	})

	s.mu.Lock()
	if s.probeSeq == mySeq {
		s.probing = false
		s.probeCancel = nil
		for _, v := range res {
			s.applyLatencyResultLocked(v, isManual)
		}
		snap := s.cloneLatenciesLocked()
		s.broadcastLatencyLocked(snap)
		s.mu.Unlock()
		return snap
	}
	snap := s.cloneLatenciesLocked()
	s.mu.Unlock()
	return snap
}

func (s *Server) startLatencyLoop() {
	time.Sleep(1200 * time.Millisecond)
	s.runLatencyProbe(context.Background(), true)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	connectedTicks := 0
	for range ticker.C {
		s.mu.Lock()
		enabled := s.autoPing && len(s.store.Profiles) > 0
		s.mu.Unlock()
		if !enabled {
			continue
		}
		if s.ctrl.GetStatus().State == tunnel.StateConnected {
			connectedTicks++
			if connectedTicks%4 != 0 {
				continue
			}
		} else {
			connectedTicks = 0
		}
		s.runLatencyProbe(context.Background(), false)
	}
}

func (s *Server) handleLatency(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	snap := s.cloneLatenciesLocked()
	auto := s.autoPing
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"latencies": snap,
		"auto_ping": auto,
	})
}

func (s *Server) handleLatencyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	snap := s.runLatencyProbe(r.Context(), true)
	s.mu.Lock()
	auto := s.autoPing
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"latencies": snap,
		"auto_ping": auto,
	})
}

func (s *Server) handleLatencyAuto(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.autoPing = req.Enabled
	s.mu.Unlock()
	if req.Enabled {
		go s.runLatencyProbe(context.Background(), true)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"auto_ping": req.Enabled})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !s.tokenMatches(r.URL.Query().Get("token")) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan tunnel.Status, 8)
	latCh := make(chan map[string]tunnel.NodeLatency, 4)
	storeCh := make(chan config.StoreData, 4)
	s.mu.Lock()
	s.clients[ch] = struct{}{}
	s.latClients[latCh] = struct{}{}
	s.storeClients[storeCh] = struct{}{}
	initialLat := s.cloneLatenciesLocked()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, ch)
		delete(s.latClients, latCh)
		delete(s.storeClients, storeCh)
		s.mu.Unlock()
	}()

	ch <- s.ctrl.GetStatus()
	if len(initialLat) > 0 {
		latCh <- initialLat
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case st := <-ch:
			data, _ := json.Marshal(st)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		case lat := <-latCh:
			data, _ := json.Marshal(lat)
			_, _ = fmt.Fprintf(w, "event: latency\ndata: %s\n\n", data)
			flusher.Flush()
		case stData := <-storeCh:
			data, _ := json.Marshal(stData)
			_, _ = fmt.Fprintf(w, "event: store\ndata: %s\n\n", data)
			flusher.Flush()
		}
	}
}
