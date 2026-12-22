//go:build windows || linux

package config

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const maxImportBytes = 5 << 20 // 5 MB 响应体上限

// Profile 表示一个可持久化的节点配置（支持 VLESS/Reality、VMess、Trojan、Shadowsocks、Hysteria2、TUIC、WireGuard）
type Profile struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Protocol         string `json:"protocol"` // "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "tuic" | "wireguard"
	Server           string `json:"server"`
	ServerPort       uint16 `json:"server_port"`
	UUID             string `json:"uuid,omitempty"`
	SNI              string `json:"sni,omitempty"`
	TLSEnabled       bool   `json:"tls_enabled,omitempty"`
	Insecure         bool   `json:"insecure,omitempty"`
	Network          string `json:"network,omitempty"` // tcp | ws | grpc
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
	SourceURL        string `json:"source_url,omitempty"`
}

// Subscription 记录导入过的 HTTPS 订阅链接，支持一键刷新与定时自动同步
type Subscription struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	NodeCount int    `json:"node_count"`
	UpdatedAt int64  `json:"updated_at"`
	LastError string `json:"last_error,omitempty"`
}

// StoreData 本地持久化结构（%APPDATA%\AegisTUN\profiles.json）
type StoreData struct {
	Profiles             []Profile      `json:"profiles"`
	Subscriptions        []Subscription `json:"subscriptions"`
	BypassCN             *bool          `json:"bypass_cn,omitempty"`
	AllowLAN             *bool          `json:"allow_lan,omitempty"`
	BackupNodeIDs        []string       `json:"backup_node_ids,omitempty"`
	LastActiveNodeID     string         `json:"last_active_node_id,omitempty"`
	WasEnabled           bool           `json:"was_enabled,omitempty"`
	AutoRefreshSub       *bool          `json:"auto_refresh_sub,omitempty"`
	SubRefreshIntervalH  int            `json:"sub_refresh_interval_h,omitempty"`
	AutoUpdateRules      *bool          `json:"auto_update_rules,omitempty"`
	RulesUpdateIntervalD int            `json:"rules_update_interval_d,omitempty"`
}

// MaskURLForLog 隐藏订阅链接中的敏感查询参数（如 token/key/pass），防止诊断日志或报错泄露订阅凭证。
func MaskURLForLog(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		masked := make([]string, 0, len(q))
		for k := range q {
			masked = append(masked, k+"=***")
		}
		u.RawQuery = strings.Join(masked, "&")
	}
	u.Fragment = ""
	return u.String()
}

func sanitizeFetchErr(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		cp := *urlErr
		cp.URL = MaskURLForLog(cp.URL)
		return &cp
	}
	return err
}

func isTransientFetchErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "eof") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "wsarecv") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "timeout")
}

// ImportFromHTTPS 安全拉取远程 HTTPS 订阅/配置链接并自动解析为节点列表。
func ImportFromHTTPS(ctx context.Context, rawURL string) ([]Profile, string, error) {
	cleaned := strings.TrimSpace(rawURL)
	u, err := validateHTTPSURL(cleaned)
	if err != nil {
		return nil, "", err
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	dialCtxFn := func(dctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(dctx, host)
		if err != nil {
			return nil, err
		}
		for _, ipAddr := range ips {
			if isBlockedMetadataOrLoopback(ipAddr.IP) {
				return nil, fmt.Errorf("拒绝连接回环或云元数据地址: %s", ipAddr.IP.String())
			}
		}
		return dialer.DialContext(dctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}

	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("HTTPS 重定向次数超过上限 (5)")
		}
		if _, err := validateHTTPSURL(req.URL.String()); err != nil {
			return fmt.Errorf("重定向目标不合法: %w", err)
		}
		return nil
	}

	doFetch := func(insecureTLS bool) (*http.Response, error) {
		tr := &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: insecureTLS,
			},
			DialContext: dialCtxFn,
		}
		cli := &http.Client{
			Timeout:       15 * time.Second,
			Transport:     tr,
			CheckRedirect: checkRedirect,
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		// 使用 Clash Meta / Clash Verge 标准 UA，避免 V2Board/XBoard 订阅服务端误判为老旧客户端而自行“过滤掉线路”
		r.Header.Set("User-Agent", "clash-verge/v2.4.7 clash.meta")
		r.Header.Set("Accept", "application/yaml, text/yaml, application/json, text/plain, */*")
		return cli.Do(r)
	}

	fetchWithFallback := func() (*http.Response, error) {
		resp, fErr := doFetch(false)
		if fErr != nil {
			// 兼容使用自签名证书的 IP:端口 订阅面板（仍严格保留 SSRF/回环拦截与重定向白名单）
			var unkErr x509.UnknownAuthorityError
			var invErr x509.CertificateInvalidError
			var hostErr x509.HostnameError
			if errors.As(fErr, &unkErr) || errors.As(fErr, &invErr) || errors.As(fErr, &hostErr) {
				resp, fErr = doFetch(true)
			}
		}
		return resp, fErr
	}

	resp, err := fetchWithFallback()
	if err != nil && isTransientFetchErr(err) && ctx.Err() == nil {
		// 遇到服务端瞬断 EOF / 连接重置时自动短退避 1.5s 后使用全新 TLS 连接立即重试一次
		select {
		case <-ctx.Done():
		case <-time.After(1500 * time.Millisecond):
			resp, err = fetchWithFallback()
		}
	}
	if err != nil {
		return nil, "", fmt.Errorf("拉取 HTTPS 配置失败: %w", sanitizeFetchErr(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("HTTPS 服务器返回异常状态码: HTTP %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxImportBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("读取 HTTPS 响应失败: %w", err)
	}
	if len(bodyBytes) > maxImportBytes {
		return nil, "", fmt.Errorf("远程配置文件超过 5MB 大小限制")
	}

	profiles, err := ImportRaw(string(bodyBytes))
	if err != nil {
		return nil, "", fmt.Errorf("HTTPS 内容解析失败: %w", err)
	}

	subName := u.Host
	if disp := resp.Header.Get("Content-Disposition"); disp != "" {
		if idx := strings.Index(strings.ToLower(disp), "filename="); idx >= 0 {
			fn := strings.Trim(strings.TrimSpace(disp[idx+9:]), `"'`)
			if unesc, e := url.QueryUnescape(fn); e == nil && unesc != "" {
				subName = unesc
			}
		}
	}
	for i := range profiles {
		profiles[i].SourceURL = u.String()
	}
	return profiles, subName, nil
}

func validateHTTPSURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("无效的 URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("仅允许导入 https:// 加密链接（已拒绝 %q）", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("HTTPS 链接缺少主机名")
	}
	if u.User != nil {
		return nil, fmt.Errorf("HTTPS 链接不允许包含内嵌认证凭据")
	}
	return u, nil
}

func isBlockedMetadataOrLoopback(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}

// ImportRaw 自动识别并解析 AegisTUN/sing-box JSON、WireGuard .conf、Clash YAML、Base64 订阅及主流节点分享链接
func ImportRaw(raw string) ([]Profile, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(raw), "\xef\xbb\xbf")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return nil, fmt.Errorf("导入内容为空")
	}

	lowerHead := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerHead, "<!doctype html") || strings.HasPrefix(lowerHead, "<html") {
		return nil, fmt.Errorf("链接返回的是 HTML 网页而非订阅配置（可能 token 失效或被拦截）")
	}

	// 1. JSON 格式（AegisTUN 或 sing-box）
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if list, err := parseJSONConfig([]byte(trimmed)); err == nil && len(list) > 0 {
			return list, nil
		}
	}

	// 2. WireGuard .conf 格式
	if strings.Contains(trimmed, "[Interface]") && strings.Contains(trimmed, "[Peer]") {
		if p, err := parseWireGuardConf(trimmed); err == nil {
			return []Profile{p}, nil
		}
	}

	// 3. Clash YAML proxies 区块
	if strings.Contains(trimmed, "proxies:") {
		if list := parseClashYAMLProxies(trimmed); len(list) > 0 {
			return list, nil
		}
	}

	// 4. 若整段是 Base64 编码的订阅文本（支持多行换行 Base64）
	if !strings.Contains(trimmed, "://") {
		if decoded, err := decodeBase64Flexible(trimmed); err == nil && strings.Contains(decoded, "://") {
			trimmed = decoded
		}
	}

	// 5. 逐行解析 vless://、vmess://、trojan://、hysteria2://、hy2://、ss://
	var result []Profile
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "vless://"):
			if p, err := parseVLESSURI(line); err == nil {
				result = append(result, p)
			}
		case strings.HasPrefix(lower, "vmess://"):
			if p, err := parseVMessURI(line); err == nil {
				result = append(result, p)
			}
		case strings.HasPrefix(lower, "trojan://"):
			if p, err := parseTrojanURI(line); err == nil {
				result = append(result, p)
			}
		case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
			if p, err := parseHysteria2URI(line); err == nil {
				result = append(result, p)
			}
		case strings.HasPrefix(lower, "tuic://"):
			if p, err := parseTUICURI(line); err == nil {
				result = append(result, p)
			}
		case strings.HasPrefix(lower, "ss://"):
			if p, err := parseShadowsocksURI(line); err == nil {
				result = append(result, p)
			}
		}
	}

	if len(result) == 0 {
		return nil, fmt.Errorf("未能识别配置格式（支持 vless/vmess/trojan/ss/hysteria2/tuic/wireguard、Clash YAML 与 sing-box JSON）")
	}
	return result, nil
}

func parseVLESSURI(raw string) (Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Profile{}, err
	}
	portNum, err := strconv.Atoi(u.Port())
	if err != nil || portNum <= 0 || portNum > 65535 {
		portNum = 443
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("host")
	}
	if sni == "" {
		sni = u.Hostname()
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("VLESS %s:%d", u.Hostname(), portNum)
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if u.Hostname() == "" || uuid == "" {
		return Profile{}, fmt.Errorf("VLESS 缺少服务器或 UUID")
	}
	return Profile{
		ID:               newID(),
		Name:             name,
		Protocol:         "vless",
		Server:           u.Hostname(),
		ServerPort:       uint16(portNum),
		UUID:             uuid,
		SNI:              sni,
		TLSEnabled:       !strings.EqualFold(q.Get("security"), "none"),
		Insecure:         q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
		Network:          defaultString(strings.ToLower(q.Get("type")), "tcp"),
		WSPath:           q.Get("path"),
		WSHost:           q.Get("host"),
		GRPCServiceName:  q.Get("serviceName"),
		Flow:             q.Get("flow"),
		RealityPublicKey: q.Get("pbk"),
		RealityShortID:   q.Get("sid"),
		Fingerprint:      q.Get("fp"),
		RemoteDNS:        "https://1.1.1.1/dns-query",
	}, nil
}

func parseVMessURI(raw string) (Profile, error) {
	decoded, err := decodeBase64Flexible(raw[len("vmess://"):])
	if err != nil {
		return Profile{}, err
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(decoded), &m); err != nil {
		return Profile{}, err
	}
	server := anyString(m["add"])
	if server == "" {
		server = anyString(m["server"])
	}
	portNum := anyInt(m["port"])
	uuid := anyString(m["id"])
	if uuid == "" {
		uuid = anyString(m["uuid"])
	}
	if server == "" || portNum <= 0 || portNum > 65535 || uuid == "" {
		return Profile{}, fmt.Errorf("VMess 缺少关键字段")
	}
	tlsStr := strings.ToLower(anyString(m["tls"]))
	hostHdr := anyString(m["host"])
	sni := anyString(m["sni"])
	if sni == "" {
		sni = hostHdr
	}
	if sni == "" {
		sni = server
	}
	name := anyString(m["ps"])
	if name == "" {
		name = fmt.Sprintf("VMess %s:%d", server, portNum)
	}
	return Profile{
		ID:         newID(),
		Name:       name,
		Protocol:   "vmess",
		Server:     server,
		ServerPort: uint16(portNum),
		UUID:       uuid,
		SNI:        sni,
		TLSEnabled: tlsStr == "tls" || tlsStr == "true" || tlsStr == "1",
		Network:    defaultString(strings.ToLower(anyString(m["net"])), "tcp"),
		WSPath:     anyString(m["path"]),
		WSHost:     hostHdr,
		RemoteDNS:  "https://1.1.1.1/dns-query",
	}, nil
}

func parseTrojanURI(raw string) (Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Profile{}, err
	}
	portNum, err := strconv.Atoi(u.Port())
	if err != nil || portNum <= 0 || portNum > 65535 {
		portNum = 443
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
	}
	if u.Hostname() == "" || pass == "" {
		return Profile{}, fmt.Errorf("Trojan 缺少主机或密码")
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	if sni == "" {
		sni = u.Hostname()
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Trojan %s:%d", u.Hostname(), portNum)
	}
	return Profile{
		ID:         newID(),
		Name:       name,
		Protocol:   "trojan",
		Server:     u.Hostname(),
		ServerPort: uint16(portNum),
		Password:   pass,
		SNI:        sni,
		TLSEnabled: true,
		Insecure:   q.Get("allowInsecure") == "1" || q.Get("insecure") == "1",
		Network:    defaultString(strings.ToLower(q.Get("type")), "tcp"),
		WSPath:     q.Get("path"),
		WSHost:     q.Get("host"),
		RemoteDNS:  "https://1.1.1.1/dns-query",
	}, nil
}

func parseHysteria2URI(raw string) (Profile, error) {
	norm := raw
	if strings.HasPrefix(strings.ToLower(norm), "hy2://") {
		norm = "hysteria2://" + norm[6:]
	}
	u, err := url.Parse(norm)
	if err != nil {
		return Profile{}, err
	}
	portNum, err := strconv.Atoi(u.Port())
	if err != nil || portNum <= 0 || portNum > 65535 {
		portNum = 443
	}
	pass := ""
	if u.User != nil {
		if p, ok := u.User.Password(); ok {
			pass = u.User.Username() + ":" + p
		} else {
			pass = u.User.Username()
		}
	}
	if u.Hostname() == "" || pass == "" {
		return Profile{}, fmt.Errorf("Hysteria2 缺少主机或密码")
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Hysteria2 %s:%d", u.Hostname(), portNum)
	}
	return Profile{
		ID:           newID(),
		Name:         name,
		Protocol:     "hysteria2",
		Server:       u.Hostname(),
		ServerPort:   uint16(portNum),
		Password:     pass,
		SNI:          sni,
		TLSEnabled:   true,
		Insecure:     q.Get("insecure") == "1" || q.Get("allowInsecure") == "1",
		Obfs:         q.Get("obfs"),
		ObfsPassword: q.Get("obfs-password"),
		RemoteDNS:    "https://1.1.1.1/dns-query",
	}, nil
}

func parseTUICURI(raw string) (Profile, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Profile{}, err
	}
	portNum, err := strconv.Atoi(u.Port())
	if err != nil || portNum <= 0 || portNum > 65535 {
		portNum = 443
	}
	uuid := ""
	pass := ""
	if u.User != nil {
		uuid = u.User.Username()
		pass, _ = u.User.Password()
	}
	if u.Hostname() == "" || uuid == "" {
		return Profile{}, fmt.Errorf("TUIC 缺少主机或 UUID")
	}
	q := u.Query()
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	name, _ := url.QueryUnescape(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("TUIC %s:%d", u.Hostname(), portNum)
	}
	return Profile{
		ID:         newID(),
		Name:       name,
		Protocol:   "tuic",
		Server:     u.Hostname(),
		ServerPort: uint16(portNum),
		UUID:       uuid,
		Password:   pass,
		SNI:        sni,
		TLSEnabled: true,
		Insecure:   q.Get("allow_insecure") == "1" || q.Get("insecure") == "1",
		RemoteDNS:  "https://1.1.1.1/dns-query",
	}, nil
}

func parseShadowsocksURI(raw string) (Profile, error) {
	body := strings.TrimSpace(raw[len("ss://"):])
	name := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		name, _ = url.QueryUnescape(body[idx+1:])
		body = body[:idx]
	}
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		body = body[:idx]
	}

	var method, password, host string
	var portNum int

	if strings.Contains(body, "@") {
		at := strings.LastIndexByte(body, '@')
		userInfo := body[:at]
		hostPort := strings.TrimRight(body[at+1:], "/")
		if !strings.Contains(userInfo, ":") {
			decoded, err := decodeBase64Flexible(userInfo)
			if err != nil {
				return Profile{}, err
			}
			userInfo = decoded
		}
		mp := strings.SplitN(userInfo, ":", 2)
		if len(mp) != 2 {
			return Profile{}, fmt.Errorf("Shadowsocks 凭据格式无效")
		}
		method, password = mp[0], mp[1]
		h, pStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			return Profile{}, err
		}
		host = h
		portNum, err = strconv.Atoi(pStr)
		if err != nil {
			return Profile{}, err
		}
	} else {
		decoded, err := decodeBase64Flexible(body)
		if err != nil {
			return Profile{}, err
		}
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return Profile{}, fmt.Errorf("Shadowsocks Base64 缺少 @ 分隔符")
		}
		mp := strings.SplitN(decoded[:at], ":", 2)
		if len(mp) != 2 {
			return Profile{}, fmt.Errorf("Shadowsocks 凭据格式无效")
		}
		method, password = mp[0], mp[1]
		h, pStr, err := net.SplitHostPort(strings.TrimRight(decoded[at+1:], "/"))
		if err != nil {
			return Profile{}, err
		}
		host = h
		portNum, err = strconv.Atoi(pStr)
		if err != nil {
			return Profile{}, err
		}
	}

	if name == "" {
		name = fmt.Sprintf("SS %s:%d", host, portNum)
	}
	return Profile{
		ID:         newID(),
		Name:       name,
		Protocol:   "shadowsocks",
		Server:     host,
		ServerPort: uint16(portNum),
		Method:     method,
		Password:   password,
		RemoteDNS:  "https://1.1.1.1/dns-query",
	}, nil
}

func parseClashYAMLProxies(raw string) []Profile {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Proxies) == 0 {
		return nil
	}

	var out []Profile
	for _, m := range doc.Proxies {
		typ := strings.ToLower(anyString(m["type"]))
		server := anyString(m["server"])
		portNum := anyInt(m["port"])
		if server == "" || portNum <= 0 || portNum > 65535 {
			continue
		}

		wsOpts := anyMap(m["ws-opts"])
		wsHeaders := anyMap(wsOpts["headers"])
		grpcOpts := anyMap(m["grpc-opts"])
		realityOpts := anyMap(m["reality-opts"])

		wsHost := anyString(wsHeaders["Host"])
		if wsHost == "" {
			wsHost = anyString(wsHeaders["host"])
		}
		if wsHost == "" {
			wsHost = anyString(m["host"])
		}
		wsPath := defaultString(anyString(wsOpts["path"]), anyString(m["path"]))
		grpcService := defaultString(anyString(grpcOpts["grpc-service-name"]), anyString(m["grpc-service-name"]))

		p := Profile{
			ID:               newID(),
			Name:             anyString(m["name"]),
			Server:           server,
			ServerPort:       uint16(portNum),
			Insecure:         anyBool(m["skip-cert-verify"]),
			Network:          defaultString(strings.ToLower(anyString(m["network"])), "tcp"),
			WSPath:           wsPath,
			WSHost:           wsHost,
			GRPCServiceName:  grpcService,
			Flow:             anyString(m["flow"]),
			RealityPublicKey: anyString(realityOpts["public-key"]),
			RealityShortID:   anyString(realityOpts["short-id"]),
			Fingerprint:      anyString(m["client-fingerprint"]),
			RemoteDNS:        "https://1.1.1.1/dns-query",
		}

		switch typ {
		case "vless":
			uuid := anyString(m["uuid"])
			if uuid == "" {
				continue
			}
			p.Protocol = "vless"
			p.UUID = uuid
			if tlsVal, hasTLS := m["tls"]; hasTLS {
				p.TLSEnabled = anyBool(tlsVal)
			} else {
				p.TLSEnabled = true
			}
			p.SNI = defaultString(anyString(m["servername"]), defaultString(anyString(m["sni"]), server))
		case "vmess":
			uuid := anyString(m["uuid"])
			if uuid == "" {
				continue
			}
			p.Protocol = "vmess"
			p.UUID = uuid
			p.TLSEnabled = anyBool(m["tls"])
			p.SNI = defaultString(anyString(m["servername"]), defaultString(anyString(m["sni"]), server))
		case "trojan":
			pass := anyString(m["password"])
			if pass == "" {
				continue
			}
			p.Protocol = "trojan"
			p.Password = pass
			p.TLSEnabled = true
			p.SNI = defaultString(anyString(m["sni"]), defaultString(anyString(m["servername"]), server))
		case "hysteria2", "hy2":
			pass := defaultString(anyString(m["password"]), anyString(m["auth-str"]))
			if pass == "" {
				continue
			}
			p.Protocol = "hysteria2"
			p.Password = pass
			p.TLSEnabled = true
			p.SNI = defaultString(anyString(m["sni"]), defaultString(anyString(m["servername"]), server))
			p.Obfs = anyString(m["obfs"])
			p.ObfsPassword = anyString(m["obfs-password"])
		case "tuic":
			uuid := anyString(m["uuid"])
			if uuid == "" {
				continue
			}
			p.Protocol = "tuic"
			p.UUID = uuid
			p.Password = anyString(m["password"])
			p.TLSEnabled = true
			p.SNI = defaultString(anyString(m["sni"]), defaultString(anyString(m["servername"]), server))
		case "ss", "shadowsocks":
			p.Protocol = "shadowsocks"
			p.Method = defaultString(anyString(m["cipher"]), anyString(m["method"]))
			p.Password = anyString(m["password"])
		case "wireguard":
			priv := anyString(m["private-key"])
			pub := anyString(m["public-key"])
			if priv == "" || pub == "" {
				continue
			}
			p.Protocol = "wireguard"
			p.WGPrivateKey = priv
			p.WGPeerPublicKey = pub
			p.WGPresharedKey = anyString(m["pre-shared-key"])
			p.WGLocalAddress = anyString(m["ip"])
			if p.WGLocalAddress != "" && !strings.Contains(p.WGLocalAddress, "/") {
				p.WGLocalAddress += "/32"
			}
		default:
			continue
		}

		normalizeProfile(&p)
		out = append(out, p)
	}
	return out
}

func anyMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func parseWireGuardConf(raw string) (Profile, error) {
	p := Profile{
		ID:             newID(),
		Name:           "WireGuard 导入节点",
		Protocol:       "wireguard",
		WGLocalAddress: "10.66.66.2/32",
		RemoteDNS:      "https://1.1.1.1/dns-query",
	}
	section := ""
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])

		switch section {
		case "interface":
			switch k {
			case "privatekey":
				p.WGPrivateKey = v
			case "address":
				for _, addr := range strings.Split(v, ",") {
					addr = strings.TrimSpace(addr)
					if !strings.Contains(addr, ":") && addr != "" {
						p.WGLocalAddress = addr
						break
					}
				}
			}
		case "peer":
			switch k {
			case "publickey":
				p.WGPeerPublicKey = v
			case "presharedkey":
				p.WGPresharedKey = v
			case "endpoint":
				h, portStr, err := net.SplitHostPort(v)
				if err == nil {
					p.Server = h
					if pn, err := strconv.Atoi(portStr); err == nil {
						p.ServerPort = uint16(pn)
					}
				}
			}
		}
	}
	if p.Server == "" || p.WGPrivateKey == "" || p.WGPeerPublicKey == "" {
		return Profile{}, fmt.Errorf("WireGuard .conf 缺少 Endpoint、PrivateKey 或 PublicKey")
	}
	p.Name = fmt.Sprintf("WG %s:%d", p.Server, p.ServerPort)
	return p, nil
}

func parseJSONConfig(data []byte) ([]Profile, error) {
	var arr []Profile
	if err := json.Unmarshal(data, &arr); err == nil && len(arr) > 0 && arr[0].Server != "" {
		for i := range arr {
			normalizeProfile(&arr[i])
		}
		return arr, nil
	}

	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &sbDoc); err == nil && len(sbDoc.Outbounds) > 0 {
		var list []Profile
		for _, ob := range sbDoc.Outbounds {
			if p, ok := outboundMapToProfile(ob); ok {
				list = append(list, p)
			}
		}
		if len(list) > 0 {
			return list, nil
		}
	}

	var single Profile
	if err := json.Unmarshal(data, &single); err == nil && single.Server != "" && single.Protocol != "" {
		normalizeProfile(&single)
		return []Profile{single}, nil
	}
	var singleMap map[string]any
	if err := json.Unmarshal(data, &singleMap); err == nil {
		if p, ok := outboundMapToProfile(singleMap); ok {
			return []Profile{p}, nil
		}
	}
	return nil, fmt.Errorf("JSON 中未找到支持的代理节点")
}

func outboundMapToProfile(ob map[string]any) (Profile, bool) {
	typ := strings.ToLower(anyString(ob["type"]))
	if typ == "" {
		typ = strings.ToLower(anyString(ob["protocol"]))
	}
	server := anyString(ob["server"])
	portNum := anyInt(ob["server_port"])
	if portNum <= 0 {
		portNum = anyInt(ob["port"])
	}
	tag := anyString(ob["tag"])
	if tag == "" {
		tag = anyString(ob["name"])
	}
	if server == "" || portNum <= 0 || portNum > 65535 {
		return Profile{}, false
	}

	tlsObj, _ := ob["tls"].(map[string]any)
	transObj, _ := ob["transport"].(map[string]any)
	hdrObj, _ := transObj["headers"].(map[string]any)

	p := Profile{
		ID:         newID(),
		Name:       tag,
		Protocol:   typ,
		Server:     server,
		ServerPort: uint16(portNum),
		SNI:        defaultString(anyString(tlsObj["server_name"]), server),
		Insecure:   anyBool(tlsObj["insecure"]),
		Network:    defaultString(strings.ToLower(anyString(transObj["type"])), "tcp"),
		WSPath:     anyString(transObj["path"]),
		WSHost:     anyString(hdrObj["Host"]),
		RemoteDNS:  "https://1.1.1.1/dns-query",
	}

	switch typ {
	case "vless":
		p.UUID = anyString(ob["uuid"])
		p.TLSEnabled = tlsObj == nil || tlsObj["enabled"] != false
		if p.UUID == "" {
			return Profile{}, false
		}
	case "vmess":
		p.UUID = anyString(ob["uuid"])
		p.TLSEnabled = anyBool(tlsObj["enabled"])
		if p.UUID == "" {
			return Profile{}, false
		}
	case "trojan":
		p.Password = anyString(ob["password"])
		p.TLSEnabled = true
		if p.Password == "" {
			return Profile{}, false
		}
	case "hysteria2", "hy2":
		p.Protocol = "hysteria2"
		p.Password = anyString(ob["password"])
		p.TLSEnabled = true
		if obfsObj, ok := ob["obfs"].(map[string]any); ok {
			p.Obfs = anyString(obfsObj["type"])
			p.ObfsPassword = anyString(obfsObj["password"])
		}
		if p.Password == "" {
			return Profile{}, false
		}
	case "tuic":
		p.Protocol = "tuic"
		p.UUID = anyString(ob["uuid"])
		p.Password = anyString(ob["password"])
		p.TLSEnabled = true
		if p.UUID == "" {
			return Profile{}, false
		}
	case "shadowsocks", "ss":
		p.Protocol = "shadowsocks"
		p.Method = defaultString(anyString(ob["method"]), anyString(ob["cipher"]))
		p.Password = anyString(ob["password"])
	case "wireguard":
		p.WGPrivateKey = anyString(ob["private_key"])
		p.WGPeerPublicKey = anyString(ob["peer_public_key"])
		p.WGPresharedKey = anyString(ob["pre_shared_key"])
		if addrs, ok := ob["local_address"].([]any); ok && len(addrs) > 0 {
			p.WGLocalAddress = anyString(addrs[0])
		}
		if p.WGPrivateKey == "" || p.WGPeerPublicKey == "" {
			return Profile{}, false
		}
	default:
		return Profile{}, false
	}

	normalizeProfile(&p)
	return p, true
}

func normalizeProfile(p *Profile) {
	if p.ID == "" {
		p.ID = newID()
	}
	if p.Name == "" {
		p.Name = fmt.Sprintf("%s %s:%d", strings.ToUpper(p.Protocol), p.Server, p.ServerPort)
	}
	if p.RemoteDNS == "" {
		p.RemoteDNS = "https://1.1.1.1/dns-query"
	}
}

func decodeBase64Flexible(s string) (string, error) {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(clean); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("invalid base64 payload")
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func anyString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	default:
		return fmt.Sprintf("%v", x)
	}
}

func anyInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func anyBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true") || x == "1"
	default:
		return false
	}
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func StorePath() (string, error) {
	appData := os.Getenv("AEGIS_DATA_DIR")
	if appData == "" {
		var err error
		appData, err = os.UserConfigDir()
		if err != nil {
			return "", err
		}
	}
	dir := filepath.Join(appData, "AegisTUN")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "profiles.json"), nil
}

func LoadStore() (StoreData, error) {
	path, err := StorePath()
	if err != nil {
		return StoreData{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return StoreData{Profiles: []Profile{}, Subscriptions: []Subscription{}}, nil
		}
		return StoreData{}, err
	}
	var store StoreData
	if err := json.Unmarshal(data, &store); err == nil && (store.Profiles != nil || store.Subscriptions != nil) {
		if store.Profiles == nil {
			store.Profiles = []Profile{}
		}
		if store.Subscriptions == nil {
			store.Subscriptions = []Subscription{}
		}
		return store, nil
	}
	var legacy []Profile
	if err := json.Unmarshal(data, &legacy); err == nil {
		return StoreData{Profiles: legacy, Subscriptions: []Subscription{}}, nil
	}
	return StoreData{Profiles: []Profile{}, Subscriptions: []Subscription{}}, nil
}

func SaveStore(store StoreData) error {
	path, err := StorePath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
