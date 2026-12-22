//go:build windows || linux

package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed rules/geoip-cn.srs rules/geosite-cn.srs
var cnRuleAssets embed.FS

const (
	minValidSRSBytes = 4096
	maxValidSRSBytes = 15 << 20 // 15 MB 上限
)

var (
	geoipCNMirrors = []struct {
		name string
		url  string
	}{
		{"GitHub Raw", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"},
		{"jsDelivr CF", "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs"},
		{"jsDelivr Fastly", "https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs"},
	}
	geositeCNMirrors = []struct {
		name string
		url  string
	}{
		{"GitHub Raw", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"},
		{"jsDelivr CF", "https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs"},
		{"jsDelivr Fastly", "https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs"},
	}

	rulesUpdateMu sync.Mutex
)

// CNRulesInfo 描述本地中国大陆分流规则集（geoip-cn.srs / geosite-cn.srs）的来源、更新时间与校验摘要
type CNRulesInfo struct {
	Source        string `json:"source"` // "embedded" | "remote"
	UpdatedAt     int64  `json:"updated_at"`
	GeoIPSize     int64  `json:"geoip_size"`
	GeoSiteSize   int64  `json:"geosite_size"`
	GeoIPSHA256   string `json:"geoip_sha256,omitempty"`
	GeoSiteSHA256 string `json:"geosite_sha256,omitempty"`
	Mirror        string `json:"mirror,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

func resolveCNRulesDir() (string, error) {
	baseDir := os.Getenv("AEGIS_DATA_DIR")
	if baseDir == "" {
		var dirErr error
		baseDir, dirErr = os.UserConfigDir()
		if dirErr != nil || baseDir == "" {
			baseDir = os.TempDir()
		}
	}
	rulesDir := filepath.Join(baseDir, "AegisTUN", "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		return "", fmt.Errorf("创建分流规则目录失败: %w", err)
	}
	return rulesDir, nil
}

// isValidSRS 校验 sing-box 二进制规则集魔数（"SRS" + 版本号 1..3）与合理体积，防止误写 HTML 错页或损坏文件
func isValidSRS(data []byte) bool {
	if len(data) < minValidSRSBytes || len(data) > maxValidSRSBytes {
		return false
	}
	return data[0] == 'S' && data[1] == 'R' && data[2] == 'S' && data[3] >= 1 && data[3] <= 3
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeFileAtomic(targetPath string, data []byte) error {
	tmpPath := targetPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return os.WriteFile(targetPath, data, 0o600)
	}
	return nil
}

func loadRulesMeta(rulesDir string) CNRulesInfo {
	var meta CNRulesInfo
	raw, err := os.ReadFile(filepath.Join(rulesDir, "rules-meta.json"))
	if err == nil {
		_ = json.Unmarshal(raw, &meta)
	}
	return meta
}

func saveRulesMeta(rulesDir string, meta CNRulesInfo) {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(filepath.Join(rulesDir, "rules-meta.json"), raw)
}

// EnsureCNRuleSets 确保本地缓存目录中存在可用的中国大陆 IP/域名规则集（geoip-cn.srs、geosite-cn.srs）：
// - 若本地已存在通过在线更新获取且校验合法的规则文件，直接沿用（绝不回退覆盖）；
// - 若首次启动或文件缺失/损坏，自动解压内置离线规则兜底，保证无网/受限网络也能秒启。
func EnsureCNRuleSets() (geoipPath string, geositePath string, err error) {
	rulesDir, err := resolveCNRulesDir()
	if err != nil {
		return "", "", err
	}

	geoipPath, err = ensureRuleFile("rules/geoip-cn.srs", filepath.Join(rulesDir, "geoip-cn.srs"))
	if err != nil {
		return "", "", err
	}
	geositePath, err = ensureRuleFile("rules/geosite-cn.srs", filepath.Join(rulesDir, "geosite-cn.srs"))
	if err != nil {
		return "", "", err
	}
	return geoipPath, geositePath, nil
}

func ensureRuleFile(assetPath, targetPath string) (string, error) {
	if existing, err := os.ReadFile(targetPath); err == nil && isValidSRS(existing) {
		return targetPath, nil
	}
	data, err := cnRuleAssets.ReadFile(assetPath)
	if err != nil {
		return "", fmt.Errorf("读取内置规则 %s 失败: %w", assetPath, err)
	}
	if err := writeFileAtomic(targetPath, data); err != nil {
		return "", fmt.Errorf("写入规则文件 %s 失败: %w", targetPath, err)
	}
	return targetPath, nil
}

// GetCNRulesInfo 返回当前生效的本地中国分流规则集状态（自动先确保规则已解压）
func GetCNRulesInfo() CNRulesInfo {
	geoipPath, geositePath, err := EnsureCNRuleSets()
	if err != nil {
		return CNRulesInfo{Source: "embedded", LastError: err.Error()}
	}
	rulesDir := filepath.Dir(geoipPath)
	meta := loadRulesMeta(rulesDir)

	geoipData, _ := os.ReadFile(geoipPath)
	geositeData, _ := os.ReadFile(geositePath)
	geoipSum := sha256Hex(geoipData)
	geositeSum := sha256Hex(geositeData)

	embIP, _ := cnRuleAssets.ReadFile("rules/geoip-cn.srs")
	embSite, _ := cnRuleAssets.ReadFile("rules/geosite-cn.srs")
	isSameAsEmbedded := geoipSum == sha256Hex(embIP) && geositeSum == sha256Hex(embSite)

	if meta.Source == "" {
		if isSameAsEmbedded {
			meta.Source = "embedded"
		} else {
			meta.Source = "remote"
		}
	}
	meta.GeoIPSize = int64(len(geoipData))
	meta.GeoSiteSize = int64(len(geositeData))
	meta.GeoIPSHA256 = geoipSum
	meta.GeoSiteSHA256 = geositeSum
	return meta
}

func downloadRuleFromMirrors(ctx context.Context, mirrors []struct{ name, url string }) ([]byte, string, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	var errs []string
	for _, m := range mirrors {
		reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, m.url, nil)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", m.name, err))
			continue
		}
		req.Header.Set("User-Agent", "AegisTUN-RuleUpdater/1.0")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", m.name, err))
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxValidSRSBytes+1))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", m.name, readErr))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			errs = append(errs, fmt.Sprintf("%s: HTTP %d", m.name, resp.StatusCode))
			continue
		}
		if !isValidSRS(data) {
			errs = append(errs, fmt.Sprintf("%s: 非法 SRS 规则格式 (%d B)", m.name, len(data)))
			continue
		}
		return data, m.name, nil
	}
	return nil, "", fmt.Errorf("所有规则镜像拉取失败: %s", strings.Join(errs, "; "))
}

// UpdateCNRuleSets 从官方 SagerNet 规则仓库/CDN 镜像在线拉取最新的 geoip-cn.srs 与 geosite-cn.srs，
// 完整校验合法后再原子替换本地文件；若拉取失败则保留原规则不受影响。
// 返回值 changed 表示规则内容摘要是否实际发生变化。
func UpdateCNRuleSets(ctx context.Context) (CNRulesInfo, bool, error) {
	rulesUpdateMu.Lock()
	defer rulesUpdateMu.Unlock()

	geoipPath, geositePath, err := EnsureCNRuleSets()
	if err != nil {
		return CNRulesInfo{}, false, err
	}
	rulesDir := filepath.Dir(geoipPath)
	oldIP, _ := os.ReadFile(geoipPath)
	oldSite, _ := os.ReadFile(geositePath)
	oldIPSum := sha256Hex(oldIP)
	oldSiteSum := sha256Hex(oldSite)

	newIP, mirrorIP, err := downloadRuleFromMirrors(ctx, geoipCNMirrors)
	if err != nil {
		meta := GetCNRulesInfo()
		meta.LastError = err.Error()
		saveRulesMeta(rulesDir, meta)
		return meta, false, fmt.Errorf("更新 geoip-cn.srs 失败: %w", err)
	}
	newSite, mirrorSite, err := downloadRuleFromMirrors(ctx, geositeCNMirrors)
	if err != nil {
		meta := GetCNRulesInfo()
		meta.LastError = err.Error()
		saveRulesMeta(rulesDir, meta)
		return meta, false, fmt.Errorf("更新 geosite-cn.srs 失败: %w", err)
	}

	newIPSum := sha256Hex(newIP)
	newSiteSum := sha256Hex(newSite)
	changed := newIPSum != oldIPSum || newSiteSum != oldSiteSum

	if changed {
		if err := writeFileAtomic(geoipPath, newIP); err != nil {
			return GetCNRulesInfo(), false, fmt.Errorf("原子写入 geoip-cn.srs 失败: %w", err)
		}
		if err := writeFileAtomic(geositePath, newSite); err != nil {
			return GetCNRulesInfo(), false, fmt.Errorf("原子写入 geosite-cn.srs 失败: %w", err)
		}
	}

	mirrorLabel := mirrorIP
	if mirrorSite != "" && mirrorSite != mirrorIP {
		mirrorLabel = mirrorIP + " / " + mirrorSite
	}
	meta := CNRulesInfo{
		Source:        "remote",
		UpdatedAt:     time.Now().UnixMilli(),
		GeoIPSize:     int64(len(newIP)),
		GeoSiteSize:   int64(len(newSite)),
		GeoIPSHA256:   newIPSum,
		GeoSiteSHA256: newSiteSum,
		Mirror:        mirrorLabel,
		LastError:     "",
	}
	saveRulesMeta(rulesDir, meta)
	return meta, changed, nil
}
