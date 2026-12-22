//go:build windows || linux

package diaglog

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

const (
	maxLogBytes = 2 << 20 // 2 MB 单文件轮转上限
)

var (
	mu        sync.Mutex
	component = "core"
	logPath   string
)

func resolveLogPath() string {
	appData := os.Getenv("AEGIS_DATA_DIR")
	if appData == "" {
		if d, err := os.UserConfigDir(); err == nil && d != "" {
			appData = d
		} else {
			appData = os.TempDir()
		}
	}
	dir := filepath.Join(appData, "AegisTUN")
	_ = os.MkdirAll(dir, 0o700)
	return filepath.Join(dir, "aegistun.log")
}

// Init 初始化诊断日志模块并标记当前进程角色（supervisor / core / ui / android）
func Init(role string) string {
	mu.Lock()
	defer mu.Unlock()
	if strings.TrimSpace(role) != "" {
		component = strings.TrimSpace(role)
	}
	if logPath == "" {
		logPath = resolveLogPath()
	}
	return logPath
}

// LogPath 返回当前日志文件的完整本地路径
func LogPath() string {
	mu.Lock()
	defer mu.Unlock()
	if logPath == "" {
		logPath = resolveLogPath()
	}
	return logPath
}

func writeEntry(level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	msg = strings.ReplaceAll(msg, "\r\n", " | ")
	msg = strings.ReplaceAll(msg, "\n", " | ")
	line := fmt.Sprintf("%s [%s][%s] %s\n",
		time.Now().Format("2006-01-02 15:04:05.000"),
		level,
		component,
		msg,
	)

	mu.Lock()
	defer mu.Unlock()

	if logPath == "" {
		logPath = resolveLogPath()
	}
	rotateIfNeededLocked(logPath)
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func rotateIfNeededLocked(p string) {
	fi, err := os.Stat(p)
	if err != nil || fi.Size() < maxLogBytes {
		return
	}
	backup := p + ".1"
	_ = os.Remove(backup)
	_ = os.Rename(p, backup)
}

func Infof(format string, args ...any) {
	writeEntry("INFO", format, args...)
}

func Warnf(format string, args ...any) {
	writeEntry("WARN", format, args...)
}

func Errorf(format string, args ...any) {
	writeEntry("ERR ", format, args...)
}

// LogPanic 记录未捕获的 panic 及其完整调用栈到本地轮转日志
func LogPanic(r any) {
	stack := string(debug.Stack())
	writeEntry("PANIC", "recovered panic: %v | stack: %s", r, stack)
}

// TailLines 读取最近 maxLines 行日志（供本机控制面板“运行日志”弹窗展示与故障排查）
func TailLines(maxLines int) ([]string, string) {
	if maxLines <= 0 {
		maxLines = 150
	}
	if maxLines > 500 {
		maxLines = 500
	}

	mu.Lock()
	if logPath == "" {
		logPath = resolveLogPath()
	}
	p := logPath
	mu.Unlock()

	data, err := os.ReadFile(p)
	if err != nil {
		return []string{}, p
	}
	rawLines := strings.Split(strings.TrimRight(string(data), "\r\n"), "\n")
	if len(rawLines) == 1 && rawLines[0] == "" {
		return []string{}, p
	}
	if len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
	}
	out := make([]string, 0, len(rawLines))
	for _, l := range rawLines {
		trimmed := strings.TrimRight(l, "\r")
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out, p
}
