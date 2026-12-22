//go:build linux

package tunnel

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

var linuxPingTimeRe = regexp.MustCompile(`(?i)time=([0-9]+(?:\.[0-9]+)?)\s*ms`)

func bindSocketToInterfaceControl(_ uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}

func probeICMPWindows(ctx context.Context, host string) (int64, bool) {
	pingCtx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(pingCtx, "/system/bin/ping", "-c", "1", "-W", "2", host)
	out, err := cmd.Output()
	if err != nil {
		return -1, false
	}
	matches := linuxPingTimeRe.FindStringSubmatch(string(out))
	if len(matches) < 2 {
		return -1, false
	}
	fval, err := strconv.ParseFloat(matches[1], 64)
	if err != nil {
		return -1, false
	}
	val := int64(fval + 0.5)
	if val < 1 {
		val = 1
	}
	return val, true
}
