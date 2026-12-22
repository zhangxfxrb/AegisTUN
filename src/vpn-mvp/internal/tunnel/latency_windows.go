//go:build windows

package tunnel

import (
	"context"
	"encoding/binary"
	"os/exec"
	"regexp"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const winIPUnicastIf = 31 // IP_UNICAST_IF (ws2ipdef.h)

var pingTimeRe = regexp.MustCompile(`(?i)([=<])\s*(\d+)\s*ms\b`)

func bindSocketToInterfaceControl(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	if ifIndex == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			var idxBytes [4]byte
			binary.BigEndian.PutUint32(idxBytes[:], ifIndex)
			sockErr = windows.Setsockopt(
				windows.Handle(fd),
				windows.IPPROTO_IP,
				winIPUnicastIf,
				&idxBytes[0],
				int32(unsafe.Sizeof(idxBytes)),
			)
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return sockErr
	}
}

func probeICMPWindows(ctx context.Context, host string) (int64, bool) {
	pingCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(pingCtx, "ping.exe", "-4", "-n", "1", "-w", "2000", host)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	out, err := cmd.Output()
	if err != nil {
		return -1, false
	}
	matches := pingTimeRe.FindStringSubmatch(string(out))
	if len(matches) < 3 {
		return -1, false
	}
	val, err := strconv.ParseInt(matches[2], 10, 64)
	if err != nil {
		return -1, false
	}
	if val < 1 {
		val = 1
	}
	return val, true
}
