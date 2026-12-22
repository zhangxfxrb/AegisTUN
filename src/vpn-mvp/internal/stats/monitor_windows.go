//go:build windows

package stats

import (
	"context"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type Monitor struct {
	mu       sync.RWMutex
	latest   SpeedSnapshot
	cancelFn context.CancelFunc
}

func NewMonitor() *Monitor {
	return &Monitor{}
}

// Start 每秒轮询指定 Wintun 虚拟网卡的 MIB_IF_ROW2 字节计数器，并通过回调实时推送增量速率
func (m *Monitor) Start(tunLuid uint64, onSample func(SpeedSnapshot)) {
	m.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancelFn = cancel
	m.mu.Unlock()

	go func() {
		luid := winipcfg.LUID(tunLuid)
		var prevIn, prevOut uint64
		var lastTime time.Time

		// 采集基准点
		if row, err := luid.Interface(); err == nil {
			prevIn = row.InOctets
			prevOut = row.OutOctets
			lastTime = time.Now()
		}

		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				row, err := luid.Interface()
				if err != nil {
					continue
				}
				elapsed := now.Sub(lastTime).Seconds()
				if elapsed <= 0 {
					elapsed = 1
				}

				// 关键方向说明（Windows 内核视角下的 TUN 虚拟网卡）：
				// OutOctets = OS 写入 TUN 的流量 -> VPN 加密上传至服务器 = 上传速率 (Upload)
				// InOctets  = VPN 解密写回 TUN 的流量 -> OS 接收 = 下载速率 (Download)
				var deltaTx, deltaRx uint64
				if row.OutOctets >= prevOut {
					deltaTx = row.OutOctets - prevOut
				}
				if row.InOctets >= prevIn {
					deltaRx = row.InOctets - prevIn
				}

				snap := SpeedSnapshot{
					UploadBps:   uint64(float64(deltaTx) / elapsed),
					DownloadBps: uint64(float64(deltaRx) / elapsed),
					TotalTx:     row.OutOctets,
					TotalRx:     row.InOctets,
					Timestamp:   now.UnixMilli(),
				}

				prevIn = row.InOctets
				prevOut = row.OutOctets
				lastTime = now

				m.mu.Lock()
				m.latest = snap
				m.mu.Unlock()

				if onSample != nil {
					onSample(snap)
				}
			}
		}
	}()
}

func (m *Monitor) Stop() {
	m.mu.Lock()
	if m.cancelFn != nil {
		m.cancelFn()
		m.cancelFn = nil
	}
	m.latest = SpeedSnapshot{}
	m.mu.Unlock()
}

func (m *Monitor) Latest() SpeedSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.latest
}
