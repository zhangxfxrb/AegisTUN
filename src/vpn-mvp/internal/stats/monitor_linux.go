//go:build linux

package stats

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type Monitor struct {
	mu       sync.RWMutex
	latest   SpeedSnapshot
	cancelFn context.CancelFunc
	totalRx  atomic.Uint64
	totalTx  atomic.Uint64
}

func NewMonitor() *Monitor {
	return &Monitor{}
}

func (m *Monitor) AddTx(n uint64) {
	m.totalTx.Add(n)
}

func (m *Monitor) AddRx(n uint64) {
	m.totalRx.Add(n)
}

func (m *Monitor) Start(_ uint64, onSample func(SpeedSnapshot)) {
	m.Stop()
	m.totalRx.Store(0)
	m.totalTx.Store(0)
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancelFn = cancel
	m.mu.Unlock()

	go func() {
		var prevRx, prevTx uint64
		lastTime := time.Now()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				curRx := m.totalRx.Load()
				curTx := m.totalTx.Load()
				elapsed := now.Sub(lastTime).Seconds()
				if elapsed <= 0 {
					elapsed = 1
				}
				var deltaRx, deltaTx uint64
				if curRx >= prevRx {
					deltaRx = curRx - prevRx
				}
				if curTx >= prevTx {
					deltaTx = curTx - prevTx
				}
				snap := SpeedSnapshot{
					UploadBps:   uint64(float64(deltaTx) / elapsed),
					DownloadBps: uint64(float64(deltaRx) / elapsed),
					TotalTx:     curTx,
					TotalRx:     curRx,
					Timestamp:   now.UnixMilli(),
				}
				prevRx = curRx
				prevTx = curTx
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
