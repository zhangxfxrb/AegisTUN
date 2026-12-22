package stats

// SpeedSnapshot 实时速率快照（单位：字节/秒 & 累计字节）
type SpeedSnapshot struct {
	UploadBps   uint64 `json:"upload_bps"`
	DownloadBps uint64 `json:"download_bps"`
	TotalTx     uint64 `json:"total_tx"`
	TotalRx     uint64 `json:"total_rx"`
	Timestamp   int64  `json:"timestamp"`
}
