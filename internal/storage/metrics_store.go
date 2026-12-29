package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

type NodeMetricPoint struct {
	TS            int64   `json:"ts"`
	NodeID        string  `json:"node_id,omitempty"`
	CPU           float64 `json:"cpu"`
	CPUMax        float64 `json:"cpu_max,omitempty"`
	MemPct        float64 `json:"mem_pct"`
	MemMax        float64 `json:"mem_max,omitempty"`
	MemUsed       uint64  `json:"mem_used"`
	MemTotal      uint64  `json:"mem_total"`
	DiskPct       float64 `json:"disk_pct"`
	DiskUsed      uint64  `json:"disk_used"`
	DiskTotal     uint64  `json:"disk_total"`
	NetRxRate     uint64  `json:"net_rx_rate"`
	NetTxRate     uint64  `json:"net_tx_rate"`
	DiskReadRate  uint64  `json:"disk_read_rate"`
	DiskWriteRate uint64  `json:"disk_write_rate"`
	Load1         float64 `json:"load1"`
	TCPConns      int     `json:"tcp_conns"`
	MeshRTTMs     float64 `json:"mesh_rtt_ms"`
	WSSRTTMs      float64 `json:"wss_rtt_ms"`
}

type NodeTrafficQuotaRecord struct {
	NodeID          string    `json:"node_id"`
	Enabled         bool      `json:"enabled"`
	ResetDay        int       `json:"reset_day"`        // 1..28
	Direction       string    `json:"direction"`        // both | tx | rx | max
	LimitBytes      uint64    `json:"limit_bytes"`      // monthly quota in bytes
	WarnPct         float64   `json:"warn_pct"`         // default 80
	CritPct         float64   `json:"crit_pct"`         // default 95
	AutoPauseProxy  bool      `json:"auto_pause_proxy"` // pause enabled proxies at >= auto_pause_pct
	AutoPausePct    float64   `json:"auto_pause_pct"`   // default 100 (editable, e.g. 90 / 95 / 98 / 100)
	CycleKey        string    `json:"cycle_key"`        // e.g. 2026-12
	LastRawRx       uint64    `json:"last_raw_rx"`
	LastRawTx       uint64    `json:"last_raw_tx"`
	AccRx           uint64    `json:"acc_rx"`
	AccTx           uint64    `json:"acc_tx"`
	WarnSentCycle   string    `json:"warn_sent_cycle"`
	CritSentCycle   string    `json:"crit_sent_cycle"`
	PausedCycle     string    `json:"paused_cycle"`
	PausedProtocols []string  `json:"paused_protocols"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// EffectiveAutoPausePct returns the configured auto-pause threshold percentage (defaults to 100%).
func (q NodeTrafficQuotaRecord) EffectiveAutoPausePct() float64 {
	if q.AutoPausePct > 0 && q.AutoPausePct <= 200 {
		return q.AutoPausePct
	}
	return 100
}

// UsedBytes returns the counted bytes for the configured billing direction.
func (q NodeTrafficQuotaRecord) UsedBytes() uint64 {
	switch strings.ToLower(strings.TrimSpace(q.Direction)) {
	case "tx":
		return q.AccTx
	case "rx":
		return q.AccRx
	case "max":
		if q.AccTx >= q.AccRx {
			return q.AccTx
		}
		return q.AccRx
	default:
		return q.AccRx + q.AccTx
	}
}

// UsagePct returns percentage [0..+inf) of quota used.
func (q NodeTrafficQuotaRecord) UsagePct() float64 {
	if q.LimitBytes == 0 {
		return 0
	}
	return math.Round((float64(q.UsedBytes())*100.0/float64(q.LimitBytes))*100) / 100
}

type AlertRuleRecord struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	ScopeNodes     []string  `json:"scope_nodes"` // empty = all agent nodes
	Metric         string    `json:"metric"`      // cpu | mem | disk | load1 | net_rate | mesh_rtt | wss_rtt | offline
	Operator       string    `json:"operator"`    // > | >= | < | <=
	Threshold      float64   `json:"threshold"`
	DurationSec    int       `json:"duration_sec"`
	Severity       string    `json:"severity"` // INFO | WARN | CRITICAL
	CooldownMin    int       `json:"cooldown_min"`
	NotifyRecovery bool      `json:"notify_recovery"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (s *Store) initMetricsAndAlertSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS node_metrics_raw (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node_id TEXT NOT NULL,
	ts INTEGER NOT NULL,
	cpu_pct REAL NOT NULL DEFAULT 0,
	mem_pct REAL NOT NULL DEFAULT 0,
	mem_used INTEGER NOT NULL DEFAULT 0,
	mem_total INTEGER NOT NULL DEFAULT 0,
	disk_pct REAL NOT NULL DEFAULT 0,
	disk_used INTEGER NOT NULL DEFAULT 0,
	disk_total INTEGER NOT NULL DEFAULT 0,
	net_rx_rate INTEGER NOT NULL DEFAULT 0,
	net_tx_rate INTEGER NOT NULL DEFAULT 0,
	disk_read_rate INTEGER NOT NULL DEFAULT 0,
	disk_write_rate INTEGER NOT NULL DEFAULT 0,
	load1 REAL NOT NULL DEFAULT 0,
	tcp_conns INTEGER NOT NULL DEFAULT 0,
	mesh_rtt_ms REAL NOT NULL DEFAULT 0,
	wss_rtt_ms REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_node_metrics_raw_node_ts ON node_metrics_raw(node_id, ts);

CREATE TABLE IF NOT EXISTS node_metrics_hourly (
	node_id TEXT NOT NULL,
	hour_ts INTEGER NOT NULL,
	samples INTEGER NOT NULL DEFAULT 0,
	cpu_avg REAL NOT NULL DEFAULT 0,
	cpu_max REAL NOT NULL DEFAULT 0,
	mem_avg REAL NOT NULL DEFAULT 0,
	mem_max REAL NOT NULL DEFAULT 0,
	mem_used_avg INTEGER NOT NULL DEFAULT 0,
	mem_total INTEGER NOT NULL DEFAULT 0,
	disk_avg REAL NOT NULL DEFAULT 0,
	disk_used_avg INTEGER NOT NULL DEFAULT 0,
	disk_total INTEGER NOT NULL DEFAULT 0,
	net_rx_avg INTEGER NOT NULL DEFAULT 0,
	net_tx_avg INTEGER NOT NULL DEFAULT 0,
	disk_read_avg INTEGER NOT NULL DEFAULT 0,
	disk_write_avg INTEGER NOT NULL DEFAULT 0,
	load1_avg REAL NOT NULL DEFAULT 0,
	tcp_conns_avg REAL NOT NULL DEFAULT 0,
	mesh_rtt_avg REAL NOT NULL DEFAULT 0,
	wss_rtt_avg REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, hour_ts)
);
CREATE INDEX IF NOT EXISTS idx_node_metrics_hourly_ts ON node_metrics_hourly(hour_ts);

CREATE TABLE IF NOT EXISTS node_traffic_quotas (
	node_id TEXT PRIMARY KEY,
	enabled INTEGER NOT NULL DEFAULT 0,
	reset_day INTEGER NOT NULL DEFAULT 1,
	direction TEXT NOT NULL DEFAULT 'both',
	limit_bytes INTEGER NOT NULL DEFAULT 0,
	warn_pct REAL NOT NULL DEFAULT 80,
	crit_pct REAL NOT NULL DEFAULT 95,
	auto_pause_proxy INTEGER NOT NULL DEFAULT 0,
	auto_pause_pct REAL NOT NULL DEFAULT 100,
	cycle_key TEXT NOT NULL DEFAULT '',
	last_raw_rx INTEGER NOT NULL DEFAULT 0,
	last_raw_tx INTEGER NOT NULL DEFAULT 0,
	acc_rx INTEGER NOT NULL DEFAULT 0,
	acc_tx INTEGER NOT NULL DEFAULT 0,
	warn_sent_cycle TEXT NOT NULL DEFAULT '',
	crit_sent_cycle TEXT NOT NULL DEFAULT '',
	paused_cycle TEXT NOT NULL DEFAULT '',
	paused_protocols_json TEXT NOT NULL DEFAULT '[]',
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	scope_nodes_json TEXT NOT NULL DEFAULT '[]',
	metric TEXT NOT NULL,
	operator TEXT NOT NULL DEFAULT '>',
	threshold REAL NOT NULL DEFAULT 0,
	duration_sec INTEGER NOT NULL DEFAULT 60,
	severity TEXT NOT NULL DEFAULT 'WARN',
	cooldown_min INTEGER NOT NULL DEFAULT 30,
	notify_recovery INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Safe idempotent migration for pre-existing databases created before auto_pause_pct existed.
	_, _ = s.db.Exec(`ALTER TABLE node_traffic_quotas ADD COLUMN auto_pause_pct REAL NOT NULL DEFAULT 100`)
	return nil
}

func (s *Store) InsertNodeMetricRaw(pt NodeMetricPoint) error {
	if strings.TrimSpace(pt.NodeID) == "" {
		return nil
	}
	if pt.TS <= 0 {
		pt.TS = time.Now().UTC().Unix()
	}
	_, err := s.db.Exec(`
		INSERT INTO node_metrics_raw (
			node_id, ts, cpu_pct, mem_pct, mem_used, mem_total,
			disk_pct, disk_used, disk_total,
			net_rx_rate, net_tx_rate, disk_read_rate, disk_write_rate,
			load1, tcp_conns, mesh_rtt_ms, wss_rtt_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		pt.NodeID, pt.TS, pt.CPU, pt.MemPct, int64(pt.MemUsed), int64(pt.MemTotal),
		pt.DiskPct, int64(pt.DiskUsed), int64(pt.DiskTotal),
		int64(pt.NetRxRate), int64(pt.NetTxRate), int64(pt.DiskReadRate), int64(pt.DiskWriteRate),
		pt.Load1, pt.TCPConns, pt.MeshRTTMs, pt.WSSRTTMs,
	)
	return err
}

func (s *Store) QueryNodeMetricsHistory(nodeID, rangeKey string) ([]NodeMetricPoint, error) {
	now := time.Now().UTC().Unix()
	switch strings.ToLower(strings.TrimSpace(rangeKey)) {
	case "1h":
		return s.queryRawMetricsBucketed(nodeID, now-3600, 120)
	case "6h":
		return s.queryRawMetricsBucketed(nodeID, now-6*3600, 180)
	case "24h", "":
		return s.queryRawMetricsBucketed(nodeID, now-24*3600, 240)
	case "7d":
		return s.queryHourlyWithRawTail(nodeID, now-7*86400, 200)
	case "30d":
		return s.queryHourlyWithRawTail(nodeID, now-30*86400, 240)
	default:
		return s.queryRawMetricsBucketed(nodeID, now-24*3600, 240)
	}
}

func (s *Store) queryRawMetricsBucketed(nodeID string, sinceTS int64, maxPoints int) ([]NodeMetricPoint, error) {
	rows, err := s.db.Query(`
		SELECT ts, cpu_pct, mem_pct, mem_used, mem_total,
		       disk_pct, disk_used, disk_total,
		       net_rx_rate, net_tx_rate, disk_read_rate, disk_write_rate,
		       load1, tcp_conns, mesh_rtt_ms, wss_rtt_ms
		FROM node_metrics_raw
		WHERE node_id=? AND ts>=?
		ORDER BY ts ASC`, nodeID, sinceTS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]NodeMetricPoint, 0, 128)
	for rows.Next() {
		var pt NodeMetricPoint
		var memUsed, memTotal, diskUsed, diskTotal, rx, tx, dr, dw int64
		if err := rows.Scan(
			&pt.TS, &pt.CPU, &pt.MemPct, &memUsed, &memTotal,
			&pt.DiskPct, &diskUsed, &diskTotal,
			&rx, &tx, &dr, &dw,
			&pt.Load1, &pt.TCPConns, &pt.MeshRTTMs, &pt.WSSRTTMs,
		); err != nil {
			return nil, err
		}
		pt.MemUsed = clampUint64(memUsed)
		pt.MemTotal = clampUint64(memTotal)
		pt.DiskUsed = clampUint64(diskUsed)
		pt.DiskTotal = clampUint64(diskTotal)
		pt.NetRxRate = clampUint64(rx)
		pt.NetTxRate = clampUint64(tx)
		pt.DiskReadRate = clampUint64(dr)
		pt.DiskWriteRate = clampUint64(dw)
		out = append(out, pt)
	}
	return downsampleMetricPoints(out, maxPoints), nil
}

func (s *Store) queryHourlyWithRawTail(nodeID string, sinceTS int64, maxPoints int) ([]NodeMetricPoint, error) {
	rows, err := s.db.Query(`
		SELECT hour_ts, cpu_avg, cpu_max, mem_avg, mem_max, mem_used_avg, mem_total,
		       disk_avg, disk_used_avg, disk_total,
		       net_rx_avg, net_tx_avg, disk_read_avg, disk_write_avg,
		       load1_avg, tcp_conns_avg, mesh_rtt_avg, wss_rtt_avg
		FROM node_metrics_hourly
		WHERE node_id=? AND hour_ts>=?
		ORDER BY hour_ts ASC`, nodeID, sinceTS)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]NodeMetricPoint, 0, 200)
	var lastHourTS int64
	for rows.Next() {
		var pt NodeMetricPoint
		var memUsed, memTotal, diskUsed, diskTotal, rx, tx, dr, dw int64
		var tcpAvg float64
		if err := rows.Scan(
			&pt.TS, &pt.CPU, &pt.CPUMax, &pt.MemPct, &pt.MemMax, &memUsed, &memTotal,
			&pt.DiskPct, &diskUsed, &diskTotal,
			&rx, &tx, &dr, &dw,
			&pt.Load1, &tcpAvg, &pt.MeshRTTMs, &pt.WSSRTTMs,
		); err != nil {
			return nil, err
		}
		pt.MemUsed = clampUint64(memUsed)
		pt.MemTotal = clampUint64(memTotal)
		pt.DiskUsed = clampUint64(diskUsed)
		pt.DiskTotal = clampUint64(diskTotal)
		pt.NetRxRate = clampUint64(rx)
		pt.NetTxRate = clampUint64(tx)
		pt.DiskReadRate = clampUint64(dr)
		pt.DiskWriteRate = clampUint64(dw)
		pt.TCPConns = int(math.Round(tcpAvg))
		lastHourTS = pt.TS
		out = append(out, pt)
	}
	// Append recent raw samples after the last rolled-up hour so the chart is always live up to now.
	tailSince := sinceTS
	if lastHourTS > 0 {
		tailSince = lastHourTS + 3600
	}
	tail, err := s.queryRawMetricsBucketed(nodeID, tailSince, 48)
	if err == nil && len(tail) > 0 {
		out = append(out, tail...)
	}
	return downsampleMetricPoints(out, maxPoints), nil
}

func downsampleMetricPoints(pts []NodeMetricPoint, maxPoints int) []NodeMetricPoint {
	if maxPoints <= 0 || len(pts) <= maxPoints {
		return pts
	}
	step := float64(len(pts)) / float64(maxPoints)
	out := make([]NodeMetricPoint, 0, maxPoints)
	for i := 0; i < maxPoints; i++ {
		start := int(math.Floor(float64(i) * step))
		end := int(math.Floor(float64(i+1) * step))
		if end <= start {
			end = start + 1
		}
		if end > len(pts) {
			end = len(pts)
		}
		chunk := pts[start:end]
		if len(chunk) == 0 {
			continue
		}
		var agg NodeMetricPoint
		n := float64(len(chunk))
		last := chunk[len(chunk)-1]
		agg.TS = last.TS
		agg.MemTotal = last.MemTotal
		agg.DiskTotal = last.DiskTotal
		var sumMemUsed, sumDiskUsed, sumRx, sumTx, sumDR, sumDW uint64
		var sumTCP int
		var rttMeshCnt, rttWSSCnt int
		for _, p := range chunk {
			agg.CPU += p.CPU
			if p.CPU > agg.CPUMax {
				agg.CPUMax = p.CPU
			}
			if p.CPUMax > agg.CPUMax {
				agg.CPUMax = p.CPUMax
			}
			agg.MemPct += p.MemPct
			if p.MemPct > agg.MemMax {
				agg.MemMax = p.MemPct
			}
			agg.DiskPct += p.DiskPct
			agg.Load1 += p.Load1
			sumMemUsed += p.MemUsed
			sumDiskUsed += p.DiskUsed
			sumRx += p.NetRxRate
			sumTx += p.NetTxRate
			sumDR += p.DiskReadRate
			sumDW += p.DiskWriteRate
			sumTCP += p.TCPConns
			if p.MeshRTTMs > 0 {
				agg.MeshRTTMs += p.MeshRTTMs
				rttMeshCnt++
			}
			if p.WSSRTTMs > 0 {
				agg.WSSRTTMs += p.WSSRTTMs
				rttWSSCnt++
			}
		}
		agg.CPU = round2(agg.CPU / n)
		agg.CPUMax = round2(agg.CPUMax)
		agg.MemPct = round2(agg.MemPct / n)
		agg.MemMax = round2(agg.MemMax)
		agg.DiskPct = round2(agg.DiskPct / n)
		agg.Load1 = round2(agg.Load1 / n)
		agg.MemUsed = sumMemUsed / uint64(len(chunk))
		agg.DiskUsed = sumDiskUsed / uint64(len(chunk))
		agg.NetRxRate = sumRx / uint64(len(chunk))
		agg.NetTxRate = sumTx / uint64(len(chunk))
		agg.DiskReadRate = sumDR / uint64(len(chunk))
		agg.DiskWriteRate = sumDW / uint64(len(chunk))
		agg.TCPConns = sumTCP / len(chunk)
		if rttMeshCnt > 0 {
			agg.MeshRTTMs = round2(agg.MeshRTTMs / float64(rttMeshCnt))
		}
		if rttWSSCnt > 0 {
			agg.WSSRTTMs = round2(agg.WSSRTTMs / float64(rttWSSCnt))
		}
		out = append(out, agg)
	}
	return out
}

func (s *Store) RollupAndPruneMetrics(now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	currentHour := now.UTC().Truncate(time.Hour).Unix()
	rawCutoff := now.UTC().Add(-48 * time.Hour).Unix()
	hourlyCutoff := now.UTC().Add(-35 * 24 * time.Hour).Unix()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Aggregate all completed hours in node_metrics_raw into node_metrics_hourly.
	_, err = tx.Exec(`
		INSERT INTO node_metrics_hourly (
			node_id, hour_ts, samples,
			cpu_avg, cpu_max, mem_avg, mem_max, mem_used_avg, mem_total,
			disk_avg, disk_used_avg, disk_total,
			net_rx_avg, net_tx_avg, disk_read_avg, disk_write_avg,
			load1_avg, tcp_conns_avg, mesh_rtt_avg, wss_rtt_avg
		)
		SELECT
			node_id,
			(ts / 3600) * 3600 AS hour_ts,
			COUNT(*) AS samples,
			AVG(cpu_pct), MAX(cpu_pct),
			AVG(mem_pct), MAX(mem_pct),
			CAST(AVG(mem_used) AS INTEGER), MAX(mem_total),
			AVG(disk_pct), CAST(AVG(disk_used) AS INTEGER), MAX(disk_total),
			CAST(AVG(net_rx_rate) AS INTEGER), CAST(AVG(net_tx_rate) AS INTEGER),
			CAST(AVG(disk_read_rate) AS INTEGER), CAST(AVG(disk_write_rate) AS INTEGER),
			AVG(load1), AVG(tcp_conns),
			COALESCE(AVG(CASE WHEN mesh_rtt_ms > 0 THEN mesh_rtt_ms END), 0),
			COALESCE(AVG(CASE WHEN wss_rtt_ms > 0 THEN wss_rtt_ms END), 0)
		FROM node_metrics_raw
		WHERE ts < ?
		GROUP BY node_id, hour_ts
		ON CONFLICT(node_id, hour_ts) DO UPDATE SET
			samples=excluded.samples,
			cpu_avg=excluded.cpu_avg, cpu_max=excluded.cpu_max,
			mem_avg=excluded.mem_avg, mem_max=excluded.mem_max,
			mem_used_avg=excluded.mem_used_avg, mem_total=excluded.mem_total,
			disk_avg=excluded.disk_avg, disk_used_avg=excluded.disk_used_avg, disk_total=excluded.disk_total,
			net_rx_avg=excluded.net_rx_avg, net_tx_avg=excluded.net_tx_avg,
			disk_read_avg=excluded.disk_read_avg, disk_write_avg=excluded.disk_write_avg,
			load1_avg=excluded.load1_avg, tcp_conns_avg=excluded.tcp_conns_avg,
			mesh_rtt_avg=excluded.mesh_rtt_avg, wss_rtt_avg=excluded.wss_rtt_avg
	`, currentHour)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM node_metrics_raw WHERE ts < ?`, rawCutoff); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM node_metrics_hourly WHERE hour_ts < ?`, hourlyCutoff); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Monthly Traffic Quotas ---

func (s *Store) GetNodeTrafficQuota(nodeID string) (*NodeTrafficQuotaRecord, error) {
	row := s.db.QueryRow(`
		SELECT node_id, enabled, reset_day, direction, limit_bytes, warn_pct, crit_pct,
		       auto_pause_proxy, auto_pause_pct, cycle_key, last_raw_rx, last_raw_tx, acc_rx, acc_tx,
		       warn_sent_cycle, crit_sent_cycle, paused_cycle, paused_protocols_json, updated_at
		FROM node_traffic_quotas WHERE node_id=?`, nodeID)
	rec, err := scanTrafficQuota(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ListNodeTrafficQuotas() ([]NodeTrafficQuotaRecord, error) {
	rows, err := s.db.Query(`
		SELECT node_id, enabled, reset_day, direction, limit_bytes, warn_pct, crit_pct,
		       auto_pause_proxy, auto_pause_pct, cycle_key, last_raw_rx, last_raw_tx, acc_rx, acc_tx,
		       warn_sent_cycle, crit_sent_cycle, paused_cycle, paused_protocols_json, updated_at
		FROM node_traffic_quotas ORDER BY node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]NodeTrafficQuotaRecord, 0)
	for rows.Next() {
		rec, err := scanTrafficQuota(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func scanTrafficQuota(sc interface{ Scan(...any) error }) (NodeTrafficQuotaRecord, error) {
	var rec NodeTrafficQuotaRecord
	var enabled, autoPause int
	var limitB, lastRx, lastTx, accRx, accTx int64
	var pausedRaw string
	err := sc.Scan(
		&rec.NodeID, &enabled, &rec.ResetDay, &rec.Direction, &limitB, &rec.WarnPct, &rec.CritPct,
		&autoPause, &rec.AutoPausePct, &rec.CycleKey, &lastRx, &lastTx, &accRx, &accTx,
		&rec.WarnSentCycle, &rec.CritSentCycle, &rec.PausedCycle, &pausedRaw, &rec.UpdatedAt,
	)
	if err != nil {
		return rec, err
	}
	rec.Enabled = enabled == 1
	rec.AutoPauseProxy = autoPause == 1
	if rec.AutoPausePct <= 0 || rec.AutoPausePct > 200 {
		rec.AutoPausePct = 100
	}
	rec.LimitBytes = clampUint64(limitB)
	rec.LastRawRx = clampUint64(lastRx)
	rec.LastRawTx = clampUint64(lastTx)
	rec.AccRx = clampUint64(accRx)
	rec.AccTx = clampUint64(accTx)
	_ = json.Unmarshal([]byte(pausedRaw), &rec.PausedProtocols)
	if rec.PausedProtocols == nil {
		rec.PausedProtocols = []string{}
	}
	return rec, nil
}

func (s *Store) UpsertNodeTrafficQuota(rec NodeTrafficQuotaRecord) error {
	if strings.TrimSpace(rec.NodeID) == "" {
		return fmt.Errorf("node_id is required")
	}
	if rec.ResetDay < 1 || rec.ResetDay > 28 {
		rec.ResetDay = 1
	}
	switch strings.ToLower(strings.TrimSpace(rec.Direction)) {
	case "tx", "rx", "max", "both":
		rec.Direction = strings.ToLower(strings.TrimSpace(rec.Direction))
	default:
		rec.Direction = "both"
	}
	if rec.WarnPct <= 0 || rec.WarnPct > 100 {
		rec.WarnPct = 80
	}
	if rec.CritPct <= 0 || rec.CritPct > 100 {
		rec.CritPct = 95
	}
	if rec.CritPct < rec.WarnPct {
		rec.CritPct = rec.WarnPct
	}
	if rec.AutoPausePct <= 0 || rec.AutoPausePct > 200 {
		rec.AutoPausePct = 100
	}
	if rec.PausedProtocols == nil {
		rec.PausedProtocols = []string{}
	}
	pausedJSON, _ := json.Marshal(rec.PausedProtocols)
	enabled := 0
	if rec.Enabled {
		enabled = 1
	}
	autoPause := 0
	if rec.AutoPauseProxy {
		autoPause = 1
	}
	now := time.Now().UTC()
	_, err := s.db.Exec(`
		INSERT INTO node_traffic_quotas (
			node_id, enabled, reset_day, direction, limit_bytes, warn_pct, crit_pct,
			auto_pause_proxy, auto_pause_pct, cycle_key, last_raw_rx, last_raw_tx, acc_rx, acc_tx,
			warn_sent_cycle, crit_sent_cycle, paused_cycle, paused_protocols_json, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id) DO UPDATE SET
			enabled=excluded.enabled,
			reset_day=excluded.reset_day,
			direction=excluded.direction,
			limit_bytes=excluded.limit_bytes,
			warn_pct=excluded.warn_pct,
			crit_pct=excluded.crit_pct,
			auto_pause_proxy=excluded.auto_pause_proxy,
			auto_pause_pct=excluded.auto_pause_pct,
			cycle_key=excluded.cycle_key,
			last_raw_rx=excluded.last_raw_rx,
			last_raw_tx=excluded.last_raw_tx,
			acc_rx=excluded.acc_rx,
			acc_tx=excluded.acc_tx,
			warn_sent_cycle=excluded.warn_sent_cycle,
			crit_sent_cycle=excluded.crit_sent_cycle,
			paused_cycle=excluded.paused_cycle,
			paused_protocols_json=excluded.paused_protocols_json,
			updated_at=excluded.updated_at`,
		rec.NodeID, enabled, rec.ResetDay, rec.Direction, int64(rec.LimitBytes), rec.WarnPct, rec.CritPct,
		autoPause, rec.AutoPausePct, rec.CycleKey, int64(rec.LastRawRx), int64(rec.LastRawTx), int64(rec.AccRx), int64(rec.AccTx),
		rec.WarnSentCycle, rec.CritSentCycle, rec.PausedCycle, string(pausedJSON), now,
	)
	return err
}

func (s *Store) DeleteNodeTrafficQuota(nodeID string) error {
	_, err := s.db.Exec(`DELETE FROM node_traffic_quotas WHERE node_id=?`, nodeID)
	return err
}

// --- Custom Alert Rules ---

func (s *Store) ListAlertRules() ([]AlertRuleRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, name, enabled, scope_nodes_json, metric, operator, threshold,
		       duration_sec, severity, cooldown_min, notify_recovery, created_at, updated_at
		FROM alert_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]AlertRuleRecord, 0)
	for rows.Next() {
		r, err := scanAlertRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) GetAlertRule(id string) (*AlertRuleRecord, error) {
	row := s.db.QueryRow(`
		SELECT id, name, enabled, scope_nodes_json, metric, operator, threshold,
		       duration_sec, severity, cooldown_min, notify_recovery, created_at, updated_at
		FROM alert_rules WHERE id=?`, id)
	r, err := scanAlertRule(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func scanAlertRule(sc interface{ Scan(...any) error }) (AlertRuleRecord, error) {
	var r AlertRuleRecord
	var enabled, notifyRec int
	var scopeRaw string
	err := sc.Scan(
		&r.ID, &r.Name, &enabled, &scopeRaw, &r.Metric, &r.Operator, &r.Threshold,
		&r.DurationSec, &r.Severity, &r.CooldownMin, &notifyRec, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return r, err
	}
	r.Enabled = enabled == 1
	r.NotifyRecovery = notifyRec == 1
	_ = json.Unmarshal([]byte(scopeRaw), &r.ScopeNodes)
	if r.ScopeNodes == nil {
		r.ScopeNodes = []string{}
	}
	return r, nil
}

func (s *Store) UpsertAlertRule(r AlertRuleRecord) error {
	r.ID = strings.TrimSpace(r.ID)
	r.Name = strings.TrimSpace(r.Name)
	if r.ID == "" || r.Name == "" {
		return fmt.Errorf("alert rule id and name are required")
	}
	switch r.Metric {
	case "cpu", "mem", "disk", "load1", "net_rate", "mesh_rtt", "wss_rtt", "offline":
	default:
		return fmt.Errorf("unsupported alert metric: %s", r.Metric)
	}
	switch r.Operator {
	case ">", ">=", "<", "<=":
	default:
		r.Operator = ">"
	}
	switch strings.ToUpper(strings.TrimSpace(r.Severity)) {
	case "INFO", "WARN", "CRITICAL":
		r.Severity = strings.ToUpper(strings.TrimSpace(r.Severity))
	default:
		r.Severity = "WARN"
	}
	if r.DurationSec < 0 {
		r.DurationSec = 0
	}
	if r.CooldownMin < 1 {
		r.CooldownMin = 15
	}
	if r.ScopeNodes == nil {
		r.ScopeNodes = []string{}
	}
	scopeJSON, _ := json.Marshal(r.ScopeNodes)
	enabled := 0
	if r.Enabled {
		enabled = 1
	}
	notifyRec := 0
	if r.NotifyRecovery {
		notifyRec = 1
	}
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	_, err := s.db.Exec(`
		INSERT INTO alert_rules (
			id, name, enabled, scope_nodes_json, metric, operator, threshold,
			duration_sec, severity, cooldown_min, notify_recovery, created_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			enabled=excluded.enabled,
			scope_nodes_json=excluded.scope_nodes_json,
			metric=excluded.metric,
			operator=excluded.operator,
			threshold=excluded.threshold,
			duration_sec=excluded.duration_sec,
			severity=excluded.severity,
			cooldown_min=excluded.cooldown_min,
			notify_recovery=excluded.notify_recovery,
			updated_at=excluded.updated_at`,
		r.ID, r.Name, enabled, string(scopeJSON), r.Metric, r.Operator, r.Threshold,
		r.DurationSec, r.Severity, r.CooldownMin, notifyRec, r.CreatedAt, now,
	)
	return err
}

func (s *Store) DeleteAlertRule(id string) error {
	_, err := s.db.Exec(`DELETE FROM alert_rules WHERE id=?`, id)
	return err
}

// BackupToFile writes a consistent point-in-time snapshot of the SQLite database using VACUUM INTO.
func (s *Store) BackupToFile(destPath string) error {
	escaped := strings.ReplaceAll(destPath, "'", "''")
	_, err := s.db.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

func clampUint64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
