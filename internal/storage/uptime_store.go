package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type UptimeMonitorRecord struct {
	ID                 string    `json:"id"`
	Name               string    `json:"name"`
	Kind               string    `json:"kind"` // http | https | tcp
	Target             string    `json:"target"`
	Method             string    `json:"method"`
	ExpectedStatus     int       `json:"expected_status"`
	Keyword            string    `json:"keyword"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify"`
	TimeoutSec         int       `json:"timeout_sec"`
	IntervalSec        int       `json:"interval_sec"`
	SSLWarnDays        int       `json:"ssl_warn_days"`
	ProbeNodes         []string  `json:"probe_nodes"` // node IDs or "master"
	Enabled            bool      `json:"enabled"`
	FailThreshold      int       `json:"fail_threshold"`
	NotifyRecovery     bool      `json:"notify_recovery"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type UptimeResultRecord struct {
	ID           int64     `json:"id"`
	MonitorID    string    `json:"monitor_id"`
	NodeID       string    `json:"node_id"`
	OK           bool      `json:"ok"`
	StatusCode   int       `json:"status_code"`
	LatencyMs    int       `json:"latency_ms"`
	SSLDaysLeft  int       `json:"ssl_days_left"`
	SSLExpiresAt string    `json:"ssl_expires_at"`
	ErrorMsg     string    `json:"error_msg"`
	CheckedAt    time.Time `json:"checked_at"`
}

type UptimeAvailabilityStat struct {
	MonitorID string  `json:"monitor_id"`
	NodeID    string  `json:"node_id"`
	Total     int     `json:"total"`
	OKCount   int     `json:"ok_count"`
	AvgMs     float64 `json:"avg_ms"`
}

func (s *Store) initUptimeSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS uptime_monitors (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'https',
	target TEXT NOT NULL,
	method TEXT NOT NULL DEFAULT 'GET',
	expected_status INTEGER NOT NULL DEFAULT 0,
	keyword TEXT NOT NULL DEFAULT '',
	insecure_skip_verify INTEGER NOT NULL DEFAULT 0,
	timeout_sec INTEGER NOT NULL DEFAULT 8,
	interval_sec INTEGER NOT NULL DEFAULT 60,
	ssl_warn_days INTEGER NOT NULL DEFAULT 14,
	probe_nodes_json TEXT NOT NULL DEFAULT '["master"]',
	enabled INTEGER NOT NULL DEFAULT 1,
	fail_threshold INTEGER NOT NULL DEFAULT 2,
	notify_recovery INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS uptime_results (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	monitor_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	ok INTEGER NOT NULL DEFAULT 0,
	status_code INTEGER NOT NULL DEFAULT 0,
	latency_ms INTEGER NOT NULL DEFAULT 0,
	ssl_days_left INTEGER NOT NULL DEFAULT -1,
	ssl_expires_at TEXT NOT NULL DEFAULT '',
	error_msg TEXT NOT NULL DEFAULT '',
	checked_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uptime_res_mon_time ON uptime_results(monitor_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_uptime_res_mon_node_time ON uptime_results(monitor_id, node_id, checked_at DESC);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) ListUptimeMonitors() ([]UptimeMonitorRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, name, kind, target, method, expected_status, keyword, insecure_skip_verify,
		       timeout_sec, interval_sec, ssl_warn_days, probe_nodes_json,
		       enabled, fail_threshold, notify_recovery, created_at, updated_at
		FROM uptime_monitors ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]UptimeMonitorRecord, 0)
	for rows.Next() {
		m, err := scanUptimeMonitor(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func (s *Store) GetUptimeMonitor(id string) (*UptimeMonitorRecord, error) {
	row := s.db.QueryRow(`
		SELECT id, name, kind, target, method, expected_status, keyword, insecure_skip_verify,
		       timeout_sec, interval_sec, ssl_warn_days, probe_nodes_json,
		       enabled, fail_threshold, notify_recovery, created_at, updated_at
		FROM uptime_monitors WHERE id=?`, id)
	m, err := scanUptimeMonitor(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func scanUptimeMonitor(sc interface{ Scan(...any) error }) (UptimeMonitorRecord, error) {
	var m UptimeMonitorRecord
	var insec, enabled, notifyRec int
	var nodesRaw string
	err := sc.Scan(
		&m.ID, &m.Name, &m.Kind, &m.Target, &m.Method, &m.ExpectedStatus, &m.Keyword, &insec,
		&m.TimeoutSec, &m.IntervalSec, &m.SSLWarnDays, &nodesRaw,
		&enabled, &m.FailThreshold, &notifyRec, &m.CreatedAt, &m.UpdatedAt,
	)
	if err != nil {
		return m, err
	}
	m.InsecureSkipVerify = insec == 1
	m.Enabled = enabled == 1
	m.NotifyRecovery = notifyRec == 1
	_ = json.Unmarshal([]byte(nodesRaw), &m.ProbeNodes)
	if len(m.ProbeNodes) == 0 {
		m.ProbeNodes = []string{"master"}
	}
	return m, nil
}

func (s *Store) UpsertUptimeMonitor(m UptimeMonitorRecord) error {
	m.ID = strings.TrimSpace(m.ID)
	m.Name = strings.TrimSpace(m.Name)
	m.Target = strings.TrimSpace(m.Target)
	m.Kind = strings.ToLower(strings.TrimSpace(m.Kind))
	if m.ID == "" || m.Name == "" || m.Target == "" {
		return fmt.Errorf("monitor id, name and target are required")
	}
	switch m.Kind {
	case "http", "https", "tcp":
	default:
		return fmt.Errorf("unsupported monitor kind: %s", m.Kind)
	}
	m.Method = strings.ToUpper(strings.TrimSpace(m.Method))
	if m.Method != "HEAD" && m.Method != "GET" {
		m.Method = "GET"
	}
	if m.TimeoutSec < 2 || m.TimeoutSec > 15 {
		m.TimeoutSec = 8
	}
	if m.IntervalSec < 30 {
		m.IntervalSec = 60
	}
	if m.IntervalSec > 86400 {
		m.IntervalSec = 86400
	}
	if m.SSLWarnDays < 0 {
		m.SSLWarnDays = 14
	}
	if m.FailThreshold < 1 {
		m.FailThreshold = 2
	}
	if len(m.ProbeNodes) == 0 {
		m.ProbeNodes = []string{"master"}
	}
	nodesJSON, _ := json.Marshal(m.ProbeNodes)
	insec, enabled, notifyRec := 0, 0, 0
	if m.InsecureSkipVerify {
		insec = 1
	}
	if m.Enabled {
		enabled = 1
	}
	if m.NotifyRecovery {
		notifyRec = 1
	}
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	_, err := s.db.Exec(`
		INSERT INTO uptime_monitors (
			id, name, kind, target, method, expected_status, keyword, insecure_skip_verify,
			timeout_sec, interval_sec, ssl_warn_days, probe_nodes_json,
			enabled, fail_threshold, notify_recovery, created_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			kind=excluded.kind,
			target=excluded.target,
			method=excluded.method,
			expected_status=excluded.expected_status,
			keyword=excluded.keyword,
			insecure_skip_verify=excluded.insecure_skip_verify,
			timeout_sec=excluded.timeout_sec,
			interval_sec=excluded.interval_sec,
			ssl_warn_days=excluded.ssl_warn_days,
			probe_nodes_json=excluded.probe_nodes_json,
			enabled=excluded.enabled,
			fail_threshold=excluded.fail_threshold,
			notify_recovery=excluded.notify_recovery,
			updated_at=excluded.updated_at`,
		m.ID, m.Name, m.Kind, m.Target, m.Method, m.ExpectedStatus, m.Keyword, insec,
		m.TimeoutSec, m.IntervalSec, m.SSLWarnDays, string(nodesJSON),
		enabled, m.FailThreshold, notifyRec, m.CreatedAt, now,
	)
	return err
}

func (s *Store) DeleteUptimeMonitor(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.Exec(`DELETE FROM uptime_results WHERE monitor_id=?`, id)
	_, err = tx.Exec(`DELETE FROM uptime_monitors WHERE id=?`, id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) InsertUptimeResult(r UptimeResultRecord) error {
	okInt := 0
	if r.OK {
		okInt = 1
	}
	if r.CheckedAt.IsZero() {
		r.CheckedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO uptime_results (
			monitor_id, node_id, ok, status_code, latency_ms, ssl_days_left, ssl_expires_at, error_msg, checked_at
		) VALUES (?,?,?,?,?,?,?,?,?)`,
		r.MonitorID, r.NodeID, okInt, r.StatusCode, r.LatencyMs, r.SSLDaysLeft, r.SSLExpiresAt, r.ErrorMsg, r.CheckedAt,
	)
	return err
}

func (s *Store) ListLatestUptimeResults() ([]UptimeResultRecord, error) {
	rows, err := s.db.Query(`
		SELECT r.id, r.monitor_id, r.node_id, r.ok, r.status_code, r.latency_ms,
		       r.ssl_days_left, r.ssl_expires_at, r.error_msg, r.checked_at
		FROM uptime_results r
		INNER JOIN (
			SELECT monitor_id, node_id, MAX(id) AS max_id
			FROM uptime_results
			GROUP BY monitor_id, node_id
		) latest ON r.id = latest.max_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]UptimeResultRecord, 0)
	for rows.Next() {
		var r UptimeResultRecord
		var okInt int
		if err := rows.Scan(&r.ID, &r.MonitorID, &r.NodeID, &okInt, &r.StatusCode, &r.LatencyMs,
			&r.SSLDaysLeft, &r.SSLExpiresAt, &r.ErrorMsg, &r.CheckedAt); err != nil {
			return nil, err
		}
		r.OK = okInt == 1
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) ListUptimeAvailabilitySince(since time.Time) ([]UptimeAvailabilityStat, error) {
	rows, err := s.db.Query(`
		SELECT monitor_id, node_id, COUNT(*), SUM(ok), COALESCE(AVG(CASE WHEN ok=1 THEN latency_ms END), 0)
		FROM uptime_results
		WHERE checked_at >= ?
		GROUP BY monitor_id, node_id`, since.UTC())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]UptimeAvailabilityStat, 0)
	for rows.Next() {
		var st UptimeAvailabilityStat
		if err := rows.Scan(&st.MonitorID, &st.NodeID, &st.Total, &st.OKCount, &st.AvgMs); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

func (s *Store) ListUptimeHistory(monitorID string, since time.Time, limit int) ([]UptimeResultRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 400
	}
	rows, err := s.db.Query(`
		SELECT id, monitor_id, node_id, ok, status_code, latency_ms,
		       ssl_days_left, ssl_expires_at, error_msg, checked_at
		FROM uptime_results
		WHERE monitor_id=? AND checked_at>=?
		ORDER BY checked_at DESC LIMIT ?`, monitorID, since.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]UptimeResultRecord, 0)
	for rows.Next() {
		var r UptimeResultRecord
		var okInt int
		if err := rows.Scan(&r.ID, &r.MonitorID, &r.NodeID, &okInt, &r.StatusCode, &r.LatencyMs,
			&r.SSLDaysLeft, &r.SSLExpiresAt, &r.ErrorMsg, &r.CheckedAt); err != nil {
			return nil, err
		}
		r.OK = okInt == 1
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) PruneUptimeResults(before time.Time) error {
	_, err := s.db.Exec(`DELETE FROM uptime_results WHERE checked_at < ?`, before.UTC())
	return err
}
