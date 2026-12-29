package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

type NodeRecord struct {
	ID              string                    `json:"id"`
	TenantID        string                    `json:"tenant_id"`
	NodeType        string                    `json:"node_type"` // agent | proxy
	Alias           string                    `json:"alias"`
	Tags            []string                  `json:"tags"`
	AgentVersion    string                    `json:"agent_version"`
	Status          string                    `json:"status"` // pending | unconfigured | online | offline
	LastHeartbeatAt time.Time                 `json:"last_heartbeat_at"`
	ConfigRevision  int64                     `json:"config_revision"`
	ProtectedLock   bool                               `json:"protected_lock"`
	PrivilegeTier   string                             `json:"privilege_tier"`
	NodeRole        string                             `json:"node_role"` // server | device | auto
	Capabilities    protocol.NodeCapabilities          `json:"capabilities"`
	ModuleSupport   map[string]protocol.ModuleSupport  `json:"module_support,omitempty"`
	PublicIPv4      string                    `json:"public_ipv4,omitempty"`
	PublicIPv6      string                    `json:"public_ipv6,omitempty"`
	SSHPort         int                       `json:"ssh_port"`
	SSHUser         string                    `json:"ssh_user"`
	SysMetrics      *protocol.SysMetrics      `json:"sys_metrics,omitempty"`
	DetectedIPs     []string                  `json:"detected_ips,omitempty"`
	ActiveTasks     []string                  `json:"active_tasks,omitempty"`
	DesiredProfiles []config.ProfileConfig    `json:"desired_profiles,omitempty"`
	Profiles        []ProfileRecord           `json:"profiles,omitempty"`
	WSSRTTMs        float64                   `json:"wss_rtt_ms,omitempty"`
	MeshRTTMs       float64                   `json:"mesh_rtt_ms,omitempty"`
	MeshLossRate    float64                   `json:"mesh_loss_rate,omitempty"`
	MeshConnType    string                    `json:"mesh_conn_type,omitempty"`
}

// IsIPCareEnabled reports whether this node participates in the IP Care module.
// Pure proxy nodes always belong to IP Care; agent machines opt in via capabilities.ip_care.
func (n NodeRecord) IsIPCareEnabled() bool {
	return n.NodeType == "proxy" || n.Capabilities.IPCare
}

type ProfileRecord struct {
	ID                 string     `json:"id"`
	NodeID             string     `json:"node_id"`
	TenantID           string     `json:"tenant_id"`
	Name               string     `json:"name"`
	Tags               []string   `json:"tags"`
	EgressMode         string     `json:"egress_mode"`
	CurrentIP          string     `json:"current_ip"`
	RegionCode         string     `json:"region_code"`
	Timezone           string     `json:"timezone"`
	State              string     `json:"state"`
	BackoffUntil       *time.Time `json:"backoff_until,omitempty"`
	MaintenanceEnabled bool       `json:"maintenance_enabled"`
	MaintenanceMode    string     `json:"maintenance_mode"`
	LatestRiskScore    int        `json:"latest_risk_score"`
	LatestGoogleRegion string     `json:"latest_google_region"`
	LatestCaptcha      bool       `json:"latest_captcha"`
	LatestDNSAligned   bool       `json:"latest_dns_aligned"`
	ActiveTasks        []string   `json:"active_tasks,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

type TimelinePoint struct {
	Timestamp time.Time `json:"timestamp"`
	Kind      string    `json:"kind"` // probe | maintenance
	RiskScore *int      `json:"risk_score,omitempty"`
	GoogleReg string    `json:"google_region,omitempty"`
	State     string    `json:"state,omitempty"`
	Summary   string    `json:"summary"`
}

// DailyActionLogItem records one concrete behavior (manual or automatic) inside a day's permanent scorecard.
type DailyActionLogItem struct {
	Time   string `json:"time"`             // HH:MM:SS in Master report timezone
	Source string `json:"source"`           // manual | auto
	Kind   string `json:"kind"`             // google_remediate | ip_maintenance | probe | ip_changed
	Detail string `json:"detail"`           // concise human-readable outcome
}

// DailyReportRecord is a permanent per-day, per-node-IP archive row stored in SQLite `daily_reports`.
// It has NO ON DELETE CASCADE so historical daily reports remain preserved forever even if a node is removed.
type DailyReportRecord struct {
	TenantID          string               `json:"tenant_id"`
	ReportDate        string               `json:"report_date"` // YYYY-MM-DD in Master report timezone
	NodeID            string               `json:"node_id"`
	ProfileID         string               `json:"profile_id"`
	NodeAlias         string               `json:"node_alias"`
	NodeType          string               `json:"node_type"`
	PublicIP          string               `json:"public_ip"`
	Org               string               `json:"org"`
	IPType            string               `json:"ip_type"`
	TargetRegion      string               `json:"target_region"`
	TotalActions      int                  `json:"total_actions"`
	AutoActions       int                  `json:"auto_actions"`
	ManualActions     int                  `json:"manual_actions"`
	GoogleRuns        int                  `json:"google_runs"`
	GoogleAutoRuns    int                  `json:"google_auto_runs"`
	GoogleManualRuns  int                  `json:"google_manual_runs"`
	GoogleOK          int                  `json:"google_ok"`
	GoogleCN          int                  `json:"google_cn"`
	GoogleBlocked     int                  `json:"google_blocked"`
	GoogleWinRate     float64              `json:"google_win_rate"`
	IPMaintRuns       int                  `json:"ip_maint_runs"`
	IPMaintAutoRuns   int                  `json:"ip_maint_auto_runs"`
	IPMaintManualRuns int                  `json:"ip_maint_manual_runs"`
	IPMaintOK         int                  `json:"ip_maint_ok"`
	IPMaintBlocked    int                  `json:"ip_maint_blocked"`
	IPMaintRate       float64              `json:"ip_maint_rate"`
	ProbeRuns         int                  `json:"probe_runs"`
	ProbeAutoRuns     int                  `json:"probe_auto_runs"`
	ProbeManualRuns   int                  `json:"probe_manual_runs"`
	DNSLeakCount      int                  `json:"dns_leak_count"`
	IPChangeCount     int                  `json:"ip_change_count"`
	AlertCount        int                  `json:"alert_count"`
	AvgRiskScore      int                  `json:"avg_risk_score"`
	LastGoogleRegion  string               `json:"last_google_region"`
	LastYTPremium     string               `json:"last_yt_premium"`
	LastYTMusic       string               `json:"last_yt_music"`
	LastConclusion    string               `json:"last_conclusion"`
	ActionLogs        []DailyActionLogItem `json:"action_logs,omitempty"`
	SnapshotTime      *time.Time           `json:"snapshot_time,omitempty"`
	UpdatedAt         time.Time            `json:"updated_at"`
	NodeDeleted       bool                 `json:"node_deleted,omitempty"`
	ProfileDeleted    bool                 `json:"profile_deleted,omitempty"`
}

type DailyReportNodeFacet struct {
	NodeID   string `json:"node_id"`
	Alias    string `json:"alias"`
	NodeType string `json:"node_type"`
	Deleted  bool   `json:"deleted"`
}

type DailyReportProfileFacet struct {
	NodeID    string `json:"node_id"`
	NodeAlias string `json:"node_alias"`
	NodeType  string `json:"node_type"`
	ProfileID string `json:"profile_id"`
	PublicIP  string `json:"public_ip"`
	Deleted   bool   `json:"deleted"`
}

func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA busy_timeout=5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("pragma %s: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if dbPath != ":memory:" {
		_ = os.Chmod(dbPath, 0600)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS nodes (
	tenant_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	node_type TEXT NOT NULL DEFAULT 'agent',
	alias TEXT NOT NULL,
	tags_json TEXT NOT NULL DEFAULT '[]',
	agent_version TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	last_heartbeat_at DATETIME NOT NULL,
	node_secret TEXT NOT NULL DEFAULT '',
	desired_config_json TEXT NOT NULL DEFAULT '[]',
	config_revision INTEGER NOT NULL DEFAULT 1,
	detected_ips_json TEXT NOT NULL DEFAULT '[]',
	install_token_hash TEXT NOT NULL DEFAULT '',
	install_token_expires_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	PRIMARY KEY (tenant_id, node_id)
);

CREATE TABLE IF NOT EXISTS profiles (
	tenant_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	profile_id TEXT NOT NULL,
	name TEXT NOT NULL,
	tags_json TEXT NOT NULL DEFAULT '[]',
	egress_mode TEXT NOT NULL DEFAULT 'direct',
	current_ip TEXT NOT NULL DEFAULT '',
	region_code TEXT NOT NULL DEFAULT 'US',
	timezone TEXT NOT NULL DEFAULT 'UTC',
	state TEXT NOT NULL DEFAULT 'HEALTHY',
	backoff_until DATETIME,
	maintenance_enabled INTEGER NOT NULL DEFAULT 1,
	maintenance_mode TEXT NOT NULL DEFAULT 'adaptive',
	latest_risk_score INTEGER NOT NULL DEFAULT 0,
	latest_google_region TEXT NOT NULL DEFAULT 'UNKNOWN',
	latest_captcha INTEGER NOT NULL DEFAULT 0,
	latest_dns_aligned INTEGER NOT NULL DEFAULT 1,
	updated_at DATETIME NOT NULL,
	PRIMARY KEY (tenant_id, node_id, profile_id),
	FOREIGN KEY (tenant_id, node_id) REFERENCES nodes(tenant_id, node_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS quality_snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	profile_id TEXT NOT NULL,
	checked_at DATETIME NOT NULL,
	public_ip TEXT NOT NULL,
	asn TEXT NOT NULL DEFAULT '',
	org TEXT NOT NULL DEFAULT '',
	ip_type TEXT NOT NULL DEFAULT 'unknown',
	risk_score INTEGER NOT NULL DEFAULT 0,
	google_region TEXT NOT NULL DEFAULT 'UNKNOWN',
	google_captcha INTEGER NOT NULL DEFAULT 0,
	dns_aligned INTEGER NOT NULL DEFAULT 1,
	dns_exit_info TEXT NOT NULL DEFAULT '',
	ai_json TEXT NOT NULL DEFAULT '{}',
	media_json TEXT NOT NULL DEFAULT '{}',
	dnsbl_json TEXT NOT NULL DEFAULT '[]',
	trigger_source TEXT NOT NULL DEFAULT '',
	raw_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_snapshots_tenant_node_prof ON quality_snapshots(tenant_id, node_id, profile_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS maintenance_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	profile_id TEXT NOT NULL,
	occurred_at DATETIME NOT NULL,
	state_before TEXT NOT NULL,
	state_after TEXT NOT NULL,
	actions_ok INTEGER NOT NULL DEFAULT 0,
	actions_blocked INTEGER NOT NULL DEFAULT 0,
	persona_summary TEXT NOT NULL DEFAULT '',
	trigger_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_maint_tenant_node_prof ON maintenance_events(tenant_id, node_id, profile_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	tenant_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	profile_id TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL,
	kind TEXT NOT NULL,
	title TEXT NOT NULL,
	message TEXT NOT NULL,
	created_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_tenant_time ON alerts(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS daily_reports (
	tenant_id TEXT NOT NULL,
	report_date TEXT NOT NULL,
	node_id TEXT NOT NULL,
	profile_id TEXT NOT NULL,
	node_alias TEXT NOT NULL DEFAULT '',
	node_type TEXT NOT NULL DEFAULT 'agent',
	public_ip TEXT NOT NULL DEFAULT '',
	org TEXT NOT NULL DEFAULT '',
	ip_type TEXT NOT NULL DEFAULT 'unknown',
	target_region TEXT NOT NULL DEFAULT '',
	total_actions INTEGER NOT NULL DEFAULT 0,
	auto_actions INTEGER NOT NULL DEFAULT 0,
	manual_actions INTEGER NOT NULL DEFAULT 0,
	google_runs INTEGER NOT NULL DEFAULT 0,
	google_auto_runs INTEGER NOT NULL DEFAULT 0,
	google_manual_runs INTEGER NOT NULL DEFAULT 0,
	google_ok INTEGER NOT NULL DEFAULT 0,
	google_cn INTEGER NOT NULL DEFAULT 0,
	google_blocked INTEGER NOT NULL DEFAULT 0,
	google_win_rate REAL NOT NULL DEFAULT 0,
	ip_maint_runs INTEGER NOT NULL DEFAULT 0,
	ip_maint_auto_runs INTEGER NOT NULL DEFAULT 0,
	ip_maint_manual_runs INTEGER NOT NULL DEFAULT 0,
	ip_maint_ok INTEGER NOT NULL DEFAULT 0,
	ip_maint_blocked INTEGER NOT NULL DEFAULT 0,
	ip_maint_rate REAL NOT NULL DEFAULT 0,
	probe_runs INTEGER NOT NULL DEFAULT 0,
	probe_auto_runs INTEGER NOT NULL DEFAULT 0,
	probe_manual_runs INTEGER NOT NULL DEFAULT 0,
	dns_leak_count INTEGER NOT NULL DEFAULT 0,
	ip_change_count INTEGER NOT NULL DEFAULT 0,
	alert_count INTEGER NOT NULL DEFAULT 0,
	avg_risk_score INTEGER NOT NULL DEFAULT 0,
	last_google_region TEXT NOT NULL DEFAULT 'UNKNOWN',
	last_yt_premium TEXT NOT NULL DEFAULT '',
	last_yt_music TEXT NOT NULL DEFAULT '',
	last_conclusion TEXT NOT NULL DEFAULT '',
	action_log_json TEXT NOT NULL DEFAULT '[]',
	snapshot_time DATETIME,
	updated_at DATETIME NOT NULL,
	PRIMARY KEY (tenant_id, report_date, node_id, profile_id)
);
CREATE INDEX IF NOT EXISTS idx_daily_reports_tenant_date ON daily_reports(tenant_id, report_date DESC);
CREATE INDEX IF NOT EXISTS idx_daily_reports_tenant_node ON daily_reports(tenant_id, node_id, report_date DESC);
CREATE INDEX IF NOT EXISTS idx_daily_reports_tenant_node_prof ON daily_reports(tenant_id, node_id, profile_id, report_date DESC);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Idempotent migrations for existing databases
	alters := []string{
		`ALTER TABLE nodes ADD COLUMN node_type TEXT NOT NULL DEFAULT 'agent';`,
		`ALTER TABLE nodes ADD COLUMN node_secret TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE nodes ADD COLUMN desired_config_json TEXT NOT NULL DEFAULT '[]';`,
		`ALTER TABLE nodes ADD COLUMN config_revision INTEGER NOT NULL DEFAULT 1;`,
		`ALTER TABLE nodes ADD COLUMN detected_ips_json TEXT NOT NULL DEFAULT '[]';`,
		`ALTER TABLE nodes ADD COLUMN install_token_hash TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE nodes ADD COLUMN install_token_expires_at DATETIME;`,
		`ALTER TABLE daily_reports ADD COLUMN total_actions INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN auto_actions INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN manual_actions INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN google_auto_runs INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN google_manual_runs INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN ip_maint_auto_runs INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN ip_maint_manual_runs INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN probe_auto_runs INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN probe_manual_runs INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN dns_leak_count INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN ip_change_count INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN alert_count INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE daily_reports ADD COLUMN action_log_json TEXT NOT NULL DEFAULT '[]';`,
		`ALTER TABLE nodes ADD COLUMN protected_lock INTEGER NOT NULL DEFAULT 0;`,
		`ALTER TABLE nodes ADD COLUMN privilege_tier TEXT NOT NULL DEFAULT 'nonroot';`,
		`ALTER TABLE nodes ADD COLUMN capabilities_json TEXT NOT NULL DEFAULT '{}';`,
		`ALTER TABLE nodes ADD COLUMN sys_metrics_json TEXT NOT NULL DEFAULT '{}';`,
		`ALTER TABLE nodes ADD COLUMN public_ipv4 TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE nodes ADD COLUMN public_ipv6 TEXT NOT NULL DEFAULT '';`,
		`ALTER TABLE nodes ADD COLUMN ssh_port INTEGER NOT NULL DEFAULT 22;`,
		`ALTER TABLE nodes ADD COLUMN ssh_user TEXT NOT NULL DEFAULT 'root';`,
		`ALTER TABLE nodes ADD COLUMN node_role TEXT NOT NULL DEFAULT 'server';`,
	}
	for _, stmt := range alters {
		_, _ = s.db.Exec(stmt)
	}
	if err := s.migrateHubTables(); err != nil {
		return err
	}
	if err := s.migrateSiteTables(); err != nil {
		return err
	}
	// Clean up legacy empty local-master placeholder if present
	_, _ = s.db.Exec(`DELETE FROM nodes WHERE node_id='local-master' AND (desired_config_json='[]' OR desired_config_json='null')`)
	return nil
}

// ProvisionNode creates a centrally-managed node of type "agent" or "proxy".
func (s *Store) ProvisionNode(
	tenantID, nodeID, nodeType, alias string,
	tags []string,
	nodeSecret, tokenHash string,
	tokenExpires time.Time,
	initialProfiles []config.ProfileConfig,
) error {
	if nodeType != "proxy" {
		nodeType = "agent"
	}
	if alias == "" {
		alias = nodeID
	}
	if tags == nil {
		tags = []string{}
	}
	if initialProfiles == nil {
		initialProfiles = []config.ProfileConfig{}
	}
	status := "pending"
	if nodeType == "proxy" {
		hasProxyURL := false
		for _, p := range initialProfiles {
			if strings.TrimSpace(p.Egress.ProxyURL) != "" {
				hasProxyURL = true
				break
			}
		}
		if !hasProxyURL {
			status = "unconfigured"
		} else {
			status = "pending" // stays gray until LocalRunner confirms live connectivity
		}
	}
	tagsRaw, _ := json.Marshal(tags)
	cfgRaw, _ := json.Marshal(initialProfiles)
	now := time.Now().UTC()

	var expVal any
	if !tokenExpires.IsZero() {
		expVal = tokenExpires.UTC()
	}

	_, err := s.db.Exec(`
		INSERT INTO nodes (
			tenant_id, node_id, node_type, alias, tags_json, agent_version, status, last_heartbeat_at,
			node_secret, desired_config_json, config_revision, install_token_hash, install_token_expires_at
		) VALUES (?, ?, ?, ?, ?, '', ?, ?, ?, ?, 1, ?, ?)`,
		tenantID, nodeID, nodeType, alias, string(tagsRaw), status, now, nodeSecret, string(cfgRaw), tokenHash, expVal)
	return err
}

func (s *Store) GetNodeType(tenantID, nodeID string) (string, error) {
	row := s.db.QueryRow(`SELECT node_type FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	var nt string
	if err := row.Scan(&nt); err != nil {
		return "", err
	}
	return nt, nil
}

// GetNodeAuth returns the per-node 256-bit secret stored in SQLite if provisioned.
func (s *Store) GetNodeAuth(tenantID, nodeID string) (string, bool, error) {
	row := s.db.QueryRow(`SELECT node_secret FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	var secret string
	if err := row.Scan(&secret); err != nil {
		if err == sql.ErrNoRows {
			return "", false, nil
		}
		return "", false, err
	}
	return secret, true, nil
}

// ReissueInstallToken rotates the one-time enrollment token for an existing node.
func (s *Store) ReissueInstallToken(tenantID, nodeID, tokenHash string, expiresAt time.Time) error {
	res, err := s.db.Exec(`
		UPDATE nodes SET install_token_hash=?, install_token_expires_at=?
		WHERE tenant_id=? AND node_id=?`,
		tokenHash, expiresAt.UTC(), tenantID, nodeID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ValidateInstallToken checks an enrollment token without burning it immediately,
// so failed downloads can be retried until the agent actually connects and revokes it via RevokeInstallToken.
func (s *Store) ValidateInstallToken(tenantID, tokenHash string, now time.Time) (nodeID, nodeSecret string, ok bool, err error) {
	if tokenHash == "" {
		return "", "", false, nil
	}
	var exp sql.NullTime
	row := s.db.QueryRow(`
		SELECT node_id, node_secret, install_token_expires_at
		FROM nodes WHERE tenant_id=? AND install_token_hash=? LIMIT 1`,
		tenantID, tokenHash)
	if scanErr := row.Scan(&nodeID, &nodeSecret, &exp); scanErr != nil {
		if scanErr == sql.ErrNoRows {
			return "", "", false, nil
		}
		return "", "", false, scanErr
	}
	if !exp.Valid || now.UTC().After(exp.Time.UTC()) {
		_, _ = s.db.Exec(`UPDATE nodes SET install_token_hash='', install_token_expires_at=NULL WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
		return "", "", false, nil
	}
	return nodeID, nodeSecret, true, nil
}

// RevokeInstallToken burns a node's enrollment token immediately once the agent has successfully connected.
func (s *Store) RevokeInstallToken(tenantID, nodeID string) error {
	_, err := s.db.Exec(`
		UPDATE nodes SET install_token_hash='', install_token_expires_at=NULL
		WHERE tenant_id=? AND node_id=? AND install_token_hash != ''`,
		tenantID, nodeID)
	return err
}

// ConsumeInstallToken atomically validates & burns a one-time install token,
// returning the node_id and per-node 256-bit secret to render the installer script.
func (s *Store) ConsumeInstallToken(tenantID, tokenHash string, now time.Time) (nodeID, nodeSecret string, ok bool, err error) {
	if tokenHash == "" {
		return "", "", false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", false, err
	}
	defer func() { _ = tx.Rollback() }()

	var exp sql.NullTime
	row := tx.QueryRow(`
		SELECT node_id, node_secret, install_token_expires_at
		FROM nodes WHERE tenant_id=? AND install_token_hash=? LIMIT 1`,
		tenantID, tokenHash)
	if scanErr := row.Scan(&nodeID, &nodeSecret, &exp); scanErr != nil {
		if scanErr == sql.ErrNoRows {
			return "", "", false, nil
		}
		return "", "", false, scanErr
	}
	if !exp.Valid || now.UTC().After(exp.Time.UTC()) {
		_, _ = tx.Exec(`UPDATE nodes SET install_token_hash='', install_token_expires_at=NULL WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
		_ = tx.Commit()
		return "", "", false, nil
	}
	// Burn immediately (strictly one-time use)
	if _, err := tx.Exec(`
		UPDATE nodes SET install_token_hash='', install_token_expires_at=NULL
		WHERE tenant_id=? AND node_id=?`, tenantID, nodeID); err != nil {
		return "", "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", "", false, err
	}
	return nodeID, nodeSecret, true, nil
}

// GetNodeConfig fetches the centrally-managed alias, tags, revision, and egress profiles for a node.
func (s *Store) GetNodeConfig(tenantID, nodeID string) (alias string, tags []string, rev int64, profiles []config.ProfileConfig, err error) {
	row := s.db.QueryRow(`
		SELECT alias, tags_json, config_revision, desired_config_json
		FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	var tagsRaw, cfgRaw string
	if err := row.Scan(&alias, &tagsRaw, &rev, &cfgRaw); err != nil {
		return "", nil, 0, nil, err
	}
	_ = json.Unmarshal([]byte(tagsRaw), &tags)
	_ = json.Unmarshal([]byte(cfgRaw), &profiles)
	return alias, tags, rev, profiles, nil
}

// UpdateNodeConfig saves updated alias, tags, and desired egress profiles and increments config_revision.
func (s *Store) UpdateNodeConfig(tenantID, nodeID, alias string, tags []string, profiles []config.ProfileConfig) (int64, error) {
	if tags == nil {
		tags = []string{}
	}
	if profiles == nil {
		profiles = []config.ProfileConfig{}
	}
	tagsRaw, _ := json.Marshal(tags)
	cfgRaw, _ := json.Marshal(profiles)

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	if alias == "" {
		_ = tx.QueryRow(`SELECT alias FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID).Scan(&alias)
	}
	res, err := tx.Exec(`
		UPDATE nodes SET
			alias=?,
			tags_json=?,
			desired_config_json=?,
			config_revision=config_revision + 1
		WHERE tenant_id=? AND node_id=?`,
		alias, string(tagsRaw), string(cfgRaw), tenantID, nodeID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return 0, sql.ErrNoRows
	}

	// Clean up removed profiles from the runtime status table so UI immediately reflects deletions
	keep := make(map[string]bool, len(profiles))
	for _, p := range profiles {
		keep[p.ID] = true
	}
	rows, err := tx.Query(`SELECT profile_id FROM profiles WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	if err == nil {
		var toDel []string
		for rows.Next() {
			var pid string
			if rows.Scan(&pid) == nil && !keep[pid] {
				toDel = append(toDel, pid)
			}
		}
		_ = rows.Close()
		for _, pid := range toDel {
			_, _ = tx.Exec(`DELETE FROM profiles WHERE tenant_id=? AND node_id=? AND profile_id=?`, tenantID, nodeID, pid)
		}
	}

	var newRev int64
	_ = tx.QueryRow(`SELECT config_revision FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID).Scan(&newRev)
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newRev, nil
}

func (s *Store) UpsertHeartbeat(tenantID string, hb protocol.HeartbeatPayload, now time.Time) error {
	tagsRaw, _ := json.Marshal(hb.Tags)
	ipsRaw, _ := json.Marshal(hb.DetectedIPs)
	metricsRaw := "{}"
	if hb.SysMetrics != nil {
		if b, err := json.Marshal(hb.SysMetrics); err == nil {
			metricsRaw = string(b)
		}
	}
	if hb.NodeAlias == "" {
		hb.NodeAlias = hb.NodeID
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// Preserve centrally-managed alias/tags if node was pre-provisioned on Master.
	_, err = tx.Exec(`
		INSERT INTO nodes (tenant_id, node_id, alias, tags_json, agent_version, status, last_heartbeat_at, detected_ips_json, sys_metrics_json, public_ipv4, public_ipv6)
		VALUES (?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, ?)
		ON CONFLICT(tenant_id, node_id) DO UPDATE SET
			agent_version=excluded.agent_version,
			status='online',
			last_heartbeat_at=excluded.last_heartbeat_at,
			detected_ips_json=CASE WHEN excluded.detected_ips_json != 'null' AND excluded.detected_ips_json != '[]' THEN excluded.detected_ips_json ELSE nodes.detected_ips_json END,
			sys_metrics_json=CASE WHEN excluded.sys_metrics_json != '{}' THEN excluded.sys_metrics_json ELSE nodes.sys_metrics_json END,
			public_ipv4=CASE WHEN excluded.public_ipv4 != '' THEN excluded.public_ipv4 ELSE nodes.public_ipv4 END,
			public_ipv6=CASE WHEN excluded.public_ipv6 != '' THEN excluded.public_ipv6 ELSE nodes.public_ipv6 END`,
		tenantID, hb.NodeID, hb.NodeAlias, string(tagsRaw), hb.AgentVersion, now.UTC(), string(ipsRaw), metricsRaw, hb.PublicIPv4, hb.PublicIPv6)
	if err != nil {
		return err
	}

	for _, p := range hb.Profiles {
		pTags, _ := json.Marshal(p.Tags)
		maintEnabled := 0
		if p.MaintenanceEnabled {
			maintEnabled = 1
		}
		var bo sql.NullTime
		if p.BackoffUntil != nil {
			bo = sql.NullTime{Time: p.BackoffUntil.UTC(), Valid: true}
		}
		_, err = tx.Exec(`
			INSERT INTO profiles (
				tenant_id, node_id, profile_id, name, tags_json, egress_mode,
				current_ip, region_code, timezone, state, backoff_until,
				maintenance_enabled, maintenance_mode, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(tenant_id, node_id, profile_id) DO UPDATE SET
				name=excluded.name,
				tags_json=excluded.tags_json,
				egress_mode=excluded.egress_mode,
				current_ip=CASE WHEN excluded.current_ip != '' THEN excluded.current_ip ELSE profiles.current_ip END,
				region_code=excluded.region_code,
				timezone=excluded.timezone,
				state=excluded.state,
				backoff_until=excluded.backoff_until,
				maintenance_enabled=excluded.maintenance_enabled,
				maintenance_mode=excluded.maintenance_mode,
				updated_at=excluded.updated_at`,
			tenantID, hb.NodeID, p.ProfileID, p.Name, string(pTags), p.EgressMode,
			p.CurrentIP, p.RegionCode, p.Timezone, p.State, bo,
			maintEnabled, p.MaintenanceMode, now.UTC())
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (s *Store) SetNodeStatus(tenantID, nodeID, status string) error {
	_, err := s.db.Exec(`UPDATE nodes SET status=? WHERE tenant_id=? AND node_id=?`, status, tenantID, nodeID)
	return err
}

func (s *Store) SaveProbeResult(tenantID string, r protocol.ProbeResultPayload) error {
	aiRaw, _ := json.Marshal(r.AIServices)
	mediaRaw, _ := json.Marshal(r.MediaServices)
	dnsblRaw, _ := json.Marshal(r.DNSBLHits)
	fullRaw, _ := json.Marshal(r)
	captchaInt := 0
	if r.GoogleCaptcha {
		captchaInt = 1
	}
	dnsInt := 0
	if r.DNSAligned {
		dnsInt = 1
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`
		INSERT INTO quality_snapshots (
			tenant_id, node_id, profile_id, checked_at, public_ip, asn, org, ip_type,
			risk_score, google_region, google_captcha, dns_aligned, dns_exit_info,
			ai_json, media_json, dnsbl_json, trigger_source, raw_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, r.NodeID, r.ProfileID, r.CheckedAt.UTC(), r.PublicIP, r.ASN, r.Org, r.IPType,
		r.RiskScore, r.GoogleRegion, captchaInt, dnsInt, r.DNSExitInfo,
		string(aiRaw), string(mediaRaw), string(dnsblRaw), r.Trigger, string(fullRaw))
	if err != nil {
		return err
	}

	_, err = tx.Exec(`
		UPDATE profiles SET
			current_ip=CASE WHEN ? != '' THEN ? ELSE current_ip END,
			latest_risk_score=?,
			latest_google_region=?,
			latest_captcha=?,
			latest_dns_aligned=?,
			updated_at=?
		WHERE tenant_id=? AND node_id=? AND profile_id=?`,
		r.PublicIP, r.PublicIP, r.RiskScore, r.GoogleRegion, captchaInt, dnsInt, r.CheckedAt.UTC(),
		tenantID, r.NodeID, r.ProfileID)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) GetLatestSnapshot(tenantID, nodeID, profileID string) (*protocol.ProbeResultPayload, error) {
	row := s.db.QueryRow(`
		SELECT raw_json FROM quality_snapshots
		WHERE tenant_id=? AND node_id=? AND profile_id=?
		ORDER BY checked_at DESC, id DESC LIMIT 1`,
		tenantID, nodeID, profileID)
	var raw string
	if err := row.Scan(&raw); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	var out protocol.ProbeResultPayload
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s *Store) ListSnapshots(tenantID, nodeID, profileID string, limit int) ([]protocol.ProbeResultPayload, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := s.db.Query(`
		SELECT raw_json FROM quality_snapshots
		WHERE tenant_id=? AND node_id=? AND profile_id=?
		ORDER BY checked_at DESC, id DESC LIMIT ?`,
		tenantID, nodeID, profileID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]protocol.ProbeResultPayload, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var item protocol.ProbeResultPayload
		if json.Unmarshal([]byte(raw), &item) == nil {
			out = append(out, item)
		}
	}
	return out, nil
}

func (s *Store) SaveMaintenanceEvent(tenantID string, ev protocol.MaintenanceEventPayload) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec(`
		INSERT INTO maintenance_events (
			tenant_id, node_id, profile_id, occurred_at, state_before, state_after,
			actions_ok, actions_blocked, persona_summary, trigger_reason
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tenantID, ev.NodeID, ev.ProfileID, ev.OccurredAt.UTC(), ev.StateBefore, ev.StateAfter,
		ev.ActionsOK, ev.ActionsBlocked, ev.PersonaSummary, ev.TriggerReason)
	if err != nil {
		return err
	}
	var bo sql.NullTime
	if ev.BackoffUntil != nil {
		bo = sql.NullTime{Time: ev.BackoffUntil.UTC(), Valid: true}
	}
	if _, err = tx.Exec(`
		UPDATE profiles SET state=?, backoff_until=?, updated_at=?
		WHERE tenant_id=? AND node_id=? AND profile_id=?`,
		ev.StateAfter, bo, ev.OccurredAt.UTC(), tenantID, ev.NodeID, ev.ProfileID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveAlert(a diffalert.Alert) error {
	_, err := s.db.Exec(`
		INSERT INTO alerts (tenant_id, node_id, profile_id, severity, kind, title, message, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		a.TenantID, a.NodeID, a.ProfileID, a.Severity, a.Kind, a.Title, a.Message, a.CreatedAt.UTC())
	return err
}

func (s *Store) ListAlerts(tenantID string, limit int) ([]diffalert.Alert, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`
		SELECT tenant_id, node_id, profile_id, severity, kind, title, message, created_at
		FROM alerts WHERE tenant_id=? ORDER BY created_at DESC, id DESC LIMIT ?`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]diffalert.Alert, 0)
	for rows.Next() {
		var a diffalert.Alert
		if err := rows.Scan(&a.TenantID, &a.NodeID, &a.ProfileID, &a.Severity, &a.Kind, &a.Title, &a.Message, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) ListNodes(tenantID string, tagFilter string) ([]NodeRecord, error) {
	rows, err := s.db.Query(`
		SELECT tenant_id, node_id, node_type, alias, tags_json, agent_version, status, last_heartbeat_at,
		       config_revision, detected_ips_json, desired_config_json,
		       protected_lock, privilege_tier, node_role, capabilities_json, sys_metrics_json, public_ipv4, public_ipv6, ssh_port, ssh_user
		FROM nodes WHERE tenant_id=? ORDER BY created_at DESC, node_id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	nodes := make([]NodeRecord, 0)
	for rows.Next() {
		var n NodeRecord
		var tagsRaw, ipsRaw, cfgRaw, capsRaw, metricsRaw string
		var lockInt int
		if err := rows.Scan(
			&n.TenantID, &n.ID, &n.NodeType, &n.Alias, &tagsRaw, &n.AgentVersion, &n.Status, &n.LastHeartbeatAt,
			&n.ConfigRevision, &ipsRaw, &cfgRaw,
			&lockInt, &n.PrivilegeTier, &n.NodeRole, &capsRaw, &metricsRaw, &n.PublicIPv4, &n.PublicIPv6, &n.SSHPort, &n.SSHUser,
		); err != nil {
			return nil, err
		}
		if n.NodeType == "" {
			n.NodeType = "agent"
		}
		if n.PrivilegeTier == "" {
			n.PrivilegeTier = "nonroot"
		}
		n.NodeRole = protocol.NormalizeRequestedNodeRole(n.NodeRole)
		n.ProtectedLock = lockInt != 0
		_ = json.Unmarshal([]byte(tagsRaw), &n.Tags)
		_ = json.Unmarshal([]byte(ipsRaw), &n.DetectedIPs)
		_ = json.Unmarshal([]byte(cfgRaw), &n.DesiredProfiles)
		_ = json.Unmarshal([]byte(capsRaw), &n.Capabilities)
		trimmedCaps := strings.TrimSpace(capsRaw)
		if n.NodeType == "proxy" || trimmedCaps == "" || trimmedCaps == "{}" || trimmedCaps == "null" {
			// Proxy nodes always belong to IP Care; legacy agent rows created before
			// capabilities_json existed (or via direct ProvisionNode) keep ip_care/sites/docker=true.
			n.Capabilities.IPCare = true
			if trimmedCaps == "" || trimmedCaps == "{}" || trimmedCaps == "null" {
				n.Capabilities.Sites = true
				n.Capabilities.Docker = true
			}
		}
		if metricsRaw != "" && metricsRaw != "{}" && metricsRaw != "null" {
			var sm protocol.SysMetrics
			if json.Unmarshal([]byte(metricsRaw), &sm) == nil && (sm.Hostname != "" || sm.MemTotal > 0 || sm.CPUPercent > 0 || sm.PlatformEnv != "" || sm.OS != "") {
				n.SysMetrics = &sm
			}
		}
		n.ModuleSupport = protocol.EvaluateNodeModules(n.NodeRole, n.SysMetrics)
		nodes = append(nodes, n)
	}
	_ = rows.Close()

	for i := range nodes {
		profs, err := s.ListProfilesByNode(tenantID, nodes[i].ID)
		if err != nil {
			return nil, err
		}
		nodes[i].Profiles = profs
	}

	if strings.TrimSpace(tagFilter) == "" {
		return nodes, nil
	}
	want := strings.ToLower(strings.TrimSpace(tagFilter))
	filtered := make([]NodeRecord, 0)
	for _, n := range nodes {
		if hasTag(n.Tags, want) {
			filtered = append(filtered, n)
			continue
		}
		for _, p := range n.Profiles {
			if hasTag(p.Tags, want) {
				filtered = append(filtered, n)
				break
			}
		}
	}
	return filtered, nil
}

func (s *Store) ListProfilesByNode(tenantID, nodeID string) ([]ProfileRecord, error) {
	rows, err := s.db.Query(`
		SELECT profile_id, node_id, tenant_id, name, tags_json, egress_mode, current_ip,
		       region_code, timezone, state, backoff_until, maintenance_enabled, maintenance_mode,
		       latest_risk_score, latest_google_region, latest_captcha, latest_dns_aligned, updated_at
		FROM profiles WHERE tenant_id=? AND node_id=? ORDER BY profile_id ASC`, tenantID, nodeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]ProfileRecord, 0)
	for rows.Next() {
		var p ProfileRecord
		var tagsRaw string
		var bo sql.NullTime
		var maintInt, capInt, dnsInt int
		if err := rows.Scan(
			&p.ID, &p.NodeID, &p.TenantID, &p.Name, &tagsRaw, &p.EgressMode, &p.CurrentIP,
			&p.RegionCode, &p.Timezone, &p.State, &bo, &maintInt, &p.MaintenanceMode,
			&p.LatestRiskScore, &p.LatestGoogleRegion, &capInt, &dnsInt, &p.UpdatedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsRaw), &p.Tags)
		if bo.Valid {
			t := bo.Time
			p.BackoffUntil = &t
		}
		p.MaintenanceEnabled = maintInt == 1
		p.LatestCaptcha = capInt == 1
		p.LatestDNSAligned = dnsInt == 1
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) DeleteNode(tenantID, nodeID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.Exec(`DELETE FROM quality_snapshots WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	_, _ = tx.Exec(`DELETE FROM maintenance_events WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	_, _ = tx.Exec(`DELETE FROM alerts WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	_, _ = tx.Exec(`DELETE FROM mesh_nodes WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM firewall_policies WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM firewall_whitelist WHERE scope=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM firewall_events WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM drive_instances WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM drive_mounts WHERE kind='node' AND node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM proxy_inbounds WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM external_sync_bindings WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM sites WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM site_node_settings WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM node_metrics_raw WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM node_metrics_hourly WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM node_traffic_quotas WHERE node_id=?`, nodeID)
	_, _ = tx.Exec(`DELETE FROM uptime_results WHERE node_id=?`, nodeID)
	_, err = tx.Exec(`DELETE FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GetAttributionTimeline(tenantID, nodeID, profileID string, limit int) ([]TimelinePoint, error) {
	if limit <= 0 || limit > 100 {
		limit = 40
	}
	rows, err := s.db.Query(`
		SELECT ts, kind, risk, greg, st, summary FROM (
			SELECT checked_at AS ts, 'probe' AS kind, risk_score AS risk, google_region AS greg, '' AS st,
			       'Probe(' || trigger_source || '): IP=' || public_ip || ' Risk=' || risk_score || ' Google=' || google_region AS summary
			FROM quality_snapshots WHERE tenant_id=? AND node_id=? AND profile_id=?
			UNION ALL
			SELECT occurred_at AS ts, 'maintenance' AS kind, -1 AS risk, '' AS greg, state_after AS st,
			       'Maint(' || trigger_reason || '): ' || state_before || '->' || state_after || ' ok=' || actions_ok || ' blk=' || actions_blocked || ' (' || persona_summary || ')' AS summary
			FROM maintenance_events WHERE tenant_id=? AND node_id=? AND profile_id=?
		) ORDER BY ts DESC LIMIT ?`,
		tenantID, nodeID, profileID, tenantID, nodeID, profileID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]TimelinePoint, 0)
	for rows.Next() {
		var pt TimelinePoint
		var risk int
		var tsRaw string
		if err := rows.Scan(&tsRaw, &pt.Kind, &risk, &pt.GoogleReg, &pt.State, &pt.Summary); err != nil {
			return nil, err
		}
		pt.Timestamp = parseSQLiteTime(tsRaw)
		if risk >= 0 {
			r := risk
			pt.RiskScore = &r
		}
		out = append(out, pt)
	}
	return out, nil
}

func (s *Store) CountStats(tenantID string) (alertsTotal int, maintOK int, maintBlocked int) {
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=?`, tenantID).Scan(&alertsTotal)
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(actions_ok),0), COALESCE(SUM(actions_blocked),0) FROM maintenance_events WHERE tenant_id=?`, tenantID).Scan(&maintOK, &maintBlocked)
	return
}

// CountAlertsExcludingNodes returns the total alerts for tenantID excluding alerts from excludedNodeIDs.
func (s *Store) CountAlertsExcludingNodes(tenantID string, excludedNodeIDs []string) int {
	if len(excludedNodeIDs) == 0 {
		var cnt int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM alerts WHERE tenant_id=?`, tenantID).Scan(&cnt)
		return cnt
	}
	placeholders := make([]string, len(excludedNodeIDs))
	args := make([]any, 0, len(excludedNodeIDs)+1)
	args = append(args, tenantID)
	for i, id := range excludedNodeIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	q := fmt.Sprintf(`SELECT COUNT(*) FROM alerts WHERE tenant_id=? AND node_id NOT IN (%s)`, strings.Join(placeholders, ","))
	var cnt int
	_ = s.db.QueryRow(q, args...).Scan(&cnt)
	return cnt
}

// BuildAndSaveDailyReports aggregates all maintenance_events, quality_snapshots, and alerts for reportDate (YYYY-MM-DD in loc)
// and permanently upserts one DailyReportRecord per (node_id, profile_id) into `daily_reports`.
func (s *Store) BuildAndSaveDailyReports(tenantID, reportDate string, loc *time.Location) ([]DailyReportRecord, error) {
	return s.buildAndSaveDailyReportsFiltered(tenantID, reportDate, "", "", loc)
}

// BuildAndSaveDailyReportForProfile immediately rebuilds and upserts the permanent daily scorecard
// for a single (node_id, profile_id) on reportDate so every manual or automatic action is persisted in real time.
func (s *Store) BuildAndSaveDailyReportForProfile(tenantID, nodeID, profileID, reportDate string, loc *time.Location) error {
	_, err := s.buildAndSaveDailyReportsFiltered(tenantID, reportDate, nodeID, profileID, loc)
	return err
}

func (s *Store) buildAndSaveDailyReportsFiltered(tenantID, reportDate, filterNodeID, filterProfileID string, loc *time.Location) ([]DailyReportRecord, error) {
	if loc == nil {
		loc = time.UTC
	}
	dayStartLocal, err := time.ParseInLocation("2006-01-02", reportDate, loc)
	if err != nil {
		return nil, fmt.Errorf("invalid report_date %q: %w", reportDate, err)
	}
	startUTC := dayStartLocal.UTC()
	endUTC := dayStartLocal.AddDate(0, 0, 1).UTC()

	nodes, err := s.ListNodes(tenantID, "")
	if err != nil {
		return nil, err
	}

	type profMeta struct {
		nodeID       string
		profileID    string
		nodeAlias    string
		nodeType     string
		targetRegion string
		targetCC     string
		currentIP    string
	}
	var targets []profMeta
	for _, n := range nodes {
		if filterNodeID != "" && n.ID != filterNodeID {
			continue
		}
		seen := make(map[string]bool)
		for _, dp := range n.DesiredProfiles {
			seen[dp.ID] = true
			if filterProfileID != "" && dp.ID != filterProfileID {
				continue
			}
			reg := dp.Region.Name
			if reg == "" {
				reg = dp.Region.ID
			}
			if reg == "" {
				reg = dp.Region.Code
			}
			cc := strings.ToUpper(dp.Region.Code)
			if cc == "" && len(reg) >= 2 {
				cc = strings.ToUpper(reg[:2])
			}
			ip := dp.Egress.BindIP
			for _, rp := range n.Profiles {
				if rp.ID == dp.ID && rp.CurrentIP != "" {
					ip = rp.CurrentIP
				}
			}
			targets = append(targets, profMeta{
				nodeID: n.ID, profileID: dp.ID, nodeAlias: n.Alias, nodeType: n.NodeType,
				targetRegion: reg, targetCC: cc, currentIP: ip,
			})
		}
		for _, rp := range n.Profiles {
			if seen[rp.ID] {
				continue
			}
			if filterProfileID != "" && rp.ID != filterProfileID {
				continue
			}
			targets = append(targets, profMeta{
				nodeID: n.ID, profileID: rp.ID, nodeAlias: n.Alias, nodeType: n.NodeType,
				targetRegion: rp.RegionCode, targetCC: strings.ToUpper(rp.RegionCode), currentIP: rp.CurrentIP,
			})
		}
	}

	now := time.Now().UTC()
	var results []DailyReportRecord

	type timedLog struct {
		ts   time.Time
		item DailyActionLogItem
	}

	for _, t := range targets {
		rec := DailyReportRecord{
			TenantID:         tenantID,
			ReportDate:       reportDate,
			NodeID:           t.nodeID,
			ProfileID:        t.profileID,
			NodeAlias:        t.nodeAlias,
			NodeType:         t.nodeType,
			PublicIP:         t.currentIP,
			IPType:           "unknown",
			TargetRegion:     t.targetRegion,
			LastGoogleRegion: "UNKNOWN",
			UpdatedAt:        now,
		}
		var rawLogs []timedLog

		// 1. Aggregate ALL maintenance_events (manual + auto) in [startUTC, endUTC)
		var lastMaintTime time.Time
		var lastMaintSummary string
		mRows, err := s.db.Query(`
			SELECT occurred_at, state_after, actions_ok, actions_blocked, persona_summary, trigger_reason
			FROM maintenance_events
			WHERE tenant_id=? AND node_id=? AND profile_id=? AND occurred_at >= ? AND occurred_at < ?
			ORDER BY occurred_at ASC`,
			tenantID, t.nodeID, t.profileID, startUTC, endUTC)
		if err == nil {
			for mRows.Next() {
				var occRaw, stAfter, persona, trigReason string
				var okCnt, blkCnt int
				if mRows.Scan(&occRaw, &stAfter, &okCnt, &blkCnt, &persona, &trigReason) != nil {
					continue
				}
				occ := parseSQLiteTime(occRaw)
				isManual := strings.EqualFold(strings.TrimSpace(trigReason), "manual")
				src := "auto"
				if isManual {
					src = "manual"
					rec.ManualActions++
				} else {
					rec.AutoActions++
				}
				isIPMaint := strings.HasPrefix(persona, "ip_maintenance") || strings.HasPrefix(persona, "regional_trust")
				if isIPMaint {
					rec.IPMaintRuns++
					if isManual {
						rec.IPMaintManualRuns++
					} else {
						rec.IPMaintAutoRuns++
					}
					var detail string
					if okCnt > 0 && (blkCnt == 0 || okCnt >= 2) {
						rec.IPMaintOK++
						if blkCnt > 0 {
							detail = fmt.Sprintf("IP 信用养护成功 (注入 %d 条本土流量 · 跳过 %d 个受限站)", okCnt, blkCnt)
						} else {
							detail = fmt.Sprintf("IP 信用养护成功 (注入 %d 条本土流量)", okCnt)
						}
					} else if blkCnt > 0 {
						rec.IPMaintBlocked++
						detail = fmt.Sprintf("IP 信用养护受阻 (成功 %d / 拦截 %d)", okCnt, blkCnt)
					} else {
						detail = fmt.Sprintf("IP 信用养护完成 (成功 %d)", okCnt)
					}
					rawLogs = append(rawLogs, timedLog{
						ts:   occ,
						item: DailyActionLogItem{Time: occ.In(loc).Format("15:04:05"), Source: src, Kind: "ip_maintenance", Detail: detail},
					})
					if occ.After(lastMaintTime) {
						lastMaintTime = occ
						if okCnt > 0 {
							lastMaintSummary = fmt.Sprintf("✅ IP 养护完成 (成功注入 %d 条本土无害流量)", okCnt)
						} else {
							lastMaintSummary = fmt.Sprintf("⚠️ IP 养护受阻 (拦截 %d 条)", blkCnt)
						}
					}
				} else {
					rec.GoogleRuns++
					if isManual {
						rec.GoogleManualRuns++
					} else {
						rec.GoogleAutoRuns++
					}
					if stAfter == "CN_LOCKED" {
						rec.GoogleCN++
					}
					var detail string
					if blkCnt > 0 || stAfter == "BACKOFF" {
						rec.GoogleBlocked++
						detail = fmt.Sprintf("Google 区域纠偏触发退避 (成功 %d / 受阻 %d)", okCnt, blkCnt)
					} else if okCnt > 0 {
						rec.GoogleOK++
						detail = fmt.Sprintf("Google 区域纠偏完成 (注入 %d 个区域信号 · 状态 %s)", okCnt, stAfter)
					} else {
						detail = fmt.Sprintf("Google 区域纠偏完成 (状态 %s)", stAfter)
					}
					rawLogs = append(rawLogs, timedLog{
						ts:   occ,
						item: DailyActionLogItem{Time: occ.In(loc).Format("15:04:05"), Source: src, Kind: "google_remediate", Detail: detail},
					})
					if occ.After(lastMaintTime) {
						lastMaintTime = occ
						if blkCnt > 0 || stAfter == "BACKOFF" {
							lastMaintSummary = fmt.Sprintf("⚠️ 谷歌纠偏触发退避 (成功 %d / 受阻 %d)", okCnt, blkCnt)
						} else {
							lastMaintSummary = fmt.Sprintf("✅ 谷歌纠偏完成 (成功注入 %d 个区域信号)", okCnt)
						}
					}
				}
			}
			_ = mRows.Close()
		}
		if rec.GoogleRuns > 0 {
			rec.GoogleWinRate = float64(rec.GoogleOK) * 100.0 / float64(rec.GoogleRuns)
		}
		if rec.IPMaintRuns > 0 {
			rec.IPMaintRate = float64(rec.IPMaintOK) * 100.0 / float64(rec.IPMaintRuns)
		}

		// 2. Aggregate ALL quality_snapshots (manual + scheduled + startup + post_remediation + ip_changed) in [startUTC, endUTC)
		var riskSum int
		var latestSnapTime time.Time
		var latestRaw string
		qRows, err := s.db.Query(`
			SELECT checked_at, public_ip, org, ip_type, risk_score, google_region, dns_aligned, trigger_source, raw_json
			FROM quality_snapshots
			WHERE tenant_id=? AND node_id=? AND profile_id=? AND checked_at >= ? AND checked_at < ?
			ORDER BY checked_at ASC`,
			tenantID, t.nodeID, t.profileID, startUTC, endUTC)
		if err == nil {
			for qRows.Next() {
				var chkRaw, pubIP, org, ipType, gReg, trigSrc, rawJSON string
				var risk, dnsAligned int
				if qRows.Scan(&chkRaw, &pubIP, &org, &ipType, &risk, &gReg, &dnsAligned, &trigSrc, &rawJSON) != nil {
					continue
				}
				chkTime := parseSQLiteTime(chkRaw)
				isManual := strings.EqualFold(strings.TrimSpace(trigSrc), "manual")
				src := "auto"
				if isManual {
					src = "manual"
					rec.ProbeManualRuns++
					rec.ManualActions++
				} else {
					rec.ProbeAutoRuns++
					rec.AutoActions++
				}
				rec.ProbeRuns++
				riskSum += risk
				if dnsAligned == 0 {
					rec.DNSLeakCount++
				}
				if pubIP != "" {
					rec.PublicIP = pubIP
				}
				if org != "" {
					rec.Org = org
				}
				if ipType != "" {
					rec.IPType = ipType
				}
				if gReg != "" {
					rec.LastGoogleRegion = gReg
				}
				latestSnapTime = chkTime
				latestRaw = rawJSON

				trigCN := probeTriggerLabel(trigSrc)
				dnsTag := "DNS正常"
				if dnsAligned == 0 {
					dnsTag = "DNS异常"
				}
				rawLogs = append(rawLogs, timedLog{
					ts: chkTime,
					item: DailyActionLogItem{
						Time:   chkTime.In(loc).Format("15:04:05"),
						Source: src,
						Kind:   "probe",
						Detail: fmt.Sprintf("体检[%s]: Google=%s · 风险=%d · %s", trigCN, gReg, risk, dnsTag),
					},
				})
			}
			_ = qRows.Close()
		}
		if rec.ProbeRuns > 0 {
			rec.AvgRiskScore = riskSum / rec.ProbeRuns
		} else {
			// Fallback to most recent historical snapshot for static IP/Org metadata
			if prev, _ := s.GetLatestSnapshot(tenantID, t.nodeID, t.profileID); prev != nil {
				if prev.PublicIP != "" {
					rec.PublicIP = prev.PublicIP
				}
				rec.Org = prev.Org
				rec.IPType = prev.IPType
				rec.LastGoogleRegion = prev.GoogleRegion
				rec.LastYTPremium = prev.YTPremium
				rec.LastYTMusic = prev.YTMusic
			}
		}
		if latestRaw != "" {
			var parsed protocol.ProbeResultPayload
			if json.Unmarshal([]byte(latestRaw), &parsed) == nil {
				rec.LastYTPremium = parsed.YTPremium
				rec.LastYTMusic = parsed.YTMusic
			}
		}

		// 3. Aggregate ALL alerts & IP changes for this profile in [startUTC, endUTC)
		aRows, err := s.db.Query(`
			SELECT created_at, kind, title
			FROM alerts
			WHERE tenant_id=? AND node_id=? AND profile_id=? AND created_at >= ? AND created_at < ?
			ORDER BY created_at ASC`,
			tenantID, t.nodeID, t.profileID, startUTC, endUTC)
		if err == nil {
			for aRows.Next() {
				var tsRaw, kind, title string
				if aRows.Scan(&tsRaw, &kind, &title) != nil {
					continue
				}
				rec.AlertCount++
				if kind == "ip_changed" {
					rec.IPChangeCount++
					rec.AutoActions++
					ts := parseSQLiteTime(tsRaw)
					rawLogs = append(rawLogs, timedLog{
						ts:   ts,
						item: DailyActionLogItem{Time: ts.In(loc).Format("15:04:05"), Source: "auto", Kind: "ip_changed", Detail: title},
					})
				}
			}
			_ = aRows.Close()
		}

		rec.TotalActions = rec.AutoActions + rec.ManualActions
		sort.Slice(rawLogs, func(i, j int) bool { return rawLogs[i].ts.After(rawLogs[j].ts) })
		if len(rawLogs) > 200 {
			rawLogs = rawLogs[:200]
		}
		rec.ActionLogs = make([]DailyActionLogItem, 0, len(rawLogs))
		for _, rl := range rawLogs {
			rec.ActionLogs = append(rec.ActionLogs, rl.item)
		}
		actionLogRaw, _ := json.Marshal(rec.ActionLogs)

		// 4. Determine latest snapshot time & clear human conclusion
		bestTime := latestSnapTime
		if lastMaintTime.After(bestTime) {
			bestTime = lastMaintTime
		}
		if !bestTime.IsZero() {
			ts := bestTime
			rec.SnapshotTime = &ts
		}

		ytPrem := rec.LastYTPremium
		if ytPrem == "" {
			ytPrem = "-"
		}
		ytMus := rec.LastYTMusic
		if ytMus == "" {
			ytMus = "-"
		}
		switch {
		case rec.LastGoogleRegion == "CN":
			rec.LastConclusion = fmt.Sprintf("❌ 检测到送中 (Google: CN | Prem: %s | Music: %s)", ytPrem, ytMus)
		case rec.ProbeRuns > 0 && rec.LastGoogleRegion != "" && rec.LastGoogleRegion != "UNKNOWN":
			if t.targetCC != "" && strings.EqualFold(rec.LastGoogleRegion, t.targetCC) {
				rec.LastConclusion = fmt.Sprintf("✅ 目标区域达成 (Google: %s | Prem: %s | Music: %s)", rec.LastGoogleRegion, ytPrem, ytMus)
			} else {
				rec.LastConclusion = fmt.Sprintf("⚠️ 区域漂移: 目标 %s, 实测 Google %s (Prem: %s | Music: %s)", t.targetCC, rec.LastGoogleRegion, ytPrem, ytMus)
			}
		case lastMaintSummary != "":
			rec.LastConclusion = lastMaintSummary
		default:
			rec.LastConclusion = "⏳ 当日暂无执行记录"
		}

		_, err = s.db.Exec(`
			INSERT INTO daily_reports (
				tenant_id, report_date, node_id, profile_id, node_alias, node_type,
				public_ip, org, ip_type, target_region,
				total_actions, auto_actions, manual_actions,
				google_runs, google_auto_runs, google_manual_runs, google_ok, google_cn, google_blocked, google_win_rate,
				ip_maint_runs, ip_maint_auto_runs, ip_maint_manual_runs, ip_maint_ok, ip_maint_blocked, ip_maint_rate,
				probe_runs, probe_auto_runs, probe_manual_runs, dns_leak_count, ip_change_count, alert_count,
				avg_risk_score, last_google_region, last_yt_premium, last_yt_music,
				last_conclusion, action_log_json, snapshot_time, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(tenant_id, report_date, node_id, profile_id) DO UPDATE SET
				node_alias=excluded.node_alias,
				node_type=excluded.node_type,
				public_ip=CASE WHEN excluded.public_ip != '' THEN excluded.public_ip ELSE daily_reports.public_ip END,
				org=CASE WHEN excluded.org != '' THEN excluded.org ELSE daily_reports.org END,
				ip_type=CASE WHEN excluded.ip_type != 'unknown' THEN excluded.ip_type ELSE daily_reports.ip_type END,
				target_region=excluded.target_region,
				total_actions=excluded.total_actions,
				auto_actions=excluded.auto_actions,
				manual_actions=excluded.manual_actions,
				google_runs=excluded.google_runs,
				google_auto_runs=excluded.google_auto_runs,
				google_manual_runs=excluded.google_manual_runs,
				google_ok=excluded.google_ok,
				google_cn=excluded.google_cn,
				google_blocked=excluded.google_blocked,
				google_win_rate=excluded.google_win_rate,
				ip_maint_runs=excluded.ip_maint_runs,
				ip_maint_auto_runs=excluded.ip_maint_auto_runs,
				ip_maint_manual_runs=excluded.ip_maint_manual_runs,
				ip_maint_ok=excluded.ip_maint_ok,
				ip_maint_blocked=excluded.ip_maint_blocked,
				ip_maint_rate=excluded.ip_maint_rate,
				probe_runs=excluded.probe_runs,
				probe_auto_runs=excluded.probe_auto_runs,
				probe_manual_runs=excluded.probe_manual_runs,
				dns_leak_count=excluded.dns_leak_count,
				ip_change_count=excluded.ip_change_count,
				alert_count=excluded.alert_count,
				avg_risk_score=excluded.avg_risk_score,
				last_google_region=excluded.last_google_region,
				last_yt_premium=excluded.last_yt_premium,
				last_yt_music=excluded.last_yt_music,
				last_conclusion=excluded.last_conclusion,
				action_log_json=excluded.action_log_json,
				snapshot_time=excluded.snapshot_time,
				updated_at=excluded.updated_at`,
			rec.TenantID, rec.ReportDate, rec.NodeID, rec.ProfileID, rec.NodeAlias, rec.NodeType,
			rec.PublicIP, rec.Org, rec.IPType, rec.TargetRegion,
			rec.TotalActions, rec.AutoActions, rec.ManualActions,
			rec.GoogleRuns, rec.GoogleAutoRuns, rec.GoogleManualRuns, rec.GoogleOK, rec.GoogleCN, rec.GoogleBlocked, rec.GoogleWinRate,
			rec.IPMaintRuns, rec.IPMaintAutoRuns, rec.IPMaintManualRuns, rec.IPMaintOK, rec.IPMaintBlocked, rec.IPMaintRate,
			rec.ProbeRuns, rec.ProbeAutoRuns, rec.ProbeManualRuns, rec.DNSLeakCount, rec.IPChangeCount, rec.AlertCount,
			rec.AvgRiskScore, rec.LastGoogleRegion, rec.LastYTPremium, rec.LastYTMusic,
			rec.LastConclusion, string(actionLogRaw), rec.SnapshotTime, rec.UpdatedAt)
		if err != nil {
			return nil, err
		}
		results = append(results, rec)
	}
	return results, nil
}

func probeTriggerLabel(src string) string {
	switch strings.ToLower(strings.TrimSpace(src)) {
	case "manual":
		return "手动"
	case "scheduled":
		return "定时"
	case "startup":
		return "启动"
	case "post_remediation":
		return "纠偏复检"
	case "ip_changed":
		return "IP变动"
	case "connect_check":
		return "连通检测"
	default:
		if src == "" {
			return "自动"
		}
		return src
	}
}

// ListDailyReports queries permanent historical daily reports with optional date (YYYY-MM-DD), nodeID, and profileID filters.
func (s *Store) ListDailyReports(tenantID, reportDate, nodeID, profileID string, limit int) ([]DailyReportRecord, error) {
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	var conds []string
	var args []any
	conds = append(conds, "tenant_id=?")
	args = append(args, tenantID)
	if strings.TrimSpace(reportDate) != "" {
		conds = append(conds, "report_date=?")
		args = append(args, strings.TrimSpace(reportDate))
	}
	if strings.TrimSpace(nodeID) != "" {
		conds = append(conds, "node_id=?")
		args = append(args, strings.TrimSpace(nodeID))
	}
	if strings.TrimSpace(profileID) != "" {
		conds = append(conds, "profile_id=?")
		args = append(args, strings.TrimSpace(profileID))
	}
	args = append(args, limit)

	q := `SELECT tenant_id, report_date, node_id, profile_id, node_alias, node_type,
	             public_ip, org, ip_type, target_region,
	             total_actions, auto_actions, manual_actions,
	             google_runs, google_auto_runs, google_manual_runs, google_ok, google_cn, google_blocked, google_win_rate,
	             ip_maint_runs, ip_maint_auto_runs, ip_maint_manual_runs, ip_maint_ok, ip_maint_blocked, ip_maint_rate,
	             probe_runs, probe_auto_runs, probe_manual_runs, dns_leak_count, ip_change_count, alert_count,
	             avg_risk_score, last_google_region, last_yt_premium, last_yt_music,
	             last_conclusion, action_log_json, snapshot_time, updated_at
	      FROM daily_reports WHERE ` + strings.Join(conds, " AND ") + `
	      ORDER BY report_date DESC, node_alias ASC, profile_id ASC LIMIT ?`

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]DailyReportRecord, 0)
	for rows.Next() {
		var r DailyReportRecord
		var snapRaw sql.NullString
		var updRaw, logRaw string
		if err := rows.Scan(
			&r.TenantID, &r.ReportDate, &r.NodeID, &r.ProfileID, &r.NodeAlias, &r.NodeType,
			&r.PublicIP, &r.Org, &r.IPType, &r.TargetRegion,
			&r.TotalActions, &r.AutoActions, &r.ManualActions,
			&r.GoogleRuns, &r.GoogleAutoRuns, &r.GoogleManualRuns, &r.GoogleOK, &r.GoogleCN, &r.GoogleBlocked, &r.GoogleWinRate,
			&r.IPMaintRuns, &r.IPMaintAutoRuns, &r.IPMaintManualRuns, &r.IPMaintOK, &r.IPMaintBlocked, &r.IPMaintRate,
			&r.ProbeRuns, &r.ProbeAutoRuns, &r.ProbeManualRuns, &r.DNSLeakCount, &r.IPChangeCount, &r.AlertCount,
			&r.AvgRiskScore, &r.LastGoogleRegion, &r.LastYTPremium, &r.LastYTMusic,
			&r.LastConclusion, &logRaw, &snapRaw, &updRaw,
		); err != nil {
			return nil, err
		}
		if logRaw != "" && logRaw != "[]" {
			_ = json.Unmarshal([]byte(logRaw), &r.ActionLogs)
		}
		if snapRaw.Valid && snapRaw.String != "" {
			t := parseSQLiteTime(snapRaw.String)
			if !t.IsZero() {
				r.SnapshotTime = &t
			}
		}
		r.UpdatedAt = parseSQLiteTime(updRaw)
		out = append(out, r)
	}
	return out, nil
}

// ListDailyReportDates returns distinct archived dates (YYYY-MM-DD) in descending order.
func (s *Store) ListDailyReportDates(tenantID string, limit int) ([]string, error) {
	if limit <= 0 || limit > 3650 {
		limit = 365
	}
	rows, err := s.db.Query(`
		SELECT DISTINCT report_date FROM daily_reports
		WHERE tenant_id=? ORDER BY report_date DESC LIMIT ?`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var dates []string
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			dates = append(dates, d)
		}
	}
	return dates, nil
}

// ListDailyReportFacets returns all active and archived (deleted) nodes & IP profiles
// so permanent daily report filters can always select deleted nodes and removed IPs.
func (s *Store) ListDailyReportFacets(tenantID string) ([]DailyReportNodeFacet, []DailyReportProfileFacet, error) {
	nodeMap := make(map[string]*DailyReportNodeFacet)
	profMap := make(map[string]*DailyReportProfileFacet)
	profKey := func(nodeID, profileID string) string { return nodeID + "\x00" + profileID }

	// 1. Live nodes and their configured profiles
	nRows, err := s.db.Query(`
		SELECT node_id, alias, node_type, desired_config_json
		FROM nodes WHERE tenant_id=?`, tenantID)
	if err != nil {
		return nil, nil, err
	}
	for nRows.Next() {
		var nid, alias, ntype, cfgRaw string
		if nRows.Scan(&nid, &alias, &ntype, &cfgRaw) != nil {
			continue
		}
		if alias == "" {
			alias = nid
		}
		if ntype == "" {
			ntype = "agent"
		}
		nodeMap[nid] = &DailyReportNodeFacet{
			NodeID: nid, Alias: alias, NodeType: ntype, Deleted: false,
		}
		var cfgs []config.ProfileConfig
		if cfgRaw != "" && json.Unmarshal([]byte(cfgRaw), &cfgs) == nil {
			for _, p := range cfgs {
				if p.ID == "" {
					continue
				}
				pub := p.Egress.BindIP
				if strings.Contains(p.Name, ".") || strings.Contains(p.Name, ":") {
					pub = p.Name
				}
				profMap[profKey(nid, p.ID)] = &DailyReportProfileFacet{
					NodeID: nid, NodeAlias: alias, NodeType: ntype,
					ProfileID: p.ID, PublicIP: pub, Deleted: false,
				}
			}
		}
	}
	_ = nRows.Close()

	// 2. Live runtime profiles (for latest reported current_ip)
	pRows, err := s.db.Query(`
		SELECT node_id, profile_id, current_ip
		FROM profiles WHERE tenant_id=?`, tenantID)
	if err == nil {
		for pRows.Next() {
			var nid, pid, cip string
			if pRows.Scan(&nid, &pid, &cip) != nil {
				continue
			}
			nf, nodeLive := nodeMap[nid]
			if !nodeLive {
				continue
			}
			k := profKey(nid, pid)
			if existing, ok := profMap[k]; ok {
				if cip != "" {
					existing.PublicIP = cip
				}
			} else {
				profMap[k] = &DailyReportProfileFacet{
					NodeID: nid, NodeAlias: nf.Alias, NodeType: nf.NodeType,
					ProfileID: pid, PublicIP: cip, Deleted: false,
				}
			}
		}
		_ = pRows.Close()
	}

	// 3. Merge archived nodes & profiles from permanent daily_reports (latest first)
	rRows, err := s.db.Query(`
		SELECT node_id, node_alias, node_type, profile_id, public_ip
		FROM daily_reports
		WHERE tenant_id=?
		ORDER BY report_date DESC, updated_at DESC`, tenantID)
	if err != nil {
		return nil, nil, err
	}
	for rRows.Next() {
		var nid, alias, ntype, pid, pub string
		if rRows.Scan(&nid, &alias, &ntype, &pid, &pub) != nil {
			continue
		}
		if alias == "" {
			alias = nid
		}
		if ntype == "" {
			ntype = "agent"
		}
		if _, ok := nodeMap[nid]; !ok {
			nodeMap[nid] = &DailyReportNodeFacet{
				NodeID: nid, Alias: alias, NodeType: ntype, Deleted: true,
			}
		}
		k := profKey(nid, pid)
		if existing, ok := profMap[k]; ok {
			if existing.PublicIP == "" && pub != "" {
				existing.PublicIP = pub
			}
		} else {
			nodeAlias := alias
			nodeType := ntype
			if nf, ok := nodeMap[nid]; ok {
				nodeAlias = nf.Alias
				nodeType = nf.NodeType
			}
			profMap[k] = &DailyReportProfileFacet{
				NodeID: nid, NodeAlias: nodeAlias, NodeType: nodeType,
				ProfileID: pid, PublicIP: pub, Deleted: true,
			}
		}
	}
	_ = rRows.Close()

	nodes := make([]DailyReportNodeFacet, 0, len(nodeMap))
	for _, nf := range nodeMap {
		nodes = append(nodes, *nf)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Deleted != nodes[j].Deleted {
			return !nodes[i].Deleted
		}
		if nodes[i].Alias != nodes[j].Alias {
			return nodes[i].Alias < nodes[j].Alias
		}
		return nodes[i].NodeID < nodes[j].NodeID
	})

	profiles := make([]DailyReportProfileFacet, 0, len(profMap))
	for _, pf := range profMap {
		profiles = append(profiles, *pf)
	}
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].Deleted != profiles[j].Deleted {
			return !profiles[i].Deleted
		}
		if profiles[i].NodeAlias != profiles[j].NodeAlias {
			return profiles[i].NodeAlias < profiles[j].NodeAlias
		}
		if profiles[i].PublicIP != profiles[j].PublicIP {
			return profiles[i].PublicIP < profiles[j].PublicIP
		}
		return profiles[i].ProfileID < profiles[j].ProfileID
	})

	return nodes, profiles, nil
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.ToLower(t) == want {
			return true
		}
	}
	return false
}

func parseSQLiteTime(raw string) time.Time {
	formats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999 +0000 UTC",
		"2006-01-02 15:04:05",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
