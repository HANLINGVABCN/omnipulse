package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func (s *Store) migrateHubTables() error {
	hubSchema := `
CREATE TABLE IF NOT EXISTS mesh_nodes (
	node_id TEXT PRIMARY KEY,
	enabled INTEGER NOT NULL DEFAULT 0,
	mesh_ip TEXT NOT NULL UNIQUE,
	role TEXT NOT NULL DEFAULT 'peer',
	listen_port INTEGER NOT NULL DEFAULT 11010,
	public_endpoint TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'stopped',
	peers_json TEXT NOT NULL DEFAULT '[]',
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS firewall_policies (
	node_id TEXT PRIMARY KEY,
	takeover_enabled INTEGER NOT NULL DEFAULT 0,
	strict_whitelist INTEGER NOT NULL DEFAULT 0,
	public_ports_json TEXT NOT NULL DEFAULT '[]',
	strict_exempt_ports_json TEXT NOT NULL DEFAULT '[]',
	sensors_json TEXT NOT NULL DEFAULT '{"ssh":true,"port_scan":true,"web_probe":false}',
	state TEXT NOT NULL DEFAULT 'inactive',
	applied_revision INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS firewall_whitelist (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	scope TEXT NOT NULL DEFAULT 'global',
	cidr TEXT NOT NULL,
	remark TEXT NOT NULL DEFAULT '',
	is_protected INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fw_wl_scope_cidr ON firewall_whitelist(scope, cidr);

CREATE TABLE IF NOT EXISTS firewall_blacklist (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	cidr TEXT NOT NULL UNIQUE,
	reason TEXT NOT NULL,
	source_nodes_json TEXT NOT NULL DEFAULT '[]',
	hit_count INTEGER NOT NULL DEFAULT 1,
	version INTEGER NOT NULL,
	expires_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS firewall_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node_id TEXT NOT NULL,
	source_ip TEXT NOT NULL,
	category TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	action_taken TEXT NOT NULL DEFAULT '',
	occurred_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fw_events_time ON firewall_events(occurred_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS drive_instances (
	node_id TEXT PRIMARY KEY,
	enabled INTEGER NOT NULL DEFAULT 0,
	root_dir TEXT NOT NULL DEFAULT '/srv/omnipulse-drive',
	webdav_enabled INTEGER NOT NULL DEFAULT 1,
	status TEXT NOT NULL DEFAULT 'stopped',
	disk_used INTEGER NOT NULL DEFAULT 0,
	disk_total INTEGER NOT NULL DEFAULT 0,
	file_count INTEGER NOT NULL DEFAULT 0,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS drive_mounts (
	id TEXT PRIMARY KEY,
	mount_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
	kind TEXT NOT NULL DEFAULT 'node',
	node_id TEXT NOT NULL DEFAULT '',
	origin_name TEXT NOT NULL DEFAULT '',
	origin_ip TEXT NOT NULL DEFAULT '',
	origin_fingerprint TEXT NOT NULL DEFAULT '',
	config_json TEXT NOT NULL DEFAULT '{}',
	enabled INTEGER NOT NULL DEFAULT 1,
	webdav_enabled INTEGER NOT NULL DEFAULT 1,
	webdav_auth_mode TEXT NOT NULL DEFAULT 'system',
	webdav_username TEXT NOT NULL DEFAULT '',
	webdav_password_hash TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_drive_mounts_node ON drive_mounts(node_id) WHERE node_id != '';

CREATE TABLE IF NOT EXISTS drive_shares (
	token TEXT PRIMARY KEY,
	node_id TEXT NOT NULL,
	rel_path TEXT NOT NULL,
	is_dir INTEGER NOT NULL DEFAULT 0,
	expires_at DATETIME,
	deleted_at DATETIME,
	download_count INTEGER NOT NULL DEFAULT 0,
	access_logs_json TEXT NOT NULL DEFAULT '[]',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS proxy_inbounds (
	id TEXT PRIMARY KEY,
	node_id TEXT NOT NULL,
	protocol TEXT NOT NULL,
	tag TEXT NOT NULL,
	listen_port INTEGER NOT NULL,
	config_json TEXT NOT NULL,
	share_uri TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proxy_inbounds_node ON proxy_inbounds(node_id, protocol);

CREATE TABLE IF NOT EXISTS external_sync_bindings (
	node_id TEXT NOT NULL,
	target TEXT NOT NULL,
	external_id TEXT NOT NULL,
	synced_addr TEXT NOT NULL,
	last_synced_at DATETIME NOT NULL,
	PRIMARY KEY (node_id, target)
);

CREATE TABLE IF NOT EXISTS kv_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at DATETIME NOT NULL
);
`
	_, err := s.db.Exec(hubSchema)
	if err != nil {
		return err
	}
	_, _ = s.db.Exec(`ALTER TABLE mesh_nodes ADD COLUMN ip_mode TEXT NOT NULL DEFAULT 'ipam'`)
	_, _ = s.db.Exec(`ALTER TABLE mesh_nodes ADD COLUMN forwards_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = s.db.Exec(`ALTER TABLE mesh_nodes ADD COLUMN custom_endpoint TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE mesh_nodes ADD COLUMN stealth_relay INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE firewall_policies ADD COLUMN strict_exempt_ports_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_fw_bl_expires ON firewall_blacklist(expires_at)`)
	_, _ = s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_fw_bl_reason ON firewall_blacklist(reason)`)
	_, _ = s.db.Exec(`ALTER TABLE drive_mounts ADD COLUMN webdav_enabled INTEGER NOT NULL DEFAULT 1`)
	_, _ = s.db.Exec(`ALTER TABLE drive_mounts ADD COLUMN webdav_auth_mode TEXT NOT NULL DEFAULT 'system'`)
	_, _ = s.db.Exec(`ALTER TABLE drive_mounts ADD COLUMN webdav_username TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE drive_mounts ADD COLUMN webdav_password_hash TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE firewall_whitelist ADD COLUMN entry_type TEXT NOT NULL DEFAULT 'static'`)
	_, _ = s.db.Exec(`ALTER TABLE firewall_whitelist ADD COLUMN resolved_ips TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE firewall_whitelist ADD COLUMN resolved_at DATETIME`)
	_, _ = s.db.Exec(`ALTER TABLE firewall_whitelist ADD COLUMN last_error TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE firewall_whitelist ADD COLUMN expires_at DATETIME`)
	if err := s.initCustomProxySchema(); err != nil {
		return err
	}
	if err := s.initSecuritySchema(); err != nil {
		return err
	}
	if err := s.initMetricsAndAlertSchema(); err != nil {
		return err
	}
	if err := s.initUptimeSchema(); err != nil {
		return err
	}
	if err := s.initBackupSchema(); err != nil {
		return err
	}
	return s.initFirewallBlacklistArchive()
}

// --- Node capabilities & lock ---

func (s *Store) SetNodeCapabilities(tenantID, nodeID string, caps protocol.NodeCapabilities, protectedLock bool, tier string, sshPort int, sshUser string) error {
	if tier == "" {
		tier = caps.PrivilegeTier()
	}
	if sshPort < 0 {
		sshPort = 0
	}
	sshUser = strings.TrimSpace(sshUser)
	raw, _ := json.Marshal(caps)
	lockInt := 0
	if protectedLock {
		lockInt = 1
	}
	res, err := s.db.Exec(`
		UPDATE nodes SET capabilities_json=?, protected_lock=?, privilege_tier=?, ssh_port=?, ssh_user=?, config_revision=config_revision+1
		WHERE tenant_id=? AND node_id=?`,
		string(raw), lockInt, tier, sshPort, sshUser, tenantID, nodeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ClearNodeRuntimeProfiles removes live reported IP-Care profile rows for a node
// (e.g., when capabilities.ip_care is disabled) without deleting historical daily_reports.
func (s *Store) ClearNodeRuntimeProfiles(tenantID, nodeID string) error {
	_, err := s.db.Exec(`DELETE FROM profiles WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	return err
}

func (s *Store) SetNodeProtectedLock(tenantID, nodeID string, locked bool) error {
	v := 0
	if locked {
		v = 1
	}
	res, err := s.db.Exec(`UPDATE nodes SET protected_lock=?, config_revision=config_revision+1 WHERE tenant_id=? AND node_id=?`, v, tenantID, nodeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) SetNodeRole(tenantID, nodeID, role string) error {
	norm := protocol.NormalizeRequestedNodeRole(role)
	res, err := s.db.Exec(`UPDATE nodes SET node_role=?, config_revision=config_revision+1 WHERE tenant_id=? AND node_id=?`, norm, tenantID, nodeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ResolveAutoNodeRole finalizes a node whose role is "auto" upon first heartbeat based on its detected platform_env:
// Termux / macOS / WSL2 default to "device"; standard Linux VPS defaults to "server".
func (s *Store) ResolveAutoNodeRole(tenantID, nodeID, platformEnv string) (string, bool, error) {
	var cur string
	row := s.db.QueryRow(`SELECT node_role FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	if err := row.Scan(&cur); err != nil {
		return "", false, err
	}
	if strings.ToLower(strings.TrimSpace(cur)) != protocol.NodeRoleAuto {
		return protocol.NormalizeNodeRole(cur), false, nil
	}
	target := protocol.NodeRoleServer
	switch strings.ToLower(strings.TrimSpace(platformEnv)) {
	case "termux", "darwin", "wsl":
		target = protocol.NodeRoleDevice
	}
	if _, err := s.db.Exec(`UPDATE nodes SET node_role=? WHERE tenant_id=? AND node_id=?`, target, tenantID, nodeID); err != nil {
		return "", false, err
	}
	return target, true, nil
}

func (s *Store) UpdateNodeMeta(tenantID, nodeID, alias string, sshPort int, sshUser string) error {
	if sshPort < 0 || sshPort > 65535 {
		sshPort = 0
	}
	sshUser = strings.TrimSpace(sshUser)
	res, err := s.db.Exec(`
		UPDATE nodes SET alias=?, ssh_port=?, ssh_user=?, config_revision=config_revision+1
		WHERE tenant_id=? AND node_id=?`,
		strings.TrimSpace(alias), sshPort, sshUser, tenantID, nodeID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ApplyDetectedSSH adopts Agent-reported SSH port/user when Master fields are unset (0 / "").
// When allowPortDrift is true and the Agent reports its active SSH listeners, it also updates
// ssh_port automatically if the previously saved port is no longer listening on the host.
func (s *Store) ApplyDetectedSSH(tenantID, nodeID string, detectedPort int, detectedUser string, detectedListeners []protocol.SSHListener, allowPortDrift bool) (bool, error) {
	detectedUser = strings.TrimSpace(detectedUser)
	if detectedPort < 0 || detectedPort > 65535 {
		detectedPort = 0
	}
	if detectedPort == 0 && len(detectedListeners) > 0 {
		for _, l := range detectedListeners {
			if l.Port > 0 && l.Port <= 65535 && l.IPFamily != "ipv6" {
				detectedPort = l.Port
				break
			}
		}
		if detectedPort == 0 {
			for _, l := range detectedListeners {
				if l.Port > 0 && l.Port <= 65535 {
					detectedPort = l.Port
					break
				}
			}
		}
	}
	if detectedPort <= 0 && detectedUser == "" {
		return false, nil
	}
	var curPort int
	var curUser string
	row := s.db.QueryRow(`SELECT ssh_port, ssh_user FROM nodes WHERE tenant_id=? AND node_id=?`, tenantID, nodeID)
	if err := row.Scan(&curPort, &curUser); err != nil {
		return false, err
	}
	newPort := curPort
	newUser := strings.TrimSpace(curUser)
	changed := false
	if curPort <= 0 && detectedPort > 0 && detectedPort <= 65535 {
		newPort = detectedPort
		changed = true
	} else if allowPortDrift && curPort > 0 && detectedPort > 0 && detectedPort <= 65535 && detectedPort != curPort && len(detectedListeners) > 0 {
		curStillListening := false
		for _, l := range detectedListeners {
			if l.Port == curPort {
				curStillListening = true
				break
			}
		}
		if !curStillListening {
			newPort = detectedPort
			changed = true
		}
	}
	if strings.TrimSpace(curUser) == "" && detectedUser != "" {
		newUser = detectedUser
		changed = true
	}
	if !changed {
		return false, nil
	}
	_, err := s.db.Exec(`
		UPDATE nodes SET ssh_port=?, ssh_user=?, config_revision=config_revision+1
		WHERE tenant_id=? AND node_id=?`,
		newPort, newUser, tenantID, nodeID)
	return true, err
}

func (s *Store) GetNodeByID(tenantID, nodeID string) (*NodeRecord, error) {
	list, err := s.ListNodes(tenantID, "")
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == nodeID {
			return &list[i], nil
		}
	}
	return nil, sql.ErrNoRows
}

// --- Mesh ---

type MeshNodeRecord struct {
	NodeID         string                         `json:"node_id"`
	Enabled        bool                           `json:"enabled"`
	IPMode         string                         `json:"ip_mode"` // ipam | dhcp | manual
	MeshIP         string                         `json:"mesh_ip"`
	Role           string                         `json:"role"`
	ListenPort     int                            `json:"listen_port"`
	PublicEndpoint string                         `json:"public_endpoint"`
	CustomEndpoint string                         `json:"custom_endpoint,omitempty"`
	StealthRelay   bool                           `json:"stealth_relay,omitempty"`
	Status         string                         `json:"status"`
	Peers          []protocol.MeshPeerInfo        `json:"peers,omitempty"`
	PortForwards   []protocol.MeshPortForwardRule `json:"port_forwards,omitempty"`
	UpdatedAt      time.Time                      `json:"updated_at"`
}

func (s *Store) UpsertMeshNode(r MeshNodeRecord) error {
	if r.Role == "" {
		r.Role = "peer"
	}
	if r.IPMode == "" {
		r.IPMode = "ipam"
	}
	if r.ListenPort <= 0 {
		r.ListenPort = 11010
	}
	if r.Status == "" {
		r.Status = "stopped"
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	sr := 0
	if r.StealthRelay {
		sr = 1
	}
	peersRaw, _ := json.Marshal(r.Peers)
	_, err := s.db.Exec(`
		INSERT INTO mesh_nodes (node_id, enabled, ip_mode, mesh_ip, role, listen_port, public_endpoint, custom_endpoint, stealth_relay, status, peers_json, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			enabled=excluded.enabled,
			ip_mode=excluded.ip_mode,
			mesh_ip=excluded.mesh_ip,
			role=excluded.role,
			listen_port=excluded.listen_port,
			public_endpoint=CASE WHEN excluded.public_endpoint != '' THEN excluded.public_endpoint ELSE mesh_nodes.public_endpoint END,
			custom_endpoint=excluded.custom_endpoint,
			stealth_relay=excluded.stealth_relay,
			status=excluded.status,
			peers_json=excluded.peers_json,
			updated_at=excluded.updated_at`,
		r.NodeID, en, r.IPMode, r.MeshIP, r.Role, r.ListenPort, r.PublicEndpoint, strings.TrimSpace(r.CustomEndpoint), sr, r.Status, string(peersRaw), time.Now().UTC())
	return err
}

func (s *Store) UpdateMeshRuntime(nodeID string, status string, peers []protocol.MeshPeerInfo, pubEndpoint string) error {
	peersRaw, _ := json.Marshal(peers)
	_, err := s.db.Exec(`
		UPDATE mesh_nodes SET
			status=?,
			peers_json=?,
			public_endpoint=CASE WHEN ? != '' THEN ? ELSE public_endpoint END,
			updated_at=?
		WHERE node_id=?`,
		status, string(peersRaw), pubEndpoint, pubEndpoint, time.Now().UTC(), nodeID)
	return err
}

// BatchUpdateMeshIPs atomically updates multiple mesh_nodes.mesh_ip values inside a single transaction,
// using a two-phase temporary placeholder rewrite so overlapping old/new IP ranges never hit UNIQUE collisions.
func (s *Store) BatchUpdateMeshIPs(updates map[string]string) error {
	if len(updates) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	for nodeID := range updates {
		if _, err := tx.Exec(`UPDATE mesh_nodes SET mesh_ip=?, updated_at=? WHERE node_id=?`, "__migrating__"+nodeID, now, nodeID); err != nil {
			return err
		}
	}
	for nodeID, newIP := range updates {
		if _, err := tx.Exec(`UPDATE mesh_nodes SET mesh_ip=?, updated_at=? WHERE node_id=?`, newIP, now, nodeID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateMeshNodeForwards(nodeID string, forwards []protocol.MeshPortForwardRule) error {
	if forwards == nil {
		forwards = []protocol.MeshPortForwardRule{}
	}
	raw, _ := json.Marshal(forwards)
	_, err := s.db.Exec(`UPDATE mesh_nodes SET forwards_json=?, updated_at=? WHERE node_id=?`, string(raw), time.Now().UTC(), nodeID)
	return err
}

func (s *Store) GetMeshNode(nodeID string) (*MeshNodeRecord, error) {
	row := s.db.QueryRow(`SELECT node_id, enabled, ip_mode, mesh_ip, role, listen_port, public_endpoint, COALESCE(custom_endpoint,''), COALESCE(stealth_relay,0), status, peers_json, forwards_json, updated_at FROM mesh_nodes WHERE node_id=?`, nodeID)
	var r MeshNodeRecord
	var en, sr int
	var peersRaw, fwdsRaw string
	if err := row.Scan(&r.NodeID, &en, &r.IPMode, &r.MeshIP, &r.Role, &r.ListenPort, &r.PublicEndpoint, &r.CustomEndpoint, &sr, &r.Status, &peersRaw, &fwdsRaw, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.Enabled = en != 0
	r.StealthRelay = sr != 0
	if r.IPMode == "" {
		r.IPMode = "ipam"
	}
	_ = json.Unmarshal([]byte(peersRaw), &r.Peers)
	_ = json.Unmarshal([]byte(fwdsRaw), &r.PortForwards)
	return &r, nil
}

func (s *Store) ListMeshNodes() ([]MeshNodeRecord, error) {
	rows, err := s.db.Query(`SELECT node_id, enabled, ip_mode, mesh_ip, role, listen_port, public_endpoint, COALESCE(custom_endpoint,''), COALESCE(stealth_relay,0), status, peers_json, forwards_json, updated_at FROM mesh_nodes ORDER BY mesh_ip ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]MeshNodeRecord, 0)
	for rows.Next() {
		var r MeshNodeRecord
		var en, sr int
		var peersRaw, fwdsRaw string
		if err := rows.Scan(&r.NodeID, &en, &r.IPMode, &r.MeshIP, &r.Role, &r.ListenPort, &r.PublicEndpoint, &r.CustomEndpoint, &sr, &r.Status, &peersRaw, &fwdsRaw, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		r.StealthRelay = sr != 0
		if r.IPMode == "" {
			r.IPMode = "ipam"
		}
		_ = json.Unmarshal([]byte(peersRaw), &r.Peers)
		_ = json.Unmarshal([]byte(fwdsRaw), &r.PortForwards)
		out = append(out, r)
	}
	return out, nil
}

// --- Firewall ---

type FirewallPolicyRecord struct {
	NodeID          string                         `json:"node_id"`
	TakeoverEnabled bool                           `json:"takeover_enabled"`
	StrictWhitelist bool                           `json:"strict_whitelist"`
	PublicPorts       []protocol.FirewallPortRule    `json:"public_ports"`
	StrictExemptPorts []protocol.FirewallPortRule    `json:"strict_exempt_ports"`
	Sensors         protocol.FirewallSensorsConfig `json:"sensors"`
	State           string                         `json:"state"`
	AppliedRevision int64                          `json:"applied_revision"`
	UpdatedAt       time.Time                      `json:"updated_at"`
}

func (s *Store) GetFirewallPolicy(nodeID string) (*FirewallPolicyRecord, error) {
	row := s.db.QueryRow(`SELECT node_id, takeover_enabled, strict_whitelist, public_ports_json, strict_exempt_ports_json, sensors_json, state, applied_revision, updated_at FROM firewall_policies WHERE node_id=?`, nodeID)
	var r FirewallPolicyRecord
	var tk, st int
	var portsRaw, strictPortsRaw, sensorsRaw string
	if err := row.Scan(&r.NodeID, &tk, &st, &portsRaw, &strictPortsRaw, &sensorsRaw, &r.State, &r.AppliedRevision, &r.UpdatedAt); err != nil {
		if err == sql.ErrNoRows {
			return &FirewallPolicyRecord{
				NodeID:            nodeID,
				PublicPorts:       []protocol.FirewallPortRule{},
				StrictExemptPorts: []protocol.FirewallPortRule{},
				Sensors:     protocol.FirewallSensorsConfig{SSH: true, PortScan: true},
				State:       "inactive",
			}, nil
		}
		return nil, err
	}
	r.TakeoverEnabled = tk != 0
	r.StrictWhitelist = st != 0
	_ = json.Unmarshal([]byte(portsRaw), &r.PublicPorts)
	_ = json.Unmarshal([]byte(strictPortsRaw), &r.StrictExemptPorts)
	_ = json.Unmarshal([]byte(sensorsRaw), &r.Sensors)
	if r.PublicPorts == nil {
		r.PublicPorts = []protocol.FirewallPortRule{}
	}
	if r.StrictExemptPorts == nil {
		r.StrictExemptPorts = []protocol.FirewallPortRule{}
	}
	return &r, nil
}

func (s *Store) SaveFirewallPolicy(r FirewallPolicyRecord) error {
	if r.PublicPorts == nil {
		r.PublicPorts = []protocol.FirewallPortRule{}
	}
	if r.StrictExemptPorts == nil {
		r.StrictExemptPorts = []protocol.FirewallPortRule{}
	}
	portsRaw, _ := json.Marshal(r.PublicPorts)
	strictPortsRaw, _ := json.Marshal(r.StrictExemptPorts)
	sensorsRaw, _ := json.Marshal(r.Sensors)
	tk, st := 0, 0
	if r.TakeoverEnabled {
		tk = 1
	}
	if r.StrictWhitelist {
		st = 1
	}
	if r.State == "" {
		r.State = "inactive"
	}
	_, err := s.db.Exec(`
		INSERT INTO firewall_policies (node_id, takeover_enabled, strict_whitelist, public_ports_json, strict_exempt_ports_json, sensors_json, state, applied_revision, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			takeover_enabled=excluded.takeover_enabled,
			strict_whitelist=excluded.strict_whitelist,
			public_ports_json=excluded.public_ports_json,
			strict_exempt_ports_json=excluded.strict_exempt_ports_json,
			sensors_json=excluded.sensors_json,
			state=excluded.state,
			applied_revision=excluded.applied_revision,
			updated_at=excluded.updated_at`,
		r.NodeID, tk, st, string(portsRaw), string(strictPortsRaw), string(sensorsRaw), r.State, r.AppliedRevision, time.Now().UTC())
	return err
}


func (s *Store) UpdateFirewallRuntimeState(nodeID, state string, appliedRev int64, rolledBack bool) error {
	if state == "" {
		state = "inactive"
	}
	if rolledBack {
		_, err := s.db.Exec(`UPDATE firewall_policies SET state=?, applied_revision=?, takeover_enabled=0, strict_whitelist=0, updated_at=? WHERE node_id=?`,
			state, appliedRev, time.Now().UTC(), nodeID)
		return err
	}
	_, err := s.db.Exec(`UPDATE firewall_policies SET state=?, applied_revision=?, updated_at=? WHERE node_id=?`,
		state, appliedRev, time.Now().UTC(), nodeID)
	return err
}

func (s *Store) ListFirewallPolicies() ([]FirewallPolicyRecord, error) {
	rows, err := s.db.Query(`SELECT node_id, takeover_enabled, strict_whitelist, public_ports_json, strict_exempt_ports_json, sensors_json, state, applied_revision, updated_at FROM firewall_policies ORDER BY node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FirewallPolicyRecord, 0)
	for rows.Next() {
		var r FirewallPolicyRecord
		var tk, st int
		var portsRaw, strictPortsRaw, sensorsRaw string
		if err := rows.Scan(&r.NodeID, &tk, &st, &portsRaw, &strictPortsRaw, &sensorsRaw, &r.State, &r.AppliedRevision, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.TakeoverEnabled = tk != 0
		r.StrictWhitelist = st != 0
		_ = json.Unmarshal([]byte(portsRaw), &r.PublicPorts)
		_ = json.Unmarshal([]byte(strictPortsRaw), &r.StrictExemptPorts)
		_ = json.Unmarshal([]byte(sensorsRaw), &r.Sensors)
		if r.StrictExemptPorts == nil {
			r.StrictExemptPorts = []protocol.FirewallPortRule{}
		}
		out = append(out, r)
	}
	return out, nil
}

type FirewallWhitelistRecord struct {
	ID          int64      `json:"id"`
	Scope       string     `json:"scope"`
	CIDR        string     `json:"cidr"`
	Remark      string     `json:"remark"`
	IsProtected bool       `json:"is_protected"`
	EntryType   string     `json:"entry_type"`             // "static" | "ddns" | "knock"
	ResolvedIPs []string   `json:"resolved_ips,omitempty"` // Concrete IPs resolved for DDNS entries
	ResolvedAt  *time.Time `json:"resolved_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func splitCSVStrings(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ExpandWhitelistCIDRs flattens static, knock, and DDNS-resolved whitelist records into concrete IP/CIDR strings,
// automatically skipping expired entries and unresolved domain names.
func ExpandWhitelistCIDRs(records []FirewallWhitelistRecord, now time.Time) []string {
	seen := make(map[string]bool, len(records))
	out := make([]string, 0, len(records))
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, w := range records {
		if w.ExpiresAt != nil && !now.Before(*w.ExpiresAt) {
			continue
		}
		if w.EntryType == "ddns" {
			for _, ip := range w.ResolvedIPs {
				add(ip)
			}
			continue
		}
		add(w.CIDR)
	}
	return out
}

func (s *Store) AddFirewallWhitelist(scope, cidr, remark string, isProtected bool) error {
	return s.AddFirewallWhitelistEx(scope, cidr, remark, isProtected, "static", nil)
}

func (s *Store) AddFirewallWhitelistEx(scope, cidr, remark string, isProtected bool, entryType string, expiresAt *time.Time) error {
	if scope == "" {
		scope = "global"
	}
	if entryType == "" {
		entryType = "static"
	}
	p := 0
	if isProtected {
		p = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO firewall_whitelist (scope, cidr, remark, is_protected, entry_type, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(scope, cidr) DO UPDATE SET
			remark=excluded.remark,
			is_protected=excluded.is_protected,
			entry_type=excluded.entry_type,
			expires_at=excluded.expires_at,
			created_at=CURRENT_TIMESTAMP`,
		scope, cidr, remark, p, entryType, expiresAt)
	return err
}

// UpsertKnockWhitelist inserts or renews a temporary 2FA knock whitelist entry without
// ever downgrading an existing permanent non-knock global whitelist entry for the same IP.
func (s *Store) UpsertKnockWhitelist(ip, remark string, expiresAt *time.Time) (preservedStatic bool, err error) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP == "" {
		return false, fmt.Errorf("empty ip")
	}
	var existingType string
	qErr := s.db.QueryRow(
		`SELECT COALESCE(entry_type, 'static') FROM firewall_whitelist WHERE scope='global' AND cidr=? LIMIT 1`,
		cleanIP,
	).Scan(&existingType)
	if qErr == nil && existingType != "knock" {
		return true, nil
	}
	if qErr != nil && qErr != sql.ErrNoRows {
		return false, qErr
	}
	return false, s.AddFirewallWhitelistEx("global", cleanIP, remark, true, "knock", expiresAt)
}

func (s *Store) UpdateFirewallWhitelistDDNS(id int64, resolvedIPs []string, resolvedAt *time.Time, lastErr string) error {
	joined := strings.Join(resolvedIPs, ",")
	_, err := s.db.Exec(`
		UPDATE firewall_whitelist
		SET resolved_ips=?, resolved_at=?, last_error=?
		WHERE id=?`,
		joined, resolvedAt, strings.TrimSpace(lastErr), id)
	return err
}

func (s *Store) PurgeExpiredFirewallWhitelist(now time.Time) ([]string, error) {
	rows, err := s.db.Query(`SELECT id, cidr FROM firewall_whitelist WHERE expires_at IS NOT NULL AND expires_at <= ?`, now.UTC())
	if err != nil {
		return nil, err
	}
	type pair struct {
		id   int64
		cidr string
	}
	var expired []pair
	for rows.Next() {
		var it pair
		if err := rows.Scan(&it.id, &it.cidr); err == nil {
			expired = append(expired, it)
		}
	}
	_ = rows.Close()
	if len(expired) == 0 {
		return nil, nil
	}
	removed := make([]string, 0, len(expired))
	for _, it := range expired {
		if _, err := s.db.Exec(`DELETE FROM firewall_whitelist WHERE id=?`, it.id); err == nil {
			removed = append(removed, it.cidr)
		}
	}
	return removed, nil
}

func (s *Store) PruneKnockWhitelist(keepMax int) ([]string, error) {
	if keepMax < 1 {
		keepMax = 1
	}
	rows, err := s.db.Query(`SELECT id, cidr FROM firewall_whitelist WHERE entry_type='knock' ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	type pair struct {
		id   int64
		cidr string
	}
	var list []pair
	for rows.Next() {
		var it pair
		if err := rows.Scan(&it.id, &it.cidr); err == nil {
			list = append(list, it)
		}
	}
	_ = rows.Close()
	if len(list) <= keepMax {
		return nil, nil
	}
	var removed []string
	for _, it := range list[keepMax:] {
		if _, err := s.db.Exec(`DELETE FROM firewall_whitelist WHERE id=?`, it.id); err == nil {
			removed = append(removed, it.cidr)
		}
	}
	return removed, nil
}

func (s *Store) RemoveFirewallWhitelist(id int64) error {
	_, err := s.db.Exec(`DELETE FROM firewall_whitelist WHERE id=?`, id)
	return err
}

func (s *Store) ListFirewallWhitelist(scope string) ([]FirewallWhitelistRecord, error) {
	var rows *sql.Rows
	var err error
	const cols = `id, scope, cidr, remark, is_protected, COALESCE(entry_type,'static'), COALESCE(resolved_ips,''), resolved_at, COALESCE(last_error,''), expires_at, created_at`
	if scope == "" {
		rows, err = s.db.Query(`SELECT ` + cols + ` FROM firewall_whitelist ORDER BY id DESC`)
	} else {
		rows, err = s.db.Query(`SELECT `+cols+` FROM firewall_whitelist WHERE scope='global' OR scope=? ORDER BY id DESC`, scope)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FirewallWhitelistRecord, 0)
	for rows.Next() {
		var r FirewallWhitelistRecord
		var p int
		var resCSV string
		var resAt, expAt sql.NullTime
		if err := rows.Scan(&r.ID, &r.Scope, &r.CIDR, &r.Remark, &p, &r.EntryType, &resCSV, &resAt, &r.LastError, &expAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.IsProtected = p != 0
		if r.EntryType == "" {
			r.EntryType = "static"
		}
		r.ResolvedIPs = splitCSVStrings(resCSV)
		if resAt.Valid {
			t := resAt.Time
			r.ResolvedAt = &t
		}
		if expAt.Valid {
			t := expAt.Time
			r.ExpiresAt = &t
		}
		out = append(out, r)
	}
	return out, nil
}

type FirewallBlacklistRecord struct {
	ID          int64      `json:"id"`
	CIDR        string     `json:"cidr"`
	Reason      string     `json:"reason"`
	SourceNodes []string   `json:"source_nodes"`
	HitCount    int        `json:"hit_count"`
	Version     int64      `json:"version"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *Store) UpsertFirewallBlacklist(cidr, reason, sourceNode string, expiresAt *time.Time) (int64, error) {
	ver, _, err := s.upsertFirewallBlacklistInternal(cidr, reason, sourceNode, expiresAt, false)
	return ver, err
}

// UpsertFirewallBlacklistNoDowngrade inserts or updates a blacklist entry without ever
// shortening an active longer ban or downgrading an existing permanent ban to temporary.
func (s *Store) UpsertFirewallBlacklistNoDowngrade(cidr, reason, sourceNode string, expiresAt *time.Time) (int64, *time.Time, error) {
	return s.upsertFirewallBlacklistInternal(cidr, reason, sourceNode, expiresAt, true)
}

func (s *Store) upsertFirewallBlacklistInternal(cidr, reason, sourceNode string, expiresAt *time.Time, noDowngrade bool) (int64, *time.Time, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var maxVer sql.NullInt64
	_ = tx.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer.Int64 + 1

	var existingID int64
	var srcRaw string
	var existingExp sql.NullTime
	err = tx.QueryRow(`SELECT id, source_nodes_json, expires_at FROM firewall_blacklist WHERE cidr=?`, cidr).Scan(&existingID, &srcRaw, &existingExp)
	var sources []string
	if err == nil {
		_ = json.Unmarshal([]byte(srcRaw), &sources)
	}
	if sourceNode != "" {
		seen := false
		for _, sn := range sources {
			if sn == sourceNode {
				seen = true
				break
			}
		}
		if !seen {
			sources = append(sources, sourceNode)
		}
	}
	if sources == nil {
		sources = []string{}
	}
	newSrcRaw, _ := json.Marshal(sources)

	effectiveExp := expiresAt
	if noDowngrade && existingID > 0 {
		now := time.Now().UTC()
		if !existingExp.Valid {
			// Existing ban is permanent: never downgrade to temporary.
			effectiveExp = nil
		} else if existingExp.Time.UTC().After(now) && effectiveExp != nil && existingExp.Time.UTC().After(effectiveExp.UTC()) {
			t := existingExp.Time.UTC()
			effectiveExp = &t
		}
	}

	var expVal any
	if effectiveExp != nil {
		t := effectiveExp.UTC()
		effectiveExp = &t
		expVal = t
	}

	if existingID > 0 {
		_, err = tx.Exec(`
			UPDATE firewall_blacklist SET reason=?, source_nodes_json=?, hit_count=hit_count+1, version=?, expires_at=?
			WHERE id=?`, reason, string(newSrcRaw), nextVer, expVal, existingID)
	} else {
		_, err = tx.Exec(`
			INSERT INTO firewall_blacklist (cidr, reason, source_nodes_json, hit_count, version, expires_at)
			VALUES (?, ?, ?, 1, ?, ?)`, cidr, reason, string(newSrcRaw), nextVer, expVal)
	}
	if err != nil {
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, err
	}
	return nextVer, effectiveExp, nil
}

func (s *Store) RemoveFirewallBlacklist(cidr string) (int64, error) {
	var maxVer sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	_, err := s.db.Exec(`DELETE FROM firewall_blacklist WHERE cidr=?`, cidr)
	return maxVer.Int64 + 1, err
}

func (s *Store) ListFirewallBlacklist(activeOnly bool) ([]FirewallBlacklistRecord, int64, error) {
	now := time.Now().UTC()
	query := `SELECT id, cidr, reason, source_nodes_json, hit_count, version, expires_at, created_at FROM firewall_blacklist`
	if activeOnly {
		query += ` WHERE expires_at IS NULL OR expires_at > ?`
	}
	query += ` ORDER BY version DESC, id DESC`

	var rows *sql.Rows
	var err error
	if activeOnly {
		rows, err = s.db.Query(query, now)
	} else {
		rows, err = s.db.Query(query)
	}
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]FirewallBlacklistRecord, 0)
	var maxVer int64
	for rows.Next() {
		var r FirewallBlacklistRecord
		var srcRaw string
		var exp sql.NullTime
		if err := rows.Scan(&r.ID, &r.CIDR, &r.Reason, &srcRaw, &r.HitCount, &r.Version, &exp, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		if r.Version > maxVer {
			maxVer = r.Version
		}
		_ = json.Unmarshal([]byte(srcRaw), &r.SourceNodes)
		if exp.Valid {
			t := exp.Time.UTC()
			r.ExpiresAt = &t
		}
		out = append(out, r)
	}
	return out, maxVer, nil
}

type FirewallEventRecord struct {
	ID          int64     `json:"id"`
	NodeID      string    `json:"node_id"`
	SourceIP    string    `json:"source_ip"`
	Category    string    `json:"category"`
	Detail      string    `json:"detail"`
	ActionTaken string    `json:"action_taken"`
	OccurredAt  time.Time `json:"occurred_at"`
}

func (s *Store) SaveFirewallEvent(ev FirewallEventRecord) error {
	_, err := s.db.Exec(`
		INSERT INTO firewall_events (node_id, source_ip, category, detail, action_taken, occurred_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		ev.NodeID, ev.SourceIP, ev.Category, ev.Detail, ev.ActionTaken, ev.OccurredAt.UTC())
	return err
}

func (s *Store) ListFirewallEvents(limit int) ([]FirewallEventRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 80
	}
	rows, err := s.db.Query(`SELECT id, node_id, source_ip, category, detail, action_taken, occurred_at FROM firewall_events ORDER BY occurred_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FirewallEventRecord, 0)
	for rows.Next() {
		var r FirewallEventRecord
		if err := rows.Scan(&r.ID, &r.NodeID, &r.SourceIP, &r.Category, &r.Detail, &r.ActionTaken, &r.OccurredAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}


func (s *Store) QueryFirewallEvents(nodeID, category, q string, page, pageSize int) ([]FirewallEventRecord, int, map[string]int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 10 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}
	var where []string
	var args []any
	if nid := strings.TrimSpace(nodeID); nid != "" {
		where = append(where, `node_id = ?`)
		args = append(args, nid)
	}
	baseWhere := ""
	baseArgs := append([]any{}, args...)
	if len(where) > 0 {
		baseWhere = " WHERE " + strings.Join(where, " AND ")
	}
	stats := map[string]int{"total": 0, "banned": 0, "watching": 0, "honeypot": 0, "port_scan": 0, "cblock": 0, "strict_drop": 0}
	if sRows, err := s.db.Query(`SELECT category, action_taken, COUNT(*) FROM firewall_events`+baseWhere+` GROUP BY category, action_taken`, baseArgs...); err == nil {
		for sRows.Next() {
			var cat, act string
			var cnt int
			if sRows.Scan(&cat, &act, &cnt) == nil {
				stats["total"] += cnt
				if strings.HasPrefix(act, "global_ban_") {
					stats["banned"] += cnt
				} else if act == "recorded_watching" {
					stats["watching"] += cnt
				}
				switch cat {
				case "honeypot_hit":
					stats["honeypot"] += cnt
				case "port_scan":
					stats["port_scan"] += cnt
				case "cblock_auto":
					stats["cblock"] += cnt
				case "strict_drop":
					stats["strict_drop"] += cnt
				}
			}
		}
		_ = sRows.Close()
	}
	if rawCat := strings.TrimSpace(category); rawCat != "" && rawCat != "all" {
		var cs []string
		for _, part := range strings.Split(rawCat, ",") {
			c := strings.TrimSpace(part)
			if c != "" && c != "all" {
				cs = append(cs, `category = ?`)
				args = append(args, c)
			}
		}
		if len(cs) > 0 {
			where = append(where, "("+strings.Join(cs, " OR ")+")")
		}
	}
	if kw := strings.TrimSpace(q); kw != "" {
		where = append(where, `(source_ip LIKE ? OR detail LIKE ? OR node_id LIKE ?)`)
		like := "%" + kw + "%"
		args = append(args, like, like, like)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM firewall_events`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, stats, err
	}
	qArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(`SELECT id, node_id, source_ip, category, detail, action_taken, occurred_at FROM firewall_events`+whereSQL+` ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, total, stats, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FirewallEventRecord, 0, pageSize)
	for rows.Next() {
		var r FirewallEventRecord
		if err := rows.Scan(&r.ID, &r.NodeID, &r.SourceIP, &r.Category, &r.Detail, &r.ActionTaken, &r.OccurredAt); err != nil {
			return nil, total, stats, err
		}
		out = append(out, r)
	}
	return out, total, stats, rows.Err()
}


func (s *Store) QueryFirewallEventUniqueIPs(nodeID, category, q string) ([]string, error) {
	var where []string
	var args []any
	if nid := strings.TrimSpace(nodeID); nid != "" {
		where = append(where, `node_id = ?`)
		args = append(args, nid)
	}
	if rawCat := strings.TrimSpace(category); rawCat != "" && rawCat != "all" {
		var cs []string
		for _, part := range strings.Split(rawCat, ",") {
			c := strings.TrimSpace(part)
			if c != "" && c != "all" {
				cs = append(cs, `category = ?`)
				args = append(args, c)
			}
		}
		if len(cs) > 0 {
			where = append(where, "("+strings.Join(cs, " OR ")+")")
		}
	}
	if kw := strings.TrimSpace(q); kw != "" {
		where = append(where, `(source_ip LIKE ? OR detail LIKE ? OR node_id LIKE ?)`)
		like := "%" + kw + "%"
		args = append(args, like, like, like)
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	rows, err := s.db.Query(`SELECT DISTINCT source_ip FROM firewall_events`+whereSQL, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err == nil && strings.TrimSpace(ip) != "" {
			out = append(out, strings.TrimSpace(ip))
		}
	}
	return out, rows.Err()
}

// --- Multi-Machine Drive ---

type DriveInstanceRecord struct {
	NodeID        string    `json:"node_id"`
	Enabled       bool      `json:"enabled"`
	RootDir       string    `json:"root_dir"`
	WebDAVEnabled bool      `json:"webdav_enabled"`
	Status        string    `json:"status"`
	DiskUsed      uint64    `json:"disk_used"`
	DiskTotal     uint64    `json:"disk_total"`
	FileCount     int       `json:"file_count"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (s *Store) UpsertDriveInstance(r DriveInstanceRecord) error {
	if r.RootDir == "" {
		r.RootDir = "/srv/omnipulse-drive"
	}
	if r.Status == "" {
		r.Status = "stopped"
	}
	en, wd := 0, 0
	if r.Enabled {
		en = 1
	}
	if r.WebDAVEnabled {
		wd = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO drive_instances (node_id, enabled, root_dir, webdav_enabled, status, disk_used, disk_total, file_count, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			enabled=excluded.enabled,
			root_dir=excluded.root_dir,
			webdav_enabled=excluded.webdav_enabled,
			status=excluded.status,
			disk_used=excluded.disk_used,
			disk_total=excluded.disk_total,
			file_count=excluded.file_count,
			updated_at=excluded.updated_at`,
		r.NodeID, en, r.RootDir, wd, r.Status, r.DiskUsed, r.DiskTotal, r.FileCount, time.Now().UTC())
	return err
}

func (s *Store) GetDriveInstance(nodeID string) (*DriveInstanceRecord, error) {
	row := s.db.QueryRow(`SELECT node_id, enabled, root_dir, webdav_enabled, status, disk_used, disk_total, file_count, updated_at FROM drive_instances WHERE node_id=?`, nodeID)
	var r DriveInstanceRecord
	var en, wd int
	if err := row.Scan(&r.NodeID, &en, &r.RootDir, &wd, &r.Status, &r.DiskUsed, &r.DiskTotal, &r.FileCount, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.Enabled = en != 0
	r.WebDAVEnabled = wd != 0
	return &r, nil
}

func (s *Store) ListDriveInstances() ([]DriveInstanceRecord, error) {
	rows, err := s.db.Query(`SELECT node_id, enabled, root_dir, webdav_enabled, status, disk_used, disk_total, file_count, updated_at FROM drive_instances ORDER BY node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]DriveInstanceRecord, 0)
	for rows.Next() {
		var r DriveInstanceRecord
		var en, wd int
		if err := rows.Scan(&r.NodeID, &en, &r.RootDir, &wd, &r.Status, &r.DiskUsed, &r.DiskTotal, &r.FileCount, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en != 0
		r.WebDAVEnabled = wd != 0
		out = append(out, r)
	}
	return out, nil
}

type DriveShareAccess struct {
	IP   string    `json:"ip"`
	At   time.Time `json:"at"`
	UA   string    `json:"ua,omitempty"`
}

type DriveShareRecord struct {
	Token         string             `json:"token"`
	NodeID        string             `json:"node_id"`
	RelPath       string             `json:"rel_path"`
	IsDir         bool               `json:"is_dir"`
	ExpiresAt     *time.Time         `json:"expires_at,omitempty"`
	DeletedAt     *time.Time         `json:"deleted_at,omitempty"`
	DownloadCount int                `json:"download_count"`
	AccessLogs    []DriveShareAccess `json:"access_logs,omitempty"`
	CreatedAt     time.Time          `json:"created_at"`
}

func (s *Store) CreateDriveShare(r DriveShareRecord) error {
	isDir := 0
	if r.IsDir {
		isDir = 1
	}
	var expVal any
	if r.ExpiresAt != nil {
		expVal = r.ExpiresAt.UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO drive_shares (token, node_id, rel_path, is_dir, expires_at, download_count, access_logs_json)
		VALUES (?, ?, ?, ?, ?, 0, '[]')`, r.Token, r.NodeID, r.RelPath, isDir, expVal)
	return err
}

func (s *Store) GetDriveShare(token string) (*DriveShareRecord, error) {
	row := s.db.QueryRow(`SELECT token, node_id, rel_path, is_dir, expires_at, deleted_at, download_count, access_logs_json, created_at FROM drive_shares WHERE token=?`, token)
	var r DriveShareRecord
	var isDir int
	var exp, del sql.NullTime
	var logsRaw string
	if err := row.Scan(&r.Token, &r.NodeID, &r.RelPath, &isDir, &exp, &del, &r.DownloadCount, &logsRaw, &r.CreatedAt); err != nil {
		return nil, err
	}
	r.IsDir = isDir != 0
	if exp.Valid {
		t := exp.Time.UTC()
		r.ExpiresAt = &t
	}
	if del.Valid {
		t := del.Time.UTC()
		r.DeletedAt = &t
	}
	_ = json.Unmarshal([]byte(logsRaw), &r.AccessLogs)
	return &r, nil
}

func (s *Store) RecordDriveShareAccess(token, ip, ua string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var logsRaw string
	if err := tx.QueryRow(`SELECT access_logs_json FROM drive_shares WHERE token=?`, token).Scan(&logsRaw); err != nil {
		return err
	}
	var logs []DriveShareAccess
	_ = json.Unmarshal([]byte(logsRaw), &logs)
	logs = append(logs, DriveShareAccess{IP: ip, At: time.Now().UTC(), UA: ua})
	if len(logs) > 100 {
		logs = logs[len(logs)-100:]
	}
	raw, _ := json.Marshal(logs)
	if _, err := tx.Exec(`UPDATE drive_shares SET download_count=download_count+1, access_logs_json=? WHERE token=?`, string(raw), token); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListDriveShares(includeDeleted bool) ([]DriveShareRecord, error) {
	q := `SELECT token, node_id, rel_path, is_dir, expires_at, deleted_at, download_count, access_logs_json, created_at FROM drive_shares`
	if !includeDeleted {
		q += ` WHERE deleted_at IS NULL`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]DriveShareRecord, 0)
	for rows.Next() {
		var r DriveShareRecord
		var isDir int
		var exp, del sql.NullTime
		var logsRaw string
		if err := rows.Scan(&r.Token, &r.NodeID, &r.RelPath, &isDir, &exp, &del, &r.DownloadCount, &logsRaw, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.IsDir = isDir != 0
		if exp.Valid {
			t := exp.Time.UTC()
			r.ExpiresAt = &t
		}
		if del.Valid {
			t := del.Time.UTC()
			r.DeletedAt = &t
		}
		_ = json.Unmarshal([]byte(logsRaw), &r.AccessLogs)
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) SoftDeleteDriveShare(token string) error {
	_, err := s.db.Exec(`UPDATE drive_shares SET deleted_at=? WHERE token=?`, time.Now().UTC(), token)
	return err
}

func (s *Store) RestoreDriveShare(token string) error {
	_, err := s.db.Exec(`UPDATE drive_shares SET deleted_at=NULL WHERE token=?`, token)
	return err
}

func (s *Store) PurgeDriveShare(token string) error {
	_, err := s.db.Exec(`DELETE FROM drive_shares WHERE token=?`, token)
	return err
}

// --- Proxy Inbounds ---

type ProxyInboundRecord struct {
	ID         string          `json:"id"`
	NodeID     string          `json:"node_id"`
	Protocol   string          `json:"protocol"`
	Tag        string          `json:"tag"`
	ListenPort int             `json:"listen_port"`
	ConfigJSON json.RawMessage `json:"config_json"`
	ShareURI   string          `json:"share_uri"`
	Enabled    bool            `json:"enabled"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

func (s *Store) UpsertProxyInbound(r ProxyInboundRecord) error {
	en := 0
	if r.Enabled {
		en = 1
	}
	if len(r.ConfigJSON) == 0 {
		r.ConfigJSON = json.RawMessage("{}")
	}
	_, err := s.db.Exec(`
		INSERT INTO proxy_inbounds (id, node_id, protocol, tag, listen_port, config_json, share_uri, enabled, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			listen_port=excluded.listen_port,
			config_json=excluded.config_json,
			share_uri=excluded.share_uri,
			enabled=excluded.enabled,
			updated_at=excluded.updated_at`,
		r.ID, r.NodeID, r.Protocol, r.Tag, r.ListenPort, string(r.ConfigJSON), r.ShareURI, en, time.Now().UTC())
	return err
}

func (s *Store) ListProxyInbounds(nodeID string) ([]ProxyInboundRecord, error) {
	var rows *sql.Rows
	var err error
	if nodeID != "" {
		rows, err = s.db.Query(`SELECT id, node_id, protocol, tag, listen_port, config_json, share_uri, enabled, updated_at FROM proxy_inbounds WHERE node_id=? ORDER BY protocol ASC`, nodeID)
	} else {
		rows, err = s.db.Query(`SELECT id, node_id, protocol, tag, listen_port, config_json, share_uri, enabled, updated_at FROM proxy_inbounds ORDER BY node_id ASC, protocol ASC`)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]ProxyInboundRecord, 0)
	for rows.Next() {
		var r ProxyInboundRecord
		var cfgRaw string
		var en int
		if err := rows.Scan(&r.ID, &r.NodeID, &r.Protocol, &r.Tag, &r.ListenPort, &cfgRaw, &r.ShareURI, &en, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.ConfigJSON = json.RawMessage(cfgRaw)
		r.Enabled = en != 0
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) GetProxyInbound(nodeID, proto string) (*ProxyInboundRecord, error) {
	id := fmt.Sprintf("%s:%s", nodeID, proto)
	row := s.db.QueryRow(`SELECT id, node_id, protocol, tag, listen_port, config_json, share_uri, enabled, updated_at FROM proxy_inbounds WHERE id=?`, id)
	var r ProxyInboundRecord
	var cfgRaw string
	var en int
	if err := row.Scan(&r.ID, &r.NodeID, &r.Protocol, &r.Tag, &r.ListenPort, &cfgRaw, &r.ShareURI, &en, &r.UpdatedAt); err != nil {
		return nil, err
	}
	r.ConfigJSON = json.RawMessage(cfgRaw)
	r.Enabled = en != 0
	return &r, nil
}

// --- External Sync Bindings & KV Settings ---

type ExternalSyncBinding struct {
	NodeID       string    `json:"node_id"`
	Target       string    `json:"target"`
	ExternalID   string    `json:"external_id"`
	SyncedAddr   string    `json:"synced_addr"`
	LastSyncedAt time.Time `json:"last_synced_at"`
}

func (s *Store) UpsertExternalBinding(b ExternalSyncBinding) error {
	_, err := s.db.Exec(`
		INSERT INTO external_sync_bindings (node_id, target, external_id, synced_addr, last_synced_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(node_id, target) DO UPDATE SET
			external_id=excluded.external_id,
			synced_addr=excluded.synced_addr,
			last_synced_at=excluded.last_synced_at`,
		b.NodeID, b.Target, b.ExternalID, b.SyncedAddr, time.Now().UTC())
	return err
}

func (s *Store) GetExternalBinding(nodeID, target string) (*ExternalSyncBinding, error) {
	row := s.db.QueryRow(`SELECT node_id, target, external_id, synced_addr, last_synced_at FROM external_sync_bindings WHERE node_id=? AND target=?`, nodeID, target)
	var b ExternalSyncBinding
	if err := row.Scan(&b.NodeID, &b.Target, &b.ExternalID, &b.SyncedAddr, &b.LastSyncedAt); err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *Store) DeleteExternalBinding(nodeID, target string) error {
	_, err := s.db.Exec(`DELETE FROM external_sync_bindings WHERE node_id=? AND target=?`, nodeID, target)
	return err
}

func (s *Store) GetExternalBindingByExternalID(target, externalID string) (*ExternalSyncBinding, error) {
	row := s.db.QueryRow(`SELECT node_id, target, external_id, synced_addr, last_synced_at FROM external_sync_bindings WHERE target=? AND external_id=?`, target, externalID)
	var b ExternalSyncBinding
	if err := row.Scan(&b.NodeID, &b.Target, &b.ExternalID, &b.SyncedAddr, &b.LastSyncedAt); err != nil {
		return nil, err
	}
	return &b, nil
}

func (s *Store) ListExternalBindings(target string) ([]ExternalSyncBinding, error) {
	rows, err := s.db.Query(`SELECT node_id, target, external_id, synced_addr, last_synced_at FROM external_sync_bindings WHERE target=? ORDER BY node_id ASC`, target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]ExternalSyncBinding, 0)
	for rows.Next() {
		var b ExternalSyncBinding
		if err := rows.Scan(&b.NodeID, &b.Target, &b.ExternalID, &b.SyncedAddr, &b.LastSyncedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (s *Store) SetKV(key, val string) error {
	_, err := s.db.Exec(`
		INSERT INTO kv_settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, val, time.Now().UTC())
	return err
}

func (s *Store) GetKV(key string) (string, bool, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM kv_settings WHERE key=?`, key).Scan(&val)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *Store) GetFirewallWhitelistByID(id int64) (FirewallWhitelistRecord, error) {
	var r FirewallWhitelistRecord
	var p int
	var resCSV string
	var resAt, expAt sql.NullTime
	err := s.db.QueryRow(`SELECT id, scope, cidr, remark, is_protected, COALESCE(entry_type,'static'), COALESCE(resolved_ips,''), resolved_at, COALESCE(last_error,''), expires_at, created_at FROM firewall_whitelist WHERE id=?`, id).
		Scan(&r.ID, &r.Scope, &r.CIDR, &r.Remark, &p, &r.EntryType, &resCSV, &resAt, &r.LastError, &expAt, &r.CreatedAt)
	r.IsProtected = p != 0
	if r.EntryType == "" {
		r.EntryType = "static"
	}
	r.ResolvedIPs = splitCSVStrings(resCSV)
	if resAt.Valid {
		t := resAt.Time
		r.ResolvedAt = &t
	}
	if expAt.Valid {
		t := expAt.Time
		r.ExpiresAt = &t
	}
	return r, err
}

func (s *Store) UpdateFirewallWhitelistExpiry(id int64, expiresAt *time.Time) (FirewallWhitelistRecord, bool, error) {
	return s.UpdateFirewallWhitelistMeta(id, true, expiresAt, nil)
}

func (s *Store) UpdateFirewallWhitelistMeta(id int64, updateExpiry bool, expiresAt *time.Time, remark *string) (FirewallWhitelistRecord, bool, error) {
	if id <= 0 {
		return FirewallWhitelistRecord{}, false, fmt.Errorf("invalid id")
	}
	if !updateExpiry && remark == nil {
		return FirewallWhitelistRecord{}, false, fmt.Errorf("nothing to update")
	}
	var res sql.Result
	var err error
	var expVal any
	if expiresAt != nil {
		expVal = expiresAt.UTC()
	}
	switch {
	case updateExpiry && remark != nil:
		res, err = s.db.Exec(`UPDATE firewall_whitelist SET expires_at=?, remark=? WHERE id=?`, expVal, strings.TrimSpace(*remark), id)
	case updateExpiry:
		res, err = s.db.Exec(`UPDATE firewall_whitelist SET expires_at=? WHERE id=?`, expVal, id)
	default:
		res, err = s.db.Exec(`UPDATE firewall_whitelist SET remark=? WHERE id=?`, strings.TrimSpace(*remark), id)
	}
	if err != nil {
		return FirewallWhitelistRecord{}, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return FirewallWhitelistRecord{}, false, nil
	}
	rec, err := s.GetFirewallWhitelistByID(id)
	if err != nil {
		return FirewallWhitelistRecord{}, false, err
	}
	return rec, true, nil
}

func (s *Store) RemoveFirewallWhitelistByCIDR(scope, cidr string) error {
	if scope == "" { scope = "global" }
	_, err := s.db.Exec(`DELETE FROM firewall_whitelist WHERE scope=? AND cidr=?`, scope, cidr)
	return err
}

func (s *Store) GetBlacklistOffenseCount(cidr string) int {
	var hitCnt int
	_ = s.db.QueryRow(`SELECT COALESCE(hit_count, 0) FROM firewall_blacklist WHERE cidr=?`, cidr).Scan(&hitCnt)
	var evCnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM firewall_events WHERE source_ip=? AND action_taken LIKE 'global_ban_%'`, cidr).Scan(&evCnt)
	if evCnt > hitCnt {
		return evCnt
	}
	return hitCnt
}

func (s *Store) DeleteFirewallBlacklistCoveredBy(parentCIDR string) ([]string, error) {
	parent, err := netip.ParsePrefix(strings.TrimSpace(parentCIDR))
	if err != nil {
		return nil, err
	}
	parent = parent.Masked()
	rows, err := s.db.Query(`SELECT cidr FROM firewall_blacklist`)
	if err != nil {
		return nil, err
	}
	var toDelete []string
	for rows.Next() {
		var c string
		if rows.Scan(&c) != nil {
			continue
		}
		if c == parent.String() {
			continue
		}
		if strings.Contains(c, "/") {
			if p, err := netip.ParsePrefix(c); err == nil && p.Bits() > parent.Bits() && parent.Overlaps(p) {
				toDelete = append(toDelete, c)
			}
		} else if a, err := netip.ParseAddr(c); err == nil && parent.Contains(a.Unmap()) {
			toDelete = append(toDelete, c)
		}
	}
	_ = rows.Close()
	for _, c := range toDelete {
		_, _ = s.db.Exec(`DELETE FROM firewall_blacklist WHERE cidr=?`, c)
	}
	return toDelete, nil
}

// LookupFirewallBlacklistForIP checks whether a concrete IP matches an active firewall_blacklist
// entry (either exact IP or a covering CIDR prefix).
func (s *Store) LookupFirewallBlacklistForIP(ip string) (*FirewallBlacklistRecord, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return nil, false
	}
	addr = addr.Unmap()
	norm := addr.String()
	now := time.Now().UTC()

	// 1. Fast indexed exact lookup (plain IP and /32 or /128 forms)
	hostBits := 32
	if addr.Is6() {
		hostBits = 128
	}
	candidates := []string{norm, fmt.Sprintf("%s/%d", norm, hostBits)}
	for _, cand := range candidates {
		var r FirewallBlacklistRecord
		var nodesJSON string
		err := s.db.QueryRow(`
			SELECT id, cidr, reason, source_nodes_json, hit_count, version, expires_at, created_at
			FROM firewall_blacklist
			WHERE cidr=? AND (expires_at IS NULL OR expires_at > ?)
			LIMIT 1`, cand, now).Scan(&r.ID, &r.CIDR, &r.Reason, &nodesJSON, &r.HitCount, &r.Version, &r.ExpiresAt, &r.CreatedAt)
		if err == nil {
			_ = json.Unmarshal([]byte(nodesJSON), &r.SourceNodes)
			return &r, true
		}
	}

	// 2. Scan only CIDR prefix rows for containment
	rows, err := s.db.Query(`
		SELECT id, cidr, reason, source_nodes_json, hit_count, version, expires_at, created_at
		FROM firewall_blacklist
		WHERE cidr LIKE '%/%' AND (expires_at IS NULL OR expires_at > ?)`, now)
	if err != nil {
		return nil, false
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var r FirewallBlacklistRecord
		var nodesJSON string
		if rows.Scan(&r.ID, &r.CIDR, &r.Reason, &nodesJSON, &r.HitCount, &r.Version, &r.ExpiresAt, &r.CreatedAt) != nil {
			continue
		}
		if pref, pErr := netip.ParsePrefix(strings.TrimSpace(r.CIDR)); pErr == nil && pref.Contains(addr) {
			_ = json.Unmarshal([]byte(nodesJSON), &r.SourceNodes)
			return &r, true
		}
	}
	return nil, false
}

// RemoveFirewallBlacklistMatching deletes any firewall_blacklist entry matching targetCIDR:
// - for a concrete IP, deletes exact IP (and /32 or /128) entries;
// - for a CIDR prefix, deletes exact prefix and all narrower CIDRs/IPs covered by it.
func (s *Store) RemoveFirewallBlacklistMatching(targetCIDR string) ([]string, int64, error) {
	raw := strings.TrimSpace(targetCIDR)
	if raw == "" {
		return nil, 0, nil
	}
	var toDelete []string
	seen := make(map[string]bool)
	addDel := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			toDelete = append(toDelete, c)
		}
	}

	if strings.Contains(raw, "/") {
		parent, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, 0, err
		}
		parent = parent.Masked()
		parentStr := parent.String()
		var exists string
		if s.db.QueryRow(`SELECT cidr FROM firewall_blacklist WHERE cidr=? LIMIT 1`, parentStr).Scan(&exists) == nil {
			addDel(exists)
		}
		rows, err := s.db.Query(`SELECT cidr FROM firewall_blacklist`)
		if err != nil {
			return nil, 0, err
		}
		for rows.Next() {
			var c string
			if rows.Scan(&c) != nil {
				continue
			}
			if strings.Contains(c, "/") {
				if p, pErr := netip.ParsePrefix(c); pErr == nil && p.Bits() >= parent.Bits() && parent.Overlaps(p) {
					addDel(c)
				}
			} else if a, aErr := netip.ParseAddr(c); aErr == nil && parent.Contains(a.Unmap()) {
				addDel(c)
			}
		}
		_ = rows.Close()
	} else {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, 0, err
		}
		addr = addr.Unmap()
		norm := addr.String()
		hostBits := 32
		if addr.Is6() {
			hostBits = 128
		}
		for _, cand := range []string{norm, fmt.Sprintf("%s/%d", norm, hostBits)} {
			var exists string
			if s.db.QueryRow(`SELECT cidr FROM firewall_blacklist WHERE cidr=? LIMIT 1`, cand).Scan(&exists) == nil {
				addDel(exists)
			}
		}
	}

	if len(toDelete) == 0 {
		return nil, 0, nil
	}
	var maxVer sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	for _, c := range toDelete {
		_, _ = s.db.Exec(`DELETE FROM firewall_blacklist WHERE cidr=?`, c)
	}
	return toDelete, maxVer.Int64 + 1, nil
}

// manualBlacklistWhereSQL defines the exact, mutually-exclusive predicate for user/manual bans
// (single manual bans, batch imports, and custom-tagged master imports). Everything outside it
// is classified under the "auto" category (correlator sensors, custom jails, threat feeds, web guard auto-bans).
const manualBlacklistWhereSQL = `(
	reason IN ('manual', 'master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual', 'batch_import')
	OR (
		source_nodes_json LIKE '%"master"%'
		AND reason NOT IN ('honeypot_hit', 'port_scan', 'cblock_auto', 'ssh_brute', 'web_probe', 'strict_drop', 'cross_node', 'custom_jail', 'web_security')
		AND reason NOT LIKE 'feed:%'
		AND reason NOT LIKE 'jail:%'
		AND reason NOT LIKE '防火墙联防联动：%'
	)
)`

type BlacklistGroupStats struct {
	Total     int            `json:"total"`
	Permanent int            `json:"permanent"`
	Temp      int            `json:"temp"`
	ByReason  map[string]int `json:"by_reason"`
}

type BlacklistGroupedStats struct {
	Total     int                 `json:"total"`
	Permanent int                 `json:"permanent"`
	Temp      int                 `json:"temp"`
	ByReason  map[string]int      `json:"by_reason"`
	Auto      BlacklistGroupStats `json:"auto"`
	Manual    BlacklistGroupStats `json:"manual"`
}

func isAutoBlacklistReason(reason string) bool {
	r := strings.TrimSpace(reason)
	switch r {
	case "honeypot_hit", "port_scan", "cblock_auto", "ssh_brute", "web_probe", "strict_drop", "cross_node", "custom_jail", "web_security":
		return true
	}
	return strings.HasPrefix(r, "feed:") || strings.HasPrefix(r, "jail:") || strings.HasPrefix(r, "防火墙联防联动：")
}

func isManualBlacklistRow(reason, sourceNodesJSON string) bool {
	r := strings.TrimSpace(reason)
	switch r {
	case "manual", "master_manual_ban", "管理员手动封禁", "防火墙手动拉黑：manual", "batch_import":
		return true
	}
	if strings.Contains(sourceNodesJSON, `"master"`) {
		return !isAutoBlacklistReason(r)
	}
	return false
}

func normalizeBlacklistStatReason(r, sourceNodesJSON string, isManual bool) string {
	clean := strings.TrimSpace(r)
	for _, pfx := range []string{"防火墙联防联动：", "防火墙手动拉黑：", "防火墙联动："} {
		if strings.HasPrefix(clean, pfx) {
			clean = strings.TrimSpace(strings.TrimPrefix(clean, pfx))
		}
	}
	if isManual {
		if clean == "" || clean == "master_manual_ban" || clean == "管理员手动封禁" {
			return "manual"
		}
		return clean
	}
	if strings.HasPrefix(clean, "feed:") {
		return "feed"
	}
	if strings.HasPrefix(clean, "jail:") || clean == "custom_jail" {
		return "jail"
	}
	switch clean {
	case "honeypot_hit", "port_scan", "cblock_auto", "ssh_brute", "web_probe", "strict_drop", "cross_node", "web_security":
		return clean
	}
	if strings.Contains(sourceNodesJSON, `"master-guard"`) {
		return "web_security"
	}
	if clean == "" {
		return "other"
	}
	return clean
}

func (s *Store) CountFirewallBlacklist(activeOnly bool) (int, int64, error) {
	q := `SELECT COUNT(*), COALESCE(MAX(version), 0) FROM firewall_blacklist`
	var args []any
	if activeOnly {
		q += ` WHERE expires_at IS NULL OR expires_at > ?`
		args = append(args, time.Now().UTC())
	}
	var cnt int
	var maxVer int64
	err := s.db.QueryRow(q, args...).Scan(&cnt, &maxVer)
	return cnt, maxVer, err
}

func (s *Store) QueryFirewallBlacklist(q, reason string, page, pageSize int, activeOnly bool) ([]FirewallBlacklistRecord, int, int64, error) {
	return s.QueryFirewallBlacklistGrouped(q, "", reason, page, pageSize, activeOnly)
}

func (s *Store) QueryFirewallBlacklistGrouped(q, group, reason string, page, pageSize int, activeOnly bool) ([]FirewallBlacklistRecord, int, int64, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 10 {
		pageSize = 50
	}
	if pageSize > 500 {
		pageSize = 500
	}
	whereSQL, args := buildBlacklistFilterWhere(q, group, reason, activeOnly)
	var total int
	var maxVer int64
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(MAX(version), 0) FROM firewall_blacklist`+whereSQL, args...).Scan(&total, &maxVer); err != nil {
		return nil, 0, 0, err
	}
	qArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(`SELECT id, cidr, reason, source_nodes_json, hit_count, version, expires_at, created_at FROM firewall_blacklist`+whereSQL+` ORDER BY id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, total, maxVer, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]FirewallBlacklistRecord, 0, pageSize)
	for rows.Next() {
		var r FirewallBlacklistRecord
		var srcRaw string
		var exp sql.NullTime
		if err := rows.Scan(&r.ID, &r.CIDR, &r.Reason, &srcRaw, &r.HitCount, &r.Version, &exp, &r.CreatedAt); err != nil {
			return nil, total, maxVer, err
		}
		_ = json.Unmarshal([]byte(srcRaw), &r.SourceNodes)
		if r.SourceNodes == nil {
			r.SourceNodes = []string{}
		}
		if exp.Valid {
			t := exp.Time
			r.ExpiresAt = &t
		}
		out = append(out, r)
	}
	return out, total, maxVer, nil
}

func (s *Store) FirewallBlacklistStats(activeOnly bool) (int, int, map[string]int, error) {
	st, err := s.FirewallBlacklistGroupedStats(activeOnly)
	if err != nil {
		return 0, 0, nil, err
	}
	return st.Total, st.Permanent, st.ByReason, nil
}

func (s *Store) FirewallBlacklistGroupedStats(activeOnly bool) (*BlacklistGroupedStats, error) {
	where := ""
	var args []any
	if activeOnly {
		where = ` WHERE (expires_at IS NULL OR expires_at > ?)`
		args = append(args, time.Now().UTC())
	}
	rows, err := s.db.Query(`SELECT reason, source_nodes_json, COUNT(*), SUM(CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END) FROM firewall_blacklist`+where+` GROUP BY reason, source_nodes_json`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	st := &BlacklistGroupedStats{
		ByReason: make(map[string]int),
		Auto:     BlacklistGroupStats{ByReason: make(map[string]int)},
		Manual:   BlacklistGroupStats{ByReason: make(map[string]int)},
	}
	for rows.Next() {
		var r, srcRaw string
		var cnt, pcnt int
		if err := rows.Scan(&r, &srcRaw, &cnt, &pcnt); err != nil {
			return st, err
		}
		tcnt := cnt - pcnt
		isMan := isManualBlacklistRow(r, srcRaw)
		normR := normalizeBlacklistStatReason(r, srcRaw, isMan)

		st.Total += cnt
		st.Permanent += pcnt
		st.Temp += tcnt
		st.ByReason[normR] += cnt

		if isMan {
			st.Manual.Total += cnt
			st.Manual.Permanent += pcnt
			st.Manual.Temp += tcnt
			st.Manual.ByReason[normR] += cnt
		} else {
			st.Auto.Total += cnt
			st.Auto.Permanent += pcnt
			st.Auto.Temp += tcnt
			st.Auto.ByReason[normR] += cnt
		}
	}
	return st, rows.Err()
}

func buildBlacklistFilterWhere(q, group, reason string, activeOnly bool) (string, []any) {
	var where []string
	var args []any
	if activeOnly {
		where = append(where, `(expires_at IS NULL OR expires_at > ?)`)
		args = append(args, time.Now().UTC())
	}
	switch strings.ToLower(strings.TrimSpace(group)) {
	case "manual":
		where = append(where, manualBlacklistWhereSQL)
	case "auto":
		where = append(where, `(NOT `+manualBlacklistWhereSQL+`)`)
	}
	if s := strings.TrimSpace(q); s != "" {
		where = append(where, `(cidr LIKE ? OR reason LIKE ?)`)
		like := "%" + s + "%"
		args = append(args, like, like)
	}
	if raw := strings.TrimSpace(reason); raw != "" {
		wantPerm, wantTemp := false, false
		var srcConds []string
		for _, part := range strings.Split(raw, ",") {
			r := strings.TrimSpace(part)
			if r == "" || r == "all" {
				continue
			}
			switch r {
			case "permanent":
				wantPerm = true
			case "temp":
				wantTemp = true
			case "feed":
				srcConds = append(srcConds, `reason LIKE 'feed:%'`)
			case "jail":
				srcConds = append(srcConds, `(reason LIKE 'jail:%' OR reason = 'custom_jail')`)
			case "web_security":
				srcConds = append(srcConds, `(reason = 'web_security' OR reason = '防火墙联防联动：web_security' OR (source_nodes_json LIKE '%"master-guard"%' AND reason NOT IN ('manual', 'master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual', 'honeypot_hit', 'port_scan', 'cblock_auto', 'ssh_brute', 'web_probe', 'strict_drop', 'cross_node', 'custom_jail') AND reason NOT LIKE 'feed:%' AND reason NOT LIKE 'jail:%'))`)
			case "manual":
				srcConds = append(srcConds, `reason IN ('manual', 'master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual')`)
			default:
				srcConds = append(srcConds, `(reason = ? OR reason = ?)`)
				args = append(args, r, "防火墙联防联动："+r)
			}
		}
		if wantPerm && !wantTemp {
			where = append(where, `expires_at IS NULL`)
		} else if wantTemp && !wantPerm {
			where = append(where, `expires_at IS NOT NULL`)
		}
		if len(srcConds) > 0 {
			where = append(where, "("+strings.Join(srcConds, " OR ")+")")
		}
	}
	if len(where) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(where, " AND "), args
}

func (s *Store) BatchSetFirewallBlacklistPermanentByFilter(q, reason string) (int, int64, error) {
	return s.BatchUpdateFirewallBlacklistByFilter(q, "", reason, true, nil, "")
}

// BatchUpdateFirewallBlacklistByFilter updates expires_at (when updateExpiry=true, nil=permanent)
// and/or reason (when newReason != "") for all active blacklist rows matching (q, group, reason).
// Setting newReason="manual" or "batch_import" cleanly moves entries into the Manual category.
func (s *Store) BatchUpdateFirewallBlacklistByFilter(q, group, reason string, updateExpiry bool, expiresAt *time.Time, newReason string) (int, int64, error) {
	newReason = strings.TrimSpace(newReason)
	if !updateExpiry && newReason == "" {
		_, ver, err := s.CountFirewallBlacklist(false)
		return 0, ver, err
	}
	whereSQL, args := buildBlacklistFilterWhere(q, group, reason, true)
	var maxVer int64
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer + 1

	var sets []string
	var uArgs []any
	if updateExpiry {
		var expVal any
		if expiresAt != nil {
			expVal = expiresAt.UTC()
		}
		sets = append(sets, `expires_at = ?`)
		uArgs = append(uArgs, expVal)
	}
	if newReason != "" {
		sets = append(sets, `reason = ?`)
		uArgs = append(uArgs, newReason)
		if !isAutoBlacklistReason(newReason) {
			sets = append(sets, `source_nodes_json = '["master"]'`)
		}
	}
	sets = append(sets, `version = ?`)
	uArgs = append(uArgs, nextVer)
	uArgs = append(uArgs, args...)

	res, err := s.db.Exec(`UPDATE firewall_blacklist SET `+strings.Join(sets, ", ")+whereSQL, uArgs...)
	if err != nil {
		return 0, maxVer, err
	}
	n, _ := res.RowsAffected()
	return int(n), nextVer, nil
}

// BatchUpdateFirewallBlacklistByCIDRs updates expires_at and/or reason for specific existing CIDRs.
func (s *Store) BatchUpdateFirewallBlacklistByCIDRs(cidrs []string, updateExpiry bool, expiresAt *time.Time, newReason string) (int, int64, error) {
	newReason = strings.TrimSpace(newReason)
	if len(cidrs) == 0 || (!updateExpiry && newReason == "") {
		_, ver, err := s.CountFirewallBlacklist(false)
		return 0, ver, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var maxVer int64
	_ = tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer + 1

	var sets []string
	var baseArgs []any
	if updateExpiry {
		var expVal any
		if expiresAt != nil {
			expVal = expiresAt.UTC()
		}
		sets = append(sets, `expires_at = ?`)
		baseArgs = append(baseArgs, expVal)
	}
	if newReason != "" {
		sets = append(sets, `reason = ?`)
		baseArgs = append(baseArgs, newReason)
		if !isAutoBlacklistReason(newReason) {
			sets = append(sets, `source_nodes_json = '["master"]'`)
		}
	}
	sets = append(sets, `version = ?`)
	baseArgs = append(baseArgs, nextVer)

	stmt, err := tx.Prepare(`UPDATE firewall_blacklist SET ` + strings.Join(sets, ", ") + ` WHERE cidr = ?`)
	if err != nil {
		return 0, maxVer, err
	}
	defer func() { _ = stmt.Close() }()
	updated := 0
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		execArgs := append(append([]any{}, baseArgs...), c)
		if res, e := stmt.Exec(execArgs...); e == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				updated += int(n)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, maxVer, err
	}
	return updated, nextVer, nil
}

// NormalizeFirewallBlacklistReasons cleans legacy prefixed/aliased reason strings so stats and filters stay consistent.
func (s *Store) NormalizeFirewallBlacklistReasons() {
	_, _ = s.db.Exec(`UPDATE firewall_blacklist SET reason = 'manual' WHERE reason IN ('master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual')`)
	_, _ = s.db.Exec(`UPDATE firewall_blacklist SET reason = REPLACE(reason, '防火墙联防联动：', '') WHERE reason LIKE '防火墙联防联动：%'`)
	_, _ = s.db.Exec(`UPDATE firewall_blacklist SET reason = REPLACE(reason, '防火墙手动拉黑：', '') WHERE reason LIKE '防火墙手动拉黑：%'`)
}

func (s *Store) BatchDeleteFirewallBlacklistByFilter(q, reason string) (int, int64, error) {
	return s.BatchDeleteFirewallBlacklistByFilterGrouped(q, "", reason)
}

func (s *Store) BatchDeleteFirewallBlacklistByFilterGrouped(q, group, reason string) (int, int64, error) {
	whereSQL, args := buildBlacklistFilterWhere(q, group, reason, true)
	var maxVer int64
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM firewall_blacklist`).Scan(&maxVer)
	res, err := s.db.Exec(`DELETE FROM firewall_blacklist`+whereSQL, args...)
	if err != nil {
		return 0, maxVer, err
	}
	n, _ := res.RowsAffected()
	return int(n), maxVer + 1, nil
}

func (s *Store) BatchSetFirewallBlacklistPermanent(cidrs []string) (int, int64, error) {
	if len(cidrs) == 0 {
		_, ver, err := s.CountFirewallBlacklist(false)
		return 0, ver, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var maxVer int64
	_ = tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer + 1
	stmt, err := tx.Prepare(`UPDATE firewall_blacklist SET expires_at = NULL, version = ? WHERE cidr = ?`)
	if err != nil {
		return 0, maxVer, err
	}
	defer func() { _ = stmt.Close() }()
	updated := 0
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if res, e := stmt.Exec(nextVer, c); e == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				updated += int(n)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, maxVer, err
	}
	return updated, nextVer, nil
}

// BatchSetFirewallBlacklistExpiry updates expires_at (nil = permanent) for a batch of CIDRs in one tx
// while preserving existing reason tags, and inserts any missing CIDRs as 'manual'.
func (s *Store) BatchSetFirewallBlacklistExpiry(cidrs []string, expiresAt *time.Time) (int, int64, error) {
	if len(cidrs) == 0 {
		_, ver, err := s.CountFirewallBlacklist(false)
		return 0, ver, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var maxVer int64
	_ = tx.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer + 1
	updStmt, err := tx.Prepare(`UPDATE firewall_blacklist SET expires_at = ?, version = ? WHERE cidr = ?`)
	if err != nil {
		return 0, maxVer, err
	}
	defer func() { _ = updStmt.Close() }()
	insStmt, err := tx.Prepare(`INSERT OR IGNORE INTO firewall_blacklist (cidr, reason, source_nodes_json, hit_count, version, expires_at) VALUES (?, 'manual', '["master-guard"]', 1, ?, ?)`)
	if err != nil {
		return 0, maxVer, err
	}
	defer func() { _ = insStmt.Close() }()
	var expVal any
	if expiresAt != nil {
		expVal = expiresAt.UTC()
	}
	updated := 0
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if res, e := updStmt.Exec(expVal, nextVer, c); e == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				updated += int(n)
				continue
			}
		}
		if res, e := insStmt.Exec(c, nextVer, expVal); e == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				updated += int(n)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, maxVer, err
	}
	return updated, nextVer, nil
}

func (s *Store) BatchUpsertFirewallBlacklist(cidrs []string, reason, sourceNode string, expiresAt *time.Time) (int, int64, error) {
	if len(cidrs) == 0 {
		_, ver, _ := s.CountFirewallBlacklist(false)
		return 0, ver, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var maxVer sql.NullInt64
	_ = tx.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer.Int64 + 1

	srcJSON := "[]"
	if sourceNode != "" {
		b, _ := json.Marshal([]string{sourceNode})
		srcJSON = string(b)
	}
	var expVal any
	if expiresAt != nil {
		expVal = expiresAt.UTC()
	}
	stmt, err := tx.Prepare(`
		INSERT INTO firewall_blacklist (cidr, reason, source_nodes_json, hit_count, version, expires_at)
		VALUES (?, ?, ?, 1, ?, ?)
		ON CONFLICT(cidr) DO UPDATE SET
			reason=excluded.reason,
			hit_count=hit_count+1,
			version=excluded.version,
			expires_at=excluded.expires_at`)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = stmt.Close() }()
	count := 0
	for _, c := range cidrs {
		if _, err := stmt.Exec(c, reason, srcJSON, nextVer, expVal); err != nil {
			return 0, 0, err
		}
		count++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return count, nextVer, nil
}

func (s *Store) ReplaceFirewallBlacklistByReason(reason string, cidrs []string, sourceNode string, expiresAt *time.Time) (int, int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var maxVer sql.NullInt64
	_ = tx.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	nextVer := maxVer.Int64 + 1
	if _, err := tx.Exec(`DELETE FROM firewall_blacklist WHERE reason=?`, reason); err != nil {
		return 0, 0, err
	}
	srcJSON := "[]"
	if sourceNode != "" {
		b, _ := json.Marshal([]string{sourceNode})
		srcJSON = string(b)
	}
	var expVal any
	if expiresAt != nil {
		expVal = expiresAt.UTC()
	}
	stmt, err := tx.Prepare(`
		INSERT INTO firewall_blacklist (cidr, reason, source_nodes_json, hit_count, version, expires_at)
		VALUES (?, ?, ?, 1, ?, ?)
		ON CONFLICT(cidr) DO UPDATE SET
			version=excluded.version,
			expires_at=CASE WHEN firewall_blacklist.expires_at IS NULL THEN NULL ELSE excluded.expires_at END`)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = stmt.Close() }()
	count := 0
	for _, c := range cidrs {
		if _, err := stmt.Exec(c, reason, srcJSON, nextVer, expVal); err != nil {
			return 0, 0, err
		}
		count++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return count, nextVer, nil
}

func (s *Store) BatchDeleteFirewallBlacklist(cidrs []string) (int, int64, error) {
	if len(cidrs) == 0 {
		return 0, 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var maxVer sql.NullInt64
	_ = tx.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	stmt, err := tx.Prepare(`DELETE FROM firewall_blacklist WHERE cidr=?`)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = stmt.Close() }()
	del := 0
	for _, c := range cidrs {
		if res, err := stmt.Exec(c); err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				del += int(n)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return del, maxVer.Int64 + 1, nil
}

func (s *Store) PurgeExpiredFirewallBlacklist() (int, error) {
	res, err := s.db.Exec(`DELETE FROM firewall_blacklist WHERE expires_at IS NOT NULL AND expires_at <= ?`, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) DeleteFirewallBlacklistByReason(reason string) (int, int64, error) {
	var maxVer sql.NullInt64
	_ = s.db.QueryRow(`SELECT MAX(version) FROM firewall_blacklist`).Scan(&maxVer)
	res, err := s.db.Exec(`DELETE FROM firewall_blacklist WHERE reason=?`, reason)
	if err != nil {
		return 0, 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), maxVer.Int64 + 1, nil
}
