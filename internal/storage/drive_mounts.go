package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DriveMountRecord represents one mounted drive (server machine or external cloud drive)
// in OmniPulse Drive. Each drive has its own independent WebDAV endpoint (/<MountName>/webdav/)
// and its own independent WebDAV authentication policy ("system" | "custom").
// ID and Origin* fields are permanently immutable once created.
type DriveMountRecord struct {
	ID                 string    `json:"id"`
	MountName          string    `json:"mount_name"`
	Kind               string    `json:"kind"` // "node" | "node_dir" | "webdav" | "gdrive" | "onedrive" | "s3"
	NodeID             string    `json:"node_id,omitempty"`
	OriginName         string    `json:"origin_name"`
	OriginIP           string    `json:"origin_ip"`
	OriginFingerprint  string    `json:"origin_fingerprint"`
	ConfigJSON         string    `json:"config_json,omitempty"`
	Enabled            bool      `json:"enabled"`
	WebDAVEnabled      bool      `json:"webdav_enabled"`
	WebDAVAuthMode     string    `json:"webdav_auth_mode"` // "system" | "custom"
	WebDAVUsername     string    `json:"webdav_username,omitempty"`
	WebDAVPasswordHash string    `json:"-"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func (r DriveMountRecord) NormalizedWebDAVAuthMode() string {
	if strings.EqualFold(strings.TrimSpace(r.WebDAVAuthMode), "custom") {
		return "custom"
	}
	return "system"
}

var reservedMountNames = map[string]bool{
	"api": true, "ws": true, "dl": true, "install": true, "embed": true,
	"shellpilot": true, "healthz": true, "metrics": true, "css": true, "js": true,
	"nodes": true, "mesh": true, "firewall": true, "proxy": true, "drive": true,
	"drive-id": true, "ipcare": true, "terminal": true, "settings": true, "webdav": true,
	"assets": true, "favicon.ico": true,
}

func SanitizeMountName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("驱动器名称不能为空")
	}
	if len([]rune(name)) > 48 {
		return "", errors.New("驱动器名称过长（最多 48 个字符）")
	}
	if strings.ContainsAny(name, `/\?#%*"<>|:`) || strings.Contains(name, "..") {
		return "", errors.New(`驱动器名称不能包含 / \ ? # % * " < > | : 或 ..`)
	}
	if name == "." || strings.HasPrefix(name, ".") {
		return "", errors.New("驱动器名称不能以点号开头")
	}
	if reservedMountNames[strings.ToLower(name)] {
		return "", fmt.Errorf("名称 %q 为系统保留路径，请换一个名称", name)
	}
	return name, nil
}

func sanitizeFallbackMountName(alias, nodeID string) string {
	cleaned := strings.TrimSpace(alias)
	replacer := strings.NewReplacer("/", "-", "\\", "-", "?", "", "#", "", "%", "", "*", "", "\"", "", "<", "", ">", "", "|", "", ":", "-", "..", "-")
	cleaned = strings.TrimSpace(replacer.Replace(cleaned))
	if _, err := SanitizeMountName(cleaned); err == nil {
		return cleaned
	}
	fallback := "disk-" + strings.TrimSpace(nodeID)
	fallback = strings.TrimSpace(replacer.Replace(fallback))
	if _, err := SanitizeMountName(fallback); err == nil {
		return fallback
	}
	return "disk-node"
}

func ComputeFixedDriveID(fingerprint string) string {
	sum := sha256.Sum256([]byte(fingerprint))
	return "drv_" + hex.EncodeToString(sum[:])[:12]
}

// EnsureNodeDriveMount guarantees an immutable DriveMountRecord exists for a server node.
// The fixed ID and origin_name/origin_ip/origin_fingerprint are locked on first creation and never mutated.
func (s *Store) EnsureNodeDriveMount(nodeID, alias, ip string) (*DriveMountRecord, error) {
	if existing, err := s.GetDriveMountByNodeID(nodeID); err == nil && existing != nil {
		return existing, nil
	}

	origName := strings.TrimSpace(alias)
	if origName == "" {
		origName = nodeID
	}
	origIP := strings.TrimSpace(ip)
	if origIP == "" {
		origIP = "unassigned"
	}
	fingerprint := fmt.Sprintf("node|%s|%s|%s", nodeID, origName, origIP)
	fixedID := ComputeFixedDriveID(fingerprint)

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingID string
	if tx.QueryRow(`SELECT id FROM drive_mounts WHERE node_id=?`, strings.TrimSpace(nodeID)).Scan(&existingID) == nil && existingID != "" {
		_ = tx.Rollback()
		return s.GetDriveMountByNodeID(nodeID)
	}

	baseName := sanitizeFallbackMountName(origName, nodeID)
	candidate := baseName
	for suffix := 2; suffix < 1000; suffix++ {
		var clash string
		qErr := tx.QueryRow(`SELECT id FROM drive_mounts WHERE mount_name=? COLLATE NOCASE`, candidate).Scan(&clash)
		if qErr == sql.ErrNoRows {
			break
		}
		candidate = fmt.Sprintf("%s-%d", baseName, suffix)
	}

	now := time.Now().UTC()
	_, err = tx.Exec(`
		INSERT OR IGNORE INTO drive_mounts
		(id, mount_name, kind, node_id, origin_name, origin_ip, origin_fingerprint, config_json, enabled, webdav_enabled, webdav_auth_mode, webdav_username, webdav_password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		fixedID, candidate, "node", nodeID, origName, origIP, fingerprint, "{}", 1, 1, "system", "", "", now, now,
	)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetDriveMountByNodeID(nodeID)
}

func (s *Store) CreateExternalDriveMount(kind, mountName, originEndpoint, configJSON string) (*DriveMountRecord, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "node_dir", "webdav", "gdrive", "onedrive", "s3":
	default:
		return nil, fmt.Errorf("不支持的网盘类型: %s", kind)
	}
	cleanName, err := SanitizeMountName(mountName)
	if err != nil {
		return nil, err
	}
	if _, err := s.GetDriveMountByName(cleanName); err == nil {
		return nil, fmt.Errorf("驱动器名称 %q 已被占用，请更换其他名称", cleanName)
	}
	if strings.TrimSpace(configJSON) == "" {
		configJSON = "{}"
	}
	now := time.Now().UTC()
	ep := strings.TrimSpace(originEndpoint)
	if ep == "" {
		ep = kind
	}
	fingerprint := fmt.Sprintf("%s|%s|%s|%d", kind, cleanName, ep, now.UnixNano())
	fixedID := ComputeFixedDriveID(fingerprint)

	rec := DriveMountRecord{
		ID:                fixedID,
		MountName:         cleanName,
		Kind:              kind,
		NodeID:            "",
		OriginName:        cleanName,
		OriginIP:          ep,
		OriginFingerprint: fingerprint,
		ConfigJSON:        configJSON,
		Enabled:           true,
		WebDAVEnabled:     true,
		WebDAVAuthMode:    "system",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	_, err = s.db.Exec(`
		INSERT INTO drive_mounts
		(id, mount_name, kind, node_id, origin_name, origin_ip, origin_fingerprint, config_json, enabled, webdav_enabled, webdav_auth_mode, webdav_username, webdav_password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.MountName, rec.Kind, rec.NodeID, rec.OriginName, rec.OriginIP, rec.OriginFingerprint, rec.ConfigJSON, 1, 1, "system", "", "", rec.CreatedAt, rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

const driveMountSelectCols = `id, mount_name, kind, node_id, origin_name, origin_ip, origin_fingerprint, config_json, enabled, webdav_enabled, webdav_auth_mode, webdav_username, webdav_password_hash, created_at, updated_at`

func scanDriveMount(row interface{ Scan(...any) error }) (*DriveMountRecord, error) {
	var r DriveMountRecord
	var en, davEn int
	if err := row.Scan(
		&r.ID, &r.MountName, &r.Kind, &r.NodeID,
		&r.OriginName, &r.OriginIP, &r.OriginFingerprint,
		&r.ConfigJSON, &en, &davEn, &r.WebDAVAuthMode, &r.WebDAVUsername, &r.WebDAVPasswordHash,
		&r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return nil, err
	}
	r.Enabled = en != 0
	r.WebDAVEnabled = davEn != 0
	r.WebDAVAuthMode = r.NormalizedWebDAVAuthMode()
	return &r, nil
}

func (s *Store) GetDriveMountByID(id string) (*DriveMountRecord, error) {
	row := s.db.QueryRow(`SELECT `+driveMountSelectCols+` FROM drive_mounts WHERE id=?`, strings.TrimSpace(id))
	return scanDriveMount(row)
}

func (s *Store) GetDriveMountByName(mountName string) (*DriveMountRecord, error) {
	row := s.db.QueryRow(`SELECT `+driveMountSelectCols+` FROM drive_mounts WHERE mount_name=? COLLATE NOCASE`, strings.TrimSpace(mountName))
	return scanDriveMount(row)
}

func (s *Store) GetDriveMountByNodeID(nodeID string) (*DriveMountRecord, error) {
	row := s.db.QueryRow(`SELECT `+driveMountSelectCols+` FROM drive_mounts WHERE node_id=?`, strings.TrimSpace(nodeID))
	return scanDriveMount(row)
}

func (s *Store) ListDriveMounts() ([]DriveMountRecord, error) {
	rows, err := s.db.Query(`SELECT ` + driveMountSelectCols + ` FROM drive_mounts ORDER BY CASE WHEN kind='node' THEN 0 WHEN kind='node_dir' THEN 1 ELSE 2 END, created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]DriveMountRecord, 0)
	for rows.Next() {
		r, err := scanDriveMount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, nil
}

// UpdateDriveMount updates mutable fields (MountName, ConfigJSON, Enabled) without ever mutating ID or Origin*.
func (s *Store) UpdateDriveMount(id, mountName, configJSON string, enabled bool) error {
	cleanName, err := SanitizeMountName(mountName)
	if err != nil {
		return err
	}
	if other, err := s.GetDriveMountByName(cleanName); err == nil && other != nil && other.ID != id {
		return fmt.Errorf("驱动器名称 %q 已被其他盘占用", cleanName)
	}
	en := 0
	if enabled {
		en = 1
	}
	_, err = s.db.Exec(`
		UPDATE drive_mounts SET mount_name=?, config_json=?, enabled=?, updated_at=?
		WHERE id=?`,
		cleanName, configJSON, en, time.Now().UTC(), id,
	)
	return err
}

// UpdateDriveMountWebDAV updates the independent per-drive WebDAV switch & authentication credentials.
func (s *Store) UpdateDriveMountWebDAV(id string, enabled bool, authMode, username, passwordHash string) error {
	mode := "system"
	if strings.EqualFold(strings.TrimSpace(authMode), "custom") {
		mode = "custom"
	}
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.db.Exec(`
		UPDATE drive_mounts SET webdav_enabled=?, webdav_auth_mode=?, webdav_username=?, webdav_password_hash=?, updated_at=?
		WHERE id=?`,
		en, mode, strings.TrimSpace(username), passwordHash, time.Now().UTC(), strings.TrimSpace(id),
	)
	return err
}

func (s *Store) DeleteDriveMount(id string) error {
	_, err := s.db.Exec(`DELETE FROM drive_mounts WHERE id=?`, strings.TrimSpace(id))
	return err
}

func (s *Store) DeleteDriveMountByNodeID(nodeID string) error {
	_, err := s.db.Exec(`DELETE FROM drive_mounts WHERE node_id=?`, strings.TrimSpace(nodeID))
	return err
}
