package storage

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

const securitySchema = `
CREATE TABLE IF NOT EXISTS security_bans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL DEFAULT 'ip',
	value TEXT NOT NULL,
	device_label TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'auto',
	category TEXT NOT NULL DEFAULT 'api',
	hit_count INTEGER NOT NULL DEFAULT 0,
	ban_count INTEGER NOT NULL DEFAULT 1,
	permanent INTEGER NOT NULL DEFAULT 0,
	expires_at DATETIME,
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE(kind, value)
);

CREATE TABLE IF NOT EXISTS security_whitelist (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	cidr TEXT NOT NULL UNIQUE,
	remark TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ip TEXT NOT NULL DEFAULT '',
	device_id TEXT NOT NULL DEFAULT '',
	device_label TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	method TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT 'info',
	action TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sec_events_time ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sec_events_cat ON security_events(category, created_at DESC);
`

func (s *Store) initSecuritySchema() error {
	_, err := s.db.Exec(securitySchema)
	return err
}

func (s *Store) LoadGuardPolicy() (security.GuardPolicy, bool, error) {
	raw, ok, err := s.GetKV("security_guard_policy")
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return security.DefaultGuardPolicy(), false, err
	}
	p := security.DefaultGuardPolicy()
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return security.DefaultGuardPolicy(), false, err
	}
	return p.Normalized(), true, nil
}

func (s *Store) SaveGuardPolicy(p security.GuardPolicy) error {
	raw, err := json.Marshal(p.Normalized())
	if err != nil {
		return err
	}
	return s.SetKV("security_guard_policy", string(raw))
}

func (s *Store) ListGuardBans(includeExpired bool) ([]security.GuardBan, error) {
	q := `SELECT id, kind, value, device_label, reason, source, category, hit_count, ban_count, permanent, expires_at, created_at, updated_at
	      FROM security_bans`
	var rows *sql.Rows
	var err error
	if !includeExpired {
		q += ` WHERE permanent = 1 OR expires_at IS NULL OR expires_at > ? ORDER BY updated_at DESC, id DESC`
		rows, err = s.db.Query(q, time.Now().UTC())
	} else {
		q += ` ORDER BY updated_at DESC, id DESC`
		rows, err = s.db.Query(q)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []security.GuardBan
	for rows.Next() {
		var b security.GuardBan
		var perm int
		var exp sql.NullTime
		if err := rows.Scan(
			&b.ID, &b.Kind, &b.Value, &b.DeviceLabel, &b.Reason, &b.Source, &b.Category,
			&b.HitCount, &b.BanCount, &perm, &exp, &b.CreatedAt, &b.UpdatedAt,
		); err != nil {
			continue
		}
		b.Permanent = perm == 1
		if exp.Valid {
			t := exp.Time.UTC()
			b.ExpiresAt = &t
		}
		out = append(out, b)
	}
	return out, nil
}

func (s *Store) UpsertGuardBan(b security.GuardBan) (security.GuardBan, error) {
	now := time.Now().UTC()
	perm := 0
	if b.Permanent {
		perm = 1
	}
	var exp any
	if b.ExpiresAt != nil && !b.Permanent {
		exp = b.ExpiresAt.UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO security_bans (kind, value, device_label, reason, source, category, hit_count, ban_count, permanent, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind, value) DO UPDATE SET
			device_label = CASE WHEN excluded.device_label <> '' THEN excluded.device_label ELSE security_bans.device_label END,
			reason = excluded.reason,
			source = excluded.source,
			category = excluded.category,
			ban_count = MAX(security_bans.ban_count + 1, excluded.ban_count),
			permanent = CASE WHEN security_bans.permanent = 1 OR excluded.permanent = 1 THEN 1 ELSE 0 END,
			expires_at = CASE WHEN security_bans.permanent = 1 OR excluded.permanent = 1 THEN NULL ELSE excluded.expires_at END,
			updated_at = excluded.updated_at`,
		b.Kind, b.Value, b.DeviceLabel, b.Reason, b.Source, b.Category, b.HitCount, b.BanCount, perm, exp, now, now,
	)
	if err != nil {
		return b, err
	}
	var out security.GuardBan
	var pInt int
	var expNull sql.NullTime
	err = s.db.QueryRow(`
		SELECT id, kind, value, device_label, reason, source, category, hit_count, ban_count, permanent, expires_at, created_at, updated_at
		FROM security_bans WHERE kind=? AND value=?`, b.Kind, b.Value,
	).Scan(
		&out.ID, &out.Kind, &out.Value, &out.DeviceLabel, &out.Reason, &out.Source, &out.Category,
		&out.HitCount, &out.BanCount, &pInt, &expNull, &out.CreatedAt, &out.UpdatedAt,
	)
	if err != nil {
		return b, err
	}
	out.Permanent = pInt == 1
	if expNull.Valid {
		t := expNull.Time.UTC()
		out.ExpiresAt = &t
	}
	return out, nil
}

func (s *Store) IncrementGuardBanHit(id int64) error {
	_, err := s.db.Exec(`UPDATE security_bans SET hit_count = hit_count + 1, updated_at = ? WHERE id = ?`, time.Now().UTC(), id)
	return err
}

func (s *Store) DeleteGuardBan(id int64) error {
	_, err := s.db.Exec(`DELETE FROM security_bans WHERE id = ?`, id)
	return err
}

func (s *Store) SetGuardBanPermanent(id int64, permanent bool) error {
	now := time.Now().UTC()
	if permanent {
		_, err := s.db.Exec(`UPDATE security_bans SET permanent = 1, expires_at = NULL, updated_at = ? WHERE id = ?`, now, id)
		return err
	}
	exp := now.Add(24 * time.Hour)
	_, err := s.db.Exec(`UPDATE security_bans SET permanent = 0, expires_at = ?, updated_at = ? WHERE id = ?`, exp, now, id)
	return err
}

func (s *Store) ListGuardWhitelist() ([]security.GuardWhitelist, error) {
	rows, err := s.db.Query(`SELECT id, cidr, remark, created_at FROM security_whitelist ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []security.GuardWhitelist
	for rows.Next() {
		var w security.GuardWhitelist
		if err := rows.Scan(&w.ID, &w.CIDR, &w.Remark, &w.CreatedAt); err == nil {
			out = append(out, w)
		}
	}
	return out, nil
}

func (s *Store) AddGuardWhitelist(cidr, remark string) (security.GuardWhitelist, error) {
	now := time.Now().UTC()
	_, err := s.db.Exec(`
		INSERT INTO security_whitelist (cidr, remark, created_at) VALUES (?, ?, ?)
		ON CONFLICT(cidr) DO UPDATE SET remark = excluded.remark`,
		cidr, remark, now,
	)
	if err != nil {
		return security.GuardWhitelist{}, err
	}
	var w security.GuardWhitelist
	err = s.db.QueryRow(`SELECT id, cidr, remark, created_at FROM security_whitelist WHERE cidr = ?`, cidr).
		Scan(&w.ID, &w.CIDR, &w.Remark, &w.CreatedAt)
	return w, err
}

func (s *Store) DeleteGuardWhitelist(id int64) error {
	_, err := s.db.Exec(`DELETE FROM security_whitelist WHERE id = ?`, id)
	return err
}

func (s *Store) InsertGuardEvent(ev security.GuardEvent) error {
	ts := ev.CreatedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	_, err := s.db.Exec(`
		INSERT INTO security_events (ip, device_id, device_label, user_agent, method, path, category, severity, action, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.IP, ev.DeviceID, ev.DeviceLabel, ev.UserAgent, ev.Method, ev.Path, ev.Category, ev.Severity, ev.Action, ev.Detail, ts,
	)
	if err != nil {
		return err
	}
	// Keep table bounded to latest 5000 security events
	_, _ = s.db.Exec(`DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 5000)`)
	return nil
}

func (s *Store) QueryGuardEvents(category, severity, q string, limit int) ([]security.GuardEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	conds := []string{"1=1"}
	args := []any{}
	if cat := strings.TrimSpace(category); cat != "" && cat != "all" {
		if cat == "auth" {
			conds = append(conds, "category IN ('login', '2fa')")
		} else {
			conds = append(conds, "category = ?")
			args = append(args, cat)
		}
	}
	if sev := strings.TrimSpace(severity); sev != "" && sev != "all" {
		conds = append(conds, "severity = ?")
		args = append(args, sev)
	}
	if qs := strings.TrimSpace(q); qs != "" {
		like := "%" + qs + "%"
		conds = append(conds, "(ip LIKE ? OR device_id LIKE ? OR device_label LIKE ? OR path LIKE ? OR detail LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	args = append(args, limit)
	sqlStr := `SELECT id, ip, device_id, device_label, user_agent, method, path, category, severity, action, detail, created_at
	           FROM security_events WHERE ` + strings.Join(conds, " AND ") + ` ORDER BY id DESC LIMIT ?`
	rows, err := s.db.Query(sqlStr, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []security.GuardEvent
	for rows.Next() {
		var e security.GuardEvent
		if err := rows.Scan(
			&e.ID, &e.IP, &e.DeviceID, &e.DeviceLabel, &e.UserAgent,
			&e.Method, &e.Path, &e.Category, &e.Severity, &e.Action, &e.Detail, &e.CreatedAt,
		); err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *Store) ClearGuardEvents() error {
	_, err := s.db.Exec(`DELETE FROM security_events`)
	return err
}

func (s *Store) GuardEventStats24h(since time.Time) (blocked, authFails, scannerHits, total int, err error) {
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events`).Scan(&total)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE created_at >= ? AND action IN ('blocked', 'banned')`, since).Scan(&blocked)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE created_at >= ? AND action = 'failed' AND category IN ('login', '2fa', 'webdav')`, since).Scan(&authFails)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE created_at >= ? AND category IN ('scanner', 'bad_ua', 'notfound', 'flood')`, since).Scan(&scannerHits)
	return blocked, authFails, scannerHits, total, nil
}

func (s *Store) DeleteGuardBanByValue(kind, value string) error {
	_, err := s.db.Exec(`DELETE FROM security_bans WHERE kind = ? AND value = ?`, kind, value)
	return err
}

func (s *Store) DeleteGuardWhitelistByCIDR(cidr string) error {
	_, err := s.db.Exec(`DELETE FROM security_whitelist WHERE cidr = ?`, cidr)
	return err
}

func (s *Store) PurgeBulkFirewallGuardBans() error {
	_, err := s.db.Exec(`DELETE FROM security_bans WHERE source = 'firewall' AND (reason LIKE 'feed:%' OR reason = 'batch_import')`)
	return err
}

// PurgeOrphanFirewallGuardBans deletes firewall-mirrored IP rows from security_bans
// whose matching IP/CIDR no longer exists in firewall_blacklist, preventing stale ghost 403s.
func (s *Store) PurgeOrphanFirewallGuardBans() (int, error) {
	res, err := s.db.Exec(
		`DELETE FROM security_bans
		 WHERE source = 'firewall' AND kind = 'ip'
		   AND value NOT IN (SELECT cidr FROM firewall_blacklist)
		   AND (value || '/32') NOT IN (SELECT cidr FROM firewall_blacklist)
		   AND (value || '/128') NOT IN (SELECT cidr FROM firewall_blacklist)
		   AND (CASE WHEN value LIKE '%/32' THEN substr(value, 1, length(value)-3) ELSE value END) NOT IN (SELECT cidr FROM firewall_blacklist)
		   AND (CASE WHEN value LIKE '%/128' THEN substr(value, 1, length(value)-4) ELSE value END) NOT IN (SELECT cidr FROM firewall_blacklist)`,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// SyncGuardBansPermanentFromFirewall upgrades any temporary IP rows in security_bans whose
// matching CIDR in firewall_blacklist is already permanent (expires_at IS NULL). Single SQL query.
func (s *Store) SyncGuardBansPermanentFromFirewall() (int, error) {
	res, err := s.db.Exec(
		`UPDATE security_bans SET permanent = 1, expires_at = NULL, updated_at = ?
		 WHERE kind = 'ip' AND (permanent = 0 OR expires_at IS NOT NULL)
		   AND value IN (SELECT cidr FROM firewall_blacklist WHERE expires_at IS NULL)`,
		time.Now().UTC(),
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// BatchSetGuardBansPermanent updates hundreds/thousands of security_bans in ONE transaction
// and returns the list of affected IP values for bulk firewall synchronization.
func (s *Store) BatchSetGuardBansPermanent(ids []int64, permanent bool) ([]string, int, error) {
	if len(ids) == 0 {
		return nil, 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	exp24 := now.Add(24 * time.Hour)
	selStmt, err := tx.Prepare(`SELECT kind, value FROM security_bans WHERE id = ?`)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = selStmt.Close() }()

	var updStmt *sql.Stmt
	if permanent {
		updStmt, err = tx.Prepare(`UPDATE security_bans SET permanent = 1, expires_at = NULL, updated_at = ? WHERE id = ?`)
	} else {
		updStmt, err = tx.Prepare(`UPDATE security_bans SET permanent = 0, expires_at = ?, updated_at = ? WHERE id = ?`)
	}
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = updStmt.Close() }()

	ips := make([]string, 0, len(ids))
	seenIP := make(map[string]bool, len(ids))
	updated := 0
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		var kind, val string
		if err := selStmt.QueryRow(id).Scan(&kind, &val); err != nil {
			continue
		}
		var res sql.Result
		if permanent {
			res, err = updStmt.Exec(now, id)
		} else {
			res, err = updStmt.Exec(exp24, now, id)
		}
		if err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				updated++
			}
			if kind == "ip" && val != "" && !seenIP[val] {
				seenIP[val] = true
				ips = append(ips, val)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return ips, updated, nil
}

// BatchDeleteGuardBans deletes hundreds/thousands of security_bans in ONE transaction
// and returns the list of removed IP values for bulk firewall synchronization.
func (s *Store) BatchDeleteGuardBans(ids []int64) ([]string, int, error) {
	if len(ids) == 0 {
		return nil, 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	selStmt, err := tx.Prepare(`SELECT kind, value FROM security_bans WHERE id = ?`)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = selStmt.Close() }()

	delStmt, err := tx.Prepare(`DELETE FROM security_bans WHERE id = ?`)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = delStmt.Close() }()

	ips := make([]string, 0, len(ids))
	seenIP := make(map[string]bool, len(ids))
	deleted := 0
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		var kind, val string
		if err := selStmt.QueryRow(id).Scan(&kind, &val); err != nil {
			continue
		}
		if res, err := delStmt.Exec(id); err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				deleted++
			}
			if kind == "ip" && val != "" && !seenIP[val] {
				seenIP[val] = true
				ips = append(ips, val)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return ips, deleted, nil
}
