package storage

import (
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// FirewallBlacklistArchiveRecord represents a deduplicated historical record of every IP/CIDR
// that has ever been banned by OmniPulse (auto, manual, batch import, threat feed, or web guard).
// Expired or unbanned entries are removed from active firewall_blacklist (keeping kernel nftables slim)
// while remaining permanently preserved in firewall_blacklist_archive.
type FirewallBlacklistArchiveRecord struct {
	ID                int64      `json:"id"`
	CIDR              string     `json:"cidr"`
	LastReason        string     `json:"last_reason"`
	SourceNodes       []string   `json:"source_nodes"`
	BanCount          int        `json:"ban_count"`
	TotalHits         int        `json:"total_hits"`
	WasPermanent      bool       `json:"was_permanent"`
	CurrentlyActive   bool       `json:"currently_active"`
	FirstBannedAt     time.Time  `json:"first_banned_at"`
	LastBannedAt      time.Time  `json:"last_banned_at"`
	LastExpiresAt     *time.Time `json:"last_expires_at,omitempty"`
	LastRemovedAt     *time.Time `json:"last_removed_at,omitempty"`
	LastRemovedReason string     `json:"last_removed_reason,omitempty"`
}

type BlacklistArchiveStats struct {
	Total          int                 `json:"total"`
	Active         int                 `json:"active"`
	Inactive       int                 `json:"inactive"`
	RepeatOffender int                 `json:"repeat_offender"`
	ByReason       map[string]int      `json:"by_reason"`
	Auto           BlacklistGroupStats `json:"auto"`
	Manual         BlacklistGroupStats `json:"manual"`
}

// manualArchiveWhereSQL mirrors manualBlacklistWhereSQL on firewall_blacklist_archive.last_reason.
const manualArchiveWhereSQL = `(
	a.last_reason IN ('manual', 'master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual', 'batch_import')
	OR (
		a.source_nodes_json LIKE '%"master"%'
		AND a.last_reason NOT IN ('honeypot_hit', 'port_scan', 'cblock_auto', 'ssh_brute', 'web_probe', 'strict_drop', 'cross_node', 'custom_jail', 'web_security')
		AND a.last_reason NOT LIKE 'feed:%'
		AND a.last_reason NOT LIKE 'jail:%'
		AND a.last_reason NOT LIKE '防火墙联防联动：%'
	)
)`

func (s *Store) initFirewallBlacklistArchive() error {
	const archiveSchema = `
CREATE TABLE IF NOT EXISTS firewall_blacklist_archive (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	cidr TEXT NOT NULL UNIQUE,
	last_reason TEXT NOT NULL DEFAULT '',
	source_nodes_json TEXT NOT NULL DEFAULT '[]',
	ban_count INTEGER NOT NULL DEFAULT 1,
	total_hits INTEGER NOT NULL DEFAULT 1,
	was_permanent INTEGER NOT NULL DEFAULT 0,
	first_banned_at DATETIME NOT NULL,
	last_banned_at DATETIME NOT NULL,
	last_expires_at DATETIME,
	last_removed_at DATETIME,
	last_removed_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_fw_bl_arch_last_banned ON firewall_blacklist_archive(last_banned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_fw_bl_arch_reason ON firewall_blacklist_archive(last_reason);

DROP TRIGGER IF EXISTS trg_fw_bl_archive_ins;
CREATE TRIGGER trg_fw_bl_archive_ins AFTER INSERT ON firewall_blacklist
BEGIN
	INSERT INTO firewall_blacklist_archive (
		cidr, last_reason, source_nodes_json, ban_count, total_hits, was_permanent,
		first_banned_at, last_banned_at, last_expires_at, last_removed_at, last_removed_reason
	)
	VALUES (
		NEW.cidr,
		NEW.reason,
		NEW.source_nodes_json,
		1,
		MAX(1, NEW.hit_count),
		CASE WHEN NEW.expires_at IS NULL THEN 1 ELSE 0 END,
		COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(NEW.created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
		strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
		NEW.expires_at,
		NULL,
		''
	)
	ON CONFLICT(cidr) DO UPDATE SET
		last_reason = excluded.last_reason,
		source_nodes_json = excluded.source_nodes_json,
		ban_count = CASE
			WHEN excluded.last_reason LIKE 'feed:%' AND firewall_blacklist_archive.last_reason = excluded.last_reason
			THEN firewall_blacklist_archive.ban_count
			ELSE firewall_blacklist_archive.ban_count + 1
		END,
		total_hits = CASE
			WHEN excluded.last_reason LIKE 'feed:%' AND firewall_blacklist_archive.last_reason = excluded.last_reason
			THEN firewall_blacklist_archive.total_hits
			ELSE firewall_blacklist_archive.total_hits + excluded.total_hits
		END,
		was_permanent = CASE WHEN excluded.was_permanent = 1 THEN 1 ELSE firewall_blacklist_archive.was_permanent END,
		last_banned_at = excluded.last_banned_at,
		last_expires_at = excluded.last_expires_at,
		last_removed_at = NULL,
		last_removed_reason = '';
END;

DROP TRIGGER IF EXISTS trg_fw_bl_archive_upd;
CREATE TRIGGER trg_fw_bl_archive_upd AFTER UPDATE ON firewall_blacklist
BEGIN
	INSERT INTO firewall_blacklist_archive (
		cidr, last_reason, source_nodes_json, ban_count, total_hits, was_permanent,
		first_banned_at, last_banned_at, last_expires_at, last_removed_at, last_removed_reason
	)
	VALUES (
		NEW.cidr,
		NEW.reason,
		NEW.source_nodes_json,
		1,
		MAX(1, NEW.hit_count),
		CASE WHEN NEW.expires_at IS NULL THEN 1 ELSE 0 END,
		COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(NEW.created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
		strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
		NEW.expires_at,
		NULL,
		''
	)
	ON CONFLICT(cidr) DO UPDATE SET
		last_reason = excluded.last_reason,
		source_nodes_json = excluded.source_nodes_json,
		total_hits = firewall_blacklist_archive.total_hits + MAX(0, NEW.hit_count - OLD.hit_count),
		was_permanent = CASE WHEN excluded.was_permanent = 1 THEN 1 ELSE firewall_blacklist_archive.was_permanent END,
		last_banned_at = CASE WHEN NEW.hit_count > OLD.hit_count THEN excluded.last_banned_at ELSE firewall_blacklist_archive.last_banned_at END,
		last_expires_at = excluded.last_expires_at,
		last_removed_at = NULL,
		last_removed_reason = '';
END;

DROP TRIGGER IF EXISTS trg_fw_bl_archive_del;
CREATE TRIGGER trg_fw_bl_archive_del AFTER DELETE ON firewall_blacklist
BEGIN
	INSERT INTO firewall_blacklist_archive (
		cidr, last_reason, source_nodes_json, ban_count, total_hits, was_permanent,
		first_banned_at, last_banned_at, last_expires_at, last_removed_at, last_removed_reason
	)
	VALUES (
		OLD.cidr,
		OLD.reason,
		OLD.source_nodes_json,
		1,
		MAX(1, OLD.hit_count),
		CASE WHEN OLD.expires_at IS NULL THEN 1 ELSE 0 END,
		COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(OLD.created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
		COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(OLD.created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
		OLD.expires_at,
		strftime('%Y-%m-%dT%H:%M:%SZ', 'now'),
		CASE WHEN OLD.expires_at IS NOT NULL AND julianday(substr(OLD.expires_at, 1, 19)) <= julianday('now') THEN 'expired' ELSE 'unbanned' END
	)
	ON CONFLICT(cidr) DO UPDATE SET
		last_removed_at = excluded.last_removed_at,
		last_removed_reason = excluded.last_removed_reason;
END;
`
	if _, err := s.db.Exec(archiveSchema); err != nil {
		return err
	}

	// Idempotent one-time backfill for existing active/legacy bans on upgrade.
	_, _ = s.db.Exec(`
		INSERT OR IGNORE INTO firewall_blacklist_archive (
			cidr, last_reason, source_nodes_json, ban_count, total_hits, was_permanent,
			first_banned_at, last_banned_at, last_expires_at, last_removed_at, last_removed_reason
		)
		SELECT
			cidr,
			reason,
			source_nodes_json,
			1,
			MAX(1, hit_count),
			CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END,
			COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
			COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
			expires_at,
			NULL,
			''
		FROM firewall_blacklist
	`)
	_, _ = s.db.Exec(`
		INSERT OR IGNORE INTO firewall_blacklist_archive (
			cidr, last_reason, source_nodes_json, ban_count, total_hits, was_permanent,
			first_banned_at, last_banned_at, last_expires_at, last_removed_at, last_removed_reason
		)
		SELECT
			value,
			CASE WHEN source = 'manual' THEN 'manual' ELSE 'web_security' END,
			CASE WHEN source = 'manual' THEN '["master"]' ELSE '["master-guard"]' END,
			MAX(1, ban_count),
			MAX(1, hit_count),
			CASE WHEN permanent != 0 OR expires_at IS NULL THEN 1 ELSE 0 END,
			COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(created_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
			COALESCE(strftime('%Y-%m-%dT%H:%M:%SZ', substr(updated_at, 1, 19)), strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
			expires_at,
			CASE WHEN permanent = 0 AND expires_at IS NOT NULL AND julianday(substr(expires_at, 1, 19)) <= julianday('now') THEN strftime('%Y-%m-%dT%H:%M:%SZ', substr(expires_at, 1, 19)) ELSE NULL END,
			CASE WHEN permanent = 0 AND expires_at IS NOT NULL AND julianday(substr(expires_at, 1, 19)) <= julianday('now') THEN 'expired' ELSE '' END
		FROM security_bans
		WHERE kind IN ('ip', 'cidr') AND value != ''
	`)
	return nil
}

func buildBlacklistArchiveFilterWhere(q, group, status, reason string) (string, []any) {
	var where []string
	var args []any
	now := time.Now().UTC()

	switch strings.ToLower(strings.TrimSpace(group)) {
	case "manual":
		where = append(where, manualArchiveWhereSQL)
	case "auto":
		where = append(where, `(NOT `+manualArchiveWhereSQL+`)`)
	}

	switch strings.ToLower(strings.TrimSpace(status)) {
	case "active":
		where = append(where, `EXISTS (SELECT 1 FROM firewall_blacklist b WHERE b.cidr = a.cidr AND (b.expires_at IS NULL OR b.expires_at > ?))`)
		args = append(args, now)
	case "inactive":
		where = append(where, `NOT EXISTS (SELECT 1 FROM firewall_blacklist b WHERE b.cidr = a.cidr AND (b.expires_at IS NULL OR b.expires_at > ?))`)
		args = append(args, now)
	case "repeat":
		where = append(where, `a.ban_count >= 2`)
	}

	if s := strings.TrimSpace(q); s != "" {
		where = append(where, `(a.cidr LIKE ? OR a.last_reason LIKE ?)`)
		like := "%" + s + "%"
		args = append(args, like, like)
	}

	if raw := strings.TrimSpace(reason); raw != "" {
		var srcConds []string
		for _, part := range strings.Split(raw, ",") {
			r := strings.TrimSpace(part)
			if r == "" || r == "all" {
				continue
			}
			switch r {
			case "feed":
				srcConds = append(srcConds, `a.last_reason LIKE 'feed:%'`)
			case "jail":
				srcConds = append(srcConds, `(a.last_reason LIKE 'jail:%' OR a.last_reason = 'custom_jail')`)
			case "web_security":
				srcConds = append(srcConds, `(a.last_reason = 'web_security' OR a.last_reason = '防火墙联防联动：web_security' OR (a.source_nodes_json LIKE '%"master-guard"%' AND a.last_reason NOT IN ('manual', 'master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual', 'honeypot_hit', 'port_scan', 'cblock_auto', 'ssh_brute', 'web_probe', 'strict_drop', 'cross_node', 'custom_jail') AND a.last_reason NOT LIKE 'feed:%' AND a.last_reason NOT LIKE 'jail:%'))`)
			case "manual":
				srcConds = append(srcConds, `a.last_reason IN ('manual', 'master_manual_ban', '管理员手动封禁', '防火墙手动拉黑：manual')`)
			default:
				srcConds = append(srcConds, `(a.last_reason = ? OR a.last_reason = ?)`)
				args = append(args, r, "防火墙联防联动："+r)
			}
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

func (s *Store) CountFirewallBlacklistArchive() (int, error) {
	var cnt int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM firewall_blacklist_archive`).Scan(&cnt)
	return cnt, err
}

func (s *Store) FirewallBlacklistArchiveStats() (*BlacklistArchiveStats, error) {
	rows, err := s.db.Query(`
		SELECT last_reason, source_nodes_json, COUNT(*),
		       SUM(CASE WHEN ban_count >= 2 THEN 1 ELSE 0 END),
		       SUM(CASE WHEN was_permanent != 0 THEN 1 ELSE 0 END)
		FROM firewall_blacklist_archive
		GROUP BY last_reason, source_nodes_json
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	st := &BlacklistArchiveStats{
		ByReason: make(map[string]int),
		Auto:     BlacklistGroupStats{ByReason: make(map[string]int)},
		Manual:   BlacklistGroupStats{ByReason: make(map[string]int)},
	}
	for rows.Next() {
		var r, srcRaw string
		var cnt, repCnt, permCnt int
		if err := rows.Scan(&r, &srcRaw, &cnt, &repCnt, &permCnt); err != nil {
			return st, err
		}
		isMan := isManualBlacklistRow(r, srcRaw)
		normR := normalizeBlacklistStatReason(r, srcRaw, isMan)

		st.Total += cnt
		st.RepeatOffender += repCnt
		st.ByReason[normR] += cnt
		if isMan {
			st.Manual.Total += cnt
			st.Manual.Permanent += permCnt
			st.Manual.Temp += cnt - permCnt
			st.Manual.ByReason[normR] += cnt
		} else {
			st.Auto.Total += cnt
			st.Auto.Permanent += permCnt
			st.Auto.Temp += cnt - permCnt
			st.Auto.ByReason[normR] += cnt
		}
	}
	if err := rows.Err(); err != nil {
		return st, err
	}

	// Count currently active entries via active blacklist table probed against archive UNIQUE(cidr) index.
	var activeCnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM firewall_blacklist b WHERE (b.expires_at IS NULL OR b.expires_at > ?) AND EXISTS (SELECT 1 FROM firewall_blacklist_archive a WHERE a.cidr = b.cidr)`, time.Now().UTC()).Scan(&activeCnt)
	if activeCnt > st.Total {
		activeCnt = st.Total
	}
	st.Active = activeCnt
	st.Inactive = st.Total - activeCnt
	return st, nil
}

func (s *Store) QueryFirewallBlacklistArchive(q, group, status, reason string, page, pageSize int) ([]FirewallBlacklistArchiveRecord, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 10 {
		pageSize = 60
	}
	if pageSize > 500 {
		pageSize = 500
	}
	whereSQL, args := buildBlacklistArchiveFilterWhere(q, group, status, reason)
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM firewall_blacklist_archive a`+whereSQL, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	now := time.Now().UTC()
	qArgs := append([]any{now}, args...)
	qArgs = append(qArgs, pageSize, (page-1)*pageSize)
	rows, err := s.db.Query(`
		SELECT a.id, a.cidr, a.last_reason, a.source_nodes_json, a.ban_count, a.total_hits, a.was_permanent,
		       EXISTS (SELECT 1 FROM firewall_blacklist b WHERE b.cidr = a.cidr AND (b.expires_at IS NULL OR b.expires_at > ?)) AS currently_active,
		       a.first_banned_at, a.last_banned_at, a.last_expires_at, a.last_removed_at, a.last_removed_reason
		FROM firewall_blacklist_archive a`+whereSQL+`
		ORDER BY a.last_banned_at DESC, a.id DESC
		LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, total, err
	}
	defer func() { _ = rows.Close() }()

	out := make([]FirewallBlacklistArchiveRecord, 0, pageSize)
	for rows.Next() {
		var r FirewallBlacklistArchiveRecord
		var srcRaw string
		var wasPerm, curActive int
		var exp, rem sql.NullTime
		if err := rows.Scan(
			&r.ID, &r.CIDR, &r.LastReason, &srcRaw, &r.BanCount, &r.TotalHits, &wasPerm,
			&curActive, &r.FirstBannedAt, &r.LastBannedAt, &exp, &rem, &r.LastRemovedReason,
		); err != nil {
			return nil, total, err
		}
		_ = json.Unmarshal([]byte(srcRaw), &r.SourceNodes)
		if r.SourceNodes == nil {
			r.SourceNodes = []string{}
		}
		r.WasPermanent = wasPerm != 0
		r.CurrentlyActive = curActive != 0
		if exp.Valid {
			t := exp.Time.UTC()
			r.LastExpiresAt = &t
		}
		if rem.Valid {
			t := rem.Time.UTC()
			r.LastRemovedAt = &t
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func (s *Store) LookupFirewallBlacklistArchive(cidr string) (*FirewallBlacklistArchiveRecord, bool) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return nil, false
	}
	now := time.Now().UTC()
	var r FirewallBlacklistArchiveRecord
	var srcRaw string
	var wasPerm, curActive int
	var exp, rem sql.NullTime
	hostCIDR := cidr + "/32"
	if strings.Contains(cidr, ":") {
		hostCIDR = cidr + "/128"
	}
	err := s.db.QueryRow(`
		SELECT a.id, a.cidr, a.last_reason, a.source_nodes_json, a.ban_count, a.total_hits, a.was_permanent,
		       EXISTS (SELECT 1 FROM firewall_blacklist b WHERE b.cidr = a.cidr AND (b.expires_at IS NULL OR b.expires_at > ?)) AS currently_active,
		       a.first_banned_at, a.last_banned_at, a.last_expires_at, a.last_removed_at, a.last_removed_reason
		FROM firewall_blacklist_archive a
		WHERE a.cidr = ? OR a.cidr = ?
		LIMIT 1`, now, cidr, hostCIDR).Scan(
		&r.ID, &r.CIDR, &r.LastReason, &srcRaw, &r.BanCount, &r.TotalHits, &wasPerm,
		&curActive, &r.FirstBannedAt, &r.LastBannedAt, &exp, &rem, &r.LastRemovedReason,
	)
	if err != nil {
		return nil, false
	}
	_ = json.Unmarshal([]byte(srcRaw), &r.SourceNodes)
	if r.SourceNodes == nil {
		r.SourceNodes = []string{}
	}
	r.WasPermanent = wasPerm != 0
	r.CurrentlyActive = curActive != 0
	if exp.Valid {
		t := exp.Time.UTC()
		r.LastExpiresAt = &t
	}
	if rem.Valid {
		t := rem.Time.UTC()
		r.LastRemovedAt = &t
	}
	return &r, true
}

// StreamFirewallBlacklistArchiveCIDRs iterates all matching archive CIDRs in O(1) memory,
// safe for exporting millions of records.
func (s *Store) StreamFirewallBlacklistArchiveCIDRs(q, group, status, reason string, fn func(cidr string) error) error {
	whereSQL, args := buildBlacklistArchiveFilterWhere(q, group, status, reason)
	rows, err := s.db.Query(`SELECT a.cidr FROM firewall_blacklist_archive a`+whereSQL+` ORDER BY a.last_banned_at DESC, a.id DESC`, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err != nil {
			return err
		}
		if err := fn(cidr); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) ListFirewallBlacklistArchiveCIDRsByFilter(q, group, status, reason string, limit int) ([]string, error) {
	whereSQL, args := buildBlacklistArchiveFilterWhere(q, group, status, reason)
	sqlText := `SELECT a.cidr FROM firewall_blacklist_archive a` + whereSQL + ` ORDER BY a.last_banned_at DESC, a.id DESC`
	if limit > 0 {
		sqlText += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]string, 0)
	for rows.Next() {
		var cidr string
		if err := rows.Scan(&cidr); err == nil && strings.TrimSpace(cidr) != "" {
			out = append(out, strings.TrimSpace(cidr))
		}
	}
	return out, rows.Err()
}

func (s *Store) DeleteFirewallBlacklistArchiveByCIDRs(cidrs []string) (int, error) {
	if len(cidrs) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`DELETE FROM firewall_blacklist_archive WHERE cidr = ?`)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stmt.Close() }()
	deleted := 0
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if res, e := stmt.Exec(c); e == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				deleted += int(n)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (s *Store) DeleteFirewallBlacklistArchiveByFilter(q, group, status, reason string) (int, error) {
	whereSQL, args := buildBlacklistArchiveFilterWhere(q, group, status, reason)
	res, err := s.db.Exec(`DELETE FROM firewall_blacklist_archive WHERE id IN (SELECT a.id FROM firewall_blacklist_archive a`+whereSQL+`)`, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
