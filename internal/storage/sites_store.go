package storage

import (
	"database/sql"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func (s *Store) migrateSiteTables() error {
	schema := `
CREATE TABLE IF NOT EXISTS site_node_settings (
	node_id TEXT PRIMARY KEY,
	enabled INTEGER NOT NULL DEFAULT 0,
	http_port INTEGER NOT NULL DEFAULT 80,
	https_port INTEGER NOT NULL DEFAULT 443,
	acme_email TEXT NOT NULL DEFAULT '',
	auto_open_firewall INTEGER NOT NULL DEFAULT 1,
	auto_fail2ban INTEGER NOT NULL DEFAULT 1,
	custom_caddyfile_mode INTEGER NOT NULL DEFAULT 0,
	custom_caddyfile TEXT NOT NULL DEFAULT '',
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
	id TEXT PRIMARY KEY,
	node_id TEXT NOT NULL,
	domain TEXT NOT NULL,
	site_type TEXT NOT NULL DEFAULT 'proxy',
	upstream TEXT NOT NULL DEFAULT '',
	root_dir TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	auto_https INTEGER NOT NULL DEFAULT 1,
	encode_gzip INTEGER NOT NULL DEFAULT 1,
	auto_fail2ban INTEGER NOT NULL DEFAULT 1,
	extra_directives TEXT NOT NULL DEFAULT '',
	remark TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sites_node_id ON sites(node_id);

CREATE TABLE IF NOT EXISTS site_certs (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	domains TEXT NOT NULL,
	source TEXT NOT NULL DEFAULT 'cf_dns',
	cert_pem TEXT NOT NULL DEFAULT '',
	key_pem TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Idempotent column migrations for enhanced site options, cert references, per-site blocks & engine settings.
	alters := []string{
		`ALTER TABLE site_node_settings ADD COLUMN disable_http3 INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE site_node_settings ADD COLUMN pass_real_ip INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE site_node_settings ADD COLUMN global_directives TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN tls_mode TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN cert_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN custom_cert_pem TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN custom_key_pem TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN upstream_insecure INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sites ADD COLUMN max_body_mb INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sites ADD COLUMN spa_fallback INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sites ADD COLUMN dir_browse INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sites ADD COLUMN basic_auth_user TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN basic_auth_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sites ADD COLUMN custom_block_mode INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE sites ADD COLUMN custom_block TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alters {
		if _, err := s.db.Exec(stmt); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return err
		}
	}
	return nil
}

// --- Shared Site Certificate Library ---

func (s *Store) ListSiteCerts() ([]protocol.SiteCertRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, name, domains, source, cert_pem, key_pem, created_at, updated_at
		FROM site_certs ORDER BY created_at DESC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []protocol.SiteCertRecord
	for rows.Next() {
		var c protocol.SiteCertRecord
		if err := rows.Scan(&c.ID, &c.Name, &c.Domains, &c.Source, &c.CertPEM, &c.KeyPEM, &c.CreatedAt, &c.UpdatedAt); err != nil {
			continue
		}
		out = append(out, c)
	}
	if out == nil {
		out = []protocol.SiteCertRecord{}
	}
	return out, nil
}

func (s *Store) GetSiteCert(id string) (*protocol.SiteCertRecord, error) {
	var c protocol.SiteCertRecord
	err := s.db.QueryRow(`
		SELECT id, name, domains, source, cert_pem, key_pem, created_at, updated_at
		FROM site_certs WHERE id = ?`, strings.TrimSpace(id)).
		Scan(&c.ID, &c.Name, &c.Domains, &c.Source, &c.CertPEM, &c.KeyPEM, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpsertSiteCert(c protocol.SiteCertRecord) error {
	now := time.Now().UTC()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now
	if strings.TrimSpace(c.Source) == "" {
		c.Source = "cf_dns"
	}
	_, err := s.db.Exec(`
		INSERT INTO site_certs (id, name, domains, source, cert_pem, key_pem, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			domains=excluded.domains,
			source=excluded.source,
			cert_pem=excluded.cert_pem,
			key_pem=excluded.key_pem,
			updated_at=excluded.updated_at`,
		strings.TrimSpace(c.ID), strings.TrimSpace(c.Name), strings.TrimSpace(c.Domains), strings.TrimSpace(c.Source),
		strings.TrimSpace(c.CertPEM), strings.TrimSpace(c.KeyPEM), c.CreatedAt, c.UpdatedAt)
	return err
}

func (s *Store) DeleteSiteCert(id string) error {
	_, err := s.db.Exec(`DELETE FROM site_certs WHERE id = ?`, strings.TrimSpace(id))
	return err
}

func (s *Store) ListSitesUsingCert(certID string) ([]protocol.SiteRecord, error) {
	rows, err := s.db.Query(`SELECT `+siteSelectCols+` FROM sites WHERE cert_id = ?`, strings.TrimSpace(certID))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []protocol.SiteRecord
	for rows.Next() {
		r, err := scanSiteRow(rows)
		if err != nil {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// --- Per-Node Site Settings ---

func (s *Store) GetSiteNodeSettings(nodeID string) (protocol.SiteNodeSettings, error) {
	st := protocol.DefaultSiteNodeSettings(nodeID)
	var en, autoFW, autoF2B, disableH3, passRealIP, customMode int
	err := s.db.QueryRow(`
		SELECT enabled, http_port, https_port, acme_email, auto_open_firewall, auto_fail2ban, disable_http3, pass_real_ip, global_directives, custom_caddyfile_mode, custom_caddyfile, updated_at
		FROM site_node_settings WHERE node_id = ?`, nodeID).
		Scan(&en, &st.HTTPPort, &st.HTTPSPort, &st.ACMEEmail, &autoFW, &autoF2B, &disableH3, &passRealIP, &st.GlobalDirectives, &customMode, &st.CustomCaddyfile, &st.UpdatedAt)
	if err == sql.ErrNoRows {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Enabled = en != 0
	st.AutoOpenFirewall = autoFW != 0
	st.AutoFail2ban = autoF2B != 0
	st.DisableHTTP3 = disableH3 != 0
	st.PassRealIP = passRealIP != 0
	st.CustomCaddyfileMode = customMode != 0
	return st.Normalized(), nil
}

func (s *Store) ListAllSiteNodeSettings() ([]protocol.SiteNodeSettings, error) {
	rows, err := s.db.Query(`
		SELECT node_id, enabled, http_port, https_port, acme_email, auto_open_firewall, auto_fail2ban, disable_http3, pass_real_ip, global_directives, custom_caddyfile_mode, custom_caddyfile, updated_at
		FROM site_node_settings`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []protocol.SiteNodeSettings
	for rows.Next() {
		var st protocol.SiteNodeSettings
		var en, autoFW, autoF2B, disableH3, passRealIP, customMode int
		if err := rows.Scan(&st.NodeID, &en, &st.HTTPPort, &st.HTTPSPort, &st.ACMEEmail, &autoFW, &autoF2B, &disableH3, &passRealIP, &st.GlobalDirectives, &customMode, &st.CustomCaddyfile, &st.UpdatedAt); err != nil {
			continue
		}
		st.Enabled = en != 0
		st.AutoOpenFirewall = autoFW != 0
		st.AutoFail2ban = autoF2B != 0
		st.DisableHTTP3 = disableH3 != 0
		st.PassRealIP = passRealIP != 0
		st.CustomCaddyfileMode = customMode != 0
		out = append(out, st.Normalized())
	}
	return out, nil
}

func (s *Store) UpsertSiteNodeSettings(st protocol.SiteNodeSettings) error {
	st = st.Normalized()
	st.UpdatedAt = time.Now().UTC()
	b2i := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	_, err := s.db.Exec(`
		INSERT INTO site_node_settings (node_id, enabled, http_port, https_port, acme_email, auto_open_firewall, auto_fail2ban, disable_http3, pass_real_ip, global_directives, custom_caddyfile_mode, custom_caddyfile, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			enabled=excluded.enabled,
			http_port=excluded.http_port,
			https_port=excluded.https_port,
			acme_email=excluded.acme_email,
			auto_open_firewall=excluded.auto_open_firewall,
			auto_fail2ban=excluded.auto_fail2ban,
			disable_http3=excluded.disable_http3,
			pass_real_ip=excluded.pass_real_ip,
			global_directives=excluded.global_directives,
			custom_caddyfile_mode=excluded.custom_caddyfile_mode,
			custom_caddyfile=excluded.custom_caddyfile,
			updated_at=excluded.updated_at`,
		st.NodeID, b2i(st.Enabled), st.HTTPPort, st.HTTPSPort, st.ACMEEmail,
		b2i(st.AutoOpenFirewall), b2i(st.AutoFail2ban), b2i(st.DisableHTTP3), b2i(st.PassRealIP), st.GlobalDirectives,
		b2i(st.CustomCaddyfileMode), st.CustomCaddyfile, st.UpdatedAt)
	return err
}

// --- Sites CRUD ---

const siteSelectCols = `id, node_id, domain, site_type, upstream, root_dir, enabled, auto_https, tls_mode, cert_id, custom_cert_pem, custom_key_pem, encode_gzip, auto_fail2ban, upstream_insecure, max_body_mb, spa_fallback, dir_browse, basic_auth_user, basic_auth_hash, extra_directives, custom_block_mode, custom_block, remark, created_at, updated_at`

func scanSiteRow(scanner interface{ Scan(dest ...any) error }) (protocol.SiteRecord, error) {
	var r protocol.SiteRecord
	var en, ah, gz, f2b, insec, spa, browse, cbMode int
	err := scanner.Scan(
		&r.ID, &r.NodeID, &r.Domain, &r.Type, &r.Upstream, &r.RootDir,
		&en, &ah, &r.TLSMode, &r.CertID, &r.CustomCertPEM, &r.CustomKeyPEM,
		&gz, &f2b, &insec, &r.MaxBodyMB, &spa, &browse,
		&r.BasicAuthUser, &r.BasicAuthHash,
		&r.ExtraDirectives, &cbMode, &r.CustomBlock, &r.Remark, &r.CreatedAt, &r.UpdatedAt,
	)
	if err != nil {
		return r, err
	}
	r.Enabled = en != 0
	r.AutoHTTPS = ah != 0
	r.TLSMode = r.EffectiveTLSMode()
	r.EncodeGzip = gz != 0
	r.AutoFail2ban = f2b != 0
	r.UpstreamInsecure = insec != 0
	r.SPAFallback = spa != 0
	r.DirBrowse = browse != 0
	r.CustomBlockMode = cbMode != 0
	return r, nil
}

func (s *Store) GetSite(nodeID, siteID string) (*protocol.SiteRecord, error) {
	row := s.db.QueryRow(`SELECT `+siteSelectCols+` FROM sites WHERE node_id = ? AND id = ?`, nodeID, siteID)
	r, err := scanSiteRow(row)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) ListSites(nodeID string) ([]protocol.SiteRecord, error) {
	query := `SELECT ` + siteSelectCols + ` FROM sites`
	var args []any
	if strings.TrimSpace(nodeID) != "" {
		query += ` WHERE node_id = ?`
		args = append(args, nodeID)
	}
	query += ` ORDER BY created_at DESC, domain ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []protocol.SiteRecord
	for rows.Next() {
		r, err := scanSiteRow(rows)
		if err != nil {
			continue
		}
		out = append(out, r)
	}
	if out == nil {
		out = []protocol.SiteRecord{}
	}
	return out, nil
}

func (s *Store) UpsertSite(r protocol.SiteRecord) error {
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	if strings.TrimSpace(r.Type) == "" {
		r.Type = "proxy"
	}
	r.TLSMode = r.EffectiveTLSMode()
	r.AutoHTTPS = r.TLSMode == "auto"
	b2i := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	_, err := s.db.Exec(`
		INSERT INTO sites (`+siteSelectCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			domain=excluded.domain,
			site_type=excluded.site_type,
			upstream=excluded.upstream,
			root_dir=excluded.root_dir,
			enabled=excluded.enabled,
			auto_https=excluded.auto_https,
			tls_mode=excluded.tls_mode,
			cert_id=excluded.cert_id,
			custom_cert_pem=excluded.custom_cert_pem,
			custom_key_pem=excluded.custom_key_pem,
			encode_gzip=excluded.encode_gzip,
			auto_fail2ban=excluded.auto_fail2ban,
			upstream_insecure=excluded.upstream_insecure,
			max_body_mb=excluded.max_body_mb,
			spa_fallback=excluded.spa_fallback,
			dir_browse=excluded.dir_browse,
			basic_auth_user=excluded.basic_auth_user,
			basic_auth_hash=excluded.basic_auth_hash,
			extra_directives=excluded.extra_directives,
			custom_block_mode=excluded.custom_block_mode,
			custom_block=excluded.custom_block,
			remark=excluded.remark,
			updated_at=excluded.updated_at`,
		r.ID, r.NodeID, strings.TrimSpace(r.Domain), strings.TrimSpace(r.Type),
		strings.TrimSpace(r.Upstream), strings.TrimSpace(r.RootDir),
		b2i(r.Enabled), b2i(r.AutoHTTPS), r.TLSMode, strings.TrimSpace(r.CertID),
		strings.TrimSpace(r.CustomCertPEM), strings.TrimSpace(r.CustomKeyPEM),
		b2i(r.EncodeGzip), b2i(r.AutoFail2ban), b2i(r.UpstreamInsecure), r.MaxBodyMB, b2i(r.SPAFallback), b2i(r.DirBrowse),
		strings.TrimSpace(r.BasicAuthUser), strings.TrimSpace(r.BasicAuthHash),
		r.ExtraDirectives, b2i(r.CustomBlockMode), r.CustomBlock, strings.TrimSpace(r.Remark), r.CreatedAt, r.UpdatedAt)
	return err
}

func (s *Store) DisableAllSitesByNode(nodeID string) error {
	_, err := s.db.Exec(`UPDATE sites SET enabled = 0, updated_at = ? WHERE node_id = ?`, time.Now().UTC(), nodeID)
	return err
}

func (s *Store) DeleteSite(nodeID, siteID string) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE id = ? AND node_id = ?`, siteID, nodeID)
	return err
}

func (s *Store) DeleteSitesByNode(nodeID string) error {
	_, _ = s.db.Exec(`DELETE FROM sites WHERE node_id = ?`, nodeID)
	_, err := s.db.Exec(`DELETE FROM site_node_settings WHERE node_id = ?`, nodeID)
	return err
}
