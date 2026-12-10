package storage

import (
	"database/sql"
	"strings"
	"time"
)

type CustomProxyNodeRecord struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"` // "single" | "chain"
	Protocol    string    `json:"protocol"`
	Server      string    `json:"server"`
	Port        int       `json:"port"`
	Fingerprint string    `json:"fingerprint"`
	ConfigJSON  string    `json:"config_json"`
	ShareURI    string    `json:"share_uri,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type CustomProxySubRecord struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Name      string    `json:"name"`
	Remark    string    `json:"remark,omitempty"`
	ItemsJSON string    `json:"items_json"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Store) initCustomProxySchema() error {
	const schema = `
CREATE TABLE IF NOT EXISTS custom_proxy_nodes (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'single',
	protocol TEXT NOT NULL DEFAULT '',
	server TEXT NOT NULL DEFAULT '',
	port INTEGER NOT NULL DEFAULT 0,
	fingerprint TEXT NOT NULL DEFAULT '',
	config_json TEXT NOT NULL,
	share_uri TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_proxy_nodes_fp ON custom_proxy_nodes(fingerprint);

CREATE TABLE IF NOT EXISTS custom_proxy_subs (
	id TEXT PRIMARY KEY,
	token TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	remark TEXT NOT NULL DEFAULT '',
	items_json TEXT NOT NULL DEFAULT '[]',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_custom_proxy_subs_token ON custom_proxy_subs(token);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) UpsertCustomProxyNode(r CustomProxyNodeRecord) error {
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	if r.Kind == "" {
		r.Kind = "single"
	}
	_, err := s.db.Exec(`
		INSERT INTO custom_proxy_nodes (id, name, kind, protocol, server, port, fingerprint, config_json, share_uri, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			kind=excluded.kind,
			protocol=excluded.protocol,
			server=excluded.server,
			port=excluded.port,
			fingerprint=excluded.fingerprint,
			config_json=excluded.config_json,
			share_uri=excluded.share_uri,
			updated_at=excluded.updated_at`,
		r.ID, strings.TrimSpace(r.Name), r.Kind, r.Protocol, r.Server, r.Port,
		r.Fingerprint, r.ConfigJSON, r.ShareURI, r.CreatedAt, r.UpdatedAt)
	return err
}

func (s *Store) ListCustomProxyNodes() ([]CustomProxyNodeRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, name, kind, protocol, server, port, fingerprint, config_json, share_uri, created_at, updated_at
		FROM custom_proxy_nodes
		ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]CustomProxyNodeRecord, 0)
	for rows.Next() {
		var r CustomProxyNodeRecord
		if err := rows.Scan(&r.ID, &r.Name, &r.Kind, &r.Protocol, &r.Server, &r.Port, &r.Fingerprint, &r.ConfigJSON, &r.ShareURI, &r.CreatedAt, &r.UpdatedAt); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Store) GetCustomProxyNode(id string) (*CustomProxyNodeRecord, error) {
	var r CustomProxyNodeRecord
	err := s.db.QueryRow(`
		SELECT id, name, kind, protocol, server, port, fingerprint, config_json, share_uri, created_at, updated_at
		FROM custom_proxy_nodes WHERE id=?`, id).
		Scan(&r.ID, &r.Name, &r.Kind, &r.Protocol, &r.Server, &r.Port, &r.Fingerprint, &r.ConfigJSON, &r.ShareURI, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) RenameCustomProxyNode(id, name string) (bool, error) {
	res, err := s.db.Exec(`UPDATE custom_proxy_nodes SET name=?, updated_at=? WHERE id=?`, strings.TrimSpace(name), time.Now().UTC(), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) DeleteCustomProxyNode(id string) error {
	_, err := s.db.Exec(`DELETE FROM custom_proxy_nodes WHERE id=?`, id)
	return err
}

func (s *Store) UpsertCustomProxySub(r CustomProxySubRecord) error {
	now := time.Now().UTC()
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now
	}
	r.UpdatedAt = now
	if strings.TrimSpace(r.ItemsJSON) == "" {
		r.ItemsJSON = "[]"
	}
	_, err := s.db.Exec(`
		INSERT INTO custom_proxy_subs (id, token, name, remark, items_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			remark=excluded.remark,
			items_json=excluded.items_json,
			updated_at=excluded.updated_at`,
		r.ID, r.Token, strings.TrimSpace(r.Name), strings.TrimSpace(r.Remark), r.ItemsJSON, r.CreatedAt, r.UpdatedAt)
	return err
}

func (s *Store) ListCustomProxySubs() ([]CustomProxySubRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, token, name, remark, items_json, created_at, updated_at
		FROM custom_proxy_subs
		ORDER BY updated_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]CustomProxySubRecord, 0)
	for rows.Next() {
		var r CustomProxySubRecord
		if err := rows.Scan(&r.ID, &r.Token, &r.Name, &r.Remark, &r.ItemsJSON, &r.CreatedAt, &r.UpdatedAt); err == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Store) GetCustomProxySub(id string) (*CustomProxySubRecord, error) {
	var r CustomProxySubRecord
	err := s.db.QueryRow(`
		SELECT id, token, name, remark, items_json, created_at, updated_at
		FROM custom_proxy_subs WHERE id=?`, id).
		Scan(&r.ID, &r.Token, &r.Name, &r.Remark, &r.ItemsJSON, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) GetCustomProxySubByToken(token string) (*CustomProxySubRecord, error) {
	var r CustomProxySubRecord
	err := s.db.QueryRow(`
		SELECT id, token, name, remark, items_json, created_at, updated_at
		FROM custom_proxy_subs WHERE token=?`, token).
		Scan(&r.ID, &r.Token, &r.Name, &r.Remark, &r.ItemsJSON, &r.CreatedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) DeleteCustomProxySub(id string) error {
	_, err := s.db.Exec(`DELETE FROM custom_proxy_subs WHERE id=?`, id)
	return err
}
