package browserfp

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type persistedCookie struct {
	Host   string       `json:"host"`
	Cookie *http.Cookie `json:"cookie"`
	Saved  time.Time    `json:"saved"`
}

// PersistentJar wraps http.CookieJar with atomic 0600 file persistence and 14-day TTL cleanup.
// Each virtual device slot gets its own PersistentJar file so mobile/desktop cookies never mix.
type PersistentJar struct {
	mu      sync.Mutex
	path    string
	jar     *cookiejar.Jar
	entries map[string]persistedCookie // key: host|path|name
}

func NewPersistentJar(path string) (*PersistentJar, error) {
	j, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	pj := &PersistentJar{
		path:    path,
		jar:     j,
		entries: make(map[string]persistedCookie),
	}
	_ = pj.load()
	return pj, nil
}

func (p *PersistentJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.jar.SetCookies(u, cookies)
	now := time.Now().UTC()
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		key := u.Host + "|" + c.Path + "|" + c.Name
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			delete(p.entries, key)
			continue
		}
		cp := *c
		p.entries[key] = persistedCookie{
			Host:   u.Host,
			Cookie: &cp,
			Saved:  now,
		}
	}
}

func (p *PersistentJar) Cookies(u *url.URL) []*http.Cookie {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.jar.Cookies(u)
}

func (p *PersistentJar) Save() error {
	if p.path == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UTC()
	cutoff := now.Add(-14 * 24 * time.Hour)
	list := make([]persistedCookie, 0, len(p.entries))
	for k, e := range p.entries {
		if e.Saved.Before(cutoff) || (!e.Cookie.Expires.IsZero() && e.Cookie.Expires.Before(now)) {
			delete(p.entries, k)
			continue
		}
		list = append(list, e)
	}
	if err := os.MkdirAll(filepath.Dir(p.path), 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p.path)
}

func (p *PersistentJar) load() error {
	if p.path == "" {
		return nil
	}
	raw, err := os.ReadFile(p.path)
	if err != nil {
		return err
	}
	var list []persistedCookie
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	now := time.Now().UTC()
	cutoff := now.Add(-14 * 24 * time.Hour)
	for _, e := range list {
		if e.Cookie == nil || e.Host == "" || e.Saved.Before(cutoff) {
			continue
		}
		if !e.Cookie.Expires.IsZero() && e.Cookie.Expires.Before(now) {
			continue
		}
		u := &url.URL{Scheme: "https", Host: e.Host, Path: "/"}
		p.jar.SetCookies(u, []*http.Cookie{e.Cookie})
		key := e.Host + "|" + e.Cookie.Path + "|" + e.Cookie.Name
		p.entries[key] = e
	}
	return nil
}
