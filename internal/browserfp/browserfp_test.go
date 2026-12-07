package browserfp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
)

func TestUTLSHandshakeHeadersAndCookieIsolation(t *testing.T) {
	var lastUA, lastLang, lastCookie string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastUA = r.Header.Get("User-Agent")
		lastLang = r.Header.Get("Accept-Language")
		if c, err := r.Cookie("device_session"); err == nil {
			lastCookie = c.Value
		} else {
			lastCookie = ""
		}
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{
				Name:    "device_session",
				Value:   r.URL.Query().Get("val"),
				Path:    "/",
				Expires: time.Now().Add(24 * time.Hour),
			})
		}
		if r.URL.Path == "/sorry/index" {
			_, _ = w.Write([]byte("Our systems have detected unusual traffic from your computer network"))
			return
		}
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	d := egress.NewDialer(config.EgressConfig{Mode: "direct", IPVersion: 4}, 5*time.Second)

	personas := PersonasForProfile("profile-jp-1", 2)
	jar0, err := NewPersistentJar(filepath.Join(tmpDir, "slot0.json"))
	if err != nil {
		t.Fatalf("jar0 failed: %v", err)
	}
	jar1, err := NewPersistentJar(filepath.Join(tmpDir, "slot1.json"))
	if err != nil {
		t.Fatalf("jar1 failed: %v", err)
	}

	c0 := NewClient(Options{
		Persona:            personas[0],
		AcceptLanguage:     "ja-JP,ja;q=0.9",
		Dialer:             d,
		Jar:                jar0,
		InsecureSkipVerify: true,
	})
	c1 := NewClient(Options{
		Persona:            personas[1],
		AcceptLanguage:     "ja-JP,ja;q=0.9",
		Dialer:             d,
		Jar:                jar1,
		InsecureSkipVerify: true,
	})

	// Slot 0 sets cookie "slot0-token"
	res, err := c0.Get(context.Background(), srv.URL+"/set?val=slot0-token", "")
	if err != nil {
		t.Fatalf("c0 utls GET failed: %v", err)
	}
	if res.StatusCode != 200 || res.Blocked {
		t.Fatalf("unexpected res: %+v", res)
	}
	if lastUA != personas[0].UserAgent {
		t.Fatalf("expected UA %q, got %q", personas[0].UserAgent, lastUA)
	}
	if lastLang != "ja-JP,ja;q=0.9" {
		t.Fatalf("expected ja-JP Accept-Language, got %q", lastLang)
	}

	// Verify slot 0 sends its own cookie back
	_, err = c0.Get(context.Background(), srv.URL+"/check", "")
	if err != nil {
		t.Fatalf("c0 check failed: %v", err)
	}
	if lastCookie != "slot0-token" {
		t.Fatalf("expected slot0 cookie, got %q", lastCookie)
	}

	// Verify slot 1 is completely isolated (does NOT receive slot 0's cookie)
	_, err = c1.Get(context.Background(), srv.URL+"/check", "")
	if err != nil {
		t.Fatalf("c1 check failed: %v", err)
	}
	if lastCookie != "" {
		t.Fatalf("cookie isolation violated: slot1 sent %q", lastCookie)
	}

	// Verify persistence across reload
	if err := jar0.Save(); err != nil {
		t.Fatalf("jar0.Save failed: %v", err)
	}
	reloadedJar, err := NewPersistentJar(filepath.Join(tmpDir, "slot0.json"))
	if err != nil {
		t.Fatalf("reload jar0 failed: %v", err)
	}
	c0Reload := NewClient(Options{
		Persona:            personas[0],
		AcceptLanguage:     "ja-JP,ja;q=0.9",
		Dialer:             d,
		Jar:                reloadedJar,
		InsecureSkipVerify: true,
	})
	_, err = c0Reload.Get(context.Background(), srv.URL+"/check", "")
	if err != nil {
		t.Fatalf("c0Reload check failed: %v", err)
	}
	if lastCookie != "slot0-token" {
		t.Fatalf("persisted cookie lost after reload, got %q", lastCookie)
	}

	// Verify Google /sorry/ body block detection even on HTTP 200
	blockRes, err := c0.Get(context.Background(), srv.URL+"/sorry/index", "")
	if err != nil {
		t.Fatalf("sorry GET failed: %v", err)
	}
	if !blockRes.Blocked || !strings.Contains(blockRes.BlockReason, "google") {
		t.Fatalf("expected Google captcha block detection, got %+v", blockRes)
	}
}

func TestPersonasConsistency(t *testing.T) {
	for _, p := range DefaultPersonas {
		if strings.Contains(p.UserAgent, "Windows NT 6.1") || strings.Contains(p.UserAgent, "10_12_") {
			t.Errorf("persona %s contains outdated/impossible OS version: %s", p.ID, p.UserAgent)
		}
		if p.Family == "chrome" && p.SecCHUA == "" {
			t.Errorf("chrome persona %s missing Sec-CH-UA", p.ID)
		}
	}
}
