package sshmgmt

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

func TestEnsureKeyPairAndShellPilotSync(t *testing.T) {
	kp, err := EnsureKeyPair(filepath.Join(t.TempDir(), "id_ed25519"))
	if err != nil {
		t.Fatalf("EnsureKeyPair: %v", err)
	}
	if !strings.Contains(kp.PrivatePEM, "BEGIN OPENSSH PRIVATE KEY") || !strings.HasPrefix(kp.PublicAuth, "ssh-ed25519 ") {
		t.Fatalf("unexpected keypair format")
	}

	var created, updated, deleted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "sp_session", Value: "ok", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/hosts":
			c, _ := r.Cookie("sp_session")
			if c == nil || c.Value != "ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["keyContent"] == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			created = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": "h_abc123"})
		case r.Method == http.MethodPut && r.URL.Path == "/api/hosts/h_abc123":
			updated = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/hosts/h_abc123":
			deleted = true
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cl, err := NewShellPilotClient(config.ShellPilotSyncConfig{
		Enabled:  true,
		BaseURL:  srv.URL,
		Username: "admin",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("NewShellPilotClient: %v", err)
	}
	id, err := cl.CreateHost(context.Background(), ShellPilotHostPayload{
		Name:       "jp-1",
		Host:       "10.66.0.3",
		Port:       22,
		Username:   "root",
		AuthType:   "key",
		PrivateKey: kp.PrivatePEM,
	})
	if err != nil || id != "h_abc123" || !created {
		t.Fatalf("CreateHost failed: id=%q err=%v", id, err)
	}
	if err := cl.UpdateHost(context.Background(), id, ShellPilotHostPayload{Name: "jp-1-upd", Host: "10.66.0.4", Port: 22, Username: "root", AuthType: "key"}); err != nil || !updated {
		t.Fatalf("UpdateHost failed: %v", err)
	}
	if err := cl.DeleteHost(context.Background(), id); err != nil || !deleted {
		t.Fatalf("DeleteHost failed: %v", err)
	}
}

func TestShellPilotListHostsAndNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "sp_session", Value: "ok", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodGet && r.URL.Path == "/api/hosts":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "h_1", "name": "Tokyo", "host": "10.66.0.2", "port": 22, "username": "root", "group": "OmniPulse"},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/hosts/h_missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cl, err := NewShellPilotClient(config.ShellPilotSyncConfig{Enabled: true, BaseURL: srv.URL, Username: "a", Password: "b"})
	if err != nil {
		t.Fatalf("NewShellPilotClient: %v", err)
	}
	hosts, err := cl.ListHosts(context.Background())
	if err != nil || len(hosts) != 1 || hosts[0].ID != "h_1" || hosts[0].Group != "OmniPulse" {
		t.Fatalf("ListHosts unexpected: hosts=%+v err=%v", hosts, err)
	}
	err = cl.UpdateHost(context.Background(), "h_missing", ShellPilotHostPayload{Name: "x", Host: "1.1.1.1", Port: 22, Username: "root"})
	if !IsShellPilotNotFound(err) {
		t.Fatalf("expected IsShellPilotNotFound=true, got err=%v", err)
	}
}
