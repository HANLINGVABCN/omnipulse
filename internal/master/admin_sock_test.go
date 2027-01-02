//go:build !windows

package master

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestAdminUnixSocketFirewallManagement(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "master.db")
	sockPath := filepath.Join(dir, "admin.sock")

	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := &config.MasterConfig{
		Listen:       "127.0.0.1:0",
		TenantID:     "default",
		DatabasePath: dbPath,
		AdminSocket:  sockPath,
		ReleasesDir:  dir,
		Auth:         config.MasterAuthConfig{AgentSecret: "sec", WebToken: "tok"},
	}
	cfg.ApplyDefaults()
	srv := NewServer(cfg, store, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := store.ProvisionNode("default", "node-amd2", "agent", "oracle-amd2", nil, "sec1", "hash1", time.Now().Add(time.Hour), nil); err != nil {
		t.Fatalf("provision node-amd2: %v", err)
	}
	if err := store.SetNodeCapabilities("default", "node-amd2", protocol.NodeCapabilities{Firewall: true}, false, "", 37184, "root"); err != nil {
		t.Fatalf("set node-amd2 caps: %v", err)
	}
	if err := store.ProvisionNode("default", "node-locked", "agent", "locked-box", nil, "sec2", "hash2", time.Now().Add(time.Hour), nil); err != nil {
		t.Fatalf("provision node-locked: %v", err)
	}
	if err := store.SetNodeCapabilities("default", "node-locked", protocol.NodeCapabilities{Firewall: true}, true, "", 22, "root"); err != nil {
		t.Fatalf("set node-locked caps: %v", err)
	}
	if err := store.SaveFirewallPolicy(storage.FirewallPolicyRecord{
		NodeID:          "node-amd2",
		TakeoverEnabled: true,
		State:           "active",
		PublicPorts: []protocol.FirewallPortRule{
			{Proto: "udp", Port: 46480, Action: "accept", Source: "proxy", Remark: "tuic"},
			{Proto: "both", Port: 46480, Action: "accept", Source: "manual", Remark: "old"},
			{Proto: "tcp", Port: 18099, Action: "accept", Source: "manual", Remark: "stale"},
		},
	}); err != nil {
		t.Fatalf("save policy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopSock := srv.startAdminUnixSocket(ctx)
	t.Cleanup(func() {
		cancel()
		stopSock()
	})

	// Wait briefly for socket file to appear & verify 0600 permissions
	var st os.FileInfo
	for i := 0; i < 20; i++ {
		if info, sErr := os.Stat(sockPath); sErr == nil {
			st = info
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st == nil {
		t.Fatalf("admin unix socket did not appear at %s", sockPath)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 socket perm, got %o", perm)
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
	}

	// 1. Overview via unix socket
	resp, err := client.Get("http://unix/admin/firewall/overview")
	if err != nil {
		t.Fatalf("GET overview: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overview status=%d", resp.StatusCode)
	}

	// 2. Replace manual ports by alias ("oracle-amd2") -> must preserve proxy rule 46480/udp!
	payload := `{"ports":[{"proto":"tcp","port":46480,"action":"accept","remark":"mtg-proxy (Telegram)"}]}`
	postResp, err := client.Post("http://unix/admin/firewall/nodes/oracle-amd2/ports", "application/json", bytes.NewBufferString(payload))
	if err != nil {
		t.Fatalf("POST ports: %v", err)
	}
	defer func() { _ = postResp.Body.Close() }()
	if postResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(postResp.Body)
		t.Fatalf("POST ports status=%d body=%s", postResp.StatusCode, string(raw))
	}
	var updated struct {
		PublicPorts []protocol.FirewallPortRule `json:"public_ports"`
	}
	if err := json.NewDecoder(postResp.Body).Decode(&updated); err != nil {
		t.Fatalf("decode updated policy: %v", err)
	}
	var sawProxyUDP, sawManualTCP, sawStale bool
	for _, p := range updated.PublicPorts {
		if p.Source == "proxy" && p.Port == 46480 && p.Proto == "udp" {
			sawProxyUDP = true
		}
		if p.Source == "manual" && p.Port == 46480 && p.Proto == "tcp" && p.Remark == "mtg-proxy (Telegram)" {
			sawManualTCP = true
		}
		if p.Port == 18099 {
			sawStale = true
		}
	}
	if !sawProxyUDP || !sawManualTCP || sawStale {
		t.Fatalf("unexpected updated ports: %+v", updated.PublicPorts)
	}

	// 3. ProtectedLock node must be rejected (403)
	lockResp, err := client.Post("http://unix/admin/firewall/nodes/locked-box/ports", "application/json", bytes.NewBufferString(`{"ports":[]}`))
	if err != nil {
		t.Fatalf("POST locked ports: %v", err)
	}
	defer func() { _ = lockResp.Body.Close() }()
	if lockResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for protected_lock node, got %d", lockResp.StatusCode)
	}
}
