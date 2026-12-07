package master

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestSiteAutoFirewallPortsAndFail2banIntegration(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "sf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := config.MasterConfig{TenantID: "default"}
	hub := NewHub(&cfg, st, nil, nil)
	const nodeID = "node-web-1"
	_ = st.ProvisionNode("default", nodeID, "agent", "WebNode", nil, "secret", "", time.Time{}, nil)

	// Keep a user-defined custom jail to ensure reconciliation never clobbers user rules.
	basePol := hub.LoadBanPolicy()
	basePol.CustomJails = []protocol.CustomLogJail{{
		Name:      "user-app",
		Enabled:   true,
		Source:    "/var/log/app.log",
		Pattern:   `from (?P<ip>[0-9a-fA-F:.]+)`,
		WindowSec: 60,
		Threshold: 3,
		BanHours:  24,
	}}
	if err := hub.SaveBanPolicy(basePol); err != nil {
		t.Fatalf("SaveBanPolicy: %v", err)
	}

	// Enable site settings & create an HTTPS reverse proxy site
	ss := protocol.DefaultSiteNodeSettings(nodeID)
	ss.Enabled = true
	if err := st.UpsertSiteNodeSettings(ss); err != nil {
		t.Fatalf("UpsertSiteNodeSettings: %v", err)
	}
	if err := st.UpsertSite(protocol.SiteRecord{
		ID:           "site-1",
		NodeID:       nodeID,
		Domain:       "blog.example.com",
		Type:         "proxy",
		Upstream:     "127.0.0.1:3000",
		Enabled:      true,
		AutoHTTPS:    true,
		EncodeGzip:   true,
		AutoFail2ban: true,
	}); err != nil {
		t.Fatalf("UpsertSite: %v", err)
	}

	// 1. Auto firewall ports (both normal & strict whitelist exempt!)
	eff := hub.EffectiveFirewallPorts(nodeID, nil)
	strict := hub.EffectiveStrictExemptPorts(nodeID, nil)
	hasPort := func(rules []protocol.FirewallPortRule, port int, src string) bool {
		for _, r := range rules {
			if r.Port == port && r.Source == src {
				return true
			}
		}
		return false
	}
	if !hasPort(eff, 80, "site") || !hasPort(eff, 443, "site") {
		t.Fatalf("expected auto site ports 80 & 443 in normal EffectiveFirewallPorts, got %+v", eff)
	}
	if hasPort(strict, 80, "site") || hasPort(strict, 443, "site") || len(strict) != 0 {
		t.Fatalf("Strict Whitelist exempt ports must be 100%% manual (never auto-add site/proxy), got %+v", strict)
	}
	manualStrict := hub.EffectiveStrictExemptPorts(nodeID, []protocol.FirewallPortRule{{Proto: "tcp", Port: 443, Source: "manual"}})
	if !hasPort(manualStrict, 443, "manual") {
		t.Fatalf("expected manual strict exempt port 443 to be preserved, got %+v", manualStrict)
	}

	// 2. Auto Fail2ban jail reconciliation + real Caddy JSON log match test
	hub.ReconcileSitesFail2banJails()
	pol := hub.LoadBanPolicy()
	if len(pol.CustomJails) != 3 {
		t.Fatalf("expected 1 user jail + 2 managed site jails, got %d: %+v", len(pol.CustomJails), pol.CustomJails)
	}
	sa := firewall.NewSensorAnalyzer(nodeID)
	sa.SetPolicy(pol)
	now := time.Now().UTC()
	caddyLog := `{"level":"info","ts":1765000000,"logger":"http.log.access","request":{"remote_ip":"198.51.100.55","client_ip":"198.51.100.55","method":"GET","uri":"/.env","headers":{"User-Agent":["curl/8.0"]}},"status":404}`
	_ = sa.AnalyzeCustomJailLine("sites-probe-guard", caddyLog, now)
	ev := sa.AnalyzeCustomJailLine("sites-probe-guard", caddyLog, now.Add(time.Second))
	if ev == nil || ev.SourceIP != "198.51.100.55" || ev.JailName != "sites-probe-guard" {
		t.Fatalf("expected managed sites-probe-guard to catch Caddy JSON log, got %+v", ev)
	}

	// 3. Delete site -> auto ports & managed jails cleanly removed, user jail preserved!
	if err := st.DeleteSite(nodeID, "site-1"); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	hub.ReconcileSitesFail2banJails()
	if hasPort(hub.EffectiveFirewallPorts(nodeID, nil), 80, "site") || hasPort(hub.EffectiveStrictExemptPorts(nodeID, nil), 443, "site") {
		t.Fatalf("expected site ports to be removed after deleting last site")
	}
	polAfter := hub.LoadBanPolicy()
	if len(polAfter.CustomJails) != 1 || polAfter.CustomJails[0].Name != "user-app" {
		t.Fatalf("expected only user-app jail to remain, got %+v", polAfter.CustomJails)
	}
}

func TestDisableAllSitesByNodePreservesConfigAsStopped(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "sdis.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()
	_ = st.UpsertSite(protocol.SiteRecord{
		ID: "s-keep", NodeID: "n1", Domain: "keep.example.com", Type: "static", RootDir: "/var/www/demo", Enabled: true,
	})
	if err := st.DisableAllSitesByNode("n1"); err != nil {
		t.Fatalf("DisableAllSitesByNode: %v", err)
	}
	list, err := st.ListSites("n1")
	if err != nil || len(list) != 1 || list[0].Domain != "keep.example.com" || list[0].Enabled {
		t.Fatalf("expected 1 preserved disabled site, got %+v err=%v", list, err)
	}
}
