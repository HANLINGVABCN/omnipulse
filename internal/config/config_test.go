package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTransportPriorityParsing(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", TransportPriorityWSSFirst, true},
		{"wss", TransportPriorityWSSFirst, true},
		{"WSS_FIRST", TransportPriorityWSSFirst, true},
		{"mesh", TransportPriorityMeshFirst, true},
		{"easytier", TransportPriorityMeshFirst, true},
		{"mesh_first", TransportPriorityMeshFirst, true},
		{"smart", TransportPrioritySmart, true},
		{"AUTO", TransportPrioritySmart, true},
		{"bogus", "", false},
	}
	for _, tc := range cases {
		got, ok := ParseTransportPriority(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseTransportPriority(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	if NormalizeTransportPriority("bogus") != TransportPriorityWSSFirst {
		t.Fatal("unknown priority must normalize to wss_first")
	}
}

func TestDailyReportAndMaintenanceToggles(t *testing.T) {
	if !(DailyReportConfig{}).IsEnabled() {
		t.Fatal("nil DailyReportConfig.Enabled should default true")
	}
	if (DailyReportConfig{Enabled: BoolPtr(false)}).IsEnabled() {
		t.Fatal("explicit false DailyReportConfig.Enabled should return false")
	}

	mDefault := MaintenanceConfig{Enabled: true, Mode: "adaptive"}
	if !mDefault.GoogleRemediationEnabled() || !mDefault.IPMaintenanceEnabled() || !mDefault.AnyActive() {
		t.Fatalf("expected adaptive enabled maintenance to activate both toggles")
	}
	mMon := MaintenanceConfig{Enabled: true, Mode: "monitor_only"}
	if mMon.GoogleRemediationEnabled() || mMon.IPMaintenanceEnabled() || mMon.AnyActive() {
		t.Fatalf("monitor_only with nil pointers should disable active remediation")
	}

	p := DefaultInitialProfile("US", "adaptive")
	p.ApplyFeatures(FeatureToggles{GoogleRemediation: false, IPMaintenance: true, ScheduledProbe: false, DNSCheck: true, WatchIPChange: false})
	if p.Maintenance.GoogleRemediationEnabled() || !p.Maintenance.IPMaintenanceEnabled() || !p.Maintenance.Enabled || p.Maintenance.Mode != "adaptive" {
		t.Fatalf("ApplyFeatures partial mismatch: %+v", p.Maintenance)
	}
	if p.Probe.Enabled || !p.Probe.EnableDNSCheck || p.Probe.WatchIPChange {
		t.Fatalf("ApplyFeatures probe flags mismatch: %+v", p.Probe)
	}
	p.ApplyFeatures(FeatureToggles{})
	if p.Maintenance.Enabled || p.Maintenance.Mode != "monitor_only" || p.Maintenance.AnyActive() {
		t.Fatalf("ApplyFeatures all-off mismatch: %+v", p.Maintenance)
	}
	if df := DefaultFeatureToggles(); !df.GoogleRemediation || !df.IPMaintenance || !df.ScheduledProbe || !df.DNSCheck || !df.WatchIPChange {
		t.Fatalf("unexpected DefaultFeatureToggles: %+v", df)
	}
}

func TestLoadMasterConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "master.yaml")
	validYAML := `
auth:
  agent_secret: "fallback-secret-0123456789abcdef"
  web_token: "0123456789abcdef0123456789abcdef"
  node_secrets:
    node-a: "per-node-secret-a"
daily_report:
  hour: 99
  minute: -5
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadMasterConfig(validPath)
	if err != nil {
		t.Fatalf("LoadMasterConfig valid: %v", err)
	}
	if cfg.Listen != "127.0.0.1:8443" || cfg.TenantID != "default" || !cfg.Web.Enabled || cfg.Web.Username != "admin" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.DailyReport.Hour != 0 || cfg.DailyReport.Minute != 0 || cfg.DailyReport.Timezone != "Asia/Shanghai" {
		t.Fatalf("daily report defaults not applied: %+v", cfg.DailyReport)
	}
	if cfg.Mesh.Subnet != "10.66.0.0/16" || cfg.Mesh.DefaultListenPort != 11010 || cfg.Firewall.ConfirmTimeoutSec != 60 {
		t.Fatalf("hub defaults not applied: mesh=%+v fw=%+v", cfg.Mesh, cfg.Firewall)
	}
	if cfg.StaticSecretForNode("node-a") != "per-node-secret-a" || cfg.StaticSecretForNode("other") != "fallback-secret-0123456789abcdef" {
		t.Fatal("StaticSecretForNode lookup mismatch")
	}

	// Error cases
	if _, err := LoadMasterConfig(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error for missing master config")
	}
	badYAML := filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(badYAML, []byte("listen: [unclosed"), 0600)
	if _, err := LoadMasterConfig(badYAML); err == nil {
		t.Fatal("expected parse error for malformed YAML")
	}

	validationErrs := []MasterConfig{
		{}, // neither web nor telegram enabled
		{Web: WebConfig{Enabled: true}, Auth: MasterAuthConfig{WebToken: "short"}},
		{Telegram: TelegramConfig{Enabled: true, AdminChatIDs: []int64{1}}},
		{Telegram: TelegramConfig{Enabled: true, BotToken: "tok"}},
	}
	for i, mc := range validationErrs {
		if err := mc.Validate(); err == nil {
			t.Errorf("case %d: expected MasterConfig.Validate error", i)
		}
	}
}

func TestLoadAgentConfigProfilesAndValidation(t *testing.T) {
	dir := t.TempDir()
	agentPath := filepath.Join(dir, "agent.yaml")
	agentYAML := `
node_id: edge-jp-1
master:
  url: wss://master.example.com/ws/agent
  secret: "0123456789abcdef0123456789abcdef"
profiles:
  - id: jp-v6
    egress:
      bind_ip: "2001:db8::1"
    region:
      id: JP-Tokyo
`
	if err := os.WriteFile(agentPath, []byte(agentYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAgentConfig(agentPath)
	if err != nil {
		t.Fatalf("LoadAgentConfig valid: %v", err)
	}
	if cfg.NodeAlias != "edge-jp-1" || cfg.Master.HeartbeatIntervalSec != 5 || len(cfg.Profiles) != 1 {
		t.Fatalf("unexpected agent defaults: %+v", cfg)
	}
	p := cfg.Profiles[0]
	if p.Egress.IPVersion != 6 || !p.Egress.StrictBind || p.Region.Code != "JP" || p.Region.Timezone != "Asia/Tokyo" {
		t.Fatalf("unexpected normalized IPv6 profile: %+v", p)
	}

	if _, err := LoadAgentConfig(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("expected error for missing agent config")
	}
	badPath := filepath.Join(dir, "bad_agent.yaml")
	_ = os.WriteFile(badPath, []byte("node_id: [bad"), 0600)
	if _, err := LoadAgentConfig(badPath); err == nil {
		t.Fatal("expected error for bad agent yaml")
	}

	secret32 := strings.Repeat("a", 32)
	badAgents := []AgentConfig{
		{Master: AgentMasterConfig{URL: "wss://a", Secret: secret32}},
		{NodeID: "n1", Master: AgentMasterConfig{URL: "wss://a", Secret: "too-short"}},
		{NodeID: "n1", Master: AgentMasterConfig{Secret: secret32}},
	}
	for i, ac := range badAgents {
		if err := ac.Validate(); err == nil {
			t.Errorf("agent case %d: expected validation error", i)
		}
	}

	// Profile validation edge cases
	badProfs := [][]ProfileConfig{
		{{ID: ""}},
		{{ID: "dup"}, {ID: "dup"}},
		{{ID: "p1", Egress: EgressConfig{Mode: "wireguard"}}},
		{{ID: "p1", Egress: EgressConfig{Mode: "proxy", ProxyURL: "127.0.0.1:1080"}}},
		{{ID: "p1", Region: RegionConfig{Code: "US", Timezone: "Mars/Olympus"}}},
		{{ID: "p1", Maintenance: MaintenanceConfig{Mode: "invalid"}}},
	}
	for i, ps := range badProfs {
		if err := ValidateProfiles(ps); err == nil {
			t.Errorf("profiles case %d: expected ValidateProfiles error", i)
		}
	}

	// DefaultInitialProfile variants & country helpers
	pLA := DefaultInitialProfile("", "adaptive")
	if pLA.Region.ID != "US-CA-Los_Angeles" || !pLA.Maintenance.Enabled {
		t.Fatalf("unexpected empty-region default profile: %+v", pLA)
	}
	pTW := DefaultInitialProfile("TW", "monitor_only")
	if pTW.Region.Code != "TW" || pTW.Maintenance.Enabled || pTW.Maintenance.Mode != "monitor_only" {
		t.Fatalf("unexpected TW monitor_only profile: %+v", pTW)
	}
	for _, cc := range []string{"US", "JP", "TW", "HK", "SG", "GB", "UK", "DE", "FR", "KR", "AU", "ZZ"} {
		if DefaultTimezone(cc) == "" || DefaultLocale(cc) == "" || DefaultAcceptLanguage(cc) == "" {
			t.Errorf("empty locale/tz default for %s", cc)
		}
	}
}

func TestSaveYAMLAtomicConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "master.yaml")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cfg := &MasterConfig{
				Listen:   "127.0.0.1:8443",
				TenantID: "t",
				Web:      WebConfig{Enabled: true, Username: "admin"},
				Auth:     MasterAuthConfig{WebToken: strings.Repeat("x", 32)},
			}
			if err := SaveYAMLAtomic(path, cfg); err != nil {
				t.Errorf("SaveYAMLAtomic(%d): %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat saved file: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}
	loaded, err := LoadMasterConfig(path)
	if err != nil || loaded.TenantID != "t" {
		t.Fatalf("LoadMasterConfig after SaveYAMLAtomic failed: %+v err=%v", loaded, err)
	}
}

func TestRegionsCatalogIntegrityAndLookups(t *testing.T) {
	raw := RawRegionCatalogJSON()
	if len(raw) == 0 || !json.Valid(raw) {
		t.Fatal("embedded regions_catalog.json is empty or invalid JSON")
	}
	cat := GetRegionCatalog()
	if cat == nil || len(cat.Continents) == 0 || len(cat.Entries) == 0 {
		t.Fatalf("unexpected empty region catalog: %+v", cat)
	}
	seenID := make(map[string]bool, len(cat.Entries))
	for _, e := range cat.Entries {
		if e.ID == "" || e.CountryCode == "" || e.Timezone == "" {
			t.Fatalf("incomplete catalog entry: %+v", e)
		}
		if seenID[strings.ToUpper(e.ID)] {
			t.Fatalf("duplicate catalog entry ID: %s", e.ID)
		}
		seenID[strings.ToUpper(e.ID)] = true
		if _, err := time.LoadLocation(e.Timezone); err != nil {
			t.Fatalf("catalog entry %s has invalid timezone %q: %v", e.ID, e.Timezone, err)
		}
	}

	if us := LookupRegionEntry("US"); us == nil || us.ID != "US-CA-Los_Angeles" {
		t.Fatalf("expected bare US to resolve to US-CA-Los_Angeles, got %+v", us)
	}
	if uk := LookupRegionEntry(" uk "); uk == nil || uk.CountryCode != "UK" || uk.GL != "GB" {
		t.Fatalf("expected UK lookup to resolve to UK entry, got %+v", uk)
	}
	if gb := LookupRegionEntry("GB"); gb == nil || gb.CountryCode != "UK" || gb.GL != "GB" {
		t.Fatalf("expected GB alias to resolve to UK entry, got %+v", gb)
	}
	if ca := LookupRegionEntry("us-ca"); ca == nil || !strings.HasPrefix(ca.ID, "US-CA-") {
		t.Fatalf("expected state prefix US-CA lookup to succeed, got %+v", ca)
	}
	if LookupRegionEntry("") != nil || LookupRegionEntry("NONEXISTENT-XX") != nil {
		t.Fatal("expected nil for empty/unknown region lookup")
	}
}
