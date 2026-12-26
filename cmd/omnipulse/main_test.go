package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func TestBuildVersionString(t *testing.T) {
	origVer, origCommit := Version, Commit
	t.Cleanup(func() {
		Version, Commit = origVer, origCommit
	})

	Version, Commit = "1.2.3", "dev"
	if got := buildVersionString(); got != "1.2.3" {
		t.Fatalf("expected 1.2.3, got %q", got)
	}
	Commit = ""
	if got := buildVersionString(); got != "1.2.3" {
		t.Fatalf("expected 1.2.3 for empty commit, got %q", got)
	}
	Commit = "9a8b7c6"
	if got := buildVersionString(); got != "1.2.3-9a8b7c6" {
		t.Fatalf("expected 1.2.3-9a8b7c6, got %q", got)
	}
}

func TestPrintUsageContainsCoreSubcommands(t *testing.T) {
	var buf bytes.Buffer
	printUsageTo(&buf)
	out := buf.String()
	for _, want := range []string{"OmniPulse", "setup", "master", "agent", "init", "check", "version"} {
		if !strings.Contains(out, want) {
			t.Fatalf("usage missing %q:\n%s", want, out)
		}
	}
}

func TestRunInitToGeneratesSecureMasterConfig(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	err := runInitTo([]string{"--dir", dir, "--public-url", "https://pulse.example.com"}, &out)
	if err != nil {
		t.Fatalf("runInitTo failed: %v", err)
	}
	cfgPath := filepath.Join(dir, "master.yaml")
	st, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat generated config: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}
	cfg, err := config.LoadMasterConfig(cfgPath)
	if err != nil {
		t.Fatalf("load generated master.yaml: %v", err)
	}
	if cfg.PublicURL != "https://pulse.example.com" {
		t.Fatalf("unexpected public_url: %q", cfg.PublicURL)
	}
	if len(cfg.Auth.AgentSecret) != 64 || len(cfg.Auth.WebToken) != 48 {
		t.Fatalf("unexpected secret lengths: agent=%d web=%d", len(cfg.Auth.AgentSecret), len(cfg.Auth.WebToken))
	}
	if !strings.Contains(out.String(), cfg.Auth.WebToken) {
		t.Fatalf("expected output to contain generated WebToken")
	}
}

func TestParseAgentConfigFromArgs(t *testing.T) {
	validSecret := strings.Repeat("a", 64)
	envMap := map[string]string{
		"OMNIPULSE_MASTER":      "wss://master.example.com/ws/agent",
		"OMNIPULSE_NODE_ID":     "node-lax-1",
		"OMNIPULSE_SECRET":      validSecret,
		"OMNIPULSE_CERT_SHA256": strings.Repeat("b", 64),
		"OMNIPULSE_DATA_DIR":    "/tmp/op-agent-data",
	}
	getenv := func(k string) string { return envMap[k] }

	cfg, err := parseAgentConfigFromArgs(nil, getenv)
	if err != nil {
		t.Fatalf("parse from env failed: %v", err)
	}
	if cfg.NodeID != "node-lax-1" || cfg.Master.URL != envMap["OMNIPULSE_MASTER"] || cfg.Master.Secret != validSecret {
		t.Fatalf("unexpected agent cfg: %+v", cfg)
	}

	// Missing required fields should fail validation
	if _, err := parseAgentConfigFromArgs(nil, func(string) string { return "" }); err == nil {
		t.Fatalf("expected error when bootstrap flags and env are empty")
	}

	// Explicit --config path
	cfgFile := filepath.Join(t.TempDir(), "agent.yaml")
	if err := config.SaveYAMLAtomic(cfgFile, *cfg); err != nil {
		t.Fatalf("save agent.yaml: %v", err)
	}
	loaded, err := parseAgentConfigFromArgs([]string{"--config", cfgFile}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("parse from --config failed: %v", err)
	}
	if loaded.NodeID != "node-lax-1" {
		t.Fatalf("unexpected loaded node id: %q", loaded.NodeID)
	}
}

func TestRunSetupIOInitialAndIncremental(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "master.yaml")

	// 1. Initial setup:
	// First reject both Web=n and Bot=n, then enable Web=y (reverse proxy 127.0.0.1:9443, short password retry -> valid) + Bot=y (empty token retry, bad chat id retry -> valid)
	answers := strings.Join([]string{
		"n",     // Web off
		"9443",  // WSS port
		"y",     // behind proxy
		"n",     // Bot off -> triggers loop rejection!
		"y",     // Web on
		"9443",  // port
		"y",     // behind proxy -> 127.0.0.1:9443, TLS false
		"admin", // username
		"123",   // too short -> retry
		"StrongPass2026!",
		"y",                  // Bot on
		"",                   // empty token -> retry
		"123456:ABCDEF_TOKEN",
		"not-a-num",          // invalid chat id -> retry
		"10001, 20002",       // valid chat ids
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := runSetupIO([]string{"--config", cfgPath}, strings.NewReader(answers), &out); err != nil {
		t.Fatalf("initial runSetupIO failed: %v\noutput:\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "不能同时关闭") {
		t.Fatalf("expected guard warning when both Web and Bot disabled:\n%s", out.String())
	}

	cfg, err := config.LoadMasterConfig(cfgPath)
	if err != nil {
		t.Fatalf("load saved config: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9443" || cfg.TLS.Enabled || cfg.TLS.AutoSelfSigned {
		t.Fatalf("unexpected listen/tls: listen=%s tls=%v self=%v", cfg.Listen, cfg.TLS.Enabled, cfg.TLS.AutoSelfSigned)
	}
	if !cfg.Web.Enabled || cfg.Web.Username != "admin" || !security.VerifyPassword(cfg.Web.PasswordHash, "StrongPass2026!") {
		t.Fatalf("web credentials mismatch")
	}
	if !cfg.Telegram.Enabled || cfg.Telegram.BotToken != "123456:ABCDEF_TOKEN" || len(cfg.Telegram.AdminChatIDs) != 2 {
		t.Fatalf("telegram config mismatch: %+v", cfg.Telegram)
	}
	origSecret := cfg.Auth.AgentSecret
	origHash := cfg.Web.PasswordHash

	// 2. Incremental reconfiguration: keep password & secrets, switch to direct 0.0.0.0 with auto self-signed TLS, turn off Telegram Bot
	incAnswers := strings.Join([]string{
		"",  // keep Web enabled
		"",  // keep port 9443
		"n", // direct 0.0.0.0 with auto self-signed TLS
		"",  // keep username
		"",  // keep existing password
		"n", // disable TG bot
	}, "\n") + "\n"

	out.Reset()
	if err := runSetupIO([]string{"--config", cfgPath}, strings.NewReader(incAnswers), &out); err != nil {
		t.Fatalf("incremental runSetupIO failed: %v\noutput:\n%s", err, out.String())
	}
	cfg2, err := config.LoadMasterConfig(cfgPath)
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	if cfg2.Listen != "0.0.0.0:9443" || !cfg2.TLS.Enabled || !cfg2.TLS.AutoSelfSigned {
		t.Fatalf("expected direct TLS listen, got %s tls=%v self=%v", cfg2.Listen, cfg2.TLS.Enabled, cfg2.TLS.AutoSelfSigned)
	}
	if cfg2.Auth.AgentSecret != origSecret || cfg2.Web.PasswordHash != origHash {
		t.Fatalf("incremental setup unexpectedly altered secrets or password hash")
	}
	if cfg2.Telegram.Enabled {
		t.Fatalf("expected telegram disabled after incremental setup")
	}
}
