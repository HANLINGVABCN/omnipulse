package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestHubConfigCacheRoundTripAndClear(t *testing.T) {
	dir := t.TempDir()
	ag, err := New(&config.AgentConfig{
		NodeID: "node-cache-test",
		Master: config.AgentMasterConfig{URL: "wss://vps.example.com/ws/agent"},
		Storage: config.AgentStorageConfig{
			DataDir: dir,
		},
	}, Options{})
	if err != nil {
		t.Fatalf("New agent: %v", err)
	}

	if got := ag.loadCachedHubConfig(); got != nil {
		t.Fatalf("expected nil cache initially, got %+v", got)
	}

	meshCfg := &protocol.MeshAgentConfig{
		Enabled:       true,
		NetworkName:   "omnipulse-net",
		NetworkSecret: "secret-123",
		MeshIP:        "10.66.0.2",
		PortForwards: []protocol.MeshPortForwardRule{
			{ID: "mf-1", ListenPort: 18080, Proto: "tcp", TargetAddr: "127.0.0.1:46545", Enabled: true},
		},
	}
	siteCfg := &protocol.SiteAgentConfig{
		Enabled:   true,
		HTTPPort:  80,
		HTTPSPort: 443,
		Sites: []protocol.SiteRecord{
			{ID: "s-1", Domain: "vps.example.com", Upstream: "10.66.0.3:18080", Enabled: true},
		},
	}

	ag.updateCachedHubConfig(func(c *cachedHubConfig) {
		c.MeshConfig = meshCfg
		c.SiteConfig = siteCfg
	})

	fi, err := os.Stat(filepath.Join(dir, "cached_hub_config.json"))
	if err != nil {
		t.Fatalf("cache file missing: %v", err)
	}
	if fi.Size() == 0 {
		t.Fatal("cache file is empty")
	}

	loaded := ag.loadCachedHubConfig()
	if loaded == nil {
		t.Fatal("expected non-nil loaded cache")
	}
	if loaded.MeshConfig == nil || loaded.MeshConfig.MeshIP != "10.66.0.2" || len(loaded.MeshConfig.PortForwards) != 1 {
		t.Fatalf("mesh config mismatch: %+v", loaded.MeshConfig)
	}
	if loaded.SiteConfig == nil || len(loaded.SiteConfig.Sites) != 1 || loaded.SiteConfig.Sites[0].Domain != "vps.example.com" {
		t.Fatalf("site config mismatch: %+v", loaded.SiteConfig)
	}

	// Clearing one subsystem must preserve the others.
	ag.updateCachedHubConfig(func(c *cachedHubConfig) {
		c.SiteConfig = nil
	})
	loaded2 := ag.loadCachedHubConfig()
	if loaded2.SiteConfig != nil {
		t.Fatalf("expected SiteConfig cleared, got %+v", loaded2.SiteConfig)
	}
	if loaded2.MeshConfig == nil || loaded2.MeshConfig.MeshIP != "10.66.0.2" {
		t.Fatalf("expected MeshConfig preserved, got %+v", loaded2.MeshConfig)
	}
}

func TestRestoreCachedHubSubsystemsRespectsProtectedLock(t *testing.T) {
	dir := t.TempDir()
	ag, err := New(&config.AgentConfig{
		NodeID: "node-lock-test",
		Master: config.AgentMasterConfig{URL: "wss://vps.example.com/ws/agent"},
		Storage: config.AgentStorageConfig{
			DataDir: dir,
		},
	}, Options{})
	if err != nil {
		t.Fatalf("New agent: %v", err)
	}

	ag.updateCachedHubConfig(func(c *cachedHubConfig) {
		c.ProtectedLock = true
		c.MeshConfig = &protocol.MeshAgentConfig{Enabled: true, MeshIP: "10.66.0.2"}
		c.SiteConfig = &protocol.SiteAgentConfig{Enabled: true}
	})

	// Should not fail or attempt to launch mesh/sites when ProtectedLock is true.
	ag.restoreCachedHubSubsystems(context.Background())
	if !ag.isProtectedLocked() {
		t.Fatal("expected protectedLock restored from cache")
	}
}
