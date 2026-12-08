package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func TestPurgeOrphanFirewallGuardBans(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "orphan.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Seed one active firewall blacklist IP.
	if _, err := st.UpsertFirewallBlacklist("198.51.100.1", "port_scan", "node-1", nil); err != nil {
		t.Fatalf("UpsertFirewallBlacklist: %v", err)
	}

	now := time.Now().UTC()
	// 1. Active firewall-mirrored ban (should be KEPT)
	if _, err := st.UpsertGuardBan(security.GuardBan{
		Kind: "ip", Value: "198.51.100.1", Reason: "防火墙联防联动：port_scan",
		Source: "firewall", Category: "firewall", Permanent: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert active fw ban: %v", err)
	}
	// 2. Orphan firewall-mirrored ban (no longer in firewall_blacklist -> should be PURGED)
	if _, err := st.UpsertGuardBan(security.GuardBan{
		Kind: "ip", Value: "203.0.113.99", Reason: "防火墙联防联动：port_scan",
		Source: "firewall", Category: "firewall", Permanent: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert orphan fw ban: %v", err)
	}
	// 3. Direct Web Guard ban (source != 'firewall' -> should be KEPT)
	if _, err := st.UpsertGuardBan(security.GuardBan{
		Kind: "ip", Value: "192.0.2.55", Reason: "登录失败过多",
		Source: "auto", Category: "login", Permanent: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert auto web ban: %v", err)
	}

	purged, err := st.PurgeOrphanFirewallGuardBans()
	if err != nil {
		t.Fatalf("PurgeOrphanFirewallGuardBans: %v", err)
	}
	if purged != 1 {
		t.Fatalf("expected 1 orphan purged, got %d", purged)
	}

	bans, err := st.ListGuardBans(true)
	if err != nil {
		t.Fatalf("ListGuardBans: %v", err)
	}
	if len(bans) != 2 {
		t.Fatalf("expected 2 remaining bans, got %d: %+v", len(bans), bans)
	}
	for _, b := range bans {
		if b.Value == "203.0.113.99" {
			t.Fatal("orphan firewall ban 203.0.113.99 was not purged")
		}
	}
}
