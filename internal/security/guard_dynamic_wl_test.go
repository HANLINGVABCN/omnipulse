package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAccessGuardDynamicNodeIPsAndBypass(t *testing.T) {
	g := NewAccessGuard(nil)
	g.SetFirewallMemoryBlacklist([]string{"203.0.113.10", "198.51.100.20"})
	if got := g.FirewallMemoryCount(); got != 2 {
		t.Fatalf("expected FirewallMemoryCount=2, got %d", got)
	}

	// Before dynamic node whitelist, 203.0.113.10 is blocked.
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/dl/omnipulse-linux-arm64", nil)
	req.RemoteAddr = "203.0.113.10:54321"
	if allowed, _, _ := g.CheckRequest(req); allowed {
		t.Fatal("expected blacklisted IP to be blocked before dynamic node whitelist")
	}

	// Register as managed cluster node IP -> always whitelisted and never blocked.
	g.SetDynamicNodeIPs([]string{"203.0.113.10/32", "10.66.0.2/16"})
	if got := g.DynamicNodeIPCount(); got != 2 {
		t.Fatalf("expected DynamicNodeIPCount=2, got %d", got)
	}
	if !g.IsWhitelisted("203.0.113.10") {
		t.Fatal("expected dynamic node IP to report IsWhitelisted=true")
	}
	if allowed, reason, _ := g.CheckRequest(req); !allowed {
		t.Fatalf("expected dynamic node IP allowed, got blocked: %s", reason)
	}

	// Valid strictBypassFn (e.g., one-time /install/<token>) also bypasses stale IP blacklists.
	reqNew := httptest.NewRequest(http.MethodGet, "https://panel.example.com/install/validtoken123", nil)
	reqNew.RemoteAddr = "198.51.100.20:44444"
	if allowed, _, _ := g.CheckRequest(reqNew); allowed {
		t.Fatal("expected 198.51.100.20 blocked before bypass hook")
	}
	g.SetStrictWhitelistBypass(func(r *http.Request, ip string) bool {
		return r.URL.Path == "/install/validtoken123"
	})
	if allowed, reason, _ := g.CheckRequest(reqNew); !allowed {
		t.Fatalf("expected valid install token allowed despite blacklist, got: %s", reason)
	}
}
