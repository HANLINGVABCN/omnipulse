package sshmgmt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

func TestAuditRegressions_DefaultCheckOriginHardening(t *testing.T) {
	cases := []struct {
		name   string
		host   string
		origin string
		want   bool
	}{
		{"empty origin allowed", "panel.example.com:8443", "", true},
		{"exact https same origin", "panel.example.com:8443", "https://panel.example.com:8443", true},
		{"exact http case-insensitive host", "Panel.Example.com", "http://panel.example.com", true},
		{"cross origin rejected", "panel.example.com", "https://evil.com", false},
		{"javascript scheme rejected", "panel.example.com", "javascript://panel.example.com", false},
		{"userinfo spoofing rejected", "panel.example.com", "https://evil@panel.example.com", false},
		{"port mismatch rejected", "panel.example.com:8443", "https://panel.example.com:443", false},
		{"malformed origin rejected", "panel.example.com", "://bad", false},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+"/ws/ssh", nil)
		req.Host = tc.host
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if got := defaultCheckOrigin(req); got != tc.want {
			t.Errorf("%s: defaultCheckOrigin(host=%q, origin=%q) = %v, want %v", tc.name, tc.host, tc.origin, got, tc.want)
		}
	}
}

func TestAuditRegressions_ShellPilotPathEscape(t *testing.T) {
	var seenEscapedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenEscapedPaths = append(seenEscapedPaths, r.Method+" "+r.URL.EscapedPath())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	client, err := NewShellPilotClient(config.ShellPilotSyncConfig{
		BaseURL:        srv.URL,
		InternalSecret: "secret-token",
	})
	if err != nil {
		t.Fatalf("NewShellPilotClient: %v", err)
	}
	ctx := context.Background()
	maliciousID := "../admin?delete=all"

	if err := client.UpdateHost(ctx, maliciousID, ShellPilotHostPayload{Name: "n1"}); err != nil {
		t.Fatalf("UpdateHost: %v", err)
	}
	if err := client.DeleteHost(ctx, maliciousID); err != nil {
		t.Fatalf("DeleteHost: %v", err)
	}
	if len(seenEscapedPaths) != 2 {
		t.Fatalf("expected 2 requests, got %v", seenEscapedPaths)
	}
	for _, p := range seenEscapedPaths {
		if !strings.Contains(p, "/api/hosts/..%2Fadmin%3Fdelete=all") {
			t.Fatalf("expected path-escaped extID, got %q", p)
		}
	}
}
