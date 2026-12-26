package sshmgmt

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
