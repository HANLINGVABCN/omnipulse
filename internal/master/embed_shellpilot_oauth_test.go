package master

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestShellPilotPublicPathValidation(t *testing.T) {
	prefix := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	allowed := []string{
		"/shellpilot/" + prefix + "/mcp",
		"/shellpilot/" + prefix + "/mcp/sse",
		"/shellpilot/" + prefix + "/mcp/messages",
		"/shellpilot/" + prefix + "/mcp/.well-known/oauth-protected-resource",
		"/shellpilot/" + prefix + "/mcp/.well-known/oauth-authorization-server",
		"/shellpilot/" + prefix + "/oauth/authorize",
		"/shellpilot/" + prefix + "/oauth/token",
		"/shellpilot/" + prefix + "/oauth/register",
		"/shellpilot/" + prefix + "/oauth/revoke",
		"/shellpilot/" + prefix + "/oauth/.well-known/oauth-authorization-server",
		"/shellpilot/" + prefix + "/oauth/.well-known/openid-configuration",
		"/shellpilot/" + prefix + "/cli/check",
		"/shellpilot/" + prefix + "/cli/hosts",
		"/shellpilot/" + prefix + "/cli/exec",
		"/shellpilot/" + prefix + "/cli/batch",
		"/shellpilot/" + prefix + "/cli/read",
		"/shellpilot/" + prefix + "/cli/write",
		"/shellpilot/" + prefix + "/cli/metrics",
		"/shellpilot/" + prefix + "/cli/diagnose",
		"/shellpilot/" + prefix + "/cli/logs",
		"/shellpilot/" + prefix + "/cli/call",
		"/shellpilot/" + prefix + "/cli/add-host",
		"/.well-known/oauth-protected-resource/shellpilot/" + prefix + "/mcp",
		"/.well-known/oauth-protected-resource/shellpilot/" + prefix + "/mcp/sse",
		"/.well-known/oauth-authorization-server/shellpilot/" + prefix + "/oauth",
		"/.well-known/openid-configuration/shellpilot/" + prefix + "/oauth",
		"/.well-known/oauth-authorization-server/shellpilot/" + prefix + "/mcp",
	}
	for _, p := range allowed {
		got, ok := extractShellPilotPublicPrefix(p)
		if !ok || got != prefix {
			t.Fatalf("expected path %q to be allowed with prefix %q, got (%q, %v)", p, prefix, got, ok)
		}
		if !isValidShellPilotMCPPath(p) {
			t.Fatalf("expected isValidShellPilotMCPPath(%q) == true", p)
		}
	}

	blocked := []string{
		"/shellpilot/api/hosts",
		"/shellpilot/shellpilot/mcp",
		"/shellpilot/../mcp",
		"/shellpilot/" + prefix + "/api/settings",
		"/shellpilot/" + prefix + "/oauth/unknown",
		"/shellpilot/" + prefix + "/cli/unknown",
		"/shellpilot/" + prefix + "/cli",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/other",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/shellpilot/api/oauth",
		"/.well-known/openid-configuration/shellpilot/" + prefix + "/other",
	}
	for _, p := range blocked {
		if _, ok := extractShellPilotPublicPrefix(p); ok {
			t.Fatalf("expected path %q to be blocked", p)
		}
	}

	if !isShellPilotOAuthAuthorizePath("/shellpilot/" + prefix + "/oauth/authorize") {
		t.Fatalf("expected authorize path to be detected")
	}
	if isShellPilotOAuthAuthorizePath("/shellpilot/" + prefix + "/oauth/token") {
		t.Fatalf("token path must not match authorize detector")
	}
}

func TestShellPilotOAuthLoginInterstitial(t *testing.T) {
	rr := httptest.NewRecorder()
	writeOmniPulseOAuthLoginHTML(rr)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	if body == "" || !containsAll(body, "/api/login", "totp_code", "OmniPulse") {
		t.Fatalf("unexpected oauth login html content")
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		found := false
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
