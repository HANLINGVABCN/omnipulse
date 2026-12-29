package sshengine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSSHSecretRevealEndpoints(t *testing.T) {
	eng := newTestEngine(t)
	mux := http.NewServeMux()
	eng.RegisterAdminRoutes(mux, func(h http.HandlerFunc) http.HandlerFunc { return h })

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Create manual host with password, keyContent, and passphrase
	created, err := eng.CreateManualHost(HostConfig{
		Name:       "测试手动机",
		Host:       "203.0.113.55",
		Port:       22,
		Username:   "root",
		AuthType:   "key",
		Password:   "manual_pass_123!",
		KeyContent: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----",
		Passphrase: "key_passphrase_456!",
	})
	if err != nil {
		t.Fatalf("CreateManualHost failed: %v", err)
	}
	pub := created.PublicHost()
	if pub["hasPassword"] != true || pub["hasKeyContent"] != true || pub["hasPassphrase"] != true {
		t.Fatalf("expected hasPassword/hasKeyContent/hasPassphrase true, got %+v", pub)
	}
	pubJSON, _ := json.Marshal(pub)
	if strings.Contains(string(pubJSON), "manual_pass_123!") || strings.Contains(string(pubJSON), "SECRET_KEY_BODY") || strings.Contains(string(pubJSON), "key_passphrase_456!") {
		t.Fatalf("PublicHost leaked secrets: %s", pubJSON)
	}

	// Method & managed/invalid/missing guards
	if rec := doReq(http.MethodGet, "/api/ssh/hosts/"+created.ID+"/reveal", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET host reveal, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/ssh/hosts/node-lax/reveal", map[string]any{"field": "password"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on managed host reveal, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/ssh/hosts/"+created.ID+"/reveal", map[string]any{"field": "username"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-secret field reveal, got %d", rec.Code)
	}

	// Reveal all three secret fields
	for field, want := range map[string]string{
		"password":   "manual_pass_123!",
		"keyContent": "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END OPENSSH PRIVATE KEY-----",
		"passphrase": "key_passphrase_456!",
	} {
		rec := doReq(http.MethodPost, "/api/ssh/hosts/"+created.ID+"/reveal", map[string]any{"field": field})
		if rec.Code != http.StatusOK {
			t.Fatalf("reveal host %s failed (%d): %s", field, rec.Code, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Fatalf("expected Cache-Control: no-store for host reveal, got %q", cc)
		}
		var out struct {
			OK    bool   `json:"ok"`
			Field string `json:"field"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK || out.Field != field || out.Value != want {
			t.Fatalf("unexpected reveal host %s payload: %s", field, rec.Body.String())
		}
	}

	// 2. AI Provider API Key reveal
	wantKey := "sk-live-secret-test-998877"
	upd, err := eng.UpdateSettings(map[string]any{
		"providers": []any{
			map[string]any{
				"id":      "p_test1",
				"name":    "TestAI",
				"baseURL": "https://api.example.com/v1",
				"apiKey":  wantKey,
			},
			map[string]any{
				"id":      "p_empty",
				"name":    "LocalOllama",
				"baseURL": "http://127.0.0.1:11434/v1",
				"apiKey":  "",
			},
		},
	})
	if err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	updJSON, _ := json.Marshal(upd)
	if strings.Contains(string(updJSON), wantKey) {
		t.Fatalf("UpdateSettings public response leaked apiKey: %s", updJSON)
	}

	if rec := doReq(http.MethodGet, "/api/ssh/settings/provider-key/reveal", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET provider reveal, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/ssh/settings/provider-key/reveal", map[string]any{"providerId": "p_missing"}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown provider, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/ssh/settings/provider-key/reveal", map[string]any{"providerId": "p_empty"}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for empty apiKey provider, got %d", rec.Code)
	}

	rec := doReq(http.MethodPost, "/api/ssh/settings/provider-key/reveal", map[string]any{"providerId": "p_test1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("reveal provider apiKey failed (%d): %s", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control: no-store for provider reveal, got %q", cc)
	}
	var pOut struct {
		OK         bool   `json:"ok"`
		ProviderID string `json:"providerId"`
		APIKey     string `json:"apiKey"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pOut); err != nil || !pOut.OK || pOut.ProviderID != "p_test1" || pOut.APIKey != wantKey {
		t.Fatalf("unexpected provider reveal payload: %s", rec.Body.String())
	}
}
