package master

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
)

func apiDoWithResp(t *testing.T, urlBase, tok, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, urlBase+path, r)
	if err != nil {
		t.Fatalf("new request failed: %v", err)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http do failed: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, raw
}

func TestSecretRevealAndCFTokenEncryption(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	// 1. Auth & method enforcement on CF Token reveal
	resp, _ := apiDoWithResp(t, ts.URL, "", http.MethodPost, "/api/sites/cf-token/reveal", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth on cf-token reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodGet, "/api/sites/cf-token/reveal", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET cf-token reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodPost, "/api/sites/cf-token/reveal", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when cf-token not configured, got %d", resp.StatusCode)
	}

	// 2. Encrypted CF Token in kv_settings + masked GET + plaintext reveal with no-store
	cfSecret := "cf_unit_test_secret_token_ABC123"
	encVal := srv.encryptSecret(cfSecret)
	if !strings.HasPrefix(encVal, "enc:v1:") {
		t.Fatalf("expected encrypted cf token to have enc:v1: prefix, got %q", encVal)
	}
	if err := srv.store.SetKV(kvSitesCFToken, encVal); err != nil {
		t.Fatalf("SetKV failed: %v", err)
	}
	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/sites/cf-token", nil)
	if code != http.StatusOK || strings.Contains(string(raw), cfSecret) {
		t.Fatalf("GET /api/sites/cf-token should mask token (%d): %s", code, raw)
	}
	resp, raw = apiDoWithResp(t, ts.URL, tok, http.MethodPost, "/api/sites/cf-token/reveal", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/sites/cf-token/reveal failed (%d): %s", resp.StatusCode, raw)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var cfOut struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &cfOut); err != nil || !cfOut.OK || cfOut.Token != cfSecret {
		t.Fatalf("unexpected cf-token reveal response: %s", raw)
	}

	// 3. Legacy plaintext CF Token compatibility
	legacyPlain := "cf_legacy_plain_token_XYZ789"
	if err := srv.store.SetKV(kvSitesCFToken, legacyPlain); err != nil {
		t.Fatalf("SetKV legacy failed: %v", err)
	}
	resp, raw = apiDoWithResp(t, ts.URL, tok, http.MethodPost, "/api/sites/cf-token/reveal", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), legacyPlain) {
		t.Fatalf("legacy plaintext cf-token reveal failed (%d): %s", resp.StatusCode, raw)
	}

	// 4. Drive mount (S3 / R2) reveal + encrypted DB + redacted list + allowlist checks
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	r2Secret := "r2_super_secret_key_987654"
	r2CFToken := "cf_r2_usage_token_555666"
	code, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind":       "s3",
		"mount_name": "R2测试",
		"config": map[string]any{
			"endpoint":     "http://127.0.0.1:1",
			"bucket":       "my-bucket",
			"access_key":   "AKID123",
			"secret_key":   r2Secret,
			"region":       "auto",
			"cf_api_token": r2CFToken,
		},
	})
	if code != http.StatusOK {
		t.Fatalf("create s3 mount failed (%d): %s", code, raw)
	}
	var created struct {
		Mount struct {
			ID     string         `json:"id"`
			Config map[string]any `json:"config"`
		} `json:"mount"`
	}
	if err := json.Unmarshal(raw, &created); err != nil || created.Mount.ID == "" {
		t.Fatalf("unexpected create mount response: %s", raw)
	}
	if strings.Contains(string(raw), r2Secret) || strings.Contains(string(raw), r2CFToken) {
		t.Fatalf("create mount response leaked secrets: %s", raw)
	}
	if created.Mount.Config["has_secret_key"] != true || created.Mount.Config["has_cf_api_token"] != true {
		t.Fatalf("expected has_secret_key and has_cf_api_token true, got %+v", created.Mount.Config)
	}
	stored, err := srv.store.GetDriveMountByID(created.Mount.ID)
	if err != nil || stored == nil || !strings.HasPrefix(stored.ConfigJSON, "enc:v1:") {
		t.Fatalf("expected drive mount config_json encrypted with enc:v1:, got %+v err=%v", stored, err)
	}

	revealPath := "/api/drive/mounts/" + created.Mount.ID + "/reveal"
	resp, _ = apiDoWithResp(t, ts.URL, "", http.MethodPost, revealPath, map[string]any{"field": "secret_key"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth on drive reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodGet, revealPath, nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET drive reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodPost, revealPath, map[string]any{"field": "bucket"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-secret field reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodPost, revealPath, map[string]any{"field": "refresh_token"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unset field reveal, got %d", resp.StatusCode)
	}
	resp, raw = apiDoWithResp(t, ts.URL, tok, http.MethodPost, revealPath, map[string]any{"field": "secret_key"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST drive reveal failed (%d): %s", resp.StatusCode, raw)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control: no-store on drive reveal, got %q", cc)
	}
	var drvOut struct {
		OK    bool   `json:"ok"`
		Field string `json:"field"`
		Value string `json:"value"`
	}
	if err := json.Unmarshal(raw, &drvOut); err != nil || !drvOut.OK || drvOut.Field != "secret_key" || drvOut.Value != r2Secret {
		t.Fatalf("unexpected drive reveal response: %s", raw)
	}
	resp, raw = apiDoWithResp(t, ts.URL, tok, http.MethodPost, revealPath, map[string]any{"field": "cf_api_token"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST drive cf_api_token reveal failed (%d): %s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &drvOut); err != nil || !drvOut.OK || drvOut.Field != "cf_api_token" || drvOut.Value != r2CFToken {
		t.Fatalf("unexpected drive cf_api_token reveal response: %s", raw)
	}

	// 5. Telegram Bot Token reveal
	resp, _ = apiDoWithResp(t, ts.URL, "", http.MethodPost, "/api/settings/telegram-token/reveal", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth on telegram reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodGet, "/api/settings/telegram-token/reveal", nil)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET telegram reveal, got %d", resp.StatusCode)
	}
	resp, _ = apiDoWithResp(t, ts.URL, tok, http.MethodPost, "/api/settings/telegram-token/reveal", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when telegram bot token empty, got %d", resp.StatusCode)
	}
	tgTok := "123456:AAH_unit_test_tg_token"
	srv.rtMu.Lock()
	srv.cfg.Telegram.BotToken = tgTok
	srv.rtMu.Unlock()
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/settings", nil)
	if code != http.StatusOK || strings.Contains(string(raw), tgTok) {
		t.Fatalf("GET /api/settings leaked telegram bot token (%d): %s", code, raw)
	}
	resp, raw = apiDoWithResp(t, ts.URL, tok, http.MethodPost, "/api/settings/telegram-token/reveal", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST telegram reveal failed (%d): %s", resp.StatusCode, raw)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected Cache-Control: no-store on telegram reveal, got %q", cc)
	}
	var tgOut struct {
		OK    bool   `json:"ok"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &tgOut); err != nil || !tgOut.OK || tgOut.Token != tgTok {
		t.Fatalf("unexpected telegram reveal response: %s", raw)
	}
}
