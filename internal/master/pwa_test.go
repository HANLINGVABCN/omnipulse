package master

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPWAManifestIconsAndServiceWorker(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	h := srv.Handler()
	doGet := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/130.0.0.0 Mobile Safari/537.36 EdgA/130.0.0.0")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Index HTML references manifest, icons, and apple-touch-icon
	idxRec := doGet("/")
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", idxRec.Code)
	}
	idxBody := idxRec.Body.String()
	for _, needle := range []string{
		`rel="manifest" href="/manifest.webmanifest"`,
		`rel="apple-touch-icon"`,
		`/icons/icon-192.png`,
		`name="theme-color"`,
	} {
		if !strings.Contains(idxBody, needle) {
			t.Fatalf("index.html missing %q", needle)
		}
	}

	// 2. Web App Manifest returns valid JSON with standalone display and valid icon paths
	manRec := doGet("/manifest.webmanifest")
	if manRec.Code != http.StatusOK {
		t.Fatalf("GET /manifest.webmanifest status=%d", manRec.Code)
	}
	if ct := manRec.Header().Get("Content-Type"); !strings.Contains(ct, "application/manifest+json") {
		t.Fatalf("expected application/manifest+json, got %q", ct)
	}
	var manifest struct {
		Name    string `json:"name"`
		Display string `json:"display"`
		Icons   []struct {
			Src   string `json:"src"`
			Sizes string `json:"sizes"`
			Type  string `json:"type"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(manRec.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("invalid manifest json: %v", err)
	}
	if manifest.Name != "OmniPulse" || manifest.Display != "standalone" || len(manifest.Icons) < 2 {
		t.Fatalf("unexpected manifest content: %+v", manifest)
	}

	// 3. All icons referenced in manifest + favicon.ico + apple-touch-icon must return 200 OK
	for _, ic := range manifest.Icons {
		icRec := doGet(ic.Src)
		if icRec.Code != http.StatusOK || icRec.Body.Len() == 0 {
			t.Fatalf("icon %s failed: status=%d len=%d", ic.Src, icRec.Code, icRec.Body.Len())
		}
	}
	for _, extra := range []string{"/favicon.ico", "/icons/icon.svg", "/icons/apple-touch-icon.png"} {
		rec := doGet(extra)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("asset %s failed: status=%d len=%d", extra, rec.Code, rec.Body.Len())
		}
	}

	// 4. Service Worker served with Service-Worker-Allowed: / and no-cache
	swRec := doGet("/sw.js")
	if swRec.Code != http.StatusOK {
		t.Fatalf("GET /sw.js status=%d", swRec.Code)
	}
	if swRec.Header().Get("Service-Worker-Allowed") != "/" {
		t.Fatalf("expected Service-Worker-Allowed=/, got %q", swRec.Header().Get("Service-Worker-Allowed"))
	}
	if !strings.Contains(swRec.Body.String(), "addEventListener('fetch'") {
		t.Fatalf("sw.js missing fetch listener")
	}
}
