package master

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestIndexHTMLSSRThemeAndActiveNav(t *testing.T) {
	srv, ts, _ := newTestMaster(t)

	// Persist custom theme & light mode in SQLite
	if err := srv.store.SetKV("ui_theme", "cobalt"); err != nil {
		t.Fatalf("set ui_theme: %v", err)
	}
	if err := srv.store.SetKV("ui_mode", "light"); err != nil {
		t.Fatalf("set ui_mode: %v", err)
	}

	cases := []struct {
		path      string
		wantView  string
		wantTitle string
	}{
		{"/", "nodes", "节点"},
		{"/processes", "processes", "进程与服务"},
		{"/processes/node-1", "processes", "进程与服务"},
		{"/sites", "sites", "网站托管"},
		{"/sites/node-1", "sites", "网站托管"},
		{"/docker/node-1", "docker", "容器管理"},
		{"/firewall/node-1/ports", "firewall", "防火墙联防"},
		{"/sites/monitor", "sites", "网站托管"},
		{"/proxy/monitor", "proxy", "代理协议"},
		{"/alerts", "alerts", "告警与配额"},
		{"/backups", "settings", "系统设置"},
		{"/settings/backups", "settings", "系统设置"},
		{"/settings/ssh", "terminal", "SSH 终端"},
		{"/security/bans", "settings", "系统设置"},
	}

	for _, tc := range cases {
		resp, err := http.Get(ts.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		body := string(raw)

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, resp.StatusCode)
		}
		if !strings.Contains(body, `data-theme="cobalt" data-mode="light" data-resolved-mode="light"`) {
			t.Fatalf("GET %s missing SSR cobalt/light theme attributes", tc.path)
		}
		if strings.Contains(body, `data-theme="amber"`) {
			t.Fatalf("GET %s leaked hardcoded amber theme", tc.path)
		}
		if !strings.Contains(body, `<button class="swatch active" data-theme-pick="cobalt"`) {
			t.Fatalf("GET %s missing active cobalt swatch", tc.path)
		}
		wantTitleTag := "<title>OmniPulse — " + tc.wantTitle + "</title>"
		if !strings.Contains(body, wantTitleTag) {
			t.Fatalf("GET %s expected %q", tc.path, wantTitleTag)
		}
		wantNav := `<a class="nav-btn active" href="/` + tc.wantView + `" data-view="` + tc.wantView + `"`
		if !strings.Contains(body, wantNav) {
			t.Fatalf("GET %s expected active nav %q", tc.path, wantNav)
		}
		if tc.wantView != "nodes" && strings.Contains(body, `<a class="nav-btn active" href="/nodes" data-view="nodes"`) {
			t.Fatalf("GET %s unexpectedly marked nodes nav active", tc.path)
		}
		if !strings.Contains(body, `<script src="/js/preboot.js?v=`) {
			t.Fatalf("GET %s missing synchronous preboot.js include", tc.path)
		}
	}
}

func TestStaticVersionedAssetImmutableCacheAndGzip(t *testing.T) {
	_, ts, _ := newTestMaster(t)

	// 1. HTML entry must remain no-store so deploys take effect immediately
	respHTML, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = respHTML.Body.Close()
	if cc := respHTML.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected no-store on /, got %q", cc)
	}

	// 2. Versioned ?v= JS/CSS must return immutable long cache + gzip when requested
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/js/views/sites.js?v=49", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	cl := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	respJS, err := cl.Do(req)
	if err != nil {
		t.Fatalf("GET versioned js: %v", err)
	}
	body, _ := io.ReadAll(respJS.Body)
	_ = respJS.Body.Close()
	if respJS.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", respJS.StatusCode)
	}
	if cc := respJS.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") || !strings.Contains(cc, "max-age=31536000") {
		t.Fatalf("expected immutable Cache-Control for versioned asset, got %q", cc)
	}
	if ce := respJS.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", ce)
	}
	if len(body) == 0 || len(body) > 40000 {
		t.Fatalf("expected compressed sites.js size < 40KB, got %d bytes", len(body))
	}

	// 3. Unversioned JS stays no-store
	respNoVer, err := http.Get(ts.URL + "/js/app.js")
	if err != nil {
		t.Fatalf("GET unversioned js: %v", err)
	}
	_ = respNoVer.Body.Close()
	if cc := respNoVer.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("expected no-store on unversioned js, got %q", cc)
	}
}

func TestWebAssetImportMapAndBundledCSS(t *testing.T) {
	_, ts, _ := newTestMaster(t)

	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	body := string(raw)

	if !strings.Contains(body, `<script type="importmap">`) {
		t.Fatalf("index.html missing injected importmap")
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "'sha256-") {
		t.Fatalf("expected CSP script-src sha256 hash for inline importmap, got %q", csp)
	}
	for _, want := range []string{
		`"/js/api.js":"/js/api.js?v=`,
		`"/js/app.js":"/js/app.js?v=`,
		`"/js/views/nodes.js":"/js/views/nodes.js?v=`,
		`href="/css/app.css?v=`,
		`href="/css/themes.css?v=`,
		`src="/js/app.js?v=`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("index.html missing auto-hashed asset entry %q", want)
		}
	}

	// Bundled virtual /css/app.css must serve concatenated modular CSS with immutable cache and gzip
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/css/app.css?v=test1234", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	cl := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	cssResp, err := cl.Do(req)
	if err != nil {
		t.Fatalf("GET /css/app.css: %v", err)
	}
	cssBytes, _ := io.ReadAll(cssResp.Body)
	_ = cssResp.Body.Close()
	if cssResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /css/app.css, got %d", cssResp.StatusCode)
	}
	if ct := cssResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/css") {
		t.Fatalf("expected text/css, got %q", ct)
	}
	if cc := cssResp.Header.Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("expected immutable cache on versioned /css/app.css, got %q", cc)
	}
	if ce := cssResp.Header.Get("Content-Encoding"); ce != "gzip" || len(cssBytes) < 1000 {
		t.Fatalf("expected gzipped bundled app.css, got ce=%q len=%d", ce, len(cssBytes))
	}
}
