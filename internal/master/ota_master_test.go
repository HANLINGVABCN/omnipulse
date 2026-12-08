package master

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.1-8c6723b", "v1.0.3", -1},
		{"v1.0.3", "1.0.3-18f7d4e", 0},
		{"1.0.4", "v1.0.3", 1},
		{"1.2.0", "1.10.0", -1},
		{"dev", "v1.0.3", 0},
	}
	for _, tc := range cases {
		if got := compareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("compareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestMergeChecksumsFilePreservesThirdPartyEntries(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "checksums.sha256")
	existing := "old111  omnipulse-linux-amd64\nkeep222  easytier-linux-amd64\nkeep333  caddy-linux-arm64\n"
	if err := os.WriteFile(dst, []byte(existing), 0644); err != nil {
		t.Fatalf("write existing: %v", err)
	}
	incoming := "new999  omnipulse-linux-amd64\nnew888  shellpilot-linux-amd64\n"
	if err := mergeChecksumsFile(dst, []byte(incoming)); err != nil {
		t.Fatalf("mergeChecksumsFile: %v", err)
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read merged: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		"new999  omnipulse-linux-amd64",
		"new888  shellpilot-linux-amd64",
		"keep222  easytier-linux-amd64",
		"keep333  caddy-linux-arm64",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("merged checksums missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "old111") {
		t.Fatalf("merged checksums should replace old omnipulse hash:\n%s", text)
	}
}

func TestHandleOTAStatusIncludesMasterRemoteCheck(t *testing.T) {
	ghMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/HANLINGVABCN/omnipulse/releases/tag/v9.9.9"}`))
	}))
	defer ghMock.Close()

	origAPI := githubAPIBaseURL
	githubAPIBaseURL = ghMock.URL
	defer func() { githubAPIBaseURL = origAPI }()

	srv, ts, tok := newTestMaster(t)
	srv.SetBuildVersion("1.0.1-abc1234")

	code, body := apiDo(t, ts, tok, http.MethodGet, "/api/ota/status?check_remote=1", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/ota/status?check_remote=1 status=%d body=%s", code, string(body))
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp["master_latest_tag"] != "v9.9.9" || resp["master_latest_version"] != "9.9.9" {
		t.Fatalf("unexpected remote tag/version: %+v", resp)
	}
	if avail, _ := resp["master_update_available"].(bool); !avail {
		t.Fatalf("expected master_update_available=true, got %+v", resp)
	}
}
