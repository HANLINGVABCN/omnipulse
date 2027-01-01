package mesh

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestParseEasyTierVersion(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"easytier-core 2.7.2-8428a89d~", "2.7.2"},
		{"2.6.4-abcdef01", "2.6.4"},
		{"v2.7.2", "2.7.2"},
	}
	for _, tc := range cases {
		if got := ParseEasyTierVersion(tc.raw).Version; got != tc.want {
			t.Fatalf("ParseEasyTierVersion(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestBuildEasyTierArgsUDPFEC(t *testing.T) {
	cfg := protocol.MeshAgentConfig{
		Enabled:      true,
		NetworkName:  "op-net",
		MeshIP:       "10.66.0.9",
		SubnetMask:   16,
		Role:         "peer",
		ListenPort:   11010,
		EnableUDPFEC: true,
	}
	args := BuildEasyTierArgs("node-1", cfg)
	if !strings.Contains(strings.Join(args, " "), "--enable-udp-fec") {
		t.Fatalf("expected --enable-udp-fec in args: %v", args)
	}
	cfgOff := cfg
	cfgOff.EnableUDPFEC = false
	if equalMeshCfg(cfg, cfgOff) {
		t.Fatalf("equalMeshCfg must detect EnableUDPFEC change")
	}
	if strings.Contains(strings.Join(BuildEasyTierArgs("node-1", cfgOff), " "), "--enable-udp-fec") {
		t.Fatalf("unexpected --enable-udp-fec when disabled")
	}
}

func buildFakeEasyTierZip(t *testing.T, coreBody, cliBody []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string][]byte{
		"easytier-linux-x86_64/easytier-core": coreBody,
		"easytier-linux-x86_64/easytier-cli":  cliBody,
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestDownloadOfficialEasyTierSHA256Verification(t *testing.T) {
	coreBin := []byte("#!/bin/sh\necho 'easytier-core 2.7.2-test'\n")
	cliBin := []byte("#!/bin/sh\necho 'easytier-cli 2.7.2-test'\n")
	zipBytes := buildFakeEasyTierZip(t, coreBin, cliBin)
	sum := sha256.Sum256(zipBytes)
	goodHex := hex.EncodeToString(sum[:])

	tamper := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2.7.2/SHA256SUMS":
			if tamper {
				_, _ = fmt.Fprintf(w, "%s  easytier-linux-x86_64-v2.7.2.zip\n", strings.Repeat("f", 64))
			} else {
				_, _ = fmt.Fprintf(w, "%s  easytier-linux-x86_64-v2.7.2.zip\n", goodHex)
			}
		case "/v2.7.2/easytier-linux-x86_64-v2.7.2.zip":
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origBase := easytierReleaseBase
	easytierReleaseBase = srv.URL
	defer func() { easytierReleaseBase = origBase }()

	outDir := t.TempDir()
	corePath, cliPath, err := DownloadOfficialEasyTierVersion(context.Background(), "2.7.2", "amd64", outDir)
	if err != nil {
		t.Fatalf("valid download failed: %v", err)
	}
	if got, _ := os.ReadFile(corePath); !bytes.Equal(got, coreBin) {
		t.Fatalf("core binary content mismatch")
	}
	if got, _ := os.ReadFile(cliPath); !bytes.Equal(got, cliBin) {
		t.Fatalf("cli binary content mismatch")
	}

	tamper = true
	badDir := t.TempDir()
	if _, _, err := DownloadOfficialEasyTierVersion(context.Background(), "2.7.2", "amd64", badDir); err == nil {
		t.Fatalf("expected SHA256 mismatch error")
	}
	if _, err := os.Stat(filepath.Join(badDir, "easytier-core")); err == nil {
		t.Fatalf("tampered easytier-core should not be installed")
	}
}

func TestEasyTierUpgradeAutoRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only upgrade rollback test")
	}
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	dst := filepath.Join(binDir, "easytier-core")

	oldScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'easytier-core 2.6.4-old'\n  exit 0\nfi\nsleep 30\n"
	if err := os.WriteFile(dst, []byte(oldScript), 0755); err != nil {
		t.Fatalf("write old mock: %v", err)
	}

	// New binary prints --version OK but immediately crashes on start
	badScript := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'easytier-core 2.7.2-bad'\n  exit 0\nfi\necho 'error: unexpected argument' >&2\nexit 2\n")
	badSum := sha256.Sum256(badScript)
	badHex := hex.EncodeToString(badSum[:])
	remoteName := fmt.Sprintf("easytier-linux-%s", runtime.GOARCH)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			_, _ = fmt.Fprintf(w, "%s  %s\n", badHex, remoteName)
		case "/dl/" + remoteName:
			_, _ = w.Write(badScript)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mgr := NewManager("node-1", dataDir, nil)
	mgr.preflightDelay = 300 * time.Millisecond
	mgr.SetFetchTLS("", true)
	defer mgr.Stop()

	cfg := protocol.MeshAgentConfig{
		Enabled:       true,
		NetworkName:   "op-net",
		NetworkSecret: "secret",
		MeshIP:        "10.66.0.9",
		SubnetMask:    16,
		Role:          "peer",
		ListenPort:    11010,
	}
	mgr.mu.Lock()
	mgr.masterBaseURL = srv.URL
	mgr.cfg = &cfg
	mgr.running = true
	mgr.mu.Unlock()

	info, err := mgr.UpgradeAndVerify(context.Background())
	if err == nil || !strings.Contains(err.Error(), "自动回滚") {
		t.Fatalf("expected auto-rollback error, got info=%+v err=%v", info, err)
	}
	if info.Version != "2.6.4" {
		t.Fatalf("expected rolled-back version 2.6.4, got %q", info.Version)
	}
	restored, _ := os.ReadFile(dst)
	if !strings.Contains(string(restored), "2.6.4") {
		t.Fatalf("expected disk binary restored to 2.6.4")
	}
}
