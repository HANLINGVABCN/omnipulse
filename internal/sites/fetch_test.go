package sites

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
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
)

func buildFakeCaddyTarGz(t *testing.T, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name: "caddy",
		Mode: 0755,
		Size: int64(len(body)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	_ = tw.Close()
	_ = gw.Close()
	return buf.Bytes()
}

func TestDownloadOfficialCaddySHA256Verification(t *testing.T) {
	caddyBin := []byte("#!/bin/sh\necho 'v2.11.9 h1:test'\n")
	tarBytes := buildFakeCaddyTarGz(t, caddyBin)
	sum512 := sha512.Sum512(tarBytes)
	goodHex512 := hex.EncodeToString(sum512[:])
	sum256 := sha256.Sum256(tarBytes)
	goodHex256 := hex.EncodeToString(sum256[:])

	mode := "sha512"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2.11.9/caddy_2.11.9_checksums.txt":
			switch mode {
			case "sha512":
				_, _ = fmt.Fprintf(w, "%s  caddy_2.11.9_linux_amd64.tar.gz\n", goodHex512)
			case "sha256":
				_, _ = fmt.Fprintf(w, "%s  caddy_2.11.9_linux_amd64.tar.gz\n", goodHex256)
			default:
				_, _ = fmt.Fprintf(w, "%s  caddy_2.11.9_linux_amd64.tar.gz\n", strings.Repeat("0", 128))
			}
		case "/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origBase := caddyReleaseBase
	caddyReleaseBase = srv.URL
	defer func() { caddyReleaseBase = origBase }()

	dst := filepath.Join(t.TempDir(), "caddy")
	if _, err := DownloadOfficialCaddyVersion(context.Background(), "2.11.9", "linux", "amd64", dst); err != nil {
		t.Fatalf("valid caddy SHA-512 download failed: %v", err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, caddyBin) {
		t.Fatalf("extracted caddy binary mismatch")
	}

	mode = "sha256"
	dst256 := filepath.Join(t.TempDir(), "caddy-256")
	if _, err := DownloadOfficialCaddyVersion(context.Background(), "2.11.9", "linux", "amd64", dst256); err != nil {
		t.Fatalf("valid caddy SHA-256 download failed: %v", err)
	}

	mode = "tamper"
	dstBad := filepath.Join(t.TempDir(), "caddy-bad")
	if _, err := DownloadOfficialCaddyVersion(context.Background(), "2.11.9", "linux", "amd64", dstBad); err == nil {
		t.Fatalf("expected SHA512 mismatch error")
	}
	if _, err := os.Stat(dstBad); err == nil {
		t.Fatalf("tampered caddy binary should not be installed")
	}
}

func TestCaddyRollCompressionZstdHelper(t *testing.T) {
	if CaddySupportsRollCompressionZstd("v2.9.1") {
		t.Fatalf("v2.9.1 should not support roll_compression zstd")
	}
	if CaddySupportsRollCompressionZstd("v2.11.1") {
		t.Fatalf("v2.11.1 should not support roll_compression zstd")
	}
	if !CaddySupportsRollCompressionZstd("v2.11.2") || !CaddySupportsRollCompressionZstd("v2.11.9") || !CaddySupportsRollCompressionZstd("v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE=") {
		t.Fatalf("v2.11.2+ should support roll_compression zstd")
	}

	sample := "\tlog {\n\t\toutput file /var/log/a.log {\n\t\t\troll_size 20mb\n\t\t\troll_keep 3\n\t\t}\n\t\tformat json\n\t}\n"
	out := applyRollCompressionZstd(sample)
	if !strings.Contains(out, "\t\t\troll_compression zstd\n") {
		t.Fatalf("expected roll_compression zstd inserted:\n%s", out)
	}
	// Idempotent second pass
	if out2 := applyRollCompressionZstd(out); out2 != out {
		t.Fatalf("applyRollCompressionZstd must be idempotent")
	}
}

func TestCaddyUpgradeValidateAutoRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only upgrade rollback test")
	}
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	_ = os.MkdirAll(binDir, 0755)
	dst := filepath.Join(binDir, "caddy")

	oldScript := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo 'v2.9.1 h1:old'\n  exit 0\nfi\nexit 0\n"
	if err := os.WriteFile(dst, []byte(oldScript), 0755); err != nil {
		t.Fatalf("write old mock: %v", err)
	}

	// New binary prints version OK, but rejects `validate`
	badScript := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo 'v2.11.9 h1:bad'\n  exit 0\nfi\nif [ \"$1\" = \"validate\" ]; then\n  echo 'Error: unrecognized directive' >&2\n  exit 1\nfi\nexit 0\n")
	badSum := sha256.Sum256(badScript)
	badHex := hex.EncodeToString(badSum[:])
	remoteName := fmt.Sprintf("caddy-linux-%s", runtime.GOARCH)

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

	mgr := NewManager(dataDir, nil)
	mgr.preflightDelay = 200 * time.Millisecond
	mgr.SetMasterFetch(srv.URL, "", true)
	mgr.mu.Lock()
	mgr.rendered = ":8080 {\n\trespond \"ok\"\n}\n"
	mgr.mu.Unlock()

	ver, err := mgr.UpgradeAndVerify(context.Background())
	if err == nil || !strings.Contains(err.Error(), "自动回滚") {
		t.Fatalf("expected auto-rollback error, got ver=%q err=%v", ver, err)
	}
	if ver != "v2.9.1" {
		t.Fatalf("expected rolled-back version v2.9.1, got %q", ver)
	}
	restored, _ := os.ReadFile(dst)
	if !strings.Contains(string(restored), "v2.9.1") {
		t.Fatalf("expected disk binary restored to v2.9.1")
	}
}
