package proxydeploy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
)

func buildTestTarGz(t *testing.T, entries []struct {
	name     string
	body     []byte
	typeflag byte
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0755,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader %s: %v", e.name, err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar Write %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func TestEnsureSingBoxBinaryMasterFirstAndFallback(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("Linux amd64/arm64 fallback test")
	}
	t.Setenv("PATH", t.TempDir())

	remoteName := fmt.Sprintf("sing-box-linux-%s", runtime.GOARCH)
	masterBin := []byte("#!/bin/sh\necho master-sing-box\n")
	masterSum := sha256.Sum256(masterBin)
	masterSHA := hex.EncodeToString(masterSum[:])

	fallbackBin := []byte("#!/bin/sh\necho github-sing-box\n")
	fallbackSum := sha256.Sum256(fallbackBin)
	fallbackSHA := hex.EncodeToString(fallbackSum[:])
	fallbackTar := buildTestTarGz(t, []struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}{
		{name: fmt.Sprintf("sing-box-%s-linux-%s/LICENSE", singboxFallbackVersion, runtime.GOARCH), body: []byte("GPL")},
		{name: fmt.Sprintf("sing-box-%s-linux-%s/sing-box", singboxFallbackVersion, runtime.GOARCH), body: fallbackBin},
	})

	serveMasterSingBox := false
	githubHits := 0

	masterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			if serveMasterSingBox {
				_, _ = fmt.Fprintf(w, "%s  %s\n", masterSHA, remoteName)
			} else {
				_, _ = fmt.Fprintln(w, "deadbeef  omnipulse-linux-amd64")
			}
		case "/dl/" + remoteName:
			if serveMasterSingBox {
				_, _ = w.Write(masterBin)
			} else {
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer masterSrv.Close()

	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantPath := fmt.Sprintf("/v%s/sing-box-%s-linux-%s.tar.gz", singboxFallbackVersion, singboxFallbackVersion, runtime.GOARCH)
		if r.URL.Path != wantPath {
			http.NotFound(w, r)
			return
		}
		githubHits++
		_, _ = w.Write(fallbackTar)
	}))
	defer ghSrv.Close()

	origBase := singboxReleaseBaseURL
	singboxReleaseBaseURL = ghSrv.URL
	defer func() { singboxReleaseBaseURL = origBase }()

	// 1. Master does NOT serve sing-box -> must automatically fall back to official GitHub release tar.gz!
	dataDir := t.TempDir()
	mgr := NewManager(dataDir, nil)
	mgr.SetMasterFetch(masterSrv.URL, "", false)

	res, err := mgr.ensureSingBoxBinary(context.Background())
	if err != nil {
		t.Fatalf("ensureSingBoxBinary fallback failed: %v", err)
	}
	if !res.Updated || res.SHA256 != fallbackSHA || githubHits != 1 {
		t.Fatalf("expected 1 GitHub fallback download with sha %s, got res=%+v hits=%d", fallbackSHA, res, githubHits)
	}
	gotBytes, err := os.ReadFile(res.Path)
	if err != nil || !bytes.Equal(gotBytes, fallbackBin) {
		t.Fatalf("unexpected fallback binary content: err=%v got=%q", err, string(gotBytes))
	}

	// 2. Second call with Master still missing sing-box -> reuses local binary with ZERO extra GitHub hits!
	res2, err := mgr.ensureSingBoxBinary(context.Background())
	if err != nil {
		t.Fatalf("second ensureSingBoxBinary failed: %v", err)
	}
	if res2.Updated || res2.SHA256 != fallbackSHA || githubHits != 1 {
		t.Fatalf("expected cached local reuse without extra GitHub hit, got res=%+v hits=%d", res2, githubHits)
	}

	// 3. Master now publishes sing-box -> must upgrade from Master and NEVER hit GitHub!
	serveMasterSingBox = true
	res3, err := mgr.ensureSingBoxBinary(context.Background())
	if err != nil {
		t.Fatalf("ensureSingBoxBinary master upgrade failed: %v", err)
	}
	if !res3.Updated || res3.SHA256 != masterSHA || githubHits != 1 {
		t.Fatalf("expected Master upgrade to sha %s with githubHits=1, got res=%+v hits=%d", masterSHA, res3, githubHits)
	}
	gotBytes3, _ := os.ReadFile(res3.Path)
	if !bytes.Equal(gotBytes3, masterBin) {
		t.Fatalf("expected Master binary content, got %q", string(gotBytes3))
	}
}

func TestExtractSingBoxTarGzRejectsSymlinkAndMissingBinary(t *testing.T) {
	// Archive with only a symlink named sing-box must be rejected
	symlinkTar := buildTestTarGz(t, []struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}{
		{name: "sing-box-1.14.9-linux-amd64/sing-box", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	dst := filepath.Join(t.TempDir(), "bin", "sing-box")
	if err := extractSingBoxTarGz(bytes.NewReader(symlinkTar), dst); err == nil {
		t.Fatalf("expected symlink-only sing-box archive to be rejected")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("expected no output file created on rejected archive")
	}
}

func TestParseSingBoxVersion(t *testing.T) {
	info := ParseSingBoxVersion("sing-box version 1.14.13\n\nEnvironment: go1.27.5 linux/amd64\n")
	if info.Version != "1.14.13" {
		t.Fatalf("got version %q, want 1.14.13", info.Version)
	}
}

func TestDownloadOfficialSingBoxSHA256Verification(t *testing.T) {
	sbBin := []byte("#!/bin/sh\necho 'sing-box version 1.14.13'\n")
	tarBytes := buildTestTarGz(t, []struct {
		name     string
		body     []byte
		typeflag byte
		linkname string
	}{
		{name: "sing-box-1.14.13-linux-amd64/sing-box", body: sbBin},
	})
	sum := sha256.Sum256(tarBytes)
	goodHex := hex.EncodeToString(sum[:])

	tamper := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/SagerNet/sing-box/releases/tags/v1.14.13":
			digest := goodHex
			if tamper {
				digest = strings.Repeat("0", 64)
			}
			_, _ = fmt.Fprintf(w, `{"tag_name":"v1.14.13","assets":[{"name":"sing-box-1.14.13-linux-amd64.tar.gz","digest":"sha256:%s"}]}`, digest)
		case "/v1.14.13/sing-box-1.14.13-linux-amd64.tar.gz":
			_, _ = w.Write(tarBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origAPI := singboxGitHubAPIBase
	origRel := singboxReleaseBaseURL
	singboxGitHubAPIBase = srv.URL
	singboxReleaseBaseURL = srv.URL
	defer func() {
		singboxGitHubAPIBase = origAPI
		singboxReleaseBaseURL = origRel
	}()

	dst := filepath.Join(t.TempDir(), "sing-box")
	if _, err := DownloadOfficialSingBox(context.Background(), "1.14.13", "amd64", dst); err != nil {
		t.Fatalf("valid sing-box download failed: %v", err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, sbBin) {
		t.Fatalf("sing-box binary mismatch")
	}

	tamper = true
	dstBad := filepath.Join(t.TempDir(), "sing-box-bad")
	if _, err := DownloadOfficialSingBox(context.Background(), "1.14.13", "amd64", dstBad); err == nil {
		t.Fatalf("expected SHA256 mismatch error")
	}
	if _, err := os.Stat(dstBad); err == nil {
		t.Fatalf("tampered sing-box should not be installed")
	}
}

func TestSingBoxUpgradeCheckAutoRollback(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only upgrade rollback test")
	}
	dataDir := t.TempDir()
	binDir := filepath.Join(dataDir, "bin")
	sbDir := filepath.Join(dataDir, "singbox")
	_ = os.MkdirAll(binDir, 0755)
	_ = os.MkdirAll(sbDir, 0755)
	dst := filepath.Join(binDir, "sing-box")
	_ = os.WriteFile(filepath.Join(sbDir, "config.json"), []byte(`{"inbounds":[]}`), 0600)

	oldScript := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo 'sing-box version 1.14.9'\n  exit 0\nfi\nexit 0\n"
	if err := os.WriteFile(dst, []byte(oldScript), 0755); err != nil {
		t.Fatalf("write old mock: %v", err)
	}

	// New binary prints version OK, but fails `sing-box check -c ...`
	badScript := []byte("#!/bin/sh\nif [ \"$1\" = \"version\" ]; then\n  echo 'sing-box version 1.14.13'\n  exit 0\nfi\nif [ \"$1\" = \"check\" ]; then\n  echo 'FATAL decode config: invalid field' >&2\n  exit 1\nfi\nexit 0\n")
	badSum := sha256.Sum256(badScript)
	badHex := hex.EncodeToString(badSum[:])
	remoteName := fmt.Sprintf("sing-box-linux-%s", runtime.GOARCH)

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

	info, err := mgr.UpgradeSingBox(context.Background())
	if err == nil || !strings.Contains(err.Error(), "自动回滚") {
		t.Fatalf("expected auto-rollback error, got info=%+v err=%v", info, err)
	}
	if info.Version != "1.14.9" {
		t.Fatalf("expected rolled-back version 1.14.9, got %q", info.Version)
	}
	restored, _ := os.ReadFile(dst)
	if !strings.Contains(string(restored), "1.14.9") {
		t.Fatalf("expected disk binary restored to 1.14.9")
	}
}
