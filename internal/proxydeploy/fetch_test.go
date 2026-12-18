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
	"testing"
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
