package binfetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureBinaryDownloadAndUpgrade(t *testing.T) {
	v1 := []byte("#!/bin/sh\necho v1\n")
	v2 := []byte("#!/bin/sh\necho v2-upgraded\n")
	sha := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}

	current := v1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dl/checksums.sha256":
			_, _ = fmt.Fprintf(w, "%s  demo-linux-amd64\n", sha(current))
		case "/dl/demo-linux-amd64":
			_, _ = w.Write(current)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	binDir := filepath.Join(t.TempDir(), "bin")
	res, err := EnsureBinary(context.Background(), Options{
		MasterBaseURL: srv.URL,
		BinDir:        binDir,
		RemoteName:    "demo-linux-amd64",
		LocalName:     "demo-bin",
	})
	if err != nil || !res.Updated {
		t.Fatalf("first download failed: res=%+v err=%v", res, err)
	}
	got, _ := os.ReadFile(res.Path)
	if string(got) != string(v1) {
		t.Fatalf("unexpected v1 content: %q", string(got))
	}

	res2, err := EnsureBinary(context.Background(), Options{
		MasterBaseURL: srv.URL,
		BinDir:        binDir,
		RemoteName:    "demo-linux-amd64",
		LocalName:     "demo-bin",
	})
	if err != nil || res2.Updated {
		t.Fatalf("expected cache hit, got res=%+v err=%v", res2, err)
	}

	current = v2
	res3, err := EnsureBinary(context.Background(), Options{
		MasterBaseURL: srv.URL,
		BinDir:        binDir,
		RemoteName:    "demo-linux-amd64",
		LocalName:     "demo-bin",
	})
	if err != nil || !res3.Updated {
		t.Fatalf("expected auto-upgrade, got res=%+v err=%v", res3, err)
	}
	got2, _ := os.ReadFile(res3.Path)
	if string(got2) != string(v2) {
		t.Fatalf("unexpected v2 content: %q", string(got2))
	}
}

func TestTailBuffer(t *testing.T) {
	tb := NewTailBuffer(64, nil)
	_, _ = tb.Write([]byte("line1\nline2\nPermission denied on /dev/net/tun\n"))
	if got := tb.LastLine(); got != "Permission denied on /dev/net/tun" {
		t.Fatalf("unexpected tail: %q", got)
	}
}

func TestTailBufferPrefersRootCauseOverGenericWrapper(t *testing.T) {
	tb := NewTailBuffer(2048, nil)
	_, _ = tb.Write([]byte("2026-12-03T11:01:14Z INFO starting easytier\n"))
	_, _ = tb.Write([]byte("2026-12-03T11:01:14Z ERROR failed to create tun device: Operation not permitted\n"))
	_, _ = tb.Write([]byte("2026-12-03T11:01:14Z ERROR CORE: error=some instances stopped with errors\n"))
	got := tb.LastLine()
	if !strings.Contains(got, "Operation not permitted") {
		t.Fatalf("expected root cause line with Operation not permitted, got: %q", got)
	}
}
