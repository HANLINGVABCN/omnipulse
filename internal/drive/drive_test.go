package drive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestDriveFSAllOperationsAndJail(t *testing.T) {
	root := filepath.Join(t.TempDir(), "drive_root")
	fs, err := NewFS(root)
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}

	// Path traversal blocked
	if _, _, err := fs.Resolve("../../etc/passwd"); err != nil {
		// Note: filepath.Clean("/" + "../../etc/passwd") normalizes to "/etc/passwd" inside root,
		// so verify symlink escape instead:
	}
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("nope"), 0644)
	_ = os.Symlink(outside, filepath.Join(root, "escape_link"))
	if _, _, err := fs.Resolve("escape_link"); err == nil {
		t.Fatalf("expected symlink escape to be blocked")
	}

	// Auto-rename on non-overwrite upload
	r1, err := fs.UploadChunk("hello.txt", 0, []byte("first"), false)
	if err != nil || r1 != "hello.txt" {
		t.Fatalf("upload 1 failed: %s %v", r1, err)
	}
	r2, err := fs.UploadChunk("hello.txt", 0, []byte("second"), false)
	if err != nil || r2 != "hello (1).txt" {
		t.Fatalf("expected auto-rename 'hello (1).txt', got %q err=%v", r2, err)
	}

	// Read/save text
	if err := fs.SaveText("notes/todo.txt", "abc"); err != nil {
		t.Fatalf("SaveText: %v", err)
	}
	txt, err := fs.ReadText("notes/todo.txt", 1024)
	if err != nil || txt != "abc" {
		t.Fatalf("ReadText: %q %v", txt, err)
	}

	// Sparse speed file + expiry cleanup
	spRel, err := fs.CreateSpeedFile("speed_10m.bin", 10, 1)
	if err != nil || spRel != "speed_10m.bin" {
		t.Fatalf("CreateSpeedFile: %v", err)
	}
	info, err := os.Stat(filepath.Join(root, "speed_10m.bin"))
	if err != nil || info.Size() != 10*1024*1024 {
		t.Fatalf("unexpected speed file size: %v", err)
	}
	fs.CleanupExpiredSpeedFiles(time.Now().UTC().Add(2 * time.Minute))
	if _, err := os.Stat(filepath.Join(root, "speed_10m.bin")); !os.IsNotExist(err) {
		t.Fatalf("expected expired speed file to be deleted")
	}

	// Verify recycle bin is strictly outside drive root (no .omnipulse_trash inside root!)
	if _, err := os.Stat(filepath.Join(root, ".omnipulse_trash")); !os.IsNotExist(err) {
		t.Fatalf("expected no .omnipulse_trash inside drive root, got err=%v", err)
	}
	if isPathWithin(fs.TrashDir(), root) {
		t.Fatalf("trashDir %q must be outside rootDir %q", fs.TrashDir(), root)
	}

	// Delete to trash & restore (plus directory trash with explicit external trashDir)
	meta, err := fs.DeleteToTrash("hello.txt")
	if err != nil {
		t.Fatalf("DeleteToTrash: %v", err)
	}
	trash, _ := fs.ListTrash()
	if len(trash) != 1 || trash[0].ID != meta.ID {
		t.Fatalf("expected 1 trash item, got %+v", trash)
	}
	if _, err := fs.RestoreTrash(meta.ID); err != nil {
		t.Fatalf("RestoreTrash: %v", err)
	}

	extTrash := filepath.Join(t.TempDir(), "agent-data", "drive-trash")
	root2 := filepath.Join(t.TempDir(), "srv-drive")
	fs2, err := NewFSWithTrash(root2, extTrash)
	if err != nil {
		t.Fatalf("NewFSWithTrash: %v", err)
	}
	if fs2.TrashDir() != extTrash {
		t.Fatalf("expected trashDir=%q got %q", extTrash, fs2.TrashDir())
	}
	entries, _ := os.ReadDir(root2)
	if len(entries) != 0 {
		t.Fatalf("expected brand-new drive root to be completely empty, got %d entries", len(entries))
	}
	if err := fs2.SaveText("sub/doc.txt", "keep-safe"); err != nil {
		t.Fatalf("SaveText fs2: %v", err)
	}
	dm, err := fs2.DeleteToTrash("sub")
	if err != nil {
		t.Fatalf("DeleteToTrash dir: %v", err)
	}
	if _, err := fs2.RestoreTrash(dm.ID); err != nil {
		t.Fatalf("RestoreTrash dir: %v", err)
	}
	if got, err := fs2.ReadText("sub/doc.txt", 1024); err != nil || got != "keep-safe" {
		t.Fatalf("restored dir content mismatch: %q %v", got, err)
	}

	// Zip compress & extract
	if _, err := fs.CompressZip([]string{"notes"}, "notes.zip"); err != nil {
		t.Fatalf("CompressZip: %v", err)
	}
	if err := fs.ExtractZip("notes.zip", "unpacked"); err != nil {
		t.Fatalf("ExtractZip: %v", err)
	}
	uTxt, err := fs.ReadText("unpacked/notes/todo.txt", 1024)
	if err != nil || uTxt != "abc" {
		t.Fatalf("extracted file mismatch: %q %v", uTxt, err)
	}
}

func TestWebDAVWaitsForMeshAndStartsWhenLocalIPAvailable(t *testing.T) {
	svc := NewService(filepath.Join(t.TempDir(), "data"), nil)
	defer svc.Stop()

	// Configure with a non-local mesh IP (198.51.100.77 is not assigned to any local interface).
	if err := svc.Apply(context.Background(), &protocol.DriveAgentConfig{
		Enabled:       true,
		RootDir:       filepath.Join(t.TempDir(), "root"),
		WebDAVEnabled: true,
		WebDAVBindIP:  "198.51.100.77",
		WebDAVPort:    0,
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	st := svc.Status()
	if st.WebDAVOn || !st.WebDAVWaitingMesh {
		t.Fatalf("expected WebDAV to wait for mesh IP, got %+v", st)
	}

	// Reconcile with a real local interface IP (127.0.0.1) on an ephemeral free port -> starts cleanly.
	svc.mu.Lock()
	svc.cfg.WebDAVPort = 0
	svc.mu.Unlock()
	if err := svc.Apply(context.Background(), &protocol.DriveAgentConfig{
		Enabled:       true,
		RootDir:       st.RootDir,
		WebDAVEnabled: true,
		WebDAVBindIP:  "127.0.0.1",
		WebDAVPort:    19876,
	}); err != nil {
		t.Fatalf("ApplyConfig local: %v", err)
	}
	st2 := svc.Status()
	if !st2.WebDAVOn || st2.WebDAVWaitingMesh || st2.WebDAVAddr != "127.0.0.1:19876" {
		t.Fatalf("expected WebDAV active on 127.0.0.1:19876, got %+v", st2)
	}

	// Mesh stops -> WebDAV stops cleanly and enters waiting state.
	svc.ReconcileWebDAV(false, "")
	st3 := svc.Status()
	if st3.WebDAVOn || !st3.WebDAVWaitingMesh {
		t.Fatalf("expected WebDAV stopped & waiting after mesh down, got %+v", st3)
	}
}


func TestAgentWebDAVProxyChineseMountName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "dav_root")
	svc := NewService(t.TempDir(), nil)
	defer svc.Stop()
	if err := svc.Apply(context.Background(), &protocol.DriveAgentConfig{
		Enabled: true, RootDir: root, WebDAVEnabled: false,
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	prefix := "/我的西雅图盘/webdav"
	callDav := func(method, reqPath string, headers map[string][]string, body []byte) httpProxyResp {
		t.Helper()
		preq := httpProxyReq{
			Method:  method,
			Path:    reqPath,
			Headers: headers,
			BodyB64: base64.StdEncoding.EncodeToString(body),
		}
		rawReq, _ := json.Marshal(preq)
		rpcResp := svc.HandleRPC(protocol.RPCRequestPayload{
			RequestID:  "req-1",
			Service:    "drive",
			Method:     "webdav_proxy",
			Params:     map[string]string{"prefix": prefix},
			BodyBase64: base64.StdEncoding.EncodeToString(rawReq),
		})
		if !rpcResp.OK {
			t.Fatalf("webdav_proxy %s %s failed: %s", method, reqPath, rpcResp.Error)
		}
		dec, _ := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
		var out httpProxyResp
		if err := json.Unmarshal(dec, &out); err != nil {
			t.Fatalf("unmarshal proxy resp: %v", err)
		}
		return out
	}

	r1 := callDav("MKCOL", prefix+"/docs", nil, nil)
	if r1.Status != http.StatusCreated {
		t.Fatalf("MKCOL expected 201, got %d", r1.Status)
	}
	r2 := callDav(http.MethodPut, prefix+"/docs/hello.txt", nil, []byte("hello-seattle-disk"))
	if r2.Status != http.StatusCreated && r2.Status != http.StatusNoContent {
		t.Fatalf("PUT expected 201/204, got %d", r2.Status)
	}
	onDisk, err := os.ReadFile(filepath.Join(root, "docs", "hello.txt"))
	if err != nil || string(onDisk) != "hello-seattle-disk" {
		t.Fatalf("expected file written on agent disk, got %q err=%v", string(onDisk), err)
	}
	r3 := callDav("PROPFIND", prefix+"/docs/", map[string][]string{"Depth": {"1"}}, nil)
	body3, _ := base64.StdEncoding.DecodeString(r3.BodyB64)
	if r3.Status != http.StatusMultiStatus || !strings.Contains(string(body3), "hello.txt") {
		t.Fatalf("PROPFIND expected 207 containing hello.txt, got %d: %s", r3.Status, string(body3))
	}
	r4 := callDav(http.MethodGet, prefix+"/docs/hello.txt", nil, nil)
	body4, _ := base64.StdEncoding.DecodeString(r4.BodyB64)
	if r4.Status != http.StatusOK || string(body4) != "hello-seattle-disk" {
		t.Fatalf("GET expected 200 hello-seattle-disk, got %d: %q", r4.Status, string(body4))
	}
}

func TestGoogleDriveResumableChunkedUpload(t *testing.T) {
	cases := []struct {
		name         string
		payload      []byte
		declaredSize int64
		chunkSize    int
		wantChunks   int
	}{
		{
			name:         "non-boundary known size",
			payload:      bytes.Repeat([]byte("0123456789abcdef"), 100), // 1600 bytes
			declaredSize: 1600,
			chunkSize:    512,
			wantChunks:   4, // 512 + 512 + 512 + 64
		},
		{
			name:         "exact chunk boundary unknown size",
			payload:      bytes.Repeat([]byte("ABCD"), 256), // 1024 bytes
			declaredSize: -1,
			chunkSize:    512,
			wantChunks:   2, // 512 + 512
		},
		{
			name:         "empty file",
			payload:      nil,
			declaredSize: 0,
			chunkSize:    512,
			wantChunks:   1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var received bytes.Buffer
			chunkCalls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				chunkCalls++
				cr := r.Header.Get("Content-Range")
				chunk, _ := io.ReadAll(r.Body)
				received.Write(chunk)
				if strings.HasSuffix(cr, "/*") {
					w.WriteHeader(308)
					return
				}
				// Final chunk if declared total equals received length, else intermediate 308
				if received.Len() < len(tc.payload) {
					w.WriteHeader(308)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"gd_file_1"}`))
			}))
			defer srv.Close()

			err := streamGoogleDriveResumable(context.Background(), srv.Client(), srv.URL+"/upload", bytes.NewReader(tc.payload), tc.declaredSize, tc.chunkSize)
			if err != nil {
				t.Fatalf("streamGoogleDriveResumable: %v", err)
			}
			if chunkCalls != tc.wantChunks {
				t.Fatalf("chunk calls: got %d, want %d", chunkCalls, tc.wantChunks)
			}
			if !bytes.Equal(received.Bytes(), tc.payload) {
				t.Fatalf("payload mismatch: got %d bytes, want %d bytes", received.Len(), len(tc.payload))
			}
		})
	}
}
