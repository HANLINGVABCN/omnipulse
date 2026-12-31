package drive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"golang.org/x/net/webdav"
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
	onDisk, err := os.ReadFile(filepath.Join(root, WebDAVSubDir, "docs", "hello.txt"))
	if err != nil || string(onDisk) != "hello-seattle-disk" {
		t.Fatalf("expected file written under %s folder on agent disk, got %q err=%v", WebDAVSubDir, string(onDisk), err)
	}
	if _, rootLeak := os.Stat(filepath.Join(root, "docs", "hello.txt")); rootLeak == nil {
		t.Fatalf("WebDAV file must be isolated under %s/, not drive root", WebDAVSubDir)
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

func TestServeCloudWebDAVRangeLockAndCopy(t *testing.T) {
	prevAllow := AllowPrivateEndpointsForTest
	AllowPrivateEndpointsForTest = true
	defer func() { AllowPrivateEndpointsForTest = prevAllow }()

	upDir := t.TempDir()
	davDir := filepath.Join(upDir, WebDAVSubDir)
	if err := os.MkdirAll(filepath.Join(davDir, "album"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(davDir, "video.bin"), []byte("0123456789ABCDEF"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(davDir, "album", "note.txt"), []byte("hello-copy"), 0644); err != nil {
		t.Fatal(err)
	}

	upSrv := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer upSrv.Close()

	prov, err := NewCloudProvider("webdav", CloudMountConfig{URL: upSrv.URL})
	if err != nil {
		t.Fatalf("NewCloudProvider: %v", err)
	}
	prefix := "/gdrive/webdav"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ServeCloudWebDAV(w, r, prefix, prov)
	})

	// 1. OPTIONS advertises Class 2 (DAV: 1, 2) + LOCK/UNLOCK/COPY
	req := httptest.NewRequest(http.MethodOptions, prefix+"/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("DAV"), "2") {
		t.Fatalf("OPTIONS failed: code=%d DAV=%q", rec.Code, rec.Header().Get("DAV"))
	}
	if !strings.Contains(rec.Header().Get("Allow"), "LOCK") || !strings.Contains(rec.Header().Get("Allow"), "COPY") {
		t.Fatalf("OPTIONS Allow missing LOCK/COPY: %q", rec.Header().Get("Allow"))
	}

	// 2. PROPFIND includes supportedlock and returns hrefs stripped of WebDAV/ prefix
	req = httptest.NewRequest("PROPFIND", prefix+"/", nil)
	req.Header.Set("Depth", "1")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "<D:supportedlock>") || !strings.Contains(rec.Body.String(), prefix+"/video.bin") {
		t.Fatalf("PROPFIND failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. GET with valid Range returns 206 Partial Content + exact byte slice
	req = httptest.NewRequest(http.MethodGet, prefix+"/video.bin", nil)
	req.Header.Set("Range", "bytes=4-9")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("Range GET: got status %d, want 206", rec.Code)
	}
	if rec.Body.String() != "456789" {
		t.Fatalf("Range GET body: got %q, want %q", rec.Body.String(), "456789")
	}
	if rec.Header().Get("Content-Range") != "bytes 4-9/16" {
		t.Fatalf("Content-Range: got %q, want %q", rec.Header().Get("Content-Range"), "bytes 4-9/16")
	}
	if rec.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("Accept-Ranges: got %q", rec.Header().Get("Accept-Ranges"))
	}

	// 4. GET with invalid Range returns 416
	req = httptest.NewRequest(http.MethodGet, prefix+"/video.bin", nil)
	req.Header.Set("Range", "bytes=999-1000")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("Invalid Range GET: got %d, want 416", rec.Code)
	}

	// 5. LOCK create + refresh + UNLOCK
	lockBody := `<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>alice</D:href></D:owner></D:lockinfo>`
	req = httptest.NewRequest("LOCK", prefix+"/video.bin", strings.NewReader(lockBody))
	req.Header.Set("Timeout", "Second-600")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("LOCK failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	lockTok := rec.Header().Get("Lock-Token")
	if !strings.HasPrefix(lockTok, "<urn:uuid:") || !strings.Contains(rec.Body.String(), "alice") {
		t.Fatalf("LOCK token/body invalid: token=%q body=%s", lockTok, rec.Body.String())
	}
	// Refresh lock with If header
	req = httptest.NewRequest("LOCK", prefix+"/video.bin", nil)
	req.Header.Set("If", "("+lockTok+")")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Lock-Token") != lockTok {
		t.Fatalf("LOCK refresh failed: code=%d got=%q want=%q", rec.Code, rec.Header().Get("Lock-Token"), lockTok)
	}
	// UNLOCK
	req = httptest.NewRequest("UNLOCK", prefix+"/video.bin", nil)
	req.Header.Set("Lock-Token", lockTok)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("UNLOCK failed: code=%d", rec.Code)
	}

	// 6. COPY single file & directory recursively (stored inside WebDAV/ folder)
	req = httptest.NewRequest("COPY", prefix+"/video.bin", nil)
	req.Header.Set("Destination", "https://panel.example.com"+prefix+"/video-copy.bin")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("COPY file failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	copied, err := os.ReadFile(filepath.Join(davDir, "video-copy.bin"))
	if err != nil || string(copied) != "0123456789ABCDEF" {
		t.Fatalf("COPY file content mismatch under WebDAV/: err=%v got=%q", err, string(copied))
	}

	req = httptest.NewRequest("COPY", prefix+"/album", nil)
	req.Header.Set("Destination", "https://panel.example.com"+prefix+"/album-copy")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("COPY dir failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	dirCopied, err := os.ReadFile(filepath.Join(davDir, "album-copy", "note.txt"))
	if err != nil || string(dirCopied) != "hello-copy" {
		t.Fatalf("COPY dir content mismatch under WebDAV/: err=%v got=%q", err, string(dirCopied))
	}

	// 7. Auto-creation of WebDAV folder on a brand-new empty cloud drive
	emptyUpDir := t.TempDir()
	emptyUpSrv := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(emptyUpDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer emptyUpSrv.Close()
	emptyProv, err := NewCloudProvider("webdav", CloudMountConfig{URL: emptyUpSrv.URL})
	if err != nil {
		t.Fatalf("NewCloudProvider empty: %v", err)
	}
	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ServeCloudWebDAV(w, r, prefix, emptyProv)
	})
	putReq := httptest.NewRequest(http.MethodPut, prefix+"/auto.txt", strings.NewReader("auto-webdav-folder"))
	putRec := httptest.NewRecorder()
	emptyHandler.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT on fresh cloud drive failed: code=%d body=%s", putRec.Code, putRec.Body.String())
	}
	autoData, err := os.ReadFile(filepath.Join(emptyUpDir, WebDAVSubDir, "auto.txt"))
	if err != nil || string(autoData) != "auto-webdav-folder" {
		t.Fatalf("expected auto-created WebDAV/auto.txt, got %q err=%v", string(autoData), err)
	}
}

func TestDriveFSHidesIncompletePartFilesAndHardDeletesStage(t *testing.T) {
	root := filepath.Join(t.TempDir(), "drive_stage_root")
	fs, err := NewFS(root)
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	if _, err := fs.UploadChunk("visible.txt", 0, []byte("done"), true); err != nil {
		t.Fatalf("UploadChunk visible: %v", err)
	}
	if _, err := fs.UploadChunk(".op-xfr-abc123.part", 0, []byte("partial"), true); err != nil {
		t.Fatalf("UploadChunk stage: %v", err)
	}
	if _, err := fs.UploadChunk("downloading.iso.part", 0, []byte("partial2"), true); err != nil {
		t.Fatalf("UploadChunk part: %v", err)
	}

	entries, err := fs.List("")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "visible.txt" {
		t.Fatalf("expected only visible.txt in listing (incomplete .part/.op-xfr-* hidden), got %+v", entries)
	}

	// HardDelete must purge staging file directly WITHOUT polluting recycle bin
	if err := fs.HardDelete(".op-xfr-abc123.part"); err != nil {
		t.Fatalf("HardDelete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, ".op-xfr-abc123.part")); !os.IsNotExist(err) {
		t.Fatalf("expected staged part file to be removed, got err=%v", err)
	}
	trash, err := fs.ListTrash()
	if err != nil || len(trash) != 0 {
		t.Fatalf("HardDelete must not put staging file into trash, got %+v err=%v", trash, err)
	}
}

func TestGoogleDriveIdempotentMkdirConcurrentCopyTrashAndEscaping(t *testing.T) {
	type gdNode struct {
		ID       string
		Name     string
		MimeType string
		Parent   string
		Trashed  bool
		Data     []byte
		Created  int
	}

	var mu sync.Mutex
	nodes := map[string]*gdNode{
		"root": {ID: "root", Name: "root", MimeType: googleDriveFolderMIME, Created: 0},
	}
	nextID := 1
	copyCalls := 0
	trashCalls := 0
	hardDeleteCalls := 0
	failLookupOnce := false

	unescapeGD := func(s string) string {
		s = strings.ReplaceAll(s, `\'`, `'`)
		s = strings.ReplaceAll(s, `\\`, `\`)
		return s
	}
	extractQuotedAfter := func(q, prefix string) (string, bool) {
		idx := strings.Index(q, prefix)
		if idx < 0 {
			return "", false
		}
		rest := q[idx+len(prefix):]
		var out strings.Builder
		escaped := false
		for i := 0; i < len(rest); i++ {
			ch := rest[i]
			if escaped {
				out.WriteByte('\\')
				out.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '\'' {
				return unescapeGD(out.String()), true
			}
			out.WriteByte(ch)
		}
		return "", false
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		// 1. List / query files
		if r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files" {
			if failLookupOnce {
				failLookupOnce = false
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"transient"}`))
				return
			}
			q := r.URL.Query().Get("q")
			// Parse '<parent>' in parents
			parentID := ""
			if idx := strings.Index(q, "' in parents"); idx > 0 && q[0] == '\'' {
				parentID = unescapeGD(q[1:idx])
			}
			nameFilter, hasName := extractQuotedAfter(q, "name = '")
			onlyFolder := strings.Contains(q, "mimeType = '"+googleDriveFolderMIME+"'")
			onlyFile := strings.Contains(q, "mimeType != '"+googleDriveFolderMIME+"'")

			var matched []*gdNode
			for _, n := range nodes {
				if n.ID == "root" || n.Trashed {
					continue
				}
				if parentID != "" && n.Parent != parentID {
					continue
				}
				if hasName && n.Name != nameFilter {
					continue
				}
				if onlyFolder && n.MimeType != googleDriveFolderMIME {
					continue
				}
				if onlyFile && n.MimeType == googleDriveFolderMIME {
					continue
				}
				matched = append(matched, n)
			}
			// Sort oldest-first (simulating orderBy=folder,createdTime)
			for i := 0; i < len(matched); i++ {
				for j := i + 1; j < len(matched); j++ {
					iDir := matched[i].MimeType == googleDriveFolderMIME
					jDir := matched[j].MimeType == googleDriveFolderMIME
					if (jDir && !iDir) || (iDir == jDir && matched[j].Created < matched[i].Created) {
						matched[i], matched[j] = matched[j], matched[i]
					}
				}
			}
			files := make([]map[string]any, 0, len(matched))
			for _, n := range matched {
				files = append(files, map[string]any{
					"id":           n.ID,
					"name":         n.Name,
					"mimeType":     n.MimeType,
					"size":         fmt.Sprintf("%d", len(n.Data)),
					"modifiedTime": "2026-12-18T08:54:00Z",
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"files": files})
			return
		}

		// 2. Create folder (faithfully allows duplicates if caller blindly POSTs!)
		if r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files" {
			var body struct {
				Name     string   `json:"name"`
				MimeType string   `json:"mimeType"`
				Parents  []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			parent := "root"
			if len(body.Parents) > 0 {
				parent = body.Parents[0]
			}
			id := fmt.Sprintf("gd_%d", nextID)
			nextID++
			nodes[id] = &gdNode{
				ID:       id,
				Name:     body.Name,
				MimeType: body.MimeType,
				Parent:   parent,
				Created:  nextID,
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
			return
		}

		// 3. Multipart upload (create small file)
		if r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files" {
			_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			var data []byte
			if p1, err := mr.NextPart(); err == nil {
				_ = json.NewDecoder(p1).Decode(&meta)
			}
			if p2, err := mr.NextPart(); err == nil {
				data, _ = io.ReadAll(p2)
			}
			parent := "root"
			if len(meta.Parents) > 0 {
				parent = meta.Parents[0]
			}
			id := fmt.Sprintf("gd_%d", nextID)
			nextID++
			nodes[id] = &gdNode{
				ID:       id,
				Name:     meta.Name,
				MimeType: "application/octet-stream",
				Parent:   parent,
				Data:     data,
				Created:  nextID,
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
			return
		}

		// 4. Media update existing file
		if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files/") {
			id := strings.TrimPrefix(r.URL.Path, "/upload/drive/v3/files/")
			n := nodes[id]
			if n == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			n.Data, _ = io.ReadAll(r.Body)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
			return
		}

		// 5. Server-side copy
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/drive/v3/files/") && strings.HasSuffix(r.URL.Path, "/copy") {
			srcID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/drive/v3/files/"), "/copy")
			src := nodes[srcID]
			if src == nil || src.Trashed {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var body struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			parent := src.Parent
			if len(body.Parents) > 0 {
				parent = body.Parents[0]
			}
			id := fmt.Sprintf("gd_%d", nextID)
			nextID++
			cpData := append([]byte(nil), src.Data...)
			nodes[id] = &gdNode{
				ID:       id,
				Name:     body.Name,
				MimeType: src.MimeType,
				Parent:   parent,
				Data:     cpData,
				Created:  nextID,
			}
			copyCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
			return
		}

		// 6. Download file content
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/") {
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			n := nodes[id]
			if n == nil || n.Trashed {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(n.Data)
			return
		}

		// 7. PATCH metadata (trash or rename/move)
		if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/drive/v3/files/") {
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			n := nodes[id]
			if n == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var body struct {
				Name    string `json:"name"`
				Trashed *bool  `json:"trashed"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Trashed != nil && *body.Trashed {
				n.Trashed = true
				trashCalls++
			}
			if body.Name != "" {
				n.Name = body.Name
			}
			if addP := r.URL.Query().Get("addParents"); addP != "" {
				n.Parent = addP
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
			return
		}

		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/drive/v3/files/") {
			hardDeleteCalls++
			w.WriteHeader(http.StatusNoContent)
			return
		}

		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	prov, err := newGoogleDriveProvider(CloudMountConfig{AccessToken: "test-tok"})
	if err != nil {
		t.Fatalf("newGoogleDriveProvider: %v", err)
	}
	prov.apiBase = srv.URL

	ctx := context.Background()

	// 1. Sequential repeated Mkdir must be strictly idempotent (zero duplicates)
	for i := 0; i < 4; i++ {
		if err := prov.Mkdir(ctx, "xgent备份/cloudcone"); err != nil {
			t.Fatalf("Mkdir #%d failed: %v", i, err)
		}
	}
	rootEntries, err := prov.List(ctx, "")
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name != "xgent备份" {
		t.Fatalf("expected exactly 1 'xgent备份' in root, got %+v err=%v", rootEntries, err)
	}
	subEntries, err := prov.List(ctx, "xgent备份")
	if err != nil || len(subEntries) != 1 || subEntries[0].Name != "cloudcone" {
		t.Fatalf("expected exactly 1 'cloudcone' in xgent备份, got %+v err=%v", subEntries, err)
	}

	// 2. Concurrent Mkdir from 16 goroutines must create only 1 folder per level
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := prov.Mkdir(ctx, "测试/xgent备份/cloudcone"); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent Mkdir error: %v", e)
	}
	rootEntries, _ = prov.List(ctx, "")
	testDirCount := 0
	for _, e := range rootEntries {
		if e.Name == "测试" {
			testDirCount++
		}
	}
	if testDirCount != 1 {
		t.Fatalf("expected exactly 1 '测试' folder after 16 concurrent Mkdir calls, got %d", testDirCount)
	}

	// 3. Transient lookup 500 must fail Mkdir rather than blindly creating a duplicate
	mu.Lock()
	failLookupOnce = true
	mu.Unlock()
	if err := prov.Mkdir(ctx, "测试"); err == nil {
		t.Fatalf("expected Mkdir to fail on transient HTTP 500 lookup error")
	}
	rootEntries, _ = prov.List(ctx, "")
	testDirCount = 0
	for _, e := range rootEntries {
		if e.Name == "测试" {
			testDirCount++
		}
	}
	if testDirCount != 1 {
		t.Fatalf("transient lookup error caused duplicate folder! got %d", testDirCount)
	}

	// 4. Upload multiple files into 测试 and nested 测试/xgent备份/cloudcone -> all live in the SINGLE 测试
	if err := prov.Upload(ctx, "测试/03.jpg", strings.NewReader("img-bytes"), 9); err != nil {
		t.Fatalf("upload 03.jpg: %v", err)
	}
	if err := prov.Upload(ctx, "测试/xgent备份/cloudcone/backup.zip", strings.NewReader("zip-bytes"), 9); err != nil {
		t.Fatalf("upload backup.zip: %v", err)
	}
	testChildren, err := prov.List(ctx, "测试")
	if err != nil || len(testChildren) != 2 {
		t.Fatalf("expected 2 entries in 测试 (xgent备份 + 03.jpg), got %+v err=%v", testChildren, err)
	}

	// 5. Special characters (' and \) in folder & file names
	if err := prov.Mkdir(ctx, `O'Reilly\docs`); err != nil {
		t.Fatalf("Mkdir escaped name: %v", err)
	}
	if err := prov.Mkdir(ctx, `O'Reilly\docs`); err != nil {
		t.Fatalf("Mkdir escaped name repeat: %v", err)
	}
	if err := prov.Upload(ctx, `O'Reilly\docs/note's.txt`, strings.NewReader("ok"), 2); err != nil {
		t.Fatalf("Upload escaped name: %v", err)
	}

	// 6. List on a file must fail (fixes WebDAV PROPFIND treating files as empty dirs)
	if _, err := prov.List(ctx, "测试/03.jpg"); err == nil {
		t.Fatalf("expected List on file '测试/03.jpg' to return error")
	}

	// 7. Native server-side CopyFile works and refuses duplicate target
	if err := prov.CopyFile(ctx, "测试/03.jpg", "测试/03_copy.jpg"); err != nil {
		t.Fatalf("CopyFile failed: %v", err)
	}
	if copyCalls != 1 {
		t.Fatalf("expected 1 native copy call, got %d", copyCalls)
	}
	if err := prov.CopyFile(ctx, "测试/03.jpg", "测试/03_copy.jpg"); err == nil {
		t.Fatalf("expected CopyFile to reject duplicate target name")
	}

	// 8. Delete moves file to Google Drive Trash (PATCH trashed=true), never hard DELETE
	if err := prov.Delete(ctx, "测试/03_copy.jpg"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if trashCalls != 1 || hardDeleteCalls != 0 {
		t.Fatalf("expected Delete to use Trash PATCH (trash=%d, hardDelete=%d)", trashCalls, hardDeleteCalls)
	}
	testChildren, _ = prov.List(ctx, "测试")
	if len(testChildren) != 2 {
		t.Fatalf("trashed file should disappear from List, got %+v", testChildren)
	}

	// 9. Rename rejects folder collision, and uploading file onto folder name fails cleanly
	if err := prov.Rename(ctx, "测试/03.jpg", "测试/xgent备份"); err == nil {
		t.Fatalf("expected Rename onto existing folder name to fail")
	}
	if err := prov.Upload(ctx, "测试/xgent备份", strings.NewReader("nope"), 4); err == nil {
		t.Fatalf("expected Upload onto existing folder name to fail")
	}
}

func TestValidateNodeDirPath(t *testing.T) {
	validCases := map[string]string{
		"/data":       "/data",
		"/data/":      "/data",
		"/mnt/disk2":  "/mnt/disk2",
		"/srv/a/../b": "/srv/b",
		"/home/user":  "/home/user",
	}
	for in, want := range validCases {
		got, err := ValidateNodeDirPath(in)
		if err != nil || got != want {
			t.Fatalf("ValidateNodeDirPath(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"data/sub",
		"/",
		"/proc",
		"/proc/1",
		"/sys/fs",
		"/dev",
		"/dev/sda1",
		"/run/lock",
		"/boot",
		"/boot/efi",
		"/data\x00bad",
	}
	for _, in := range invalidCases {
		if got, err := ValidateNodeDirPath(in); err == nil {
			t.Fatalf("expected ValidateNodeDirPath(%q) to fail, got %q", in, got)
		}
	}
}

func TestServiceHandleRPCExtraRootDir(t *testing.T) {
	svc := NewService(t.TempDir(), nil)
	extraDir := t.TempDir()

	// 1. Non-existent directory must fail rather than auto-creating
	missing := filepath.Join(extraDir, "does-not-exist")
	rMiss := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-miss",
		Service:   "drive",
		Method:    "stats",
		Params:    map[string]string{"root_dir": missing},
	})
	if rMiss.OK {
		t.Fatalf("expected missing root_dir to fail")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("missing root_dir must NOT be auto-created")
	}

	// 2. Blocked system path must fail
	rSys := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-sys",
		Service:   "drive",
		Method:    "list",
		Params:    map[string]string{"root_dir": "/proc"},
	})
	if rSys.OK {
		t.Fatalf("expected /proc root_dir to be blocked")
	}

	// 3. Valid extraDir works even when primary drive (s.fs) is disabled
	rStats := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-stats",
		Service:   "drive",
		Method:    "stats",
		Params:    map[string]string{"root_dir": extraDir},
	})
	if !rStats.OK {
		t.Fatalf("stats failed: %s", rStats.Error)
	}
	rawStats, _ := base64.StdEncoding.DecodeString(rStats.BodyBase64)
	var stBody struct {
		Stats   DiskStats `json:"stats"`
		RootDir string    `json:"root_dir"`
	}
	if err := json.Unmarshal(rawStats, &stBody); err != nil || stBody.Stats.DiskTotal == 0 {
		t.Fatalf("unexpected stats payload: %s err=%v", string(rawStats), err)
	}

	// 4. Upload, list, download_chunk, copy, rename, delete inside extraDir
	rUp := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID:  "req-up",
		Service:    "drive",
		Method:     "upload_chunk",
		Params:     map[string]string{"root_dir": extraDir, "path": "hello.txt", "offset": "0", "overwrite": "1"},
		BodyBase64: base64.StdEncoding.EncodeToString([]byte("hello-extra-disk")),
	})
	if !rUp.OK {
		t.Fatalf("upload_chunk failed: %s", rUp.Error)
	}
	rCp := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-cp",
		Service:   "drive",
		Method:    "copy",
		Params:    map[string]string{"root_dir": extraDir, "src": "hello.txt", "dst": "hello_copy.txt"},
	})
	if !rCp.OK {
		t.Fatalf("copy failed: %s", rCp.Error)
	}
	rDl := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-dl",
		Service:   "drive",
		Method:    "download_chunk",
		Params:    map[string]string{"root_dir": extraDir, "path": "hello_copy.txt", "offset": "6", "length": "5"},
	})
	if !rDl.OK {
		t.Fatalf("download_chunk failed: %s", rDl.Error)
	}
	dlBytes, _ := base64.StdEncoding.DecodeString(rDl.BodyBase64)
	if string(dlBytes) != "extra" || rDl.Meta["total_size"] != "16" {
		t.Fatalf("unexpected download_chunk: got %q total=%q", string(dlBytes), rDl.Meta["total_size"])
	}
	rDel := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-del",
		Service:   "drive",
		Method:    "delete",
		Params:    map[string]string{"root_dir": extraDir, "path": "hello_copy.txt", "hard": "1"},
	})
	if !rDel.OK {
		t.Fatalf("delete failed: %s", rDel.Error)
	}
	if _, err := os.Stat(filepath.Join(extraDir, "hello_copy.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected hello_copy.txt to be deleted")
	}

	// 5. Verify stats RPC reports accurate RootSize and refreshes after mutations
	rStatsAfter := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID: "req-stats-after",
		Service:   "drive",
		Method:    "stats",
		Params:    map[string]string{"root_dir": extraDir},
	})
	if !rStatsAfter.OK {
		t.Fatalf("stats after mutation failed: %s", rStatsAfter.Error)
	}
	rawStatsAfter, _ := base64.StdEncoding.DecodeString(rStatsAfter.BodyBase64)
	var stAfter struct {
		Stats DiskStats `json:"stats"`
	}
	if err := json.Unmarshal(rawStatsAfter, &stAfter); err != nil {
		t.Fatalf("unmarshal stats after failed: %v", err)
	}
	if !stAfter.Stats.HasRootSize || stAfter.Stats.RootSize != 16 {
		t.Fatalf("expected HasRootSize=true RootSize=16 (hello.txt), got %+v", stAfter.Stats)
	}
}

func TestFSStatsWithRootSize(t *testing.T) {
	dir := t.TempDir()
	f, err := NewFS(dir)
	if err != nil {
		t.Fatalf("NewFS failed: %v", err)
	}

	// Hidden/system dirs (.trash, lost+found) and .part files must be excluded from RootSize
	_ = os.MkdirAll(filepath.Join(dir, "lost+found"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "lost+found", "orphan.bin"), make([]byte, 4096), 0644)
	_ = os.MkdirAll(filepath.Join(dir, ".trash"), 0755)
	_ = os.WriteFile(filepath.Join(dir, ".trash", "del.bin"), make([]byte, 2048), 0644)
	_ = os.WriteFile(filepath.Join(dir, "uploading.part"), make([]byte, 1024), 0644)

	ds, err := f.StatsWithRootSize(true)
	if err != nil {
		t.Fatalf("StatsWithRootSize empty failed: %v", err)
	}
	if !ds.HasRootSize || ds.RootSize != 0 {
		t.Fatalf("expected HasRootSize=true RootSize=0 on empty data disk, got %+v", ds)
	}

	// Write visible nested files and verify exact sum after cache invalidation
	_ = os.MkdirAll(filepath.Join(dir, "movies"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "a.txt"), make([]byte, 100), 0644)
	_ = os.WriteFile(filepath.Join(dir, "movies", "b.bin"), make([]byte, 250), 0644)
	f.InvalidateRootSize()

	ds, err = f.StatsWithRootSize(false)
	if err != nil {
		t.Fatalf("StatsWithRootSize populated failed: %v", err)
	}
	if !ds.HasRootSize || ds.RootSize != 350 {
		t.Fatalf("expected HasRootSize=true RootSize=350, got %+v", ds)
	}
}
