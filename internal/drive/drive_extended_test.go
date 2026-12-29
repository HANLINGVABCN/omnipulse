package drive

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestDriveFSSecuritySymlinkDanglingZipSlipAndSelfCopy(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	outsideDir := t.TempDir()
	fs, err := NewFS(root)
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}

	// 1. Null byte rejected
	if _, _, err := fs.Resolve("a\x00b.txt"); err == nil {
		t.Fatal("expected null byte path to be rejected")
	}

	// 2. Regression: Dangling symlink pointing outside root MUST be blocked on write/resolve!
	danglingTarget := filepath.Join(outsideDir, "should-never-be-created.txt")
	if err := os.Symlink(danglingTarget, filepath.Join(root, "dangling_abs")); err != nil {
		t.Fatal(err)
	}
	if err := fs.CreateText("dangling_abs", "pwned"); err == nil {
		t.Fatal("dangling absolute symlink escape must be blocked")
	}
	if _, err := os.Stat(danglingTarget); !os.IsNotExist(err) {
		t.Fatal("dangling symlink target was created outside root!")
	}
	// Relative dangling symlink escape
	if err := os.Symlink("../../outside_rel_pwn.txt", filepath.Join(root, "dangling_rel")); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.UploadChunk("dangling_rel", 0, []byte("evil"), true); err == nil {
		t.Fatal("relative dangling symlink escape must be blocked")
	}

	// 3. Negative offset rejected
	if _, err := fs.UploadChunk("ok.txt", -1, []byte("x"), true); err == nil {
		t.Fatal("expected negative UploadChunk offset error")
	}
	_ = fs.CreateText("ok.txt", "hello world")
	if _, _, err := fs.DownloadChunk("ok.txt", -5, 10); err == nil {
		t.Fatal("expected negative DownloadChunk offset error")
	}
	chunk, total, err := fs.DownloadChunk("ok.txt", 6, 5)
	if err != nil || string(chunk) != "world" || total != 11 {
		t.Fatalf("DownloadChunk mismatch: %q total=%d err=%v", string(chunk), total, err)
	}

	// 4. Copy/Move into self & Move root blocked (prevents infinite recursion)
	_ = fs.Mkdir("folder/sub")
	_ = fs.CreateText("folder/a.txt", "data")
	if _, err := fs.Copy("folder", "folder/nested"); err == nil {
		t.Fatal("expected Copy directory into itself to fail")
	}
	if _, err := fs.Move("folder", "folder/nested"); err == nil {
		t.Fatal("expected Move directory into itself to fail")
	}
	if _, err := fs.Move("", "other"); err == nil {
		t.Fatal("expected Move root directory to fail")
	}
	if err := fs.Rename("", "other"); err == nil {
		t.Fatal("expected Rename root directory to fail")
	}
	if err := fs.HardDelete(""); err == nil {
		t.Fatal("expected HardDelete root directory to fail")
	}

	// 5. Symlink inside directory blocked on Copy & CompressZip (prevents /etc/passwd exfil)
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	_ = os.WriteFile(outsideSecret, []byte("TOP-SECRET"), 0600)
	_ = fs.Mkdir("trapdir")
	_ = os.Symlink(outsideSecret, filepath.Join(root, "trapdir", "leak.txt"))
	if _, err := fs.Copy("trapdir", "trapdir_copy"); err == nil {
		t.Fatal("expected Copy to reject symlink inside source tree")
	}
	if _, err := fs.CompressZip([]string{"trapdir"}, "trap.zip"); err == nil {
		t.Fatal("expected CompressZip to reject symlink inside source tree")
	}

	// 6. ExtractZip: zip-slip (../ and ..\ backslash) and pre-existing symlink target blocked
	makeZip := func(name, entryName, content string, mode os.FileMode) {
		f, err := os.Create(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		hdr := &zip.FileHeader{Name: entryName}
		hdr.SetMode(mode)
		w, _ := zw.CreateHeader(hdr)
		_, _ = w.Write([]byte(content))
		_ = zw.Close()
		_ = f.Close()
	}
	makeZip("slip1.zip", "../../evil.txt", "bad", 0644)
	if err := fs.ExtractZip("slip1.zip", "ext1"); err == nil {
		t.Fatal("expected ../ zip-slip to be blocked")
	}
	makeZip("slip2.zip", `..\..\evil.txt`, "bad", 0644)
	if err := fs.ExtractZip("slip2.zip", "ext2"); err == nil {
		t.Fatal("expected backslash zip-slip to be blocked")
	}
	makeZip("symlink.zip", "ln", "/etc/passwd", os.ModeSymlink|0777)
	if err := fs.ExtractZip("symlink.zip", "ext3"); err == nil {
		t.Fatal("expected symlink entry in zip to be blocked")
	}
	_ = fs.Mkdir("ext4")
	_ = os.Symlink(outsideSecret, filepath.Join(root, "ext4", "overwrite.txt"))
	makeZip("targetlink.zip", "overwrite.txt", "clobber", 0644)
	if err := fs.ExtractZip("targetlink.zip", "ext4"); err == nil {
		t.Fatal("expected zip extract onto pre-existing symlink target to be blocked")
	}

	// 7. Invalid trash IDs blocked
	for _, badID := range []string{"", ".", "..", "a/../b", "x/y", `x\y`} {
		if _, err := fs.RestoreTrash(badID); err == nil {
			t.Errorf("RestoreTrash(%q) should fail", badID)
		}
		if err := fs.PurgeTrash(badID); err == nil {
			t.Errorf("PurgeTrash(%q) should fail", badID)
		}
	}

	// 8. Normal Rename, Copy, Move, PurgeTrash, EmptyTrash
	if _, err := fs.Copy("folder", "folder_cp"); err != nil {
		t.Fatalf("Copy folder: %v", err)
	}
	if _, err := fs.Move("folder_cp/a.txt", "folder_cp/b.txt"); err != nil {
		t.Fatalf("Move file: %v", err)
	}
	if err := fs.Rename("folder_cp/b.txt", "folder_cp/c.txt"); err != nil {
		t.Fatalf("Rename file: %v", err)
	}
	m, err := fs.DeleteToTrash("folder_cp/c.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.PurgeTrash(m.ID); err != nil {
		t.Fatal(err)
	}
	if err := fs.EmptyTrash(); err != nil {
		t.Fatal(err)
	}
}

func TestDriveServiceAllRPCAndWebDAVAuthAndNoPanic(t *testing.T) {
	dataDir := t.TempDir()
	root := filepath.Join(t.TempDir(), "drive_rpc_root")
	extraDir := filepath.Join(t.TempDir(), "extra_mount")
	_ = os.MkdirAll(extraDir, 0755)

	svc := NewService(dataDir, nil)
	defer svc.Stop()
	svc.SetMeshRPCSecret("node-secret-xyz")

	if err := svc.Apply(context.Background(), &protocol.DriveAgentConfig{
		Enabled:       true,
		RootDir:       root,
		WebDAVEnabled: true,
		WebDAVBindIP:  "127.0.0.1",
		WebDAVPort:    19877,
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// 1. Test MeshRPC HTTP endpoint authentication & methods
	davURL := "http://127.0.0.1:19877" + MeshRPCPath
	// GET -> 405
	if resp, err := http.Get(davURL); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("MeshRPC GET expected 405, got resp=%v err=%v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	// POST wrong token -> 403
	reqBad, _ := http.NewRequest(http.MethodPost, davURL, strings.NewReader(`{"method":"stats"}`))
	reqBad.Header.Set(MeshRPCHeader, "wrong-token")
	if resp, err := http.DefaultClient.Do(reqBad); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("MeshRPC wrong token expected 403, got resp=%v err=%v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	// POST valid token -> 200
	reqOK, _ := http.NewRequest(http.MethodPost, davURL, strings.NewReader(`{"request_id":"r1","method":"stats"}`))
	reqOK.Header.Set(MeshRPCHeader, MeshRPCToken("node-secret-xyz"))
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil || respOK.StatusCode != http.StatusOK {
		t.Fatalf("MeshRPC valid token expected 200, got resp=%v err=%v", respOK, err)
	}
	var rpcRes protocol.RPCResponsePayload
	_ = json.NewDecoder(respOK.Body).Decode(&rpcRes)
	_ = respOK.Body.Close()
	if !rpcRes.OK {
		t.Fatalf("MeshRPC stats failed: %+v", rpcRes)
	}

	// 2. Test HandleRPC methods + extra root_dir validation
	call := func(method string, params map[string]string, body []byte) protocol.RPCResponsePayload {
		return svc.HandleRPC(protocol.RPCRequestPayload{
			RequestID:  "req",
			Service:    "drive",
			Method:     method,
			Params:     params,
			BodyBase64: base64.StdEncoding.EncodeToString(body),
		})
	}
	if r := call("mkdir", map[string]string{"path": "sub"}, nil); !r.OK {
		t.Fatalf("rpc mkdir: %+v", r)
	}
	if r := call("save_text", map[string]string{"path": "sub/a.txt"}, []byte("hello")); !r.OK {
		t.Fatalf("rpc save_text: %+v", r)
	}
	if r := call("read_text", map[string]string{"path": "sub/a.txt"}, nil); !r.OK {
		t.Fatalf("rpc read_text: %+v", r)
	}
	if r := call("list", map[string]string{"path": "sub"}, nil); !r.OK {
		t.Fatalf("rpc list: %+v", r)
	}
	if r := call("copy", map[string]string{"src": "sub/a.txt", "dst": "sub/b.txt"}, nil); !r.OK {
		t.Fatalf("rpc copy: %+v", r)
	}
	if r := call("move", map[string]string{"src": "sub/b.txt", "dst": "sub/c.txt"}, nil); !r.OK {
		t.Fatalf("rpc move: %+v", r)
	}
	if r := call("rename", map[string]string{"src": "sub/c.txt", "dst": "sub/d.txt"}, nil); !r.OK {
		t.Fatalf("rpc rename: %+v", r)
	}
	if r := call("compress", map[string]string{"paths_json": `["sub"]`, "out": "sub.zip"}, nil); !r.OK {
		t.Fatalf("rpc compress: %+v", r)
	}
	if r := call("extract", map[string]string{"src": "sub.zip", "dst": "out"}, nil); !r.OK {
		t.Fatalf("rpc extract: %+v", r)
	}
	if r := call("download_chunk", map[string]string{"path": "sub/a.txt", "offset": "0", "length": "5"}, nil); !r.OK || r.Meta["total_size"] != "5" {
		t.Fatalf("rpc download_chunk: %+v", r)
	}
	if r := call("delete", map[string]string{"path": "sub/d.txt"}, nil); !r.OK {
		t.Fatalf("rpc soft delete: %+v", r)
	}
	if r := call("trash_list", nil, nil); !r.OK {
		t.Fatalf("rpc trash_list: %+v", r)
	}
	if r := call("trash_empty", nil, nil); !r.OK {
		t.Fatalf("rpc trash_empty: %+v", r)
	}
	if r := call("delete", map[string]string{"path": "sub.zip", "hard": "1"}, nil); !r.OK {
		t.Fatalf("rpc hard delete: %+v", r)
	}
	if r := call("unknown_method", nil, nil); r.OK {
		t.Fatal("expected unknown rpc method to fail")
	}
	// Extra root_dir: blocked system dirs vs allowed real dir
	if r := call("list", map[string]string{"root_dir": "/proc"}, nil); r.OK {
		t.Fatal("expected /proc root_dir to be blocked")
	}
	if r := call("list", map[string]string{"root_dir": extraDir}, nil); !r.OK {
		t.Fatalf("expected valid extraDir list to succeed: %+v", r)
	}

	// 3. Regression: handleWebDAVProxy MUST NOT panic on invalid HTTP method or bad base64!
	badMethodReq, _ := json.Marshal(httpProxyReq{Method: "BAD METHOD\r\n", Path: "/x/webdav/"})
	rBad := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID:  "bad-m",
		Service:    "drive",
		Method:     "webdav_proxy",
		Params:     map[string]string{"prefix": "/x/webdav"},
		BodyBase64: base64.StdEncoding.EncodeToString(badMethodReq),
	})
	if rBad.OK {
		t.Fatal("expected invalid WebDAV method to return error instead of OK/panic")
	}

	// 4. WebDAV proxy MOVE, COPY, DELETE full flow
	davPrefix := "/disk/webdav"
	davCall := func(method, p string, hdr map[string][]string, body []byte) httpProxyResp {
		raw, _ := json.Marshal(httpProxyReq{Method: method, Path: p, Headers: hdr, BodyB64: base64.StdEncoding.EncodeToString(body)})
		rr := svc.HandleRPC(protocol.RPCRequestPayload{
			RequestID:  "d1",
			Service:    "drive",
			Method:     "webdav_proxy",
			Params:     map[string]string{"prefix": davPrefix},
			BodyBase64: base64.StdEncoding.EncodeToString(raw),
		})
		if !rr.OK {
			t.Fatalf("dav %s %s failed: %s", method, p, rr.Error)
		}
		b, _ := base64.StdEncoding.DecodeString(rr.BodyBase64)
		var out httpProxyResp
		_ = json.Unmarshal(b, &out)
		return out
	}
	davCall(http.MethodPut, davPrefix+"/a.txt", nil, []byte("v1"))
	if r := davCall("COPY", davPrefix+"/a.txt", map[string][]string{"Destination": {"http://agent.local" + davPrefix + "/b.txt"}}, nil); r.Status >= 300 {
		t.Fatalf("webdav_proxy COPY status=%d", r.Status)
	}
	if r := davCall("MOVE", davPrefix+"/b.txt", map[string][]string{"Destination": {"http://agent.local" + davPrefix + "/c.txt"}}, nil); r.Status >= 300 {
		t.Fatalf("webdav_proxy MOVE status=%d", r.Status)
	}
	if r := davCall(http.MethodDelete, davPrefix+"/c.txt", nil, nil); r.Status != http.StatusNoContent {
		t.Fatalf("webdav_proxy DELETE status=%d", r.Status)
	}
}

func TestCloudS3ProviderUnicodeNoDoubleEncodeAndHelpers(t *testing.T) {
	prevAllow := AllowPrivateEndpointsForTest
	AllowPrivateEndpointsForTest = true
	defer func() { AllowPrivateEndpointsForTest = prevAllow }()

	// ValidateNodeDirPath & CloudMountConfig helpers
	for _, bad := range []string{"", "rel/dir", "/", "/proc", "/proc/1", "/sys/fs", "/dev/null", "/boot/grub", "/a\x00b"} {
		if _, err := ValidateNodeDirPath(bad); err == nil {
			t.Errorf("ValidateNodeDirPath(%q) should fail", bad)
		}
	}
	if got, err := ValidateNodeDirPath("/data/files/"); err != nil || got != "/data/files" {
		t.Fatalf("ValidateNodeDirPath valid failed: %q %v", got, err)
	}
	cfg := CloudMountConfig{URL: "https://dav.example.com", Password: "p1", SecretKey: "sk1", RefreshToken: "rt1", CFApiToken: "cftok1"}
	red := cfg.Redacted()
	if red["has_password"] != true || red["has_secret_key"] != true || red["has_refresh_token"] != true || red["has_cf_api_token"] != true {
		t.Fatalf("unexpected Redacted: %+v", red)
	}
	merged := (CloudMountConfig{URL: "https://new.example.com"}).MergeSecrets(cfg)
	if merged.Password != "p1" || merged.SecretKey != "sk1" || merged.RefreshToken != "rt1" || merged.CFApiToken != "cftok1" {
		t.Fatalf("MergeSecrets lost secrets: %+v", merged)
	}
	if _, err := NewCloudProvider("ftp", CloudMountConfig{}); err == nil {
		t.Fatal("expected unsupported provider error")
	}

	// Mock S3 server storing objects by exact decoded key, asserting NO %25 double encoding!
	var mu sync.Mutex
	objs := make(map[string][]byte)
	var seenRawPaths []string

	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		seenRawPaths = append(seenRawPaths, r.URL.EscapedPath())
		if strings.Contains(r.URL.EscapedPath(), "%25") {
			http.Error(w, "double percent encoding detected: "+r.URL.EscapedPath(), http.StatusBadRequest)
			return
		}
		trimmed := strings.TrimPrefix(r.URL.Path, "/mybucket")
		key := strings.TrimPrefix(trimmed, "/")

		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			objs[key] = data
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			if r.URL.Query().Get("list-type") == "2" {
				var sb strings.Builder
				sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>`)
				for k, v := range objs {
					sb.WriteString(`<Contents><Key>` + k + `</Key><Size>` + string(rune('0'+len(v)%10)) + `</Size><LastModified>2026-12-25T00:00:00Z</LastModified></Contents>`)
				}
				sb.WriteString(`</ListBucketResult>`)
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(sb.String()))
				return
			}
			data, ok := objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if rng := r.Header.Get("Range"); rng == "bytes=0-3" && len(data) >= 4 {
				w.Header().Set("Content-Range", "bytes 0-3/10")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(data[:4])
				return
			}
			_, _ = w.Write(data)
		case http.MethodDelete:
			delete(objs, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer s3Srv.Close()

	prov, err := NewCloudProvider("s3", CloudMountConfig{
		Endpoint:  s3Srv.URL,
		Bucket:    "mybucket",
		Region:    "auto",
		AccessKey: "AKIA_TEST",
		SecretKey: "SECRET_TEST",
		PathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewCloudProvider(s3): %v", err)
	}
	ctx := context.Background()
	// Key with space + Chinese UTF-8 characters (regression test for double percent encoding!)
	specialName := "dir/测试 file.txt"
	if err := prov.Upload(ctx, specialName, strings.NewReader("0123456789"), 10); err != nil {
		t.Fatalf("S3 Upload special name failed: %v", err)
	}
	res, err := DownloadCloud(ctx, prov, specialName, "bytes=0-3")
	if err != nil {
		t.Fatalf("S3 DownloadRange failed: %v", err)
	}
	part, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || string(part) != "0123" {
		t.Fatalf("unexpected range download: code=%d body=%q", res.StatusCode, string(part))
	}
	if err := prov.Mkdir(ctx, "newdir"); err != nil {
		t.Fatalf("S3 Mkdir: %v", err)
	}
	if err := prov.Rename(ctx, specialName, "dir/renamed.txt"); err != nil {
		t.Fatalf("S3 Rename: %v", err)
	}
	if entries, err := prov.List(ctx, ""); err != nil || len(entries) == 0 {
		t.Fatalf("S3 List: %+v %v", entries, err)
	}
	if _, err := prov.Quota(ctx); err != nil {
		t.Fatalf("S3 Quota: %v", err)
	}
	if err := prov.Delete(ctx, "dir/renamed.txt"); err != nil {
		t.Fatalf("S3 Delete: %v", err)
	}
	// Regression: >40 MiB upload returns explicit error instead of silently truncating
	if err := prov.Upload(ctx, "huge.bin", bytes.NewReader(make([]byte, (40<<20)+1)), (40<<20)+1); err == nil {
		t.Fatal("expected S3 upload > 40 MiB to fail instead of silently truncating")
	}

	// Regression: extractDAVDestinationRel rejects cross-mount Destination
	if _, ok := extractDAVDestinationRel("https://host/mountB/webdav/x.txt", "/mountA/webdav"); ok {
		t.Fatal("expected cross-mount Destination to be rejected")
	}
	if rel, ok := extractDAVDestinationRel("https://host/mountA/webdav/sub/a%20b.txt", "/mountA/webdav"); !ok || rel != "sub/a b.txt" {
		t.Fatalf("unexpected valid Destination parse: rel=%q ok=%v", rel, ok)
	}
}

func TestFileManagerAssetsAndHTTPProxy(t *testing.T) {
	if len(EmbeddedFileManagerHTML()) == 0 {
		t.Fatal("expected non-empty embedded index.html")
	}

	// writeAssetIfChanged: write, skip unchanged, update on change
	dst := filepath.Join(t.TempDir(), "server.py")
	if err := writeAssetIfChanged(dst, []byte("v1"), 0700); err != nil {
		t.Fatalf("writeAssetIfChanged create: %v", err)
	}
	st1, _ := os.Stat(dst)
	if st1.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700, got %o", st1.Mode().Perm())
	}
	if err := writeAssetIfChanged(dst, []byte("v1"), 0700); err != nil {
		t.Fatalf("writeAssetIfChanged unchanged: %v", err)
	}
	if err := writeAssetIfChanged(dst, []byte("v2-updated"), 0600); err != nil {
		t.Fatalf("writeAssetIfChanged update: %v", err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != "v2-updated" {
		t.Fatalf("expected v2-updated, got %q", string(got))
	}

	// Mock local filemanager HTTP server on loopback to test handleHTTPProxy header sanitization & auth injection
	var gotAuth, gotCookie, gotXFF, gotCustom, gotQuery string
	fmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotCustom = r.Header.Get("X-Custom")
		gotQuery = r.URL.RawQuery
		w.Header().Set("X-FM-Resp", "ok")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("proxied-body"))
	}))
	defer fmSrv.Close()

	u, _ := url.Parse(fmSrv.URL)
	var port int
	_ = json.Unmarshal([]byte(u.Port()), &port)

	svc := NewService(t.TempDir(), nil)
	svc.mu.Lock()
	svc.fmPort = port
	svc.fmAuthHdr = "Basic internal_token"
	svc.fmHTTP = fmSrv.Client()
	svc.mu.Unlock()

	preq := httpProxyReq{
		Method:   http.MethodPost,
		Path:     "api/list",
		RawQuery: "dir=docs",
		Headers: map[string][]string{
			"Authorization":   {"Basic leaked"},
			"Cookie":          {"sid=evil"},
			"X-Forwarded-For": {"1.2.3.4"},
			"X-Custom":        {"kept"},
		},
		BodyB64: base64.StdEncoding.EncodeToString([]byte("req-body")),
	}
	rawPreq, _ := json.Marshal(preq)
	resp := svc.HandleRPC(protocol.RPCRequestPayload{
		RequestID:  "hp-1",
		Service:    "drive",
		Method:     "http_proxy",
		BodyBase64: base64.StdEncoding.EncodeToString(rawPreq),
	})
	if !resp.OK {
		t.Fatalf("http_proxy failed: %+v", resp)
	}
	dec, _ := base64.StdEncoding.DecodeString(resp.BodyBase64)
	var presp httpProxyResp
	_ = json.Unmarshal(dec, &presp)
	bodyOut, _ := base64.StdEncoding.DecodeString(presp.BodyB64)
	if presp.Status != http.StatusAccepted || string(bodyOut) != "proxied-body" {
		t.Fatalf("unexpected http_proxy resp: status=%d body=%q", presp.Status, string(bodyOut))
	}
	if gotAuth != "Basic internal_token" || gotCookie != "" || gotXFF != "" || gotCustom != "kept" || gotQuery != "dir=docs" {
		t.Fatalf("header sanitization failed: auth=%q cookie=%q xff=%q custom=%q query=%q", gotAuth, gotCookie, gotXFF, gotCustom, gotQuery)
	}
}
