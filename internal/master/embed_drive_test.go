package master

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
	"golang.org/x/net/webdav"
)

func TestIsSameOriginDriveRequest(t *testing.T) {
	reqSame := httptest.NewRequest("POST", "https://panel.example.com/embed/drive/node-1/api/mkdir", nil)
	reqSame.Host = "panel.example.com"
	reqSame.Header.Set("Origin", "https://panel.example.com")
	if !isSameOriginDriveRequest(reqSame) {
		t.Fatalf("expected same-origin request to pass")
	}

	reqXF := httptest.NewRequest("POST", "http://127.0.0.1:18443/embed/drive/node-1/api/mkdir", nil)
	reqXF.Host = "127.0.0.1:18443"
	reqXF.Header.Set("X-Forwarded-Host", "panel.example.com")
	reqXF.Header.Set("Origin", "https://panel.example.com")
	if !isSameOriginDriveRequest(reqXF) {
		t.Fatalf("expected X-Forwarded-Host matching Origin to pass")
	}

	reqCross := httptest.NewRequest("POST", "https://panel.example.com/embed/drive/node-1/api/mkdir", nil)
	reqCross.Host = "panel.example.com"
	reqCross.Header.Set("Origin", "https://evil.example.org")
	if isSameOriginDriveRequest(reqCross) {
		t.Fatalf("expected cross-origin request to be rejected")
	}

	reqNoOrigin := httptest.NewRequest("POST", "https://panel.example.com/embed/drive/node-1/api/mkdir", nil)
	reqNoOrigin.Host = "panel.example.com"
	if !isSameOriginDriveRequest(reqNoOrigin) {
		t.Fatalf("expected request without Origin/Referer to pass")
	}
}

func TestEmbeddedCloudDriveFullFileManagerAPI(t *testing.T) {
	srv, ts, tok := newTestMaster(t)

	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	upDir := t.TempDir()
	mockDav := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav.Close()

	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind":       "webdav",
		"mount_name": "云盘测试",
		"config":     map[string]any{"url": mockDav.URL},
	})
	if code != http.StatusOK {
		t.Fatalf("create cloud mount failed (%d): %s", code, raw)
	}
	var created struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &created)
	base := "/embed/drive/mount/" + created.Mount.ID

	// 1. Fast HTML shell
	req, _ := http.NewRequest(http.MethodGet, ts.URL+base+"/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET shell failed: %v", err)
	}
	shellBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(shellBody), "__OP_DRIVE_KIND") || !strings.Contains(string(shellBody), base) {
		t.Fatalf("unexpected cloud drive shell (%d)", resp.StatusCode)
	}

	// 2. mkdir + create-text + list
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/mkdir", map[string]any{"path": "/", "name": "docs"})
	if code != http.StatusOK {
		t.Fatalf("mkdir failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/create-text", map[string]any{
		"path": "/", "name": "hello", "ext": "txt", "content": "hello cloud",
	})
	if code != http.StatusOK {
		t.Fatalf("create-text failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/list?path=/", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), "hello.txt") || !strings.Contains(string(raw), "docs") {
		t.Fatalf("list failed (%d): %s", code, raw)
	}

	// 3. text get + save-text + fileinfo + download preview
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/text?path=/hello.txt", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), "hello cloud") {
		t.Fatalf("text get failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/save-text", map[string]any{
		"path": "/hello.txt", "content": "updated cloud text",
	})
	if code != http.StatusOK {
		t.Fatalf("save-text failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/fileinfo?path=/hello.txt", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), "realPath") {
		t.Fatalf("fileinfo failed (%d): %s", code, raw)
	}

	// 4. rename + copy + move + pinned
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/rename", map[string]any{
		"path": "/hello.txt", "newName": "renamed.txt",
	})
	if code != http.StatusOK {
		t.Fatalf("rename failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/copy", map[string]any{
		"sources": []string{"/renamed.txt"}, "dest": "/docs",
	})
	if code != http.StatusOK {
		t.Fatalf("copy failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/move", map[string]any{
		"sources": []string{"/renamed.txt"}, "dest": "/docs", "renames": map[string]string{"/renamed.txt": "moved.txt"},
	})
	if code != http.StatusOK {
		t.Fatalf("move failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/pinned", map[string]any{"path": "/docs", "action": "add"})
	if code != http.StatusOK || !strings.Contains(string(raw), "/docs") {
		t.Fatalf("pinned add failed (%d): %s", code, raw)
	}

	// 5. Resumable chunked upload (init -> chunk -> complete)
	payload := []byte("chunk-1-and-chunk-2-data")
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/upload-init", map[string]any{
		"path": "/docs", "name": "chunked.bin", "size": len(payload),
	})
	if code != http.StatusOK {
		t.Fatalf("upload-init failed (%d): %s", code, raw)
	}
	var initRes struct {
		TaskID string `json:"taskId"`
	}
	_ = json.Unmarshal(raw, &initRes)
	if initRes.TaskID == "" {
		t.Fatalf("empty taskId: %s", raw)
	}
	chunkReq, _ := http.NewRequest(http.MethodPost, ts.URL+base+"/api/upload-chunk?taskId="+initRes.TaskID+"&offset=0", bytes.NewReader(payload[:10]))
	chunkReq.Header.Set("Authorization", "Bearer "+tok)
	cResp, err := http.DefaultClient.Do(chunkReq)
	if err != nil || cResp.StatusCode != http.StatusOK {
		t.Fatalf("upload-chunk 1 failed: err=%v status=%v", err, cResp)
	}
	_ = cResp.Body.Close()

	chunkReq2, _ := http.NewRequest(http.MethodPost, ts.URL+base+"/api/upload-chunk?taskId="+initRes.TaskID+"&offset=10", bytes.NewReader(payload[10:]))
	chunkReq2.Header.Set("Authorization", "Bearer "+tok)
	cResp2, err := http.DefaultClient.Do(chunkReq2)
	if err != nil || cResp2.StatusCode != http.StatusOK {
		t.Fatalf("upload-chunk 2 failed: err=%v status=%v", err, cResp2)
	}
	_ = cResp2.Body.Close()

	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/upload-complete", map[string]any{"taskId": initRes.TaskID})
	if code != http.StatusOK {
		t.Fatalf("upload-complete failed (%d): %s", code, raw)
	}

	// Verify uploaded content via /api/text + delete
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/text?path=/docs/chunked.bin", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), string(payload)) {
		t.Fatalf("verify chunked upload failed (%d): %s", code, raw)
	}

	// 6. Public Share Link (/s/<token>/<name>) + stats + delete/restore/purge
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/share", map[string]any{
		"path": "/docs/chunked.bin", "ttl": 3600,
	})
	if code != http.StatusOK {
		t.Fatalf("create cloud share failed (%d): %s", code, raw)
	}
	var shCreate struct {
		Token string `json:"token"`
		URL   string `json:"url"`
	}
	_ = json.Unmarshal(raw, &shCreate)
	if shCreate.Token == "" || !strings.Contains(shCreate.URL, "/s/"+shCreate.Token) {
		t.Fatalf("unexpected share response: %s", raw)
	}
	pubResp, err := http.Get(ts.URL + "/s/" + shCreate.Token + "/chunked.bin")
	if err != nil {
		t.Fatalf("GET public cloud share failed: %v", err)
	}
	pubBytes, _ := io.ReadAll(pubResp.Body)
	_ = pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK || string(pubBytes) != string(payload) {
		t.Fatalf("public cloud share mismatch (%d): %q", pubResp.StatusCode, string(pubBytes))
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/share-detail?token="+shCreate.Token, nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"downloadCount":1`) {
		t.Fatalf("share detail missing stats (%d): %s", code, raw)
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, base+"/api/share-delete", map[string]any{"token": shCreate.Token})
	if code != http.StatusOK {
		t.Fatalf("share delete failed (%d)", code)
	}
	pubResp2, _ := http.Get(ts.URL + "/s/" + shCreate.Token)
	if pubResp2 != nil {
		_ = pubResp2.Body.Close()
		if pubResp2.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for trashed share, got %d", pubResp2.StatusCode)
		}
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, base+"/api/share-restore", map[string]any{"token": shCreate.Token})
	if code != http.StatusOK {
		t.Fatalf("share restore failed (%d)", code)
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, base+"/api/share-delete", map[string]any{"token": shCreate.Token})
	if code != http.StatusOK {
		t.Fatalf("share delete 2 failed (%d)", code)
	}
	code, _ = apiDo(t, ts, tok, http.MethodPost, base+"/api/share-purge", map[string]any{"token": shCreate.Token})
	if code != http.StatusOK {
		t.Fatalf("share purge failed (%d)", code)
	}

	// 7. Online Compress (.zip) & Extract
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/archive", map[string]any{
		"sources": []string{"/docs/chunked.bin"}, "dest": "/", "name": "pack.zip",
	})
	if code != http.StatusOK {
		t.Fatalf("cloud archive failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/mkdir", map[string]any{"path": "/", "name": "unzipped"})
	if code != http.StatusOK {
		t.Fatalf("mkdir unzipped failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/extract", map[string]any{
		"path": "/pack.zip", "dest": "/unzipped",
	})
	if code != http.StatusOK {
		t.Fatalf("cloud extract failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/text?path=/unzipped/chunked.bin", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), string(payload)) {
		t.Fatalf("verify extracted file failed (%d): %s", code, raw)
	}

	// 8. Remote / Offline Download (URL -> /Downloads/<file>)
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("remote-offline-content"))
	}))
	defer remoteSrv.Close()
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/remote-download", map[string]any{
		"url": remoteSrv.URL + "/sample.txt",
	})
	if code != http.StatusOK {
		t.Fatalf("remote-download start failed (%d): %s", code, raw)
	}
	deadline := time.Now().Add(5 * time.Second)
	doneRemote := false
	for time.Now().Before(deadline) {
		_, tRaw := apiDo(t, ts, tok, http.MethodGet, base+"/api/tasks", nil)
		if strings.Contains(string(tRaw), `"status":"done"`) {
			doneRemote = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !doneRemote {
		t.Fatalf("remote download did not complete in time")
	}
	code, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/text?path=/Downloads/sample.txt", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), "remote-offline-content") {
		t.Fatalf("verify remote downloaded file failed (%d): %s", code, raw)
	}

	// 9. Root directory cloud quota cache exposure
	srv.storeCloudMountQuotaCache(created.Mount.ID, drive.CloudQuota{Used: 1048576, Total: 10485760})
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/drive/mounts", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"disk_used":1048576`) || !strings.Contains(string(raw), `"disk_total":10485760`) {
		t.Fatalf("expected cached cloud quota in /api/drive/mounts (%d): %s", code, raw)
	}

	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/delete", map[string]any{"paths": []string{"/docs/chunked.bin"}})
	if code != http.StatusOK {
		t.Fatalf("delete failed (%d): %s", code, raw)
	}
}

func TestCrossDriveTransferFileAndFolderRecursive(t *testing.T) {
	_, ts, tok := newTestMaster(t)

	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	srcDir := t.TempDir()
	dstDir := t.TempDir()
	srcDav := httptest.NewServer(&webdav.Handler{FileSystem: webdav.Dir(srcDir), LockSystem: webdav.NewMemLS()})
	dstDav := httptest.NewServer(&webdav.Handler{FileSystem: webdav.Dir(dstDir), LockSystem: webdav.NewMemLS()})
	defer srcDav.Close()
	defer dstDav.Close()

	c, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "源盘", "config": map[string]any{"url": srcDav.URL},
	})
	if c != http.StatusOK {
		t.Fatalf("create src mount failed (%d): %s", c, raw)
	}
	var srcRes struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &srcRes)

	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "目标盘", "config": map[string]any{"url": dstDav.URL},
	})
	if c != http.StatusOK {
		t.Fatalf("create dst mount failed (%d): %s", c, raw)
	}
	var dstRes struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &dstRes)

	srcBase := "/embed/drive/mount/" + srcRes.Mount.ID
	dstBase := "/embed/drive/mount/" + dstRes.Mount.ID

	// Seed source drive with a top-level file + a nested folder tree
	c, raw = apiDo(t, ts, tok, http.MethodPost, srcBase+"/api/create-text", map[string]any{
		"path": "/", "name": "alpha", "ext": "txt", "content": "alpha-body",
	})
	if c != http.StatusOK {
		t.Fatalf("seed alpha failed (%d): %s", c, raw)
	}
	_, _ = apiDo(t, ts, tok, http.MethodPost, srcBase+"/api/mkdir", map[string]any{"path": "/", "name": "proj"})
	_, _ = apiDo(t, ts, tok, http.MethodPost, srcBase+"/api/mkdir", map[string]any{"path": "/proj", "name": "sub"})
	c, raw = apiDo(t, ts, tok, http.MethodPost, srcBase+"/api/create-text", map[string]any{
		"path": "/proj/sub", "name": "deep", "ext": "txt", "content": "deep-nested-body",
	})
	if c != http.StatusOK {
		t.Fatalf("seed deep failed (%d): %s", c, raw)
	}
	_, _ = apiDo(t, ts, tok, http.MethodPost, dstBase+"/api/mkdir", map[string]any{"path": "/", "name": "incoming"})

	// Run cross-drive transfer of BOTH file and nested folder
	runTransfer := func() {
		c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/transfer", map[string]any{
			"items": []map[string]any{
				{"mount_id": srcRes.Mount.ID, "path": "/alpha.txt", "name": "alpha.txt", "is_dir": false},
				{"mount_id": srcRes.Mount.ID, "path": "/proj", "name": "proj", "is_dir": true},
			},
			"dest_mount_id": dstRes.Mount.ID,
			"dest_dir":      "/incoming",
		})
		if c != http.StatusOK {
			t.Fatalf("transfer start failed (%d): %s", c, raw)
		}
		var startRes struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(raw, &startRes)
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			_, jr := apiDo(t, ts, tok, http.MethodGet, "/api/drive/transfer?id="+startRes.JobID, nil)
			var st struct {
				Job struct {
					Status string   `json:"status"`
					Errors []string `json:"errors"`
				} `json:"job"`
			}
			_ = json.Unmarshal(jr, &st)
			if st.Job.Status == "done" {
				if len(st.Job.Errors) > 0 {
					t.Fatalf("transfer had errors: %v", st.Job.Errors)
				}
				return
			}
			if st.Job.Status == "error" {
				t.Fatalf("transfer failed: %s", jr)
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("transfer timed out")
	}

	runTransfer()
	c, raw = apiDo(t, ts, tok, http.MethodGet, dstBase+"/api/text?path=/incoming/alpha.txt", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "alpha-body") {
		t.Fatalf("copied alpha.txt missing (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodGet, dstBase+"/api/text?path=/incoming/proj/sub/deep.txt", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "deep-nested-body") {
		t.Fatalf("copied nested folder file missing (%d): %s", c, raw)
	}

	// Second transfer to same folder auto-renames safely without clobbering
	runTransfer()
	c, raw = apiDo(t, ts, tok, http.MethodGet, dstBase+"/api/text?path=/incoming/alpha%20(1).txt", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "alpha-body") {
		t.Fatalf("second transfer auto-renamed file missing (%d): %s", c, raw)
	}
}
