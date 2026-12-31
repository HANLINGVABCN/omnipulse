package master

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(shellBody), "__OP_DRIVE_KIND") || !strings.Contains(string(shellBody), "__OP_INIT_PATH") || !strings.Contains(string(shellBody), base) {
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

	// Verify fast shell with ?initPath=/docs injects __OP_INIT_PATH="/docs" and preloads that exact dir
	reqInit, _ := http.NewRequest(http.MethodGet, ts.URL+base+"/?initPath=/docs", nil)
	reqInit.Header.Set("Authorization", "Bearer "+tok)
	respInit, err := http.DefaultClient.Do(reqInit)
	if err != nil {
		t.Fatalf("GET shell with initPath failed: %v", err)
	}
	initBody, _ := io.ReadAll(respInit.Body)
	_ = respInit.Body.Close()
	if respInit.StatusCode != http.StatusOK || !strings.Contains(string(initBody), `window.__OP_INIT_PATH="/docs"`) || !strings.Contains(string(initBody), `/api/list?path=/docs`) {
		t.Fatalf("expected initPath=/docs preload in fast shell (%d)", respInit.StatusCode)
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

	// 9. Root directory cloud quota cache exposure (including free-tier flag)
	srv.storeCloudMountQuotaCache(created.Mount.ID, drive.CloudQuota{Used: 1048576, Total: 10485760, IsFreeTier: true})
	code, raw = apiDo(t, ts, tok, http.MethodGet, "/api/drive/mounts", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"disk_used":1048576`) || !strings.Contains(string(raw), `"disk_total":10485760`) || !strings.Contains(string(raw), `"quota_is_free_tier":true`) {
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

	// Verify list endpoint returns all transfer jobs with per-file manifests & clear_finished works
	c, raw = apiDo(t, ts, tok, http.MethodGet, "/api/drive/transfer", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), `"jobs"`) || !strings.Contains(string(raw), `"bytes_total"`) || !strings.Contains(string(raw), `"files"`) {
		t.Fatalf("expected transfer job list with telemetry (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/transfer/action", map[string]any{"action": "clear_finished"})
	if c != http.StatusOK {
		t.Fatalf("clear_finished failed (%d): %s", c, raw)
	}

	// Verify cross-drive MOVE mode copies file and removes source
	c, raw = apiDo(t, ts, tok, http.MethodPost, srcBase+"/api/create-text", map[string]any{
		"path": "/", "name": "move_me", "ext": "txt", "content": "moving-across",
	})
	if c != http.StatusOK {
		t.Fatalf("seed move_me failed (%d): %s", c, raw)
	}
	c, raw = apiDo(t, ts, tok, http.MethodPost, "/api/drive/transfer", map[string]any{
		"items": []map[string]any{
			{"mount_id": srcRes.Mount.ID, "path": "/move_me.txt", "name": "move_me.txt", "is_dir": false},
		},
		"dest_mount_id": dstRes.Mount.ID,
		"dest_dir":      "/incoming",
		"mode":          "move",
	})
	if c != http.StatusOK {
		t.Fatalf("move transfer start failed (%d): %s", c, raw)
	}
	var mvStart struct {
		JobID string `json:"job_id"`
	}
	_ = json.Unmarshal(raw, &mvStart)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		_, jr := apiDo(t, ts, tok, http.MethodGet, "/api/drive/transfer?id="+mvStart.JobID, nil)
		if strings.Contains(string(jr), `"status":"done"`) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	c, raw = apiDo(t, ts, tok, http.MethodGet, dstBase+"/api/text?path=/incoming/move_me.txt", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "moving-across") {
		t.Fatalf("moved file missing at destination (%d): %s", c, raw)
	}
	c, _ = apiDo(t, ts, tok, http.MethodGet, srcBase+"/api/text?path=/move_me.txt", nil)
	if c == http.StatusOK {
		t.Fatalf("expected source file to be deleted after cross-drive move")
	}
}

func TestCloudArchivePreviewAndCustomRemoteDest(t *testing.T) {
	_, ts, tok := newTestMaster(t)
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	upDir := t.TempDir()
	mockDav := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav.Close()

	c, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "预览盘", "config": map[string]any{"url": mockDav.URL},
	})
	if c != http.StatusOK {
		t.Fatalf("create mount failed (%d): %s", c, raw)
	}
	var res struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &res)
	base := "/embed/drive/mount/" + res.Mount.ID

	_, _ = apiDo(t, ts, tok, http.MethodPost, base+"/api/mkdir", map[string]any{"path": "/", "name": "box"})
	_, _ = apiDo(t, ts, tok, http.MethodPost, base+"/api/create-text", map[string]any{
		"path": "/box", "name": "readme", "ext": "txt", "content": "inside-archive-hello",
	})
	c, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/archive", map[string]any{
		"sources": []string{"/box"}, "dest": "/", "name": "bundle.zip",
	})
	if c != http.StatusOK {
		t.Fatalf("archive failed (%d): %s", c, raw)
	}

	// 1. Archive online listing
	c, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/archive-list?path=/bundle.zip", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "box/readme.txt") {
		t.Fatalf("archive-list failed (%d): %s", c, raw)
	}

	// 2. Archive single-entry inline preview
	req, _ := http.NewRequest(http.MethodGet, ts.URL+base+"/api/archive-entry?path=/bundle.zip&entry=box/readme.txt&preview=1", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	eResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("archive-entry failed: %v", err)
	}
	eBody, _ := io.ReadAll(eResp.Body)
	_ = eResp.Body.Close()
	if eResp.StatusCode != http.StatusOK || string(eBody) != "inside-archive-hello" || !strings.HasPrefix(eResp.Header.Get("Content-Disposition"), "inline;") {
		t.Fatalf("archive-entry mismatch: status=%d cd=%q body=%q", eResp.StatusCode, eResp.Header.Get("Content-Disposition"), string(eBody))
	}

	// 3. Remote download with explicit custom dest directory
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("custom-dest-payload"))
	}))
	defer remoteSrv.Close()
	c, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/remote-download", map[string]any{
		"url":  remoteSrv.URL + "/picked.txt",
		"dest": "/box",
	})
	if c != http.StatusOK {
		t.Fatalf("remote-download custom dest failed (%d): %s", c, raw)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, tr := apiDo(t, ts, tok, http.MethodGet, base+"/api/tasks", nil)
		if strings.Contains(string(tr), `"status":"done"`) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	c, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/text?path=/box/picked.txt", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "custom-dest-payload") {
		t.Fatalf("expected remote file in /box/picked.txt (%d): %s", c, raw)
	}

	// 4. Async cloud compress + global /api/drive/archive-jobs progress polling
	c, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/archive", map[string]any{
		"sources": []string{"/box"}, "dest": "/", "name": "async-bundle.zip", "async": true,
	})
	if c != http.StatusOK || !strings.Contains(string(raw), `"async":true`) {
		t.Fatalf("async archive start failed (%d): %s", c, raw)
	}
	var asyncResp struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	_ = json.Unmarshal(raw, &asyncResp)
	if asyncResp.Job.ID == "" {
		t.Fatalf("expected async job id, got %s", raw)
	}
	arcDeadline := time.Now().Add(5 * time.Second)
	arcDone := false
	for time.Now().Before(arcDeadline) {
		_, jr := apiDo(t, ts, tok, http.MethodGet, "/api/drive/archive-jobs", nil)
		var listResp struct {
			Jobs []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
				Error  string `json:"error"`
			} `json:"jobs"`
		}
		_ = json.Unmarshal(jr, &listResp)
		for _, jb := range listResp.Jobs {
			if jb.ID == asyncResp.Job.ID {
				if jb.Status == "done" {
					arcDone = true
				} else if jb.Status == "error" || jb.Status == "canceled" {
					t.Fatalf("async cloud archive job %s failed (%s): %s", jb.ID, jb.Status, jb.Error)
				}
				break
			}
		}
		if arcDone {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !arcDone {
		t.Fatalf("async cloud archive job %s did not finish in time", asyncResp.Job.ID)
	}
	c, raw = apiDo(t, ts, tok, http.MethodGet, base+"/api/archive-list?path=/async-bundle.zip", nil)
	if c != http.StatusOK || !strings.Contains(string(raw), "box/readme.txt") || !strings.Contains(string(raw), "box/picked.txt") {
		t.Fatalf("async archive-list verify failed (%d): %s", c, raw)
	}
}

func TestParseSingleByteRangeAndMediaMIME(t *testing.T) {
	s, e, partial, ok := parseSingleByteRange("bytes=10-19", 100)
	if !ok || !partial || s != 10 || e != 19 {
		t.Fatalf("range 10-19 got (%d,%d,%v,%v)", s, e, partial, ok)
	}
	s, e, partial, ok = parseSingleByteRange("bytes=50-", 100)
	if !ok || !partial || s != 50 || e != 99 {
		t.Fatalf("range 50- got (%d,%d,%v,%v)", s, e, partial, ok)
	}
	s, e, partial, ok = parseSingleByteRange("bytes=-25", 100)
	if !ok || !partial || s != 75 || e != 99 {
		t.Fatalf("range -25 got (%d,%d,%v,%v)", s, e, partial, ok)
	}
	_, _, _, ok = parseSingleByteRange("bytes=200-300", 100)
	if ok {
		t.Fatalf("expected invalid range 200-300")
	}
	if ct := guessDriveMediaMIME("movie.mp4", nil); ct != "video/mp4" {
		t.Fatalf("expected video/mp4, got %q", ct)
	}
	if ct := guessDriveMediaMIME("photo.webp", nil); ct != "image/webp" {
		t.Fatalf("expected image/webp, got %q", ct)
	}
}

func TestCrossDriveTransferPauseResumeCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	job := &driveTransferJob{
		ID:           "dt_test_ctrl",
		Mode:         "copy",
		Status:       "running",
		BytesTotal:   4096,
		CreatedAt:    time.Now(),
		lastResumeAt: time.Now(),
		lastSpeedT:   time.Now(),
		cancelFn:     cancel,
		Files: []*driveTransferFileItem{
			{ID: "f1", Name: "big.bin", Size: 4096, Status: "running"},
		},
	}
	job.pauseCond = sync.NewCond(&job.mu)

	if !job.pause() {
		t.Fatalf("expected pause() to succeed")
	}
	if snap := job.snapshot(); snap["status"] != "paused" {
		t.Fatalf("expected status=paused, got %v", snap["status"])
	}

	// Verify waitIfPaused blocks while paused and wakes immediately on resume()
	unblocked := make(chan error, 1)
	go func() {
		unblocked <- job.waitIfPaused(ctx)
	}()
	select {
	case err := <-unblocked:
		t.Fatalf("waitIfPaused should block while paused, got %v", err)
	case <-time.After(40 * time.Millisecond):
	}
	if !job.resume() {
		t.Fatalf("expected resume() to succeed")
	}
	select {
	case err := <-unblocked:
		if err != nil {
			t.Fatalf("expected nil after resume, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatalf("waitIfPaused did not wake after resume")
	}

	// Verify progress metering through transferProgressReader
	src := strings.NewReader(strings.Repeat("A", 2048))
	pr := &transferProgressReader{ctx: ctx, r: src, job: job, fi: job.Files[0]}
	got, err := io.ReadAll(pr)
	if err != nil || len(got) != 2048 {
		t.Fatalf("transferProgressReader read failed: len=%d err=%v", len(got), err)
	}
	if snap := job.snapshot(); snap["bytes_done"].(int64) != 2048 {
		t.Fatalf("expected bytes_done=2048, got %v", snap["bytes_done"])
	}

	// Verify pause -> cancel wakes blocked goroutine with context.Canceled
	if !job.pause() {
		t.Fatalf("expected second pause() to succeed")
	}
	canceledCh := make(chan error, 1)
	go func() {
		canceledCh <- job.waitIfPaused(ctx)
	}()
	time.Sleep(20 * time.Millisecond)
	if !job.cancel() {
		t.Fatalf("expected cancel() to succeed")
	}
	select {
	case err := <-canceledCh:
		if err == nil {
			t.Fatalf("expected context.Canceled after cancel()")
		}
	case <-time.After(time.Second):
		t.Fatalf("waitIfPaused did not wake after cancel()")
	}
	if snap := job.snapshot(); snap["status"] != "canceled" {
		t.Fatalf("expected status=canceled, got %v", snap["status"])
	}
}

type spyCloudFS struct {
	mu         sync.Mutex
	dirs       map[string]bool
	files      map[string][]byte
	mkdirCalls map[string]int
}

func newSpyCloudFS() *spyCloudFS {
	return &spyCloudFS{
		dirs:       map[string]bool{"": true},
		files:      make(map[string][]byte),
		mkdirCalls: make(map[string]int),
	}
}

func (s *spyCloudFS) List(_ context.Context, relPath string) ([]drive.CloudEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, _ := cleanCloudFMPath(relPath)
	if !s.dirs[clean] {
		return nil, fmt.Errorf("dir not found: %s", clean)
	}
	seen := make(map[string]bool)
	var out []drive.CloudEntry
	prefix := clean
	if prefix != "" {
		prefix += "/"
	}
	for d := range s.dirs {
		if d == "" || d == clean || !strings.HasPrefix(d, prefix) {
			continue
		}
		rest := strings.TrimPrefix(d, prefix)
		if !strings.Contains(rest, "/") && !seen[rest] {
			seen[rest] = true
			out = append(out, drive.CloudEntry{Name: rest, Path: d, IsDir: true})
		}
	}
	for f, b := range s.files {
		if !strings.HasPrefix(f, prefix) {
			continue
		}
		rest := strings.TrimPrefix(f, prefix)
		if !strings.Contains(rest, "/") && !seen[rest] {
			seen[rest] = true
			out = append(out, drive.CloudEntry{Name: rest, Path: f, IsDir: false, Size: int64(len(b))})
		}
	}
	return out, nil
}

func (s *spyCloudFS) Mkdir(_ context.Context, relPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, _ := cleanCloudFMPath(relPath)
	s.mkdirCalls[clean]++
	s.dirs[clean] = true
	return nil
}

func (s *spyCloudFS) OpenRead(_ context.Context, relPath string) (io.ReadCloser, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, _ := cleanCloudFMPath(relPath)
	b, ok := s.files[clean]
	if !ok {
		return nil, 0, fmt.Errorf("not found: %s", clean)
	}
	return io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
}

func (s *spyCloudFS) WriteFile(_ context.Context, relPath string, r io.Reader, _ int64) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, _ := cleanCloudFMPath(relPath)
	s.files[clean] = b
	return nil
}

func (s *spyCloudFS) Delete(_ context.Context, relPath string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clean, _ := cleanCloudFMPath(relPath)
	delete(s.files, clean)
	delete(s.dirs, clean)
	return nil
}

func TestEnsureCrossParentDirsDeduplicatesPrefixes(t *testing.T) {
	fs := newSpyCloudFS()
	fs.dirs["测试"] = true

	ensured := make(map[string]bool)
	markEnsuredDirPrefixes(ensured, "测试")

	paths := []string{
		"测试/03.jpg",
		"测试/xgent备份/cloudcone/a.zip",
		"测试/xgent备份/cloudcone/b.zip",
		"测试/xgent备份/other/c.txt",
	}
	for _, p := range paths {
		if err := ensureCrossParentDirs(context.Background(), fs, p, ensured); err != nil {
			t.Fatalf("ensureCrossParentDirs(%q): %v", p, err)
		}
	}

	if got := fs.mkdirCalls["测试"]; got != 0 {
		t.Fatalf("expected 0 Mkdir calls for pre-existing '测试', got %d", got)
	}
	if got := fs.mkdirCalls["测试/xgent备份"]; got != 1 {
		t.Fatalf("expected 1 Mkdir call for '测试/xgent备份', got %d", got)
	}
	if got := fs.mkdirCalls["测试/xgent备份/cloudcone"]; got != 1 {
		t.Fatalf("expected 1 Mkdir call for '测试/xgent备份/cloudcone', got %d", got)
	}
	if got := fs.mkdirCalls["测试/xgent备份/other"]; got != 1 {
		t.Fatalf("expected 1 Mkdir call for '测试/xgent备份/other', got %d", got)
	}
}

func TestCloudFMMkdirAndRenameRejectDuplicateNames(t *testing.T) {
	_, ts, tok := newTestMaster(t)
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	upDir := t.TempDir()
	mockDav := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav.Close()

	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "去重测试盘", "config": map[string]any{"url": mockDav.URL},
	})
	if code != http.StatusOK {
		t.Fatalf("create mount failed (%d): %s", code, raw)
	}
	var created struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &created)
	base := "/embed/drive/mount/" + created.Mount.ID

	// Duplicate mkdir should be rejected with 400
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/mkdir", map[string]any{"path": "/", "name": "dupdir"})
	if code != http.StatusOK {
		t.Fatalf("first mkdir failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/mkdir", map[string]any{"path": "/", "name": "dupdir"})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate mkdir, got %d: %s", code, raw)
	}

	// Duplicate rename should be rejected with 400
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/mkdir", map[string]any{"path": "/", "name": "otherdir"})
	if code != http.StatusOK {
		t.Fatalf("second mkdir failed (%d): %s", code, raw)
	}
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/rename", map[string]any{"path": "/otherdir", "newName": "dupdir"})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on rename collision, got %d: %s", code, raw)
	}
}

func TestDriveShelfCrossDeviceSyncAPI(t *testing.T) {
	_, ts, tok := newTestMaster(t)

	// 1. Empty initial state
	code, raw := apiDo(t, ts, tok, http.MethodGet, "/api/drive/shelf", nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"items":[]`) {
		t.Fatalf("initial shelf GET failed (%d): %s", code, raw)
	}

	// 2. PUT items + bookmarks (with duplicate entry to verify deduplication)
	nowMs := time.Now().UnixMilli()
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/drive/shelf", map[string]any{
		"updated_at": nowMs,
		"items": []map[string]any{
			{"mount_id": "m1", "mount_name": "GoogleDrive", "kind": "gdrive", "path": "/03.jpg", "name": "03.jpg", "size": 123},
			{"mount_id": "m1", "mount_name": "GoogleDrive", "kind": "gdrive", "path": "/03.jpg", "name": "03.jpg", "size": 123},
		},
		"bookmarks": []map[string]any{
			{"mount_id": "m1", "mount_name": "GoogleDrive", "path": "/xgent备份/cloudcone"},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("shelf PUT failed (%d): %s", code, raw)
	}
	var putRes struct {
		OK        bool `json:"ok"`
		UpdatedAt int64 `json:"updated_at"`
		Items     []map[string]any `json:"items"`
		Bookmarks []map[string]any `json:"bookmarks"`
	}
	_ = json.Unmarshal(raw, &putRes)
	if !putRes.OK || len(putRes.Items) != 1 || len(putRes.Bookmarks) != 1 || putRes.UpdatedAt <= 0 {
		t.Fatalf("unexpected shelf PUT response: %s", raw)
	}

	// 3. GET with since=updated_at returns lightweight unchanged payload
	code, raw = apiDo(t, ts, tok, http.MethodGet, fmt.Sprintf("/api/drive/shelf?since=%d", putRes.UpdatedAt), nil)
	if code != http.StatusOK || !strings.Contains(string(raw), `"unchanged":true`) {
		t.Fatalf("expected unchanged=true on since poll (%d): %s", code, raw)
	}

	// 4. Stale PUT with older updated_at must not overwrite newer server state
	code, raw = apiDo(t, ts, tok, http.MethodPut, "/api/drive/shelf", map[string]any{
		"updated_at": putRes.UpdatedAt - 1000,
		"items":      []map[string]any{},
	})
	if code != http.StatusOK || !strings.Contains(string(raw), `"stale":true`) || !strings.Contains(string(raw), "/03.jpg") {
		t.Fatalf("expected stale=true preserving newer items (%d): %s", code, raw)
	}
}

func TestDriveTransferSameDirMoveAndRepeatedCopyDedup(t *testing.T) {
	_, ts, tok := newTestMaster(t)
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "c"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a", "b"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}

	mockDav := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(root),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav.Close()

	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind": "webdav", "mount_name": "测试盘", "config": map[string]any{"url": mockDav.URL},
	})
	if code != http.StatusOK {
		t.Fatalf("create mount failed (%d): %s", code, raw)
	}
	var created struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &created)
	mid := created.Mount.ID

	waitJob := func(jobID string) map[string]any {
		t.Helper()
		for i := 0; i < 60; i++ {
			c, r := apiDo(t, ts, tok, http.MethodGet, "/api/drive/transfer?id="+jobID, nil)
			if c != http.StatusOK {
				t.Fatalf("GET transfer job failed (%d): %s", c, r)
			}
			var out struct {
				Job map[string]any `json:"job"`
			}
			_ = json.Unmarshal(r, &out)
			st, _ := out.Job["status"].(string)
			if st == "done" || st == "error" || st == "canceled" {
				return out.Job
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("job %s timed out", jobID)
		return nil
	}

	startXfr := func(destDir, mode string) string {
		t.Helper()
		c, r := apiDo(t, ts, tok, http.MethodPost, "/api/drive/transfer", map[string]any{
			"items": []map[string]any{
				{"mount_id": mid, "path": "/a/b", "name": "b", "is_dir": false, "size": 5},
			},
			"dest_mount_id": mid,
			"dest_dir":      destDir,
			"mode":          mode,
		})
		if c != http.StatusOK {
			t.Fatalf("POST /api/drive/transfer failed (%d): %s", c, r)
		}
		var out struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(r, &out)
		return out.JobID
	}

	// 1. Moving /a/b into /a MUST NOT rename b -> b (1)
	mvJob := waitJob(startXfr("/a", "move"))
	if mvJob["status"] != "error" {
		t.Fatalf("expected same-dir move to be rejected as no-op error, got %+v", mvJob)
	}
	if _, err := os.Stat(filepath.Join(root, "a", "b")); err != nil {
		t.Fatalf("source /a/b was unexpectedly moved/renamed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "a", "b (1)")); !os.IsNotExist(err) {
		t.Fatalf("same-dir move unexpectedly created /a/b (1)")
	}

	// 2. Copying /a/b into /a twice must produce b, b (1), b (2)
	for i := 0; i < 2; i++ {
		j := waitJob(startXfr("/a", "copy"))
		if j["status"] != "done" {
			t.Fatalf("copy #%d into /a failed: %+v", i+1, j)
		}
	}
	for _, want := range []string{"b", "b (1)", "b (2)"} {
		if _, err := os.Stat(filepath.Join(root, "a", want)); err != nil {
			t.Fatalf("expected /a/%s to exist: %v", want, err)
		}
	}

	// 3. Copying /a/b into /a/c/ three times (including back-to-back rapid fire) must produce b, b (1), b (2)
	j1 := startXfr("/a/c", "copy")
	if res := waitJob(j1); res["status"] != "done" {
		t.Fatalf("first copy into /a/c failed: %+v", res)
	}
	j2 := startXfr("/a/c", "copy")
	j3 := startXfr("/a/c", "copy")
	if r2 := waitJob(j2); r2["status"] != "done" {
		t.Fatalf("second copy into /a/c failed: %+v", r2)
	}
	if r3 := waitJob(j3); r3["status"] != "done" {
		t.Fatalf("third copy into /a/c failed: %+v", r3)
	}
	for _, want := range []string{"b", "b (1)", "b (2)"} {
		if _, err := os.Stat(filepath.Join(root, "a", "c", want)); err != nil {
			t.Fatalf("expected /a/c/%s to exist: %v", want, err)
		}
	}
}

func TestCloudDiskPayloadModes(t *testing.T) {
	const gib = uint64(1 << 30)

	// 1. Google Drive where all used bytes are in Drive (merged clean text, no "其他")
	gdMount := &storage.DriveMountRecord{Kind: "gdrive", MountName: "GoogleDrive"}
	gdAll := cloudDiskPayload(gdMount, drive.CloudQuota{
		Used:         7 * gib,
		DriveUsed:    7 * gib,
		HasDriveUsed: true,
		Total:        15 * gib,
	})
	if gdAll["storageMode"] != "cloud_quota" {
		t.Fatalf("expected cloud_quota mode, got %v", gdAll["storageMode"])
	}
	if gdAll["other"].(int64) != 0 {
		t.Fatalf("expected other=0 when usageInDrive==usage, got %v", gdAll["other"])
	}
	gdAllSummary := gdAll["summaryText"].(string)
	if strings.Contains(gdAllSummary, "其他") || gdAllSummary != "已用 7.0 GB / 可用 8.0 GB / 总 15.0 GB" {
		t.Fatalf("unexpected Google Drive summaryText (no other): %q", gdAllSummary)
	}

	// 2. Google Drive with Drive + Gmail/Photos split: top bar stays merged ("已用 / 可用 / 总"),
	// while breakdown remains available in rootSize/other/summaryTitle
	gdMixed := cloudDiskPayload(gdMount, drive.CloudQuota{
		Used:         7 * gib,
		DriveUsed:    2 * gib,
		HasDriveUsed: true,
		Total:        15 * gib,
	})
	if gdMixed["rootSize"].(int64) != int64(2*gib) || gdMixed["other"].(int64) != int64(5*gib) || gdMixed["free"].(int64) != int64(8*gib) {
		t.Fatalf("unexpected Google Drive split: root=%v other=%v free=%v", gdMixed["rootSize"], gdMixed["other"], gdMixed["free"])
	}
	gdMixedSummary := gdMixed["summaryText"].(string)
	if strings.Contains(gdMixedSummary, "其他") || gdMixedSummary != "已用 7.0 GB / 可用 8.0 GB / 总 15.0 GB" {
		t.Fatalf("unexpected Google Drive mixed summaryText: %q", gdMixedSummary)
	}
	gdMixedTitle := gdMixed["summaryTitle"].(string)
	if !strings.Contains(gdMixedTitle, "邮箱/相册等 5.0 GB") {
		t.Fatalf("expected Gmail/Photos breakdown in summaryTitle, got %q", gdMixedTitle)
	}

	// 3. Cloudflare R2 monthly free tier (within 10 GB)
	r2Mount := &storage.DriveMountRecord{Kind: "s3", MountName: "cf-drive-r2"}
	r2Under := cloudDiskPayload(r2Mount, drive.CloudQuota{
		Used:       0,
		Total:      10 * gib,
		IsFreeTier: true,
	})
	if r2Under["storageMode"] != "free_tier" || r2Under["isFreeTier"] != true {
		t.Fatalf("expected free_tier mode for R2, got %+v", r2Under)
	}
	r2UnderSummary := r2Under["summaryText"].(string)
	if !strings.Contains(r2UnderSummary, "已存 0 B") || !strings.Contains(r2UnderSummary, "月免费额度 10.0 GB") || strings.Contains(r2UnderSummary, "其他") || strings.Contains(r2UnderSummary, "总 10.0 GB") {
		t.Fatalf("unexpected R2 under-quota summaryText: %q", r2UnderSummary)
	}

	// 4. Cloudflare R2 monthly free tier (exceeded 10 GB)
	r2Over := cloudDiskPayload(r2Mount, drive.CloudQuota{
		Used:       12 * gib,
		Total:      10 * gib,
		IsFreeTier: true,
	})
	r2OverSummary := r2Over["summaryText"].(string)
	if !strings.Contains(r2OverSummary, "已存 12.0 GB") || !strings.Contains(r2OverSummary, "超月免费额度 10.0 GB") {
		t.Fatalf("unexpected R2 over-quota summaryText: %q", r2OverSummary)
	}

	// 5. Generic S3 without quota (no fixed capacity)
	s3Mount := &storage.DriveMountRecord{Kind: "s3", MountName: "aws-s3"}
	s3Elastic := cloudDiskPayload(s3Mount, drive.CloudQuota{})
	if s3Elastic["storageMode"] != "elastic" {
		t.Fatalf("expected elastic mode for generic S3, got %v", s3Elastic["storageMode"])
	}
	s3Summary := s3Elastic["summaryText"].(string)
	if !strings.Contains(s3Summary, "无固定容量") || strings.Contains(s3Summary, "总 0") {
		t.Fatalf("unexpected generic S3 summaryText: %q", s3Summary)
	}

	// 6. Attached server disk (node_dir) with upgraded Agent RootSize=0, partition other=3.2GB
	ndMount := &storage.DriveMountRecord{Kind: "node_dir", MountName: "Azure东京-data"}
	ndEmpty := cloudDiskPayload(ndMount, drive.CloudQuota{
		Used:         3452669952, // ~3.2 GB (ext4 reserved)
		DriveUsed:    0,
		HasDriveUsed: true,
		Total:        67316002816, // ~62.7 GB
	})
	if ndEmpty["storageMode"] != "node_disk" || ndEmpty["hasDriveUsed"] != true {
		t.Fatalf("expected node_disk mode with hasDriveUsed=true, got %+v", ndEmpty)
	}
	ndEmptySummary := ndEmpty["summaryText"].(string)
	if !strings.Contains(ndEmptySummary, "网盘文件 0 B") || !strings.Contains(ndEmptySummary, "其他 3.2 GB") || !strings.Contains(ndEmptySummary, "可用 59.5 GB") || !strings.Contains(ndEmptySummary, "总 62.7 GB") {
		t.Fatalf("unexpected node_dir empty summaryText: %q", ndEmptySummary)
	}

	// 7. Attached server disk (node_dir) with older Agent lacking HasRootSize -> graceful fallback
	ndLegacy := cloudDiskPayload(ndMount, drive.CloudQuota{
		Used:         3452669952,
		HasDriveUsed: false,
		Total:        67316002816,
	})
	if ndLegacy["storageMode"] != "node_disk" || ndLegacy["hasDriveUsed"] != false {
		t.Fatalf("expected node_disk legacy fallback, got %+v", ndLegacy)
	}
	ndLegacySummary := ndLegacy["summaryText"].(string)
	if strings.Contains(ndLegacySummary, "其他") || !strings.Contains(ndLegacySummary, "已用 3.2 GB") {
		t.Fatalf("unexpected node_dir legacy summaryText: %q", ndLegacySummary)
	}
}

func TestCloudArchiveConcurrentPackAndStore(t *testing.T) {
	_, ts, tok := newTestMaster(t)
	drive.AllowPrivateEndpointsForTest = true
	defer func() { drive.AllowPrivateEndpointsForTest = false }()

	upDir := t.TempDir()
	mockDav := httptest.NewServer(&webdav.Handler{
		FileSystem: webdav.Dir(upDir),
		LockSystem: webdav.NewMemLS(),
	})
	defer mockDav.Close()

	// Seed 12 files across nested dirs (mix of compressible .txt and pre-compressed .jpg)
	_ = os.MkdirAll(filepath.Join(upDir, "album", "sub"), 0755)
	wantFiles := map[string]string{}
	for i := 0; i < 6; i++ {
		txtName := fmt.Sprintf("note_%d.txt", i)
		txtBody := strings.Repeat(fmt.Sprintf("hello-line-%d-", i), 200)
		_ = os.WriteFile(filepath.Join(upDir, "album", txtName), []byte(txtBody), 0644)
		wantFiles["album/"+txtName] = txtBody

		jpgName := fmt.Sprintf("pic_%d.jpg", i)
		jpgBody := fmt.Sprintf("\xff\xd8\xff-fake-jpeg-%d", i)
		_ = os.WriteFile(filepath.Join(upDir, "album", "sub", jpgName), []byte(jpgBody), 0644)
		wantFiles["album/sub/"+jpgName] = jpgBody
	}

	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind":       "webdav",
		"mount_name": "并发压缩测试",
		"config":     map[string]any{"url": mockDav.URL},
	})
	if code != http.StatusOK {
		t.Fatalf("create mount failed (%d): %s", code, raw)
	}
	var created struct {
		Mount storage.DriveMountRecord `json:"mount"`
	}
	_ = json.Unmarshal(raw, &created)
	base := "/embed/drive/mount/" + created.Mount.ID

	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/archive", map[string]any{
		"sources": []string{"/album"},
		"dest":    "/",
		"name":    "album_fast.zip",
		"async":   false,
	})
	if code != http.StatusOK {
		t.Fatalf("archive failed (%d): %s", code, raw)
	}

	zipBytes, err := os.ReadFile(filepath.Join(upDir, "album_fast.zip"))
	if err != nil {
		t.Fatalf("read generated zip failed: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open generated zip failed: %v", err)
	}
	if len(zr.File) != len(wantFiles) {
		t.Fatalf("expected %d zip entries, got %d", len(wantFiles), len(zr.File))
	}
	for _, zf := range zr.File {
		want, ok := wantFiles[zf.Name]
		if !ok {
			t.Fatalf("unexpected zip entry: %s", zf.Name)
		}
		if strings.HasSuffix(zf.Name, ".jpg") && zf.Method != zip.Store {
			t.Fatalf("expected .jpg entry %s to use zip.Store, got method %d", zf.Name, zf.Method)
		}
		if strings.HasSuffix(zf.Name, ".txt") && zf.Method != zip.Deflate {
			t.Fatalf("expected .txt entry %s to use zip.Deflate, got method %d", zf.Name, zf.Method)
		}
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open zip entry %s failed: %v", zf.Name, err)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != want {
			t.Fatalf("entry %s content mismatch", zf.Name)
		}
	}
}
