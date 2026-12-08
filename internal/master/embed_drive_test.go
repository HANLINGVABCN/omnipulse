package master

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	code, raw = apiDo(t, ts, tok, http.MethodPost, base+"/api/delete", map[string]any{"paths": []string{"/docs/chunked.bin"}})
	if code != http.StatusOK {
		t.Fatalf("delete failed (%d): %s", code, raw)
	}
}
