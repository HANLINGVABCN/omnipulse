package master

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/agent"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func TestNodeDirDriveMountLiveE2E(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	srv, ts, tok := newTestMaster(t)

	if err := srv.store.ProvisionNode(srv.cfg.TenantID, "vps-nodedir-e2e", "agent", "Azure东京", nil, "sec-nodedir-e2e", "", time.Time{}, nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agCfg := &config.AgentConfig{
		NodeID:    "vps-nodedir-e2e",
		NodeAlias: "Azure东京",
		Master: config.AgentMasterConfig{
			URL:                  wsURL,
			Secret:               "sec-nodedir-e2e",
			HeartbeatIntervalSec: 2,
			ReconnectMinSec:      1,
			ReconnectMaxSec:      3,
		},
		Storage: config.AgentStorageConfig{DataDir: t.TempDir()},
	}
	agCfg.ApplyDefaults()
	ag, err := agent.New(agCfg, agent.Options{
		Version:            "1.0.73-test",
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		InsecureSkipVerify: true,
		FirewallDriver:     &firewall.MockDriver{},
	})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	agCtx, agCancel := context.WithCancel(context.Background())
	agDone := make(chan struct{})
	go func() {
		defer close(agDone)
		_ = ag.Run(agCtx)
	}()
	defer func() {
		agCancel()
		select {
		case <-agDone:
		case <-time.After(3 * time.Second):
		}
		time.Sleep(60 * time.Millisecond)
	}()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.IsNodeOnline("vps-nodedir-e2e") {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !srv.hub.IsNodeOnline("vps-nodedir-e2e") {
		t.Fatalf("agent failed to connect to master")
	}

	extraDiskDir := t.TempDir()
	seedContent := "0123456789abcdef-azure-extra-disk"
	if err := os.WriteFile(filepath.Join(extraDiskDir, "seed.txt"), []byte(seedContent), 0o644); err != nil {
		t.Fatalf("write seed: %v", err)
	}

	// 1. Validation rejects blocked path and unknown node
	badCode, _ := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind":       "node_dir",
		"mount_name": "非法系统盘",
		"config":     map[string]any{"node_id": "vps-nodedir-e2e", "root_path": "/"},
	})
	if badCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for root /, got %d", badCode)
	}
	badNodeCode, _ := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind":       "node_dir",
		"mount_name": "不存在节点",
		"config":     map[string]any{"node_id": "node-missing", "root_path": extraDiskDir},
	})
	if badNodeCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown node, got %d", badNodeCode)
	}

	// 2. Create node_dir mount
	code, raw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts", map[string]any{
		"kind":       "node_dir",
		"mount_name": "Azure东京-data",
		"config":     map[string]any{"node_id": "vps-nodedir-e2e", "root_path": extraDiskDir},
	})
	if code != http.StatusOK {
		t.Fatalf("create node_dir mount failed (%d): %s", code, raw)
	}
	var created struct {
		Mount driveMountDTO `json:"mount"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode created mount: %v", err)
	}
	if created.Mount.Kind != "node_dir" || created.Mount.NodeID != "vps-nodedir-e2e" || created.Mount.RootDir != extraDiskDir {
		t.Fatalf("unexpected created DTO: %+v", created.Mount)
	}
	if created.Mount.DiskTotal == 0 {
		t.Fatalf("expected non-zero DiskTotal for online node_dir mount, got %+v", created.Mount)
	}
	mountID := created.Mount.ID

	// 3. Test endpoint verifies directory & quota
	tCode, tRaw := apiDo(t, ts, tok, http.MethodPost, "/api/drive/mounts/"+mountID+"/test", nil)
	if tCode != http.StatusOK || !strings.Contains(string(tRaw), `"ok":true`) {
		t.Fatalf("test mount failed (%d): %s", tCode, tRaw)
	}

	// 4. Embedded File Manager API: list, upload, HTTP Range download, native copy, delete
	base := "/embed/drive/mount/" + mountID
	lCode, lRaw := apiDo(t, ts, tok, http.MethodGet, base+"/api/list?path=/", nil)
	if lCode != http.StatusOK || !strings.Contains(string(lRaw), "seed.txt") {
		t.Fatalf("embed list failed (%d): %s", lCode, lRaw)
	}

	// Upload via external FS endpoint
	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/drive/mounts/"+mountID+"/fs/upload?path=sub/uploaded.txt", bytes.NewReader([]byte("uploaded-body")))
	upReq.Header.Set("Authorization", "Bearer "+tok)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatalf("upload failed: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 upload, got %d", upResp.StatusCode)
	}
	gotUploaded, err := os.ReadFile(filepath.Join(extraDiskDir, "sub", "uploaded.txt"))
	if err != nil || string(gotUploaded) != "uploaded-body" {
		t.Fatalf("uploaded file mismatch: %q err=%v", string(gotUploaded), err)
	}

	// HTTP 206 Range streaming download
	rReq, _ := http.NewRequest(http.MethodGet, ts.URL+base+"/api/download?path=/seed.txt", nil)
	rReq.Header.Set("Authorization", "Bearer "+tok)
	rReq.Header.Set("Range", "bytes=10-15")
	rResp, err := http.DefaultClient.Do(rReq)
	if err != nil {
		t.Fatalf("range download failed: %v", err)
	}
	rBytes, _ := io.ReadAll(rResp.Body)
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusPartialContent || string(rBytes) != "abcdef" {
		t.Fatalf("expected 206 'abcdef', got %d %q", rResp.StatusCode, string(rBytes))
	}

	// 5. Independent WebDAV PUT & GET on /drive-id/<id>/webdav/dav.txt (scoped to WebDAV/ subfolder)
	davPut, _ := http.NewRequest(http.MethodPut, ts.URL+"/drive-id/"+mountID+"/webdav/dav.txt", bytes.NewReader([]byte("webdav-payload")))
	davPut.Header.Set("Authorization", "Bearer "+tok)
	davPutResp, err := http.DefaultClient.Do(davPut)
	if err != nil {
		t.Fatalf("webdav PUT failed: %v", err)
	}
	_ = davPutResp.Body.Close()
	if davPutResp.StatusCode != http.StatusCreated && davPutResp.StatusCode != http.StatusNoContent && davPutResp.StatusCode != http.StatusOK {
		t.Fatalf("expected webdav PUT 201/204, got %d", davPutResp.StatusCode)
	}
	davReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/drive-id/"+mountID+"/webdav/dav.txt", nil)
	davReq.Header.Set("Authorization", "Bearer "+tok)
	davResp, err := http.DefaultClient.Do(davReq)
	if err != nil {
		t.Fatalf("webdav GET failed: %v", err)
	}
	davBytes, _ := io.ReadAll(davResp.Body)
	_ = davResp.Body.Close()
	if davResp.StatusCode != http.StatusOK || string(davBytes) != "webdav-payload" {
		t.Fatalf("expected webdav 200 'webdav-payload', got %d %q", davResp.StatusCode, string(davBytes))
	}
	if rawOnDisk, err := os.ReadFile(filepath.Join(extraDiskDir, "WebDAV", "dav.txt")); err != nil || string(rawOnDisk) != "webdav-payload" {
		t.Fatalf("expected file inside extraDiskDir/WebDAV/dav.txt, got %q err=%v", string(rawOnDisk), err)
	}

	// 6. Unmount must NOT delete real files on disk
	dCode, dRaw := apiDo(t, ts, tok, http.MethodDelete, "/api/drive/mounts/"+mountID, nil)
	if dCode != http.StatusOK {
		t.Fatalf("unmount failed (%d): %s", dCode, dRaw)
	}
	if _, err := os.Stat(filepath.Join(extraDiskDir, "seed.txt")); err != nil {
		t.Fatalf("unmount must never delete real disk files: %v", err)
	}

	// Confirm storage mount is gone
	if m, _ := srv.store.GetDriveMountByID(mountID); m != nil {
		t.Fatalf("expected mount %s deleted from db, still got %+v", mountID, m)
	}
	_ = storage.DriveMountRecord{}
}
