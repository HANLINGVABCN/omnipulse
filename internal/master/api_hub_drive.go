package master

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// --- Multi-Machine Drive Handlers (WSS RPC) ---

func (s *Server) handleDriveNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	insts, _ := s.store.ListDriveInstances()
	dMap := make(map[string]storage.DriveInstanceRecord, len(insts))
	for _, d := range insts {
		dMap[d.NodeID] = d
	}
	type item struct {
		NodeID            string               `json:"node_id"`
		Alias             string               `json:"alias"`
		NodeStatus        string               `json:"node_status"`
		Enabled           bool                 `json:"enabled"`
		RootDir           string               `json:"root_dir"`
		WebDAVEnabled     bool                 `json:"webdav_enabled"`
		Status            string               `json:"status"`
		DiskUsed          uint64               `json:"disk_used"`
		DiskTotal         uint64               `json:"disk_total"`
		FileCount         int                  `json:"file_count"`
		EffectiveRootDir  string               `json:"effective_root_dir,omitempty"`
		FallbackUsed      bool                 `json:"fallback_used,omitempty"`
		WebDAVOn          bool                 `json:"webdav_on"`
		WebDAVAddr        string               `json:"webdav_addr,omitempty"`
		WebDAVWaitingMesh bool                 `json:"webdav_waiting_mesh,omitempty"`
		LastErr           string               `json:"last_err,omitempty"`
		PrivilegeTier     string               `json:"privilege_tier,omitempty"`
		SysMetrics        *protocol.SysMetrics `json:"sys_metrics,omitempty"`
	}
	out := make([]item, 0)
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		d, ok := dMap[n.ID]
		root := d.RootDir
		if !ok || root == "" {
			root = "/srv/omnipulse-drive"
		}
		st := d.Status
		if st == "" {
			st = "stopped"
		}
		out = append(out, item{
			NodeID: n.ID, Alias: n.Alias, NodeStatus: n.Status,
			Enabled: d.Enabled, RootDir: root, WebDAVEnabled: d.WebDAVEnabled,
			Status: st, DiskUsed: d.DiskUsed, DiskTotal: d.DiskTotal, FileCount: d.FileCount,
			EffectiveRootDir: func() string {
				if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil && rt.Drive.RootDir != "" {
					return rt.Drive.RootDir
				}
				return root
			}(),
			FallbackUsed: func() bool {
				if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil {
					return rt.Drive.FallbackUsed
				}
				return false
			}(),
			WebDAVOn: func() bool {
				if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil {
					return rt.Drive.WebDAVOn
				}
				return false
			}(),
			WebDAVAddr: func() string {
				if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil {
					return rt.Drive.WebDAVAddr
				}
				return ""
			}(),
			WebDAVWaitingMesh: func() bool {
				if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil {
					return rt.Drive.WebDAVWaitingMesh
				}
				return false
			}(),
			LastErr: func() string {
				if rt := s.hub.NodeRuntime(n.ID); rt.Drive != nil {
					return rt.Drive.LastErr
				}
				return ""
			}(),
			PrivilegeTier: n.PrivilegeTier, SysMetrics: n.SysMetrics,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDriveNodeToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/drive/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || (parts[1] != "toggle" && parts[1] != "config") {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	var req struct {
		Enabled       bool   `json:"enabled"`
		RootDir       string `json:"root_dir"`
		WebDAVEnabled bool   `json:"webdav_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.RootDir) == "" {
		req.RootDir = "/srv/omnipulse-drive"
	}
	rec := storage.DriveInstanceRecord{
		NodeID: nodeID, Enabled: req.Enabled, RootDir: strings.TrimSpace(req.RootDir), WebDAVEnabled: req.WebDAVEnabled, Status: "stopped",
	}
	if req.Enabled {
		rec.Status = "running"
	}
	if err := s.store.UpsertDriveInstance(rec); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	caps := node.Capabilities
	caps.Drive = req.Enabled
	_ = s.store.SetNodeCapabilities(s.cfg.TenantID, nodeID, caps, node.ProtectedLock, "", node.SSHPort, node.SSHUser)
	_ = s.hub.PushDriveNode(nodeID)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDriveOps(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/drive/")
	parts := strings.SplitN(strings.Trim(rest, "/"), "/", 3)
	if len(parts) < 2 {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]
	op := parts[1]
	if len(parts) == 3 {
		op = parts[1] + "/" + parts[2]
	}

	callRPC := func(method string, params map[string]string, body []byte) (protocol.RPCResponsePayload, bool) {
		var b64 string
		if len(body) > 0 {
			b64 = base64.StdEncoding.EncodeToString(body)
		}
		resp, err := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
			Service: "drive", Method: method, Params: params, BodyBase64: b64,
		})
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
			return resp, false
		}
		if !resp.OK {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": resp.Error})
			return resp, false
		}
		return resp, true
	}

	replyRPCJSON := func(resp protocol.RPCResponsePayload) {
		raw, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}

	switch op {
	case "list":
		if resp, ok := callRPC("list", map[string]string{"path": r.URL.Query().Get("path")}, nil); ok {
			replyRPCJSON(resp)
		}
	case "mkdir":
		var req struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("mkdir", map[string]string{"path": req.Path}, nil); ok {
			replyRPCJSON(resp)
		}
	case "text":
		if resp, ok := callRPC("read_text", map[string]string{"path": r.URL.Query().Get("path")}, nil); ok {
			replyRPCJSON(resp)
		}
	case "save-text":
		var req struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("save_text", map[string]string{"path": req.Path}, []byte(req.Content)); ok {
			replyRPCJSON(resp)
		}
	case "create-speed":
		var req struct {
			Path       string `json:"path"`
			SizeMB     int    `json:"size_mb"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("create_speed", map[string]string{
			"path":        req.Path,
			"size_mb":     strconv.Itoa(req.SizeMB),
			"ttl_minutes": strconv.Itoa(req.TTLMinutes),
		}, nil); ok {
			replyRPCJSON(resp)
		}
	case "upload":
		relPath := r.URL.Query().Get("path")
		overwrite := r.URL.Query().Get("overwrite")
		raw, err := io.ReadAll(io.LimitReader(r.Body, 20*1024*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		const chunkSize = 512 * 1024
		var finalResp protocol.RPCResponsePayload
		if len(raw) == 0 {
			resp, ok := callRPC("upload_chunk", map[string]string{"path": relPath, "offset": "0", "overwrite": overwrite}, nil)
			if !ok {
				return
			}
			finalResp = resp
		} else {
			for off := 0; off < len(raw); off += chunkSize {
				end := off + chunkSize
				if end > len(raw) {
					end = len(raw)
				}
				resp, ok := callRPC("upload_chunk", map[string]string{
					"path":      relPath,
					"offset":    strconv.Itoa(off),
					"overwrite": overwrite,
				}, raw[off:end])
				if !ok {
					return
				}
				finalResp = resp
				// Use returned unique rel_path for subsequent chunks so we keep writing the same auto-renamed file!
				if body, dErr := base64.StdEncoding.DecodeString(resp.BodyBase64); dErr == nil {
					var obj map[string]string
					if json.Unmarshal(body, &obj) == nil && obj["rel_path"] != "" {
						relPath = obj["rel_path"]
					}
				}
			}
		}
		replyRPCJSON(finalResp)

	case "download":
		s.streamDriveFile(w, r, nodeID, r.URL.Query().Get("path"))
	case "rename":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("rename", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	case "copy":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("copy", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	case "move":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("move", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	case "delete":
		var req struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("delete", map[string]string{"path": req.Path}, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash":
		if resp, ok := callRPC("trash_list", nil, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash/restore":
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("trash_restore", map[string]string{"id": req.ID}, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash/purge":
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("trash_purge", map[string]string{"id": req.ID}, nil); ok {
			replyRPCJSON(resp)
		}
	case "trash/empty":
		if resp, ok := callRPC("trash_empty", nil, nil); ok {
			replyRPCJSON(resp)
		}
	case "compress":
		var req struct {
			Paths []string `json:"paths"`
			Out   string   `json:"out"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		rawPaths, _ := json.Marshal(req.Paths)
		if resp, ok := callRPC("compress", map[string]string{"paths_json": string(rawPaths), "out": req.Out}, nil); ok {
			replyRPCJSON(resp)
		}
	case "extract":
		var req struct{ Src, Dst string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if resp, ok := callRPC("extract", map[string]string{"src": req.Src, "dst": req.Dst}, nil); ok {
			replyRPCJSON(resp)
		}
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) streamDriveFile(w http.ResponseWriter, r *http.Request, nodeID, relPath string) {
	filename := filepath.Base(relPath)
	if filename == "" || filename == "." {
		filename = "download.bin"
	}
	var offset int64
	const chunkSize = 1024 * 1024
	wroteHeader := false
	for {
		resp, err := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
			Service: "drive",
			Method:  "download_chunk",
			Params: map[string]string{
				"path":   relPath,
				"offset": strconv.FormatInt(offset, 10),
				"length": strconv.Itoa(chunkSize),
			},
		})
		if err != nil {
			if !wroteHeader {
				http.Error(w, err.Error(), http.StatusBadGateway)
			}
			return
		}
		if !resp.OK {
			if !wroteHeader {
				http.Error(w, resp.Error, http.StatusNotFound)
			}
			return
		}
		chunk, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
		if err != nil {
			return
		}
		if !wroteHeader {
			safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(filename)
			if safeFN == "" || safeFN == "." {
				safeFN = "download.bin"
			}
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeFN))
			w.Header().Set("Content-Type", "application/octet-stream")
			if ts := resp.Meta["total_size"]; ts != "" {
				w.Header().Set("Content-Length", ts)
			}
			w.WriteHeader(http.StatusOK)
			wroteHeader = true
		}
		if len(chunk) > 0 {
			if _, wErr := w.Write(chunk); wErr != nil {
				return
			}
			offset += int64(len(chunk))
		}
		total, _ := strconv.ParseInt(resp.Meta["total_size"], 10, 64)
		if len(chunk) == 0 || (total > 0 && offset >= total) || len(chunk) < chunkSize {
			return
		}
	}
}

func (s *Server) handleDriveShares(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		incDel := r.URL.Query().Get("deleted") == "1"
		items, err := s.store.ListDriveShares(incDel)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		var req struct {
			NodeID     string `json:"node_id"`
			RelPath    string `json:"rel_path"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.NodeID == "" || req.RelPath == "" {
			http.Error(w, "node_id and rel_path required", http.StatusBadRequest)
			return
		}
		cleanRel, relOK := cleanCloudFMPath(req.RelPath)
		if !relOK || cleanRel == "" {
			http.Error(w, "invalid rel_path", http.StatusBadRequest)
			return
		}
		req.RelPath = cleanRel
		tok, _ := security.GenerateSecretHex(12)
		var exp *time.Time
		if req.TTLMinutes > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute)
			exp = &t
		}
		rec := storage.DriveShareRecord{Token: tok, NodeID: req.NodeID, RelPath: req.RelPath, ExpiresAt: exp}
		if err := s.store.CreateDriveShare(rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		base := s.resolvePublicBaseURL(r)
		writeJSON(w, http.StatusCreated, map[string]any{
			"token": tok,
			"url":   strings.TrimRight(base, "/") + "/s/" + tok,
		})
	case http.MethodDelete:
		tok := r.URL.Query().Get("token")
		if tok == "" {
			http.Error(w, "token required", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("purge") == "1" {
			_ = s.store.PurgeDriveShare(tok)
		} else if r.URL.Query().Get("restore") == "1" {
			_ = s.store.RestoreDriveShare(tok)
		} else {
			_ = s.store.SoftDeleteDriveShare(tok)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePublicDriveShare(w http.ResponseWriter, r *http.Request) {
	rawTail := strings.TrimPrefix(r.URL.Path, "/s/")
	tok := strings.TrimSpace(strings.SplitN(rawTail, "/", 2)[0])
	if tok == "" {
		http.Error(w, "404 Share not found", http.StatusNotFound)
		return
	}
	sh, err := s.store.GetDriveShare(tok)
	if err == nil && sh != nil {
		if sh.DeletedAt != nil {
			if s.guard != nil {
				c := s.guard.ExtractClient(r)
				s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "外链分享短码探测失败")
			}
			http.Error(w, "404 Share not found", http.StatusNotFound)
			return
		}
		if sh.ExpiresAt != nil && time.Now().UTC().After(*sh.ExpiresAt) {
			http.Error(w, "410 Share expired", http.StatusGone)
			return
		}
		ip := r.RemoteAddr
		if s.guard != nil {
			ip = s.guard.ExtractClient(r).IP
		}
		_ = s.store.RecordDriveShareAccess(tok, ip, r.UserAgent())
		s.streamDriveFile(w, r, sh.NodeID, sh.RelPath)
		return
	}
	if s.tryServePublicCloudShare(w, r, tok) {
		return
	}
	if s.guard != nil {
		c := s.guard.ExtractClient(r)
		s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "外链分享短码探测失败")
	}
	http.Error(w, "404 Share not found", http.StatusNotFound)
}
