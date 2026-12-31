package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"golang.org/x/net/webdav"
)

// Service runs on each Agent to handle Drive WSS RPC calls, the embedded webdav-filemanager Python app, and optional private-network WebDAV serving.
type Service struct {
	dataDir string
	logger  *slog.Logger

	mu             sync.Mutex
	fs             *FS
	extraFS        map[string]*FS
	cfg            *protocol.DriveAgentConfig
	requestedRoot  string
	fallbackUsed   bool
	davSrv         *http.Server
	davAddr        string
	davWaitingMesh bool
	meshStateKnown bool
	meshRunning    bool
	meshIP         string
	meshRPCToken   string
	lastErr        string

	fmCmd      *exec.Cmd
	fmCancel   context.CancelFunc
	fmPort     int
	fmRoot     string
	fmAuthHdr  string
	fmHTTP     *http.Client
	rpcLockSys webdav.LockSystem
}

const (
	MeshRPCPath   = "/__op_mesh_rpc"
	MeshRPCHeader = "X-OmniPulse-Mesh-RPC"
	// WebDAVSubDir is the dedicated folder under each drive root for all WebDAV files.
	WebDAVSubDir = "WebDAV"
)

func ensureWebDAVDir(root string) (string, error) {
	davDir := filepath.Join(root, WebDAVSubDir)
	if err := os.MkdirAll(davDir, 0o755); err != nil {
		return "", err
	}
	return davDir, nil
}

// MeshRPCToken derives the shared secret header token used strictly between Master and Agent
// when Drive RPC falls back over the encrypted EasyTier private mesh listener.
func MeshRPCToken(nodeSecret string) string {
	s := strings.TrimSpace(nodeSecret)
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s + "|omnipulse-drive-mesh-rpc"))
	return hex.EncodeToString(sum[:])
}

func NewService(dataDir string, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{dataDir: dataDir, logger: logger, rpcLockSys: webdav.NewMemLS()}
}

func (s *Service) SetMeshRPCSecret(nodeSecret string) {
	s.mu.Lock()
	s.meshRPCToken = MeshRPCToken(nodeSecret)
	s.mu.Unlock()
}

func hasLocalIP(ipStr string) bool {
	target := net.ParseIP(strings.TrimSpace(ipStr))
	if target == nil {
		return false
	}
	if target.IsLoopback() || target.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && ip.Equal(target) {
			return true
		}
	}
	return false
}

func (s *Service) Apply(ctx context.Context, cfg *protocol.DriveAgentConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg == nil || !cfg.Enabled {
		s.stopWebDAVLocked()
		s.stopFileManagerLocked()
		s.cfg = cfg
		s.fs = nil
		s.requestedRoot = ""
		s.fallbackUsed = false
		s.davWaitingMesh = false
		s.lastErr = ""
		return nil
	}

	root := strings.TrimSpace(cfg.RootDir)
	if root == "" {
		root = "/srv/omnipulse-drive"
	}
	if s.fs == nil || s.requestedRoot != root {
		fallbackUsed := false
		trashDir := ""
		if s.dataDir != "" {
			trashDir = filepath.Join(s.dataDir, "drive-trash")
		}
		f, err := NewFSWithTrash(root, trashDir)
		if err != nil && s.dataDir != "" {
			fallback := filepath.Join(s.dataDir, "drive")
			if f2, err2 := NewFSWithTrash(fallback, trashDir); err2 == nil {
				s.logger.Warn("drive root permission denied, using fallback data dir", "requested", root, "effective", f2.RootDir())
				f = f2
				fallbackUsed = true
				err = nil
			}
		}
		if err != nil {
			s.lastErr = err.Error()
			return err
		}
		s.fs = f
		s.requestedRoot = root
		s.fallbackUsed = fallbackUsed
	}
	// Automatically ensure dedicated WebDAV folder exists under the drive root.
	if _, dErr := ensureWebDAVDir(s.fs.RootDir()); dErr != nil {
		s.logger.Warn("ensure WebDAV folder warning", "root", s.fs.RootDir(), "error", dErr)
	}
	cp := *cfg
	s.cfg = &cp
	s.lastErr = ""

	if err := s.ensureFileManagerLocked(ctx, s.fs.RootDir()); err != nil {
		s.lastErr = err.Error()
		s.logger.Warn("webdav-filemanager start warning", "error", err)
	}

	s.reconcileWebDAVLocked()
	return nil
}

// ReconcileWebDAV updates private WebDAV serving based on live EasyTier mesh readiness and local interface IPs.
func (s *Service) ReconcileWebDAV(meshRunning bool, meshIP string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.meshStateKnown = true
	s.meshRunning = meshRunning
	s.meshIP = strings.TrimSpace(meshIP)
	s.reconcileWebDAVLocked()
}

func (s *Service) reconcileWebDAVLocked() {
	if s.cfg == nil || !s.cfg.Enabled || s.fs == nil || !s.cfg.WebDAVEnabled {
		s.stopWebDAVLocked()
		s.davWaitingMesh = false
		return
	}
	if s.meshStateKnown && !s.meshRunning {
		s.stopWebDAVLocked()
		s.davWaitingMesh = true
		return
	}
	bindIP := strings.TrimSpace(s.cfg.WebDAVBindIP)
	if s.meshRunning && s.meshIP != "" {
		bindIP = s.meshIP
	}
	if bindIP == "" || !hasLocalIP(bindIP) {
		s.stopWebDAVLocked()
		s.davWaitingMesh = true
		return
	}
	port := s.cfg.WebDAVPort
	if port <= 0 {
		port = 18989
	}
	addr := net.JoinHostPort(bindIP, strconv.Itoa(port))
	if s.davSrv != nil && s.davAddr == addr {
		s.davWaitingMesh = false
		return
	}
	s.stopWebDAVLocked()
	if err := s.startWebDAVLocked(addr, s.fs.RootDir()); err != nil {
		s.davWaitingMesh = false
		s.logger.Warn("drive private webdav bind failed", "addr", addr, "error", err)
		if s.lastErr == "" {
			s.lastErr = "webdav: " + err.Error()
		}
		return
	}
	s.davWaitingMesh = false
}

func (s *Service) startWebDAVLocked(addr, root string) error {
	davDir, err := ensureWebDAVDir(root)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	davHandler := &webdav.Handler{
		FileSystem: webdav.Dir(davDir),
		LockSystem: webdav.NewMemLS(),
	}
	muxHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == MeshRPCPath {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			s.mu.Lock()
			tok := s.meshRPCToken
			s.mu.Unlock()
			got := strings.TrimSpace(r.Header.Get(MeshRPCHeader))
			if tok == "" || len(got) != len(tok) || subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			raw, rErr := io.ReadAll(io.LimitReader(r.Body, 64<<20))
			if rErr != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			var req protocol.RPCRequestPayload
			if uErr := json.Unmarshal(raw, &req); uErr != nil {
				http.Error(w, "invalid rpc json", http.StatusBadRequest)
				return
			}
			resp := s.HandleRPC(req)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		davHandler.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Addr:              addr,
		Handler:           muxHandler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.davSrv = srv
	s.davAddr = addr
	go func(server *http.Server, listener net.Listener) {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			s.mu.Lock()
			if s.davSrv == server {
				s.davSrv = nil
				s.davAddr = ""
			}
			s.mu.Unlock()
			s.logger.Warn("drive private webdav stopped", "addr", addr, "error", err)
		}
	}(srv, ln)
	return nil
}

func (s *Service) stopWebDAVLocked() {
	if s.davSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.davSrv.Shutdown(ctx)
		cancel()
		s.davSrv = nil
		s.davAddr = ""
	}
}

func (s *Service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopWebDAVLocked()
	s.stopFileManagerLocked()
}

func (s *Service) Status() *protocol.DriveRuntimeStatus {
	s.mu.Lock()
	if s.cfg != nil && s.cfg.Enabled && s.cfg.WebDAVEnabled && (s.davWaitingMesh || s.davSrv == nil) {
		s.reconcileWebDAVLocked()
	}
	f := s.fs
	cfg := s.cfg
	davOn := s.davSrv != nil
	davAddr := s.davAddr
	davWait := s.davWaitingMesh
	fbUsed := s.fallbackUsed
	lastErr := s.lastErr
	s.mu.Unlock()

	if cfg == nil || !cfg.Enabled || f == nil {
		return &protocol.DriveRuntimeStatus{Enabled: false, LastErr: lastErr}
	}
	f.CleanupExpiredSpeedFiles(time.Now().UTC())
	st, _ := f.Stats()
	return &protocol.DriveRuntimeStatus{
		Enabled:           true,
		RootDir:           f.RootDir(),
		DiskUsed:          st.DiskUsed,
		DiskTotal:         st.DiskTotal,
		FileCount:         st.FileCount,
		WebDAVOn:          davOn,
		WebDAVAddr:        davAddr,
		WebDAVWaitingMesh: davWait,
		FallbackUsed:      fbUsed,
		LastErr:           lastErr,
	}
}

// resolveRPCFS selects either the node's primary drive FS (when root_dir is empty)
// or a validated, path-jailed local directory FS (when Params["root_dir"] is specified).
func (s *Service) resolveRPCFS(req protocol.RPCRequestPayload) (*FS, error) {
	reqRoot := strings.TrimSpace(req.Params["root_dir"])
	if reqRoot == "" {
		s.mu.Lock()
		f := s.fs
		s.mu.Unlock()
		if f == nil {
			return nil, fmt.Errorf("drive not enabled on this node")
		}
		return f, nil
	}
	cleanRoot, err := ValidateNodeDirPath(reqRoot)
	if err != nil {
		return nil, err
	}
	info, statErr := os.Stat(cleanRoot)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return nil, fmt.Errorf("目录「%s」不存在，请先在服务器上挂载或创建该目录", cleanRoot)
		}
		return nil, fmt.Errorf("无法访问目录「%s」: %w", cleanRoot, statErr)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("路径「%s」不是目录", cleanRoot)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.extraFS != nil {
		if hit := s.extraFS[cleanRoot]; hit != nil {
			return hit, nil
		}
	}
	trashDir := ""
	if s.dataDir != "" {
		sum := sha256.Sum256([]byte(cleanRoot))
		trashDir = filepath.Join(s.dataDir, "drive-trash-extra", hex.EncodeToString(sum[:])[:12])
	}
	f, err := NewFSWithTrash(cleanRoot, trashDir)
	if err != nil {
		return nil, err
	}
	if s.extraFS == nil {
		s.extraFS = make(map[string]*FS)
	}
	s.extraFS[cleanRoot] = f
	return f, nil
}

// HandleRPC processes a Drive operation forwarded by Master over WSS.
func (s *Service) HandleRPC(req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	if req.Method == "http_proxy" {
		return s.handleHTTPProxy(req)
	}
	if req.Method == "webdav_proxy" {
		return s.handleWebDAVProxy(req)
	}

	f, err := s.resolveRPCFS(req)
	if err != nil {
		resp.Error = err.Error()
		return resp
	}

	okJSON := func(v any) protocol.RPCResponsePayload {
		raw, _ := json.Marshal(v)
		resp.OK = true
		resp.BodyBase64 = base64.StdEncoding.EncodeToString(raw)
		return resp
	}
	fail := func(err error) protocol.RPCResponsePayload {
		resp.OK = false
		resp.Error = err.Error()
		return resp
	}

	switch req.Method {
	case "stats":
		ref := req.Params["refresh"] == "1" || req.Params["refresh"] == "true"
		stats, err := f.StatsWithRootSize(ref)
		if err != nil {
			return fail(err)
		}
		return okJSON(map[string]any{"stats": stats, "root_dir": f.RootDir()})
	case "list":
		entries, err := f.List(req.Params["path"])
		if err != nil {
			return fail(err)
		}
		stats, _ := f.Stats()
		return okJSON(map[string]any{"entries": entries, "stats": stats, "root_dir": f.RootDir()})
	case "mkdir":
		if err := f.Mkdir(req.Params["path"]); err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"ok": true})
	case "create_text", "save_text":
		raw, err := base64.StdEncoding.DecodeString(req.BodyBase64)
		if err != nil {
			return fail(err)
		}
		if err := f.SaveText(req.Params["path"], string(raw)); err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"ok": true})
	case "read_text":
		txt, err := f.ReadText(req.Params["path"], 2*1024*1024)
		if err != nil {
			return fail(err)
		}
		return okJSON(map[string]any{"content": txt})
	case "create_speed":
		sizeMB, _ := strconv.Atoi(req.Params["size_mb"])
		ttlMin, _ := strconv.Atoi(req.Params["ttl_minutes"])
		rel, err := f.CreateSpeedFile(req.Params["path"], sizeMB, ttlMin)
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"rel_path": rel})
	case "upload_chunk":
		raw, err := base64.StdEncoding.DecodeString(req.BodyBase64)
		if err != nil {
			return fail(err)
		}
		off, _ := strconv.ParseInt(req.Params["offset"], 10, 64)
		ov := req.Params["overwrite"] == "1" || req.Params["overwrite"] == "true"
		rel, err := f.UploadChunk(req.Params["path"], off, raw, ov)
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"rel_path": rel})
	case "download_chunk":
		off, _ := strconv.ParseInt(req.Params["offset"], 10, 64)
		length, _ := strconv.ParseInt(req.Params["length"], 10, 64)
		data, total, err := f.DownloadChunk(req.Params["path"], off, length)
		if err != nil {
			return fail(err)
		}
		resp.OK = true
		resp.BodyBase64 = base64.StdEncoding.EncodeToString(data)
		resp.Meta = map[string]string{"total_size": strconv.FormatInt(total, 10)}
		return resp
	case "rename":
		if err := f.Rename(req.Params["src"], req.Params["dst"]); err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"ok": true})
	case "copy":
		rel, err := f.Copy(req.Params["src"], req.Params["dst"])
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"rel_path": rel})
	case "move":
		rel, err := f.Move(req.Params["src"], req.Params["dst"])
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"rel_path": rel})
	case "delete":
		if req.Params["hard"] == "1" || req.Params["hard"] == "true" {
			if err := f.HardDelete(req.Params["path"]); err != nil {
				return fail(err)
			}
			f.InvalidateRootSize()
			return okJSON(map[string]any{"ok": true, "hard": true})
		}
		meta, err := f.DeleteToTrash(req.Params["path"])
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(meta)
	case "trash_list":
		items, err := f.ListTrash()
		if err != nil {
			return fail(err)
		}
		return okJSON(map[string]any{"items": items})
	case "trash_restore":
		rel, err := f.RestoreTrash(req.Params["id"])
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"rel_path": rel})
	case "trash_purge":
		if err := f.PurgeTrash(req.Params["id"]); err != nil {
			return fail(err)
		}
		return okJSON(map[string]any{"ok": true})
	case "trash_empty":
		if err := f.EmptyTrash(); err != nil {
			return fail(err)
		}
		return okJSON(map[string]any{"ok": true})
	case "compress":
		var paths []string
		_ = json.Unmarshal([]byte(req.Params["paths_json"]), &paths)
		rel, err := f.CompressZip(paths, req.Params["out"])
		if err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"rel_path": rel})
	case "extract":
		if err := f.ExtractZip(req.Params["src"], req.Params["dst"]); err != nil {
			return fail(err)
		}
		f.InvalidateRootSize()
		return okJSON(map[string]any{"ok": true})
	default:
		return fail(fmt.Errorf("unknown drive rpc method: %s", req.Method))
	}
}


// handleWebDAVProxy serves full RFC 4918 WebDAV requests (PROPFIND/GET/PUT/MKCOL/DELETE/MOVE/COPY/LOCK)
// directly against this Agent's Drive root over the WSS RPC tunnel, requiring zero extra open TCP ports.
func (s *Service) handleWebDAVProxy(req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	fail := func(err error) protocol.RPCResponsePayload {
		resp.OK = false
		resp.Error = err.Error()
		return resp
	}
	var preq httpProxyReq
	if raw, err := base64.StdEncoding.DecodeString(req.BodyBase64); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &preq); err != nil {
			return fail(fmt.Errorf("decode webdav proxy req: %w", err))
		}
	}
	s.mu.Lock()
	f := s.fs
	ls := s.rpcLockSys
	if ls == nil {
		ls = webdav.NewMemLS()
		s.rpcLockSys = ls
	}
	s.mu.Unlock()
	if f == nil {
		return fail(fmt.Errorf("drive not enabled on this node"))
	}

	prefix := strings.TrimRight(strings.TrimSpace(req.Params["prefix"]), "/")
	reqPath := preq.Path
	if reqPath == "" {
		reqPath = prefix + "/"
	}
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	method := strings.ToUpper(strings.TrimSpace(preq.Method))
	if method == "" {
		method = http.MethodGet
	}
	var bodyBytes []byte
	if preq.BodyB64 != "" {
		var dErr error
		bodyBytes, dErr = base64.StdEncoding.DecodeString(preq.BodyB64)
		if dErr != nil {
			return fail(fmt.Errorf("decode webdav proxy body: %w", dErr))
		}
	}
	httpReq, err := http.NewRequest(method, "http://agent.local/", bytes.NewReader(bodyBytes))
	if err != nil {
		return fail(fmt.Errorf("invalid webdav request: %w", err))
	}
	httpReq.URL = &url.URL{Path: reqPath, RawQuery: preq.RawQuery}
	httpReq.RequestURI = httpReq.URL.RequestURI()
	for k, vals := range preq.Headers {
		kl := strings.ToLower(k)
		if kl == "authorization" || kl == "cookie" || kl == "host" || kl == "accept-encoding" {
			continue
		}
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	if hostVals := preq.Headers["Host"]; len(hostVals) > 0 && hostVals[0] != "" {
		httpReq.Host = hostVals[0]
	}

	davDir, err := ensureWebDAVDir(f.RootDir())
	if err != nil {
		return fail(fmt.Errorf("prepare WebDAV folder: %w", err))
	}

	rec := httptest.NewRecorder()
	handler := &webdav.Handler{
		Prefix:     prefix,
		FileSystem: webdav.Dir(davDir),
		LockSystem: ls,
	}
	handler.ServeHTTP(rec, httpReq)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()

	presp := httpProxyResp{
		Status:  res.StatusCode,
		Headers: res.Header,
		BodyB64: base64.StdEncoding.EncodeToString(rec.Body.Bytes()),
	}
	outBytes, _ := json.Marshal(presp)
	resp.OK = true
	resp.BodyBase64 = base64.StdEncoding.EncodeToString(outBytes)
	return resp
}
