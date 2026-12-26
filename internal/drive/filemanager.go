package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

//go:embed assets/server.py assets/index.html
var fmAssets embed.FS

// EmbeddedFileManagerHTML returns the embedded webdav-filemanager index.html directly from memory.
func EmbeddedFileManagerHTML() []byte {
	b, _ := fmAssets.ReadFile("assets/index.html")
	return b
}

type httpProxyReq struct {
	Method   string              `json:"method"`
	Path     string              `json:"path"`
	RawQuery string              `json:"raw_query"`
	Headers  map[string][]string `json:"headers"`
	BodyB64  string              `json:"body_b64"`
}

type httpProxyResp struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	BodyB64 string              `json:"body_b64"`
	Error   string              `json:"error,omitempty"`
}

func writeAssetIfChanged(dst string, data []byte, mode os.FileMode) error {
	existing, err := os.ReadFile(dst)
	if err == nil && sha256.Sum256(existing) == sha256.Sum256(data) {
		_ = os.Chmod(dst, mode)
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".asset-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func findPython3Bin() (string, error) {
	if p, err := exec.LookPath("python3"); err == nil && p != "" {
		return p, nil
	}
	var cands []string
	if prefix := strings.TrimSpace(os.Getenv("PREFIX")); prefix != "" {
		cands = append(cands, filepath.Join(prefix, "bin", "python3"))
	}
	cands = append(cands, "/data/data/com.termux/files/usr/bin/python3")
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("python3 executable not found in PATH")
}

func startPython3Process(ctx context.Context, pyBin, workDir string, env []string, args ...string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, pyBin, args...)
	cmd.Dir = workDir
	cmd.Env = env
	err := cmd.Start()
	if err == nil {
		return cmd, nil
	}
	if !errors.Is(err, syscall.EACCES) && !errors.Is(err, os.ErrPermission) {
		return nil, err
	}
	// On Google Play Termux (Android 10+ W^X SELinux), Go's direct execve into app-writable
	// directories bypasses libtermux-exec.so and returns EACCES. Execute python3 through
	// Android's system dynamic linker64 instead.
	isAndroid := runtime.GOOS == "android" ||
		strings.TrimSpace(os.Getenv("TERMUX_VERSION")) != "" ||
		strings.Contains(os.Getenv("PREFIX"), "com.termux") ||
		strings.Contains(pyBin, "com.termux")
	if !isAndroid {
		return nil, err
	}
	realPy := pyBin
	if resolved, rErr := filepath.EvalSymlinks(pyBin); rErr == nil && resolved != "" {
		realPy = resolved
	}
	// Ensure Termux shared libraries (libpython3.*.so) are discoverable under linker64 even when
	// started from Termux:Boot or non-interactive shells without LD_LIBRARY_PATH.
	linkerEnv := append([]string(nil), env...)
	termuxLibDir := filepath.Join(filepath.Dir(filepath.Dir(realPy)), "lib")
	if st, sErr := os.Stat(termuxLibDir); sErr == nil && st.IsDir() {
		foundLD := false
		for i, kv := range linkerEnv {
			if strings.HasPrefix(kv, "LD_LIBRARY_PATH=") {
				foundLD = true
				val := strings.TrimPrefix(kv, "LD_LIBRARY_PATH=")
				if !strings.Contains(val, termuxLibDir) {
					if val == "" {
						linkerEnv[i] = "LD_LIBRARY_PATH=" + termuxLibDir
					} else {
						linkerEnv[i] = "LD_LIBRARY_PATH=" + termuxLibDir + ":" + val
					}
				}
				break
			}
		}
		if !foundLD {
			linkerEnv = append(linkerEnv, "LD_LIBRARY_PATH="+termuxLibDir)
		}
	}
	var linkers []string
	if runtime.GOARCH == "arm" || runtime.GOARCH == "386" {
		linkers = []string{"/system/bin/linker", "/apex/com.android.runtime/bin/linker"}
	} else {
		linkers = []string{"/system/bin/linker64", "/apex/com.android.runtime/bin/linker64", "/system/bin/linker"}
	}
	for _, linker := range linkers {
		if st, sErr := os.Stat(linker); sErr != nil || st.IsDir() {
			continue
		}
		lCmd := exec.CommandContext(ctx, linker, append([]string{realPy}, args...)...)
		lCmd.Dir = workDir
		lCmd.Env = linkerEnv
		if lErr := lCmd.Start(); lErr == nil {
			return lCmd, nil
		} else {
			err = lErr
		}
	}
	return nil, err
}

func (s *Service) ensureFileManagerLocked(ctx context.Context, rootDir string) error {
	if s.dataDir == "" {
		return errors.New("dataDir not configured for webdav-filemanager")
	}
	if s.fmCmd != nil && s.fmPort > 0 && s.fmRoot == rootDir {
		return nil
	}
	s.stopFileManagerLocked()

	pyBin, err := findPython3Bin()
	if err != nil {
		return fmt.Errorf("python3 not found: %w", err)
	}

	fmDir := filepath.Join(s.dataDir, "webdav-fm")
	if err := os.MkdirAll(fmDir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(fmDir, 0700)
	// Remove any stale persisted auth file so fresh per-boot random secret applies cleanly
	_ = os.Remove(filepath.Join(fmDir, "filemanager_auth.json"))
	srvBytes, err := fmAssets.ReadFile("assets/server.py")
	if err != nil {
		return err
	}
	idxBytes, err := fmAssets.ReadFile("assets/index.html")
	if err != nil {
		return err
	}
	srvPath := filepath.Join(fmDir, "server.py")
	if err := writeAssetIfChanged(srvPath, srvBytes, 0700); err != nil {
		return err
	}
	if err := writeAssetIfChanged(filepath.Join(fmDir, "index.html"), idxBytes, 0600); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	internalPass, err := security.GenerateSecretHex(24)
	if err != nil {
		return err
	}
	internalCred := "_op_internal:" + internalPass
	authHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(internalCred))

	runCtx, cancel := context.WithCancel(ctx)
	cmdEnv := append(os.Environ(),
		"PYTHONUNBUFFERED=1",
		"WEBDAV_TRUSTED_PROXIES=127.0.0.1",
		"WEBDAV_AUTH="+internalCred,
	)
	cmd, err := startPython3Process(runCtx, pyBin, fmDir, cmdEnv, srvPath,
		"-H", "127.0.0.1",
		"-p", strconv.Itoa(port),
		"-r", rootDir,
	)
	if err != nil {
		cancel()
		return fmt.Errorf("start webdav-filemanager: %w", err)
	}

	s.fmCmd = cmd
	s.fmCancel = cancel
	s.fmPort = port
	s.fmRoot = rootDir
	s.fmAuthHdr = authHdr
	s.fmHTTP = &http.Client{
		Timeout: 90 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	go func(c *exec.Cmd) {
		_ = c.Wait()
		s.mu.Lock()
		if s.fmCmd == c {
			s.fmCmd = nil
			s.fmPort = 0
		}
		s.mu.Unlock()
	}(cmd)

	// Wait briefly until server.py is accepting local TCP connections.
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		conn, dErr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if dErr == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	s.stopFileManagerLocked()
	return fmt.Errorf("webdav-filemanager did not become ready on %s", addr)
}

func (s *Service) stopFileManagerLocked() {
	if s.fmCancel != nil {
		s.fmCancel()
		s.fmCancel = nil
	}
	if s.fmCmd != nil && s.fmCmd.Process != nil {
		_ = s.fmCmd.Process.Kill()
	}
	s.fmCmd = nil
	s.fmPort = 0
	s.fmRoot = ""
}

func (s *Service) handleHTTPProxy(req protocol.RPCRequestPayload) protocol.RPCResponsePayload {
	resp := protocol.RPCResponsePayload{RequestID: req.RequestID}
	fail := func(err error) protocol.RPCResponsePayload {
		resp.OK = false
		resp.Error = err.Error()
		return resp
	}

	var preq httpProxyReq
	if raw, err := base64.StdEncoding.DecodeString(req.BodyBase64); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &preq); err != nil {
			return fail(fmt.Errorf("decode proxy req: %w", err))
		}
	} else {
		preq.Method = req.Params["method"]
		preq.Path = req.Params["path"]
		preq.RawQuery = req.Params["raw_query"]
	}

	s.mu.Lock()
	port := s.fmPort
	rootDir := ""
	if s.fs != nil {
		rootDir = s.fs.RootDir()
	}
	client := s.fmHTTP
	authHdr := s.fmAuthHdr
	s.mu.Unlock()

	if port == 0 && rootDir != "" {
		s.mu.Lock()
		_ = s.ensureFileManagerLocked(context.Background(), rootDir)
		port = s.fmPort
		client = s.fmHTTP
		authHdr = s.fmAuthHdr
		s.mu.Unlock()
	}
	if port == 0 || client == nil {
		return fail(errors.New("webdav-filemanager not running on this node"))
	}

	method := strings.ToUpper(strings.TrimSpace(preq.Method))
	if method == "" {
		method = http.MethodGet
	}
	path := preq.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	targetURL := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
	if preq.RawQuery != "" {
		targetURL += "?" + preq.RawQuery
	}

	var body []byte
	if preq.BodyB64 != "" {
		var err error
		body, err = base64.StdEncoding.DecodeString(preq.BodyB64)
		if err != nil {
			return fail(err)
		}
	}

	httpReq, err := http.NewRequest(method, targetURL, bytes.NewReader(body))
	if err != nil {
		return fail(err)
	}
	for k, vals := range preq.Headers {
		kl := strings.ToLower(k)
		if kl == "host" || kl == "origin" || kl == "referer" || kl == "accept-encoding" || kl == "connection" || kl == "authorization" || kl == "cookie" || strings.HasPrefix(kl, "x-forwarded-") {
			continue
		}
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}
	if authHdr != "" {
		httpReq.Header.Set("Authorization", authHdr)
	}

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	// Cap single RPC response body at 44MB (fits comfortably under 64MB WS limit after base64).
	respBody, err := io.ReadAll(io.LimitReader(httpResp.Body, 44<<20))
	if err != nil {
		return fail(err)
	}

	out := httpProxyResp{
		Status:  httpResp.StatusCode,
		Headers: httpResp.Header,
		BodyB64: base64.StdEncoding.EncodeToString(respBody),
	}
	rawOut, _ := json.Marshal(out)
	resp.OK = true
	resp.BodyBase64 = base64.StdEncoding.EncodeToString(rawOut)
	return resp
}
