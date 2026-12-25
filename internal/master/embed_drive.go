package master

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

type driveHTTPProxyReq struct {
	Method   string              `json:"method"`
	Path     string              `json:"path"`
	RawQuery string              `json:"raw_query"`
	Headers  map[string][]string `json:"headers"`
	BodyB64  string              `json:"body_b64"`
}

type driveHTTPProxyResp struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	BodyB64 string              `json:"body_b64"`
	Error   string              `json:"error,omitempty"`
}

type drivePreloadItem struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

func (s *Server) proxyDriveJSONGet(ctx context.Context, nodeID, subPath, rawQuery string) (int, []byte, bool) {
	preq := driveHTTPProxyReq{
		Method:   http.MethodGet,
		Path:     subPath,
		RawQuery: rawQuery,
	}
	reqBytes, _ := json.Marshal(preq)
	rpcResp, err := s.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
		Service:    "drive",
		Method:     "http_proxy",
		BodyBase64: base64.StdEncoding.EncodeToString(reqBytes),
	})
	if err != nil || !rpcResp.OK {
		return 0, nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
	if err != nil {
		return 0, nil, false
	}
	var presp driveHTTPProxyResp
	if err := json.Unmarshal(decoded, &presp); err != nil {
		return 0, nil, false
	}
	body, err := base64.StdEncoding.DecodeString(presp.BodyB64)
	if err != nil {
		return 0, nil, false
	}
	st := presp.Status
	if st <= 0 {
		st = http.StatusOK
	}
	return st, body, st >= 200 && st < 300
}

// serveEmbeddedDriveFastShell serves webdav-filemanager's HTML directly from Master's embedded RAM
// with inlined bridge JS/CSS, gzip compression, and parallel-preloaded boot API responses
// (eliminating 5 serial round-trips so opening any machine drive feels instant).
func (s *Server) serveEmbeddedDriveFastShell(w http.ResponseWriter, r *http.Request, nodeID string) bool {
	htmlBytes := drive.EmbeddedFileManagerHTML()
	if len(htmlBytes) == 0 {
		return false
	}

	mountName := nodeID
	mountID := ""
	if m, mErr := s.store.GetDriveMountByNodeID(nodeID); mErr == nil && m != nil {
		mountName = m.MountName
		mountID = m.ID
	} else {
		s.ensureAllNodeDriveMounts()
		if m, mErr := s.store.GetDriveMountByNodeID(nodeID); mErr == nil && m != nil {
			mountName = m.MountName
			mountID = m.ID
		}
	}

	rawInit := strings.TrimSpace(r.URL.Query().Get("initPath"))
	if rawInit == "" {
		rawInit = strings.TrimSpace(r.URL.Query().Get("path"))
	}
	initRel, initOK := cleanCloudFMPath(rawInit)
	initNorm := "/"
	if initOK && initRel != "" {
		initNorm = "/" + initRel
	}

	// Fetch the 4 tiny JSON boot payloads from the Agent in parallel within one single HTTP RTT
	preload := map[string]drivePreloadItem{
		"/api/auth/status": {
			Status: http.StatusOK,
			Body:   `{"authenticated":true,"authRequired":false,"auth_required":false,"username":"admin"}`,
		},
	}
	var pmu sync.Mutex
	var wg sync.WaitGroup
	pctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	listQuery := url.Values{"path": {initNorm}}.Encode()
	targets := []struct {
		key   string
		path  string
		query string
	}{
		{"/api/disk", "/api/disk", ""},
		{"/api/list?path=" + initNorm, "/api/list", listQuery},
		{"/api/pinned", "/api/pinned", ""},
		{"/api/tasks", "/api/tasks", ""},
	}
	for _, t := range targets {
		wg.Add(1)
		go func(key, p, q string) {
			defer wg.Done()
			if st, body, ok := s.proxyDriveJSONGet(pctx, nodeID, p, q); ok {
				if p == "/api/list" && st >= 300 {
					return
				}
				pmu.Lock()
				preload[key] = drivePreloadItem{Status: st, Body: string(body)}
				pmu.Unlock()
			}
		}(t.key, t.path, t.query)
	}
	wg.Wait()

	preloadJSON, _ := json.Marshal(preload)
	safePreload := strings.ReplaceAll(string(preloadJSON), "</", `<\/`)

	bridgeJS, _ := fs.ReadFile(webFS, "web/js/embed-drive-bridge.js")
	bridgeCSS, _ := fs.ReadFile(webFS, "web/css/embed-drive-bridge.css")
	safeJS := strings.ReplaceAll(string(bridgeJS), "</script", `<\/script`)
	safeCSS := strings.ReplaceAll(string(bridgeCSS), "</style", `<\/style`)

	basePrefix := "/embed/drive/" + nodeID
	inject := fmt.Sprintf(
		`<script>window.__OP_DRIVE_BASE=%q;window.__OP_DRIVE_MOUNT_NAME=%q;window.__OP_DRIVE_MOUNT_ID=%q;window.__OP_INIT_PATH=%q;window.__OP_PRELOAD=%s;</script><script>%s</script><style>%s</style>`,
		basePrefix, mountName, mountID, initNorm, safePreload, safeJS, safeCSS,
	)

	htmlStr := string(htmlBytes)
	if idx := strings.Index(strings.ToLower(htmlStr), "<head>"); idx >= 0 {
		pos := idx + len("<head>")
		htmlStr = htmlStr[:pos] + inject + htmlStr[pos:]
	} else {
		htmlStr = inject + htmlStr
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = io.WriteString(gz, htmlStr)
		_ = gz.Close()
		return true
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, htmlStr)
	return true
}

func (s *Server) handleEmbedDriveProxy(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/embed/drive/")
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(rest, "mount/") {
		s.handleEmbedCloudDrive(w, r, strings.TrimPrefix(rest, "mount/"))
		return
	}
	slashIdx := strings.IndexByte(rest, '/')
	if slashIdx < 0 {
		target := "/embed/drive/" + rest + "/"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	nodeID := strings.TrimSpace(rest[:slashIdx])
	subPath := rest[slashIdx:]
	if nodeID == "" {
		http.NotFound(w, r)
		return
	}
	if subPath == "" {
		subPath = "/"
	}

	// Fast path: serve root HTML directly from Master RAM + parallel-preloaded boot APIs + gzip
	if r.Method == http.MethodGet && (subPath == "/" || subPath == "/index.html") {
		if s.serveEmbeddedDriveFastShell(w, r, nodeID) {
			return
		}
	}

	lp := strings.TrimRight(strings.ToLower(subPath), "/")
	// Streaming fast path for node file preview & download: bypasses the 44MB single-RPC cap
	// and serves true HTTP Range 206 byte streaming over chunked download_chunk RPCs.
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && lp == "/api/download" {
		if s.tryStreamNodeDriveDownload(w, r, nodeID) {
			return
		}
	}
	if r.Method != http.MethodGet && (lp == "/api/auth/login" || lp == "/api/auth/logout" || lp == "/api/auth/change-account" || lp == "/api/auth/change-password") {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok":    false,
			"error": "网盘鉴权已由 OmniPulse 主控制台统一接管，无需独立账号或登出",
		})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 44<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Validate same-origin CSRF at Master (where Host matches the browser's Origin/Referer),
	// then strip Origin/Referer before forwarding to Agent's 127.0.0.1 loopback server so
	// webdav-filemanager never falsely rejects legitimate writes due to Origin != 127.0.0.1:<port>.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if !isSameOriginDriveRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "跨站请求被拒绝"})
			return
		}
	}

	safeHdr := make(map[string][]string, len(r.Header))
	for k, vals := range r.Header {
		kl := strings.ToLower(k)
		if kl == "cookie" || kl == "authorization" || kl == "proxy-authorization" ||
			kl == "origin" || kl == "referer" ||
			kl == "x-omnipulse-secret" || kl == "x-omnipulse-sync" || strings.HasPrefix(kl, "x-forwarded-") {
			continue
		}
		safeHdr[k] = append([]string(nil), vals...)
	}

	preq := driveHTTPProxyReq{
		Method:   r.Method,
		Path:     subPath,
		RawQuery: r.URL.RawQuery,
		Headers:  safeHdr,
		BodyB64:  base64.StdEncoding.EncodeToString(rawBody),
	}
	reqBytes, _ := json.Marshal(preq)

	rpcResp, err := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
		Service:    "drive",
		Method:     "http_proxy",
		BodyBase64: base64.StdEncoding.EncodeToString(reqBytes),
	})
	if err != nil {
		http.Error(w, "Agent 离线或网盘隧道超时: "+err.Error(), http.StatusBadGateway)
		return
	}
	if !rpcResp.OK {
		http.Error(w, "网盘代理失败: "+rpcResp.Error, http.StatusBadGateway)
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
	if err != nil {
		http.Error(w, "invalid agent response", http.StatusBadGateway)
		return
	}
	var presp driveHTTPProxyResp
	if err := json.Unmarshal(decoded, &presp); err != nil {
		http.Error(w, "invalid agent json", http.StatusBadGateway)
		return
	}
	body, err := base64.StdEncoding.DecodeString(presp.BodyB64)
	if err != nil {
		http.Error(w, "invalid agent body", http.StatusBadGateway)
		return
	}

	proxiedCT := ""
	for k, vals := range presp.Headers {
		kl := strings.ToLower(k)
		if kl == "content-length" || kl == "transfer-encoding" || kl == "connection" ||
			kl == "content-security-policy" || kl == "x-frame-options" || kl == "set-cookie" {
			continue
		}
		if kl == "content-type" && len(vals) > 0 {
			proxiedCT = vals[0]
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	if lp == "/api/download" || lp == "/api/archive-entry" {
		applySafeDriveDownloadCSP(w, proxiedCT)
	}

	status := presp.Status
	if status <= 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func isSameOriginDriveRequest(r *http.Request) bool {
	source := strings.TrimSpace(r.Header.Get("Origin"))
	if source == "" {
		source = strings.TrimSpace(r.Header.Get("Referer"))
	}
	if source == "" {
		return true
	}
	u, err := url.Parse(source)
	if err != nil || u.Host == "" {
		return false
	}
	srcHost := strings.ToLower(strings.TrimSpace(u.Host))
	if reqHost := strings.ToLower(strings.TrimSpace(r.Host)); reqHost != "" && srcHost == reqHost {
		return true
	}
	if xfHost := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])); xfHost != "" && srcHost == xfHost {
		return true
	}
	return false
}

const sandboxDownloadCSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:;"

func isActiveDownloadMIME(ct string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	switch base {
	case "text/html", "application/xhtml+xml", "image/svg+xml",
		"text/xml", "application/xml", "application/javascript", "text/javascript":
		return true
	default:
		return false
	}
}

// applySafeDriveDownloadCSP overrides embedCSP with a strict sandbox CSP whenever serving
// active/scriptable file types (HTML/SVG/XML/JS) so inline previews can never execute scripts
// in OmniPulse Master's origin.
func applySafeDriveDownloadCSP(w http.ResponseWriter, contentType string) {
	if isActiveDownloadMIME(contentType) {
		w.Header().Set("Content-Security-Policy", sandboxDownloadCSP)
	}
}

func guessDriveMediaMIME(filename string, sample []byte) string {
	ext := strings.ToLower(path.Ext(filename))
	switch ext {
	case ".mp4", ".m4v":
		return "video/mp4"
	case ".webm":
		return "video/webm"
	case ".mkv":
		return "video/x-matroska"
	case ".mov":
		return "video/quicktime"
	case ".ogv":
		return "video/ogg"
	case ".avi":
		return "video/x-msvideo"
	case ".ts":
		return "video/mp2t"
	case ".mp3":
		return "audio/mpeg"
	case ".wav":
		return "audio/wav"
	case ".flac":
		return "audio/flac"
	case ".ogg":
		return "audio/ogg"
	case ".m4a":
		return "audio/mp4"
	case ".aac":
		return "audio/aac"
	case ".opus":
		return "audio/opus"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".avif":
		return "image/avif"
	case ".svg":
		return "image/svg+xml"
	case ".bmp":
		return "image/bmp"
	case ".ico":
		return "image/x-icon"
	case ".pdf":
		return "application/pdf"
	}
	if ct := mime.TypeByExtension(ext); ct != "" {
		return ct
	}
	if len(sample) > 0 {
		return http.DetectContentType(sample)
	}
	return "application/octet-stream"
}

func parseSingleByteRange(rangeHeader string, totalSize int64) (start, end int64, isPartial bool, valid bool) {
	if totalSize <= 0 {
		if strings.HasPrefix(rangeHeader, "bytes=") {
			return 0, 0, false, false
		}
		return 0, -1, false, true
	}
	if !strings.HasPrefix(rangeHeader, "bytes=") {
		return 0, totalSize - 1, false, true
	}
	spec := strings.TrimSpace(strings.SplitN(strings.TrimPrefix(rangeHeader, "bytes="), ",", 2)[0])
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return 0, totalSize - 1, false, true
	}
	left := strings.TrimSpace(spec[:dash])
	right := strings.TrimSpace(spec[dash+1:])
	if left == "" {
		suffix, err := strconv.ParseInt(right, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false, false
		}
		if suffix >= totalSize {
			return 0, totalSize - 1, true, true
		}
		return totalSize - suffix, totalSize - 1, true, true
	}
	s, err := strconv.ParseInt(left, 10, 64)
	if err != nil || s < 0 || s >= totalSize {
		return 0, 0, false, false
	}
	e := totalSize - 1
	if right != "" {
		parsedEnd, err := strconv.ParseInt(right, 10, 64)
		if err != nil {
			return 0, 0, false, false
		}
		if parsedEnd < e {
			e = parsedEnd
		}
	}
	if s > e {
		return 0, 0, false, false
	}
	return s, e, true, true
}

func (s *Server) tryStreamNodeDriveDownload(w http.ResponseWriter, r *http.Request, nodeID string) bool {
	rel, ok := cleanCloudFMPath(r.URL.Query().Get("path"))
	if !ok || rel == "" {
		return false
	}
	const streamChunkSize int64 = 1 << 20 // 1 MiB per RPC chunk
	rangeHdr := strings.TrimSpace(r.Header.Get("Range"))

	// Fast initial probe/read offset
	var probeOff int64 = 0
	var probeLen int64 = streamChunkSize
	if r.Method == http.MethodHead {
		probeLen = 1
	} else if strings.HasPrefix(rangeHdr, "bytes=") {
		spec := strings.TrimSpace(strings.SplitN(strings.TrimPrefix(rangeHdr, "bytes="), ",", 2)[0])
		if dash := strings.IndexByte(spec, '-'); dash >= 0 {
			left := strings.TrimSpace(spec[:dash])
			right := strings.TrimSpace(spec[dash+1:])
			if left == "" {
				// Suffix range: fetch 1 byte at offset 0 first just to discover total_size
				probeOff = 0
				probeLen = 1
			} else if sOff, err := strconv.ParseInt(left, 10, 64); err == nil && sOff >= 0 {
				probeOff = sOff
				if right != "" {
					if eOff, eErr := strconv.ParseInt(right, 10, 64); eErr == nil && eOff >= sOff {
						want := eOff - sOff + 1
						if want < probeLen {
							probeLen = want
						}
					}
				}
			}
		}
	}

	fetchChunk := func(off, length int64) ([]byte, int64, error) {
		rpcResp, err := s.hub.SendRPC(r.Context(), nodeID, protocol.RPCRequestPayload{
			Service: "drive",
			Method:  "download_chunk",
			Params: map[string]string{
				"path":   rel,
				"offset": strconv.FormatInt(off, 10),
				"length": strconv.FormatInt(length, 10),
			},
		})
		if err != nil {
			return nil, 0, err
		}
		if !rpcResp.OK {
			return nil, 0, fmt.Errorf("%s", rpcResp.Error)
		}
		chunk, err := base64.StdEncoding.DecodeString(rpcResp.BodyBase64)
		if err != nil {
			return nil, 0, err
		}
		totalSize, _ := strconv.ParseInt(rpcResp.Meta["total_size"], 10, 64)
		return chunk, totalSize, nil
	}

	firstData, totalSize, err := fetchChunk(probeOff, probeLen)
	if err != nil {
		lowErr := strings.ToLower(err.Error())
		if strings.Contains(lowErr, "no such file") || strings.Contains(lowErr, "not exist") {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "文件不存在"})
			return true
		}
		if strings.Contains(lowErr, "directory") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不能直接下载文件夹"})
			return true
		}
		return false
	}

	start, end, isPartial, valid := parseSingleByteRange(rangeHdr, totalSize)
	if !valid {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return true
	}

	base := path.Base(rel)
	ct := guessDriveMediaMIME(base, firstData)
	disp := "attachment"
	if r.URL.Query().Get("preview") == "1" || r.URL.Query().Get("inline") == "1" {
		disp = "inline"
	}
	safeFN := strings.NewReplacer(`"`, "", "\r", "", "\n", "", "\\", "").Replace(base)
	if safeFN == "" || safeFN == "." || safeFN == "/" {
		safeFN = "download.bin"
	}

	var contentLen int64
	if totalSize > 0 {
		contentLen = end - start + 1
	}

	w.Header().Set("Content-Type", ct)
	applySafeDriveDownloadCSP(w, ct)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", strconv.FormatInt(contentLen, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, disp, safeFN, url.PathEscape(safeFN)))
	w.Header().Set("Cache-Control", "private, no-transform")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if isPartial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, totalSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	if r.Method == http.MethodHead || contentLen == 0 {
		return true
	}

	flusher, _ := w.(http.Flusher)
	offset := start
	// Reuse firstData if it aligns with start
	if probeOff == start && len(firstData) > 0 {
		toWrite := firstData
		if int64(len(toWrite)) > contentLen {
			toWrite = toWrite[:contentLen]
		}
		if _, wErr := w.Write(toWrite); wErr != nil {
			return true
		}
		if flusher != nil {
			flusher.Flush()
		}
		offset += int64(len(toWrite))
	}

	for offset <= end {
		if r.Context().Err() != nil {
			return true
		}
		rem := end - offset + 1
		reqLen := streamChunkSize
		if rem < reqLen {
			reqLen = rem
		}
		chunk, _, cErr := fetchChunk(offset, reqLen)
		if cErr != nil || len(chunk) == 0 {
			return true
		}
		if int64(len(chunk)) > rem {
			chunk = chunk[:rem]
		}
		if _, wErr := w.Write(chunk); wErr != nil {
			return true
		}
		if flusher != nil {
			flusher.Flush()
		}
		offset += int64(len(chunk))
	}
	return true
}
