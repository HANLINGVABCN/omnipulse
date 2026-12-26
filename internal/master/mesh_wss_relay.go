package master

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

const (
	kvMeshWSSToken     = "mesh_wss_token"
	kvMeshWSSCustomURL = "mesh_wss_custom_url"
)

// meshRelayWSPort returns the deterministic loopback-only WebSocket listener port paired with
// a relay node's EasyTier listen port (default 11010 -> 11011).
func meshRelayWSPort(listenPort int) int {
	if listenPort <= 0 || listenPort > 65535 {
		listenPort = 11010
	}
	if listenPort < 65535 {
		return listenPort + 1
	}
	return listenPort - 1
}

// EnsureMeshWSSToken loads or generates a 32-hex-char secret path segment for Master's built-in
// /ws/mesh/<token> stealth WebSocket relay proxy.
func (h *Hub) EnsureMeshWSSToken() string {
	h.mu.RLock()
	tok := h.meshWSSToken
	h.mu.RUnlock()
	if tok != "" {
		return tok
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.meshWSSToken != "" {
		return h.meshWSSToken
	}
	if v, ok, _ := h.store.GetKV(kvMeshWSSToken); ok && len(strings.TrimSpace(v)) >= 16 {
		h.meshWSSToken = strings.TrimSpace(v)
		return h.meshWSSToken
	}
	gen, err := security.GenerateSecretHex(16)
	if err != nil || gen == "" {
		gen = fmt.Sprintf("%x", time.Now().UnixNano())
	}
	_ = h.store.SetKV(kvMeshWSSToken, gen)
	h.meshWSSToken = gen
	return gen
}

func (h *Hub) MeshWSSCustomURL() string {
	if v, ok, _ := h.store.GetKV(kvMeshWSSCustomURL); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// MeshWSSPublicURL returns the effective WebSocket relay peer URI for stealth-mode mesh nodes.
// Uses optional user override if configured; otherwise automatically reuses Master's existing
// HTTPS 443 PublicURL (e.g. wss://vps.hanling.me/ws/mesh/<token>) with zero extra configuration.
func (h *Hub) MeshWSSPublicURL() string {
	if custom := h.MeshWSSCustomURL(); custom != "" {
		return custom
	}
	h.mu.RLock()
	fn := h.publicBaseURLFn
	h.mu.RUnlock()
	base := ""
	if fn != nil {
		base = strings.TrimRight(strings.TrimSpace(fn()), "/")
	}
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(h.cfg.PublicURL), "/")
	}
	if base == "" {
		return ""
	}
	tok := h.EnsureMeshWSSToken()
	switch {
	case strings.HasPrefix(base, "https://"):
		return "wss://" + strings.TrimPrefix(base, "https://") + "/ws/mesh/" + tok
	case strings.HasPrefix(base, "http://"):
		return "ws://" + strings.TrimPrefix(base, "http://") + "/ws/mesh/" + tok
	default:
		return "wss://" + base + "/ws/mesh/" + tok
	}
}

func validateMeshWSSCustomURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "wss" && u.Scheme != "ws") || strings.TrimSpace(u.Host) == "" {
		return "", errors.New("自定义伪装中继地址必须为合法的 wss:// 或 ws:// URL（留空则自动复用中枢 443 通道）")
	}
	return strings.TrimRight(s, "/"), nil
}

func (s *Server) isValidMeshWSSPath(p string) bool {
	if !strings.HasPrefix(p, "/ws/mesh/") {
		return false
	}
	tok := strings.TrimPrefix(p, "/ws/mesh/")
	if tok == "" || strings.Contains(tok, "/") {
		return false
	}
	expected := s.hub.EnsureMeshWSSToken()
	if len(tok) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

type meshWSSRelayCandidate struct {
	nodeID  string
	wsPort  int
	isLocal bool
	running bool
}

func (s *Server) activeMeshWSSRelayCandidates() ([]meshWSSRelayCandidate, []string) {
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeByID := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		if n.NodeType != "proxy" {
			nodeByID[n.ID] = n
		}
	}
	meshNodes, _ := s.store.ListMeshNodes()
	var localRun, remoteRun, localOther, remoteOther []meshWSSRelayCandidate
	var names []string
	for _, m := range meshNodes {
		if !m.Enabled || m.Role != "relay" || m.StealthRelay {
			continue
		}
		n, ok := nodeByID[m.NodeID]
		if !ok {
			continue
		}
		if sup, has := n.ModuleSupport["mesh"]; has && !sup.Supported {
			continue
		}
		if !s.hub.IsNodeOnline(m.NodeID) {
			continue
		}
		cand := meshWSSRelayCandidate{
			nodeID:  m.NodeID,
			wsPort:  meshRelayWSPort(m.ListenPort),
			isLocal: s.hub.IsLocalNode(m.NodeID),
			running: m.Status == "running",
		}
		alias := strings.TrimSpace(n.Alias)
		if alias == "" {
			alias = m.NodeID
		}
		names = append(names, alias)
		switch {
		case cand.isLocal && cand.running:
			localRun = append(localRun, cand)
		case cand.running:
			remoteRun = append(remoteRun, cand)
		case cand.isLocal:
			localOther = append(localOther, cand)
		default:
			remoteOther = append(remoteOther, cand)
		}
	}
	all := make([]meshWSSRelayCandidate, 0, len(localRun)+len(remoteRun)+len(localOther)+len(remoteOther))
	all = append(all, localRun...)
	all = append(all, remoteRun...)
	all = append(all, localOther...)
	all = append(all, remoteOther...)
	return all, names
}

func (s *Server) dialMeshWSRelay(ctx context.Context) (net.Conn, int, error) {
	cands, _ := s.activeMeshWSSRelayCandidates()
	var lastErr error
	for _, c := range cands {
		if c.isLocal {
			addr := fmt.Sprintf("127.0.0.1:%d", c.wsPort)
			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
			if err == nil {
				return conn, c.wsPort, nil
			}
			lastErr = err
			continue
		}
		conn, err := s.hub.DialNodeLoopback(ctx, c.nodeID, c.wsPort)
		if err == nil {
			return conn, c.wsPort, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no online enabled mesh relay node available")
	}
	return nil, 0, lastErr
}

// handleMeshWSSRelay terminates HTTPS/WSS stealth mesh connections at /ws/mesh/<token>
// and transparently bridges raw WebSocket frames to the best available EasyTier relay's
// loopback-only ws://127.0.0.1:<wsPort> listener (zero public EasyTier port exposure!).
func (s *Server) handleMeshWSSRelay(w http.ResponseWriter, r *http.Request) {
	if !s.isValidMeshWSSPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
		http.NotFound(w, r)
		return
	}
	upConn, wsPort, err := s.dialMeshWSRelay(r.Context())
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("mesh wss stealth relay dial failed", "error", err)
		}
		http.Error(w, "mesh wss relay unavailable", http.StatusBadGateway)
		return
	}
	proxyRawWebSocketConn(w, r, upConn, fmt.Sprintf("127.0.0.1:%d", wsPort))
}

func proxyRawWebSocketConn(w http.ResponseWriter, r *http.Request, upConn net.Conn, upstreamHost string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}
	defer func() {
		_ = clientConn.Close()
		_ = upConn.Close()
	}()

	wsVer := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version"))
	if wsVer == "" {
		wsVer = "13"
	}
	var hdr strings.Builder
	hdr.WriteString("GET / HTTP/1.1\r\n")
	hdr.WriteString("Host: " + upstreamHost + "\r\n")
	hdr.WriteString("Upgrade: websocket\r\n")
	hdr.WriteString("Connection: Upgrade\r\n")
	hdr.WriteString("Sec-WebSocket-Key: " + strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) + "\r\n")
	hdr.WriteString("Sec-WebSocket-Version: " + wsVer + "\r\n")
	if proto := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Protocol")); proto != "" {
		hdr.WriteString("Sec-WebSocket-Protocol: " + proto + "\r\n")
	}
	if ext := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Extensions")); ext != "" {
		hdr.WriteString("Sec-WebSocket-Extensions: " + ext + "\r\n")
	}
	hdr.WriteString("\r\n")

	if _, err := io.WriteString(upConn, hdr.String()); err != nil {
		return
	}

	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = upConn.Close()
			_ = clientConn.Close()
		})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeBoth()
		_, _ = io.Copy(upConn, clientBuf)
	}()
	go func() {
		defer wg.Done()
		defer closeBoth()
		_, _ = io.Copy(clientConn, upConn)
	}()
	wg.Wait()
}
