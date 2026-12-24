package master

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	masterTunnelChunkBytes  = 16384
	masterTunnelReadCap     = 256
	masterTunnelOpenTimeout = 10 * time.Second
)

type tunnelDummyAddr string

func (a tunnelDummyAddr) Network() string { return "agent-tunnel" }
func (a tunnelDummyAddr) String() string  { return string(a) }

// agentTunnelConn implements net.Conn over the multiplexed Agent <-> Master WSS tunnel.
type agentTunnelConn struct {
	hub        *Hub
	nodeID     string
	streamID   string
	targetPort int

	openCh   chan error
	readCh   chan []byte
	done     chan struct{}
	closeMu  sync.Mutex
	closeErr string
	once     sync.Once

	readMu       sync.Mutex
	readBuf      []byte
	deadlineMu   sync.Mutex
	readDeadline time.Time
}

func (c *agentTunnelConn) finish(notifyRemote bool, errMsg string) {
	c.once.Do(func() {
		c.closeMu.Lock()
		c.closeErr = errMsg
		c.closeMu.Unlock()

		// Non-blocking unblock of pending open handshake if still waiting
		select {
		case c.openCh <- func() error {
			if errMsg != "" {
				return errors.New(errMsg)
			}
			return io.EOF
		}():
		default:
		}
		close(c.done)
		c.hub.unregisterTunnel(c.nodeID, c.streamID, c)
		if notifyRemote {
			_ = c.hub.sendTunnelFrame(c.nodeID, protocol.TunnelFramePayload{
				StreamID: c.streamID,
				Kind:     "close",
			})
		}
	})
}

func (c *agentTunnelConn) consumeChunk(chunk []byte, p []byte) int {
	n := copy(p, chunk)
	if n < len(chunk) {
		c.readBuf = append(c.readBuf[:0], chunk[n:]...)
	}
	return n
}

func (c *agentTunnelConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		if n < len(c.readBuf) {
			c.readBuf = c.readBuf[n:]
		} else {
			c.readBuf = nil
		}
		return n, nil
	}

	// Always drain any buffered data before treating closed stream as EOF.
	select {
	case chunk := <-c.readCh:
		return c.consumeChunk(chunk, p), nil
	default:
	}

	c.deadlineMu.Lock()
	dl := c.readDeadline
	c.deadlineMu.Unlock()

	var timer *time.Timer
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		rem := time.Until(dl)
		if rem <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(rem)
		timerCh = timer.C
		defer timer.Stop()
	}

	select {
	case chunk := <-c.readCh:
		return c.consumeChunk(chunk, p), nil
	case <-c.done:
		select {
		case chunk := <-c.readCh:
			return c.consumeChunk(chunk, p), nil
		default:
			return 0, io.EOF
		}
	case <-timerCh:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *agentTunnelConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for len(p) > 0 {
		select {
		case <-c.done:
			return total, net.ErrClosed
		default:
		}
		n := len(p)
		if n > masterTunnelChunkBytes {
			n = masterTunnelChunkBytes
		}
		if err := c.hub.sendTunnelFrame(c.nodeID, protocol.TunnelFramePayload{
			StreamID:   c.streamID,
			Kind:       "data",
			DataBase64: base64.StdEncoding.EncodeToString(p[:n]),
		}); err != nil {
			c.finish(false, err.Error())
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (c *agentTunnelConn) Close() error {
	c.finish(true, "")
	return nil
}

func (c *agentTunnelConn) LocalAddr() net.Addr {
	return tunnelDummyAddr("master:" + c.streamID)
}

func (c *agentTunnelConn) RemoteAddr() net.Addr {
	return tunnelDummyAddr(fmt.Sprintf("%s:127.0.0.1:%d", c.nodeID, c.targetPort))
}

func (c *agentTunnelConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *agentTunnelConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *agentTunnelConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func newTunnelStreamID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "tun_" + hex.EncodeToString(b[:])
}

func (h *Hub) sendTunnelFrame(nodeID string, frame protocol.TunnelFramePayload) error {
	h.mu.RLock()
	ac := h.conns[nodeID]
	h.mu.RUnlock()
	if ac == nil {
		return fmt.Errorf("node %s offline", nodeID)
	}
	raw, err := protocol.Wrap(protocol.MsgTunnelFrame, frame.StreamID, frame)
	if err != nil {
		return err
	}
	return ac.writeJSON(raw)
}

func (h *Hub) unregisterTunnel(nodeID, streamID string, target *agentTunnelConn) {
	h.tunnelMu.Lock()
	if cur, ok := h.tunnels[streamID]; ok && cur == target {
		delete(h.tunnels, streamID)
	}
	if byNode, ok := h.nodeTunnels[nodeID]; ok {
		if cur, ok2 := byNode[streamID]; ok2 && cur == target {
			delete(byNode, streamID)
		}
		if len(byNode) == 0 {
			delete(h.nodeTunnels, nodeID)
		}
	}
	h.tunnelMu.Unlock()
}

func (h *Hub) closeNodeTunnels(nodeID string) {
	h.tunnelMu.Lock()
	byNode := h.nodeTunnels[nodeID]
	delete(h.nodeTunnels, nodeID)
	list := make([]*agentTunnelConn, 0, len(byNode))
	for sid, c := range byNode {
		delete(h.tunnels, sid)
		list = append(list, c)
	}
	h.tunnelMu.Unlock()
	for _, c := range list {
		c.finish(false, "agent disconnected")
	}
}

// HandleTunnelFrame processes inbound MsgTunnelFrame messages from an Agent.
// Never blocks the Hub WebSocket reader loop.
func (h *Hub) HandleTunnelFrame(nodeID string, frame protocol.TunnelFramePayload) {
	sid := strings.TrimSpace(frame.StreamID)
	if sid == "" {
		return
	}
	h.tunnelMu.Lock()
	c := h.tunnels[sid]
	h.tunnelMu.Unlock()
	if c == nil || c.nodeID != nodeID {
		return
	}
	switch frame.Kind {
	case "open_ok":
		select {
		case c.openCh <- nil:
		default:
		}
	case "data":
		raw, err := base64.StdEncoding.DecodeString(frame.DataBase64)
		if err != nil {
			c.finish(true, "invalid tunnel data")
			return
		}
		if len(raw) == 0 {
			return
		}
		select {
		case c.readCh <- raw:
		case <-c.done:
		default:
			c.finish(true, "master tunnel read buffer overflow")
		}
	case "close":
		c.finish(false, frame.Error)
	}
}

// NodeSupportsTunnel returns true when nodeID is currently connected over WSS and has
// reported Agent Tunnel support (TunnelSupported=true).
func (h *Hub) NodeSupportsTunnel(nodeID string) bool {
	h.mu.RLock()
	_, online := h.conns[nodeID]
	snap := h.nodeRuntime[nodeID]
	h.mu.RUnlock()
	if !online {
		return false
	}
	if snap != nil && snap.TunnelSupported {
		return true
	}
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, nodeID); err == nil && node.SysMetrics != nil && node.SysMetrics.TunnelSupported {
		return true
	}
	return false
}

// DialNodeLoopback opens a full-duplex TCP connection to 127.0.0.1:<targetPort> on the target
// node, tunneled cleanly over its existing Agent <-> Master WSS connection.
func (h *Hub) DialNodeLoopback(ctx context.Context, nodeID string, targetPort int) (net.Conn, error) {
	if targetPort <= 0 || targetPort > 65535 {
		return nil, fmt.Errorf("invalid target port %d", targetPort)
	}
	h.mu.RLock()
	_, online := h.conns[nodeID]
	h.mu.RUnlock()
	if !online {
		return nil, fmt.Errorf("node %s offline", nodeID)
	}

	sid := newTunnelStreamID()
	c := &agentTunnelConn{
		hub:        h,
		nodeID:     nodeID,
		streamID:   sid,
		targetPort: targetPort,
		openCh:     make(chan error, 1),
		readCh:     make(chan []byte, masterTunnelReadCap),
		done:       make(chan struct{}),
	}

	h.tunnelMu.Lock()
	h.tunnels[sid] = c
	if h.nodeTunnels[nodeID] == nil {
		h.nodeTunnels[nodeID] = make(map[string]*agentTunnelConn)
	}
	h.nodeTunnels[nodeID][sid] = c
	h.tunnelMu.Unlock()

	if err := h.sendTunnelFrame(nodeID, protocol.TunnelFramePayload{
		StreamID:   sid,
		Kind:       "open",
		TargetPort: targetPort,
	}); err != nil {
		c.finish(false, err.Error())
		return nil, err
	}

	openCtx, cancel := context.WithTimeout(ctx, masterTunnelOpenTimeout)
	defer cancel()

	select {
	case err := <-c.openCh:
		if err != nil {
			c.finish(false, err.Error())
			return nil, err
		}
		return c, nil
	case <-openCtx.Done():
		c.finish(true, "tunnel open timeout")
		return nil, fmt.Errorf("agent tunnel open timeout: %w", openCtx.Err())
	case <-c.done:
		return nil, errors.New("agent tunnel closed during handshake")
	}
}

// ==================== Loopback SSH Bridge for Embedded ShellPilot ====================

type sshTunnelBridge struct {
	nodeID     string
	localPort  int
	targetPort atomic.Int32
	ln         net.Listener
	closeOnce  sync.Once
}

func (b *sshTunnelBridge) close() {
	b.closeOnce.Do(func() {
		_ = b.ln.Close()
	})
}

func stableTunnelPortHint(nodeID string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte("op-ssh-bridge:" + nodeID))
	return 22100 + int(h.Sum32()%6900)
}

// EnsureSSHTunnelBridge ensures a localhost-only TCP forwarder (127.0.0.1:<localPort>)
// is listening for Embedded ShellPilot and transparently forwards every connection over
// the node's unified Agent WSS tunnel to 127.0.0.1:<sshPort>.
func (h *Hub) EnsureSSHTunnelBridge(nodeID string, sshPort int) (int, error) {
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}
	h.tunnelMu.Lock()
	if br, ok := h.sshBridges[nodeID]; ok && br != nil {
		br.targetPort.Store(int32(sshPort))
		lp := br.localPort
		h.tunnelMu.Unlock()
		return lp, nil
	}
	h.tunnelMu.Unlock()

	var ln net.Listener
	var err error
	// 1. Try previously persisted stable port for this node so ShellPilot host_key never churns across restarts
	if saved, ok, _ := h.store.GetKV("ssh_tunnel_port:" + nodeID); ok && saved != "" {
		if p, pErr := strconv.Atoi(strings.TrimSpace(saved)); pErr == nil && p >= 1024 && p <= 65535 {
			ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		}
	}
	// 2. Try deterministic per-node port hint (plus a small sequential probe window)
	if ln == nil {
		base := stableTunnelPortHint(nodeID)
		for offset := 0; offset < 16; offset++ {
			cand := base + offset
			if cand > 29999 {
				cand = 22100 + (cand - 30000)
			}
			if l, lErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cand)); lErr == nil {
				ln = l
				err = nil
				break
			}
		}
	}
	// 3. Last resort: kernel ephemeral loopback port
	if ln == nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, fmt.Errorf("listen loopback ssh bridge: %w", err)
		}
	}

	localPort := ln.Addr().(*net.TCPAddr).Port
	br := &sshTunnelBridge{
		nodeID:    nodeID,
		localPort: localPort,
		ln:        ln,
	}
	br.targetPort.Store(int32(sshPort))

	h.tunnelMu.Lock()
	if existing, ok := h.sshBridges[nodeID]; ok && existing != nil {
		existing.targetPort.Store(int32(sshPort))
		lp := existing.localPort
		h.tunnelMu.Unlock()
		_ = ln.Close()
		return lp, nil
	}
	h.sshBridges[nodeID] = br
	h.tunnelMu.Unlock()

	_ = h.store.SetKV("ssh_tunnel_port:"+nodeID, strconv.Itoa(localPort))
	go h.serveSSHTunnelBridge(br)
	return localPort, nil
}

// UpdateSSHTunnelBridgePort atomically updates the remote target SSH port on an existing
// localhost tunnel bridge (if any) without tearing down active sessions.
func (h *Hub) UpdateSSHTunnelBridgePort(nodeID string, sshPort int) {
	if sshPort <= 0 || sshPort > 65535 {
		return
	}
	h.tunnelMu.Lock()
	if br, ok := h.sshBridges[nodeID]; ok && br != nil {
		br.targetPort.Store(int32(sshPort))
	}
	h.tunnelMu.Unlock()
}

func (h *Hub) serveSSHTunnelBridge(br *sshTunnelBridge) {
	for {
		localConn, err := br.ln.Accept()
		if err != nil {
			return
		}
		go func(lc net.Conn) {
			defer func() { _ = lc.Close() }()
			targetPort := int(br.targetPort.Load())
			if targetPort <= 0 {
				targetPort = 22
			}
			ctx, cancel := context.WithTimeout(context.Background(), masterTunnelOpenTimeout)
			remoteConn, route, dErr := h.DialNodeSSHWithFallback(ctx, br.nodeID, targetPort)
			cancel()
			if dErr != nil {
				return
			}
			if h.logger != nil && route != "agent-tunnel" {
				h.logger.Info("ssh bridge using fallback route", "node_id", br.nodeID, "route", route)
			}
			defer func() { _ = remoteConn.Close() }()

			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(remoteConn, lc)
				_ = remoteConn.Close()
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(lc, remoteConn)
				_ = lc.Close()
				done <- struct{}{}
			}()
			<-done
			<-done
		}(localConn)
	}
}

func (h *Hub) CloseSSHTunnelBridge(nodeID string) {
	h.tunnelMu.Lock()
	br := h.sshBridges[nodeID]
	delete(h.sshBridges, nodeID)
	h.tunnelMu.Unlock()
	if br != nil {
		br.close()
	}
}

func (h *Hub) CloseAllSSHTunnelBridges() {
	h.tunnelMu.Lock()
	bridges := make([]*sshTunnelBridge, 0, len(h.sshBridges))
	for id, br := range h.sshBridges {
		bridges = append(bridges, br)
		delete(h.sshBridges, id)
	}
	tunnels := make([]*agentTunnelConn, 0, len(h.tunnels))
	for _, c := range h.tunnels {
		tunnels = append(tunnels, c)
	}
	h.tunnels = make(map[string]*agentTunnelConn)
	h.nodeTunnels = make(map[string]map[string]*agentTunnelConn)
	h.tunnelMu.Unlock()

	for _, br := range bridges {
		br.close()
	}
	for _, c := range tunnels {
		c.finish(false, "hub shutting down")
	}
}

// WarmupSSHTunnelBridges restores saved localhost SSH tunnel listeners on Master startup
// before Embedded ShellPilot starts probing managed hosts.
func (h *Hub) WarmupSSHTunnelBridges() {
	spCfg := h.loadShellPilotConfig()
	if !strings.EqualFold(strings.TrimSpace(spCfg.Mode), "embedded") || strings.TrimSpace(spCfg.UnixSocket) == "" {
		return
	}
	nodes, err := h.store.ListNodes(h.cfg.TenantID, "")
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.NodeType == "proxy" || !n.Capabilities.ShellPilot {
			continue
		}
		needBridge := n.SysMetrics != nil && n.SysMetrics.TunnelSupported
		if !needBridge {
			if b, bErr := h.store.GetExternalBinding(n.ID, "shellpilot"); bErr == nil && b != nil && b.SyncedAddr == "agent-tunnel" {
				needBridge = true
			}
		}
		if needBridge {
			port := n.SSHPort
			if port <= 0 {
				port = 22
			}
			if _, bErr := h.EnsureSSHTunnelBridge(n.ID, port); bErr != nil && h.logger != nil {
				h.logger.Warn("warmup ssh tunnel bridge failed", "node_id", n.ID, "error", bErr)
			}
		}
	}
}

// DialNodeSSHWithFallback opens an SSH TCP connection to nodeID using automatic 3-tier fallback.
//   - Default (wss_first):   Agent WSS Tunnel -> EasyTier Mesh IP -> Public IPv4/IPv6
//   - Optional (mesh_first): EasyTier Mesh IP (running) -> Agent WSS Tunnel -> Public IPv4/IPv6
//   - Optional (smart):      Per-node live RTT/health decision (with hysteresis & instant fallback)
func (h *Hub) DialNodeSSHWithFallback(ctx context.Context, nodeID string, sshPort int) (net.Conn, string, error) {
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}
	var errs []string
	preferMesh := h.ShouldPreferMeshForSSH(nodeID)

	dialDirect := func(host string, timeout time.Duration) (net.Conn, error) {
		d := &net.Dialer{Timeout: timeout}
		dCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return d.DialContext(dCtx, "tcp", net.JoinHostPort(host, strconv.Itoa(sshPort)))
	}

	tryAgentTunnel := func() (net.Conn, string, bool) {
		if !h.NodeSupportsTunnel(nodeID) {
			return nil, "", false
		}
		conn, err := h.DialNodeLoopback(ctx, nodeID, sshPort)
		if err == nil {
			h.recordSSHRoute(nodeID, "agent-tunnel")
			return conn, "agent-tunnel", true
		}
		errs = append(errs, "agent-tunnel: "+err.Error())
		return nil, "", false
	}

	meshTried := ""
	tryMesh := func(requireRunning bool, timeout time.Duration) (net.Conn, string, bool) {
		mn, err := h.store.GetMeshNode(nodeID)
		if err != nil || mn == nil || !mn.Enabled {
			return nil, "", false
		}
		if requireRunning && mn.Status != "running" {
			return nil, "", false
		}
		ip := strings.TrimSpace(mn.MeshIP)
		if ip == "" || ip == meshTried {
			return nil, "", false
		}
		meshTried = ip
		t0 := time.Now()
		conn, dErr := dialDirect(ip, timeout)
		if dErr == nil {
			rttMs := float64(time.Since(t0).Microseconds()) / 1000.0
			h.recordMeshProbeResult(nodeID, rttMs, -1, "", true)
			route := "mesh:" + ip
			h.recordSSHRoute(nodeID, route)
			return conn, route, true
		}
		h.recordMeshDialFailure(nodeID)
		errs = append(errs, "mesh("+ip+"): "+dErr.Error())
		return nil, "", false
	}

	if preferMesh {
		// Tier 1 (mesh_first): EasyTier Mesh private IP when running
		if conn, route, ok := tryMesh(true, 2*time.Second); ok {
			return conn, route, nil
		}
		// Tier 2 (mesh_first): Unified Agent WSS Tunnel fallback
		if conn, route, ok := tryAgentTunnel(); ok {
			return conn, route, nil
		}
		// Offline mesh fallback if status was stale/not marked running
		if conn, route, ok := tryMesh(false, 3*time.Second); ok {
			return conn, route, nil
		}
	} else {
		// Tier 1 (wss_first): Unified Agent WSS Tunnel
		if conn, route, ok := tryAgentTunnel(); ok {
			return conn, route, nil
		}
		// Tier 2 (wss_first): EasyTier Mesh private IP fallback
		if conn, route, ok := tryMesh(false, 3*time.Second); ok {
			return conn, route, nil
		}
	}

	// Tier 3: Public IPv4 / IPv6 fallback (last resort)
	if node, err := h.store.GetNodeByID(h.cfg.TenantID, nodeID); err == nil && node != nil {
		for _, pub := range []string{strings.TrimSpace(node.PublicIPv4), strings.TrimSpace(node.PublicIPv6)} {
			if pub == "" || pub == meshTried {
				continue
			}
			conn, dErr := dialDirect(pub, 3*time.Second)
			if dErr == nil {
				route := "public:" + pub
				h.recordSSHRoute(nodeID, route)
				return conn, route, nil
			}
			errs = append(errs, "public("+pub+"): "+dErr.Error())
		}
	}

	if len(errs) == 0 {
		return nil, "", fmt.Errorf("node %s offline and no fallback address available", nodeID)
	}
	return nil, "", fmt.Errorf("all ssh routes failed (%s)", strings.Join(errs, "; "))
}
