package mesh

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

type activeForward struct {
	rule       protocol.MeshPortForwardRule
	bindIP     string
	tcpLn      net.Listener
	udpConn    *net.UDPConn
	stopCh     chan struct{}
	stopOnce   sync.Once
	lastErr    string
	active     bool
}

func (a *activeForward) stop() {
	a.stopOnce.Do(func() {
		if a.stopCh != nil {
			close(a.stopCh)
		}
		if a.tcpLn != nil {
			_ = a.tcpLn.Close()
		}
		if a.udpConn != nil {
			_ = a.udpConn.Close()
		}
	})
}

// Forwarder manages per-node private-mesh-only TCP/UDP port forwarders
// (e.g. binding strictly on 10.66.0.x:<port> -> forwarding to 127.0.0.1:<port> or any local address).
type Forwarder struct {
	logger *slog.Logger
	mu     sync.Mutex
	active map[string]*activeForward // keyed by rule ID
}

func NewForwarder(logger *slog.Logger) *Forwarder {
	if logger == nil {
		logger = slog.Default()
	}
	return &Forwarder{
		logger: logger,
		active: make(map[string]*activeForward),
	}
}

func isAllowedMeshBindIP(raw string) (string, error) {
	ipStr := strings.TrimSpace(raw)
	a, err := netip.ParseAddr(ipStr)
	if err != nil {
		return "", fmt.Errorf("无效的组网绑定 IP: %q", raw)
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return "", fmt.Errorf("安全限制：内网转发禁止绑定全网卡 0.0.0.0 / ::")
	}
	// Allow RFC1918, CGNAT (100.64/10), ULA, or loopback (for unit tests); refuse public IPs.
	if !a.IsPrivate() && !a.IsLoopback() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
		return "", fmt.Errorf("安全限制：内网转发仅允许绑定私网/组网 IP，禁止绑定公网 IP %s", a.String())
	}
	return a.String(), nil
}

func normalizeForwardTarget(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if strings.HasPrefix(s, ":") {
		s = "127.0.0.1" + s
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("目标地址 %q 格式错误（应为 IP:端口，如 127.0.0.1:3000）", raw)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("目标端口 %q 不合法", portStr)
	}
	if strings.TrimSpace(host) == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), nil
}

func forwardRuleKey(r protocol.MeshPortForwardRule) string {
	if strings.TrimSpace(r.ID) != "" {
		return strings.TrimSpace(r.ID)
	}
	return fmt.Sprintf("p%d-%s", r.ListenPort, strings.ToLower(strings.TrimSpace(r.Proto)))
}

func sameForwardRule(a, b protocol.MeshPortForwardRule, bindA, bindB string) bool {
	return bindA == bindB &&
		a.ListenPort == b.ListenPort &&
		strings.EqualFold(a.Proto, b.Proto) &&
		strings.TrimSpace(a.TargetAddr) == strings.TrimSpace(b.TargetAddr) &&
		a.Enabled == b.Enabled
}

// Reconcile synchronizes active listeners with desired rules bound strictly to bindIP.
// Safe to call repeatedly: unchanged active listeners stay open without dropping connections.
func (f *Forwarder) Reconcile(bindIP string, rules []protocol.MeshPortForwardRule) {
	f.mu.Lock()
	defer f.mu.Unlock()

	desired := make(map[string]protocol.MeshPortForwardRule, len(rules))
	for _, r := range rules {
		if !r.Enabled || r.ListenPort < 1 || r.ListenPort > 65535 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(r.Proto))
		if proto != "tcp" && proto != "udp" && proto != "both" {
			proto = "tcp"
		}
		r.Proto = proto
		r.ID = forwardRuleKey(r)
		desired[r.ID] = r
	}

	// Stop removed or changed rules
	for id, cur := range f.active {
		want, ok := desired[id]
		if !ok || !sameForwardRule(cur.rule, want, cur.bindIP, strings.TrimSpace(bindIP)) {
			cur.stop()
			delete(f.active, id)
		}
	}

	if len(desired) == 0 {
		return
	}

	cleanBindIP, bindErr := isAllowedMeshBindIP(bindIP)
	for id, r := range desired {
		if cur, exists := f.active[id]; exists && cur.active {
			continue
		}
		if cur, exists := f.active[id]; exists {
			cur.stop()
			delete(f.active, id)
		}
		af := &activeForward{
			rule:   r,
			bindIP: cleanBindIP,
			stopCh: make(chan struct{}),
		}
		if bindErr != nil {
			af.lastErr = bindErr.Error()
			f.active[id] = af
			continue
		}
		targetAddr, tErr := normalizeForwardTarget(r.TargetAddr)
		if tErr != nil {
			af.lastErr = tErr.Error()
			f.active[id] = af
			continue
		}
		listenAddr := net.JoinHostPort(cleanBindIP, strconv.Itoa(r.ListenPort))

		if r.Proto == "tcp" || r.Proto == "both" {
			ln, err := listenTCPWithRetry(listenAddr, 4)
			if err != nil {
				af.lastErr = fmt.Sprintf("TCP 监听 %s 失败: %v", listenAddr, err)
				f.active[id] = af
				continue
			}
			af.tcpLn = ln
			go f.serveTCP(af, ln, targetAddr)
		}
		if r.Proto == "udp" || r.Proto == "both" {
			uAddr, err := net.ResolveUDPAddr("udp", listenAddr)
			if err != nil {
				af.stop()
				af.lastErr = fmt.Sprintf("解析 UDP 地址 %s 失败: %v", listenAddr, err)
				f.active[id] = af
				continue
			}
			uc, err := listenUDPWithRetry(uAddr, 4)
			if err != nil {
				af.stop()
				af.lastErr = fmt.Sprintf("UDP 监听 %s 失败: %v", listenAddr, err)
				f.active[id] = af
				continue
			}
			af.udpConn = uc
			go f.serveUDP(af, uc, targetAddr)
		}
		af.active = true
		f.active[id] = af
		f.logger.Info("mesh port forward active", "id", id, "listen", listenAddr, "proto", r.Proto, "target", targetAddr)
	}
}

func listenTCPWithRetry(addr string, attempts int) (net.Listener, error) {
	var lastErr error
	for i := 0; i < attempts; i++ {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		lastErr = err
		if !strings.Contains(strings.ToLower(err.Error()), "cannot assign requested address") {
			break
		}
		time.Sleep(350 * time.Millisecond)
	}
	return nil, lastErr
}

func listenUDPWithRetry(addr *net.UDPAddr, attempts int) (*net.UDPConn, error) {
	var lastErr error
	for i := 0; i < attempts; i++ {
		uc, err := net.ListenUDP("udp", addr)
		if err == nil {
			return uc, nil
		}
		lastErr = err
		if !strings.Contains(strings.ToLower(err.Error()), "cannot assign requested address") {
			break
		}
		time.Sleep(350 * time.Millisecond)
	}
	return nil, lastErr
}

func (f *Forwarder) serveTCP(af *activeForward, ln net.Listener, targetAddr string) {
	for {
		src, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			dst, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
			if err != nil {
				return
			}
			defer func() { _ = dst.Close() }()
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(30 * time.Second)
			}
			if td, ok := dst.(*net.TCPConn); ok {
				_ = td.SetKeepAlive(true)
				_ = td.SetKeepAlivePeriod(30 * time.Second)
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(dst, c)
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				_ = dst.SetReadDeadline(time.Now().Add(10 * time.Second))
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(c, dst)
				if cw, ok := c.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			}()
			wg.Wait()
		}(src)
	}
}

func (f *Forwarder) serveUDP(af *activeForward, ln *net.UDPConn, targetAddr string) {
	dstAddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return
	}
	type udpSess struct {
		conn     *net.UDPConn
		client   *net.UDPAddr
		lastSeen time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*udpSess)

	// Periodic idle session cleanup
	go func() {
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-af.stopCh:
				mu.Lock()
				for k, s := range sessions {
					_ = s.conn.Close()
					delete(sessions, k)
				}
				mu.Unlock()
				return
			case <-tk.C:
				now := time.Now()
				mu.Lock()
				for k, s := range sessions {
					if now.Sub(s.lastSeen) > 90*time.Second {
						_ = s.conn.Close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	const maxUDPSessions = 1024
	buf := make([]byte, 65535)
	for {
		n, srcAddr, err := ln.ReadFromUDP(buf)
		if err != nil {
			return
		}
		key := srcAddr.String()
		mu.Lock()
		sess, ok := sessions[key]
		if !ok {
			if len(sessions) >= maxUDPSessions {
				mu.Unlock()
				continue
			}
			upConn, dErr := net.DialUDP("udp", nil, dstAddr)
			if dErr != nil {
				mu.Unlock()
				continue
			}
			sess = &udpSess{conn: upConn, client: srcAddr, lastSeen: time.Now()}
			sessions[key] = sess
			go func(s *udpSess, k string) {
				defer func() {
					_ = s.conn.Close()
					mu.Lock()
					if sessions[k] == s {
						delete(sessions, k)
					}
					mu.Unlock()
				}()
				rb := make([]byte, 65535)
				for {
					rn, rErr := s.conn.Read(rb)
					if rErr != nil {
						return
					}
					mu.Lock()
					s.lastSeen = time.Now()
					mu.Unlock()
					_, _ = ln.WriteToUDP(rb[:rn], s.client)
				}
			}(sess, key)
		} else {
			sess.lastSeen = time.Now()
		}
		up := sess.conn
		mu.Unlock()
		_, _ = up.Write(buf[:n])
	}
}

func (f *Forwarder) StopAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, cur := range f.active {
		cur.stop()
		delete(f.active, id)
	}
}

func (f *Forwarder) Status() []protocol.MeshPortForwardStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.active) == 0 {
		return nil
	}
	out := make([]protocol.MeshPortForwardStatus, 0, len(f.active))
	for _, cur := range f.active {
		la := ""
		if cur.bindIP != "" && cur.rule.ListenPort > 0 {
			la = net.JoinHostPort(cur.bindIP, strconv.Itoa(cur.rule.ListenPort))
		}
		out = append(out, protocol.MeshPortForwardStatus{
			ID:         cur.rule.ID,
			ListenAddr: la,
			Proto:      cur.rule.Proto,
			TargetAddr: cur.rule.TargetAddr,
			Active:     cur.active,
			LastErr:    cur.lastErr,
		})
	}
	return out
}
