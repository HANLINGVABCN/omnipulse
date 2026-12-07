package mesh

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestForwarderTCPAndUDPRelayAndBindSafety(t *testing.T) {
	// 1. Bind IP safety check: never allow 0.0.0.0 or public IPs
	for _, bad := range []string{"0.0.0.0", "::", "8.8.8.8", "93.184.216.35", ""} {
		if _, err := isAllowedMeshBindIP(bad); err == nil {
			t.Fatalf("expected bind IP %q to be rejected", bad)
		}
	}
	for _, okIP := range []string{"10.66.0.3", "172.16.1.2", "192.168.1.5", "100.64.0.10", "127.0.0.1"} {
		if _, err := isAllowedMeshBindIP(okIP); err != nil {
			t.Fatalf("expected private/mesh IP %q to be allowed, got %v", okIP, err)
		}
	}

	// 2. Start an echo TCP backend on 127.0.0.1:0
	tcpBackend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp backend listen: %v", err)
	}
	defer func() { _ = tcpBackend.Close() }()
	go func() {
		for {
			c, err := tcpBackend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 3. Start an echo UDP backend on 127.0.0.1:0
	udpBackAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	udpBackend, err := net.ListenUDP("udp", udpBackAddr)
	if err != nil {
		t.Fatalf("udp backend listen: %v", err)
	}
	defer func() { _ = udpBackend.Close() }()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpBackend.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpBackend.WriteToUDP(buf[:n], addr)
		}
	}()

	// Pick two free ports on 127.0.0.1 for forward listeners
	p1Ln, _ := net.Listen("tcp", "127.0.0.1:0")
	fwdTCPPort := p1Ln.Addr().(*net.TCPAddr).Port
	_ = p1Ln.Close()

	p2Ln, _ := net.ListenUDP("udp", udpBackAddr)
	fwdUDPPort := p2Ln.LocalAddr().(*net.UDPAddr).Port
	_ = p2Ln.Close()

	fwd := NewForwarder(nil)
	defer fwd.StopAll()

	fwd.Reconcile("127.0.0.1", []protocol.MeshPortForwardRule{
		{ID: "f-tcp", ListenPort: fwdTCPPort, Proto: "tcp", TargetAddr: tcpBackend.Addr().String(), Enabled: true},
		{ID: "f-udp", ListenPort: fwdUDPPort, Proto: "udp", TargetAddr: udpBackend.LocalAddr().String(), Enabled: true},
	})

	// Verify TCP forwarding
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", fwdTCPPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded TCP failed: %v", err)
	}
	_, _ = c.Write([]byte("hello-mesh-tcp"))
	_ = c.(*net.TCPConn).CloseWrite()
	gotTCP, _ := io.ReadAll(c)
	_ = c.Close()
	if string(gotTCP) != "hello-mesh-tcp" {
		t.Fatalf("TCP forward mismatch: got %q", string(gotTCP))
	}

	// Verify UDP forwarding
	uAddr, _ := net.ResolveUDPAddr("udp", fmt.Sprintf("127.0.0.1:%d", fwdUDPPort))
	uc, err := net.DialUDP("udp", nil, uAddr)
	if err != nil {
		t.Fatalf("dial forwarded UDP failed: %v", err)
	}
	_, _ = uc.Write([]byte("hello-mesh-udp"))
	_ = uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	ubuf := make([]byte, 64)
	n, err := uc.Read(ubuf)
	_ = uc.Close()
	if err != nil || string(ubuf[:n]) != "hello-mesh-udp" {
		t.Fatalf("UDP forward mismatch: n=%d err=%v data=%q", n, err, string(ubuf[:n]))
	}

	// Verify removing rules stops listeners cleanly
	fwd.Reconcile("127.0.0.1", nil)
	if st := fwd.Status(); len(st) != 0 {
		t.Fatalf("expected 0 active forwards after clear, got %+v", st)
	}
}
