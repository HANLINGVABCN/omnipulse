package sshengine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type mockSSHBehavior struct {
	stallSessions          atomic.Bool
	stallFirstConnSessions atomic.Bool
	stallKeepalives        atomic.Bool
	execOutput             string
}

func startMockSSHServer(t *testing.T, beh *mockSSHBehavior) (string, int, string, func()) {
	t.Helper()

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("client ssh pub: %v", err)
	}
	privPEM, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	keyContent := string(pem.EncodeToMemory(privPEM))

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(sshPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, io.EOF
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ssh: %v", err)
	}

	var mu sync.Mutex
	var conns []net.Conn
	var connSeq atomic.Int64
	stopCh := make(chan struct{})

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			cid := connSeq.Add(1)
			mu.Lock()
			conns = append(conns, raw)
			mu.Unlock()
			go func(nc net.Conn, connID int64) {
				defer func() { _ = nc.Close() }()
				sConn, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				defer func() { _ = sConn.Close() }()

				go func() {
					for req := range reqs {
						if req.Type == "keepalive@omnipulse" && beh.stallKeepalives.Load() {
							// Intentionally never reply to simulate a half-open network blackhole.
							<-stopCh
							return
						}
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					}
				}()

				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					if beh.stallSessions.Load() || (connID == 1 && beh.stallFirstConnSessions.Load()) {
						// Intentionally stall channel open without accepting or rejecting.
						<-stopCh
						return
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						return
					}
					go func(c ssh.Channel, in <-chan *ssh.Request) {
						defer func() { _ = c.Close() }()
						for req := range in {
							switch req.Type {
							case "exec":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = io.WriteString(c, beh.execOutput)
								_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}(ch, chReqs)
				}
			}(raw, cid)
		}
	}()

	cleanup := func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}

	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, keyContent, cleanup
}

func TestSSHPoolOpenSessionTimeoutEvictsWedgedClientAndRedials(t *testing.T) {
	origSessTimeout := sshSessionOpenTimeout
	origKAInterval := sshKeepaliveInterval
	origKATimeout := sshKeepaliveTimeout
	sshSessionOpenTimeout = 200 * time.Millisecond
	sshKeepaliveInterval = 10 * time.Second
	sshKeepaliveTimeout = 10 * time.Second
	t.Cleanup(func() {
		sshSessionOpenTimeout = origSessTimeout
		sshKeepaliveInterval = origKAInterval
		sshKeepaliveTimeout = origKATimeout
	})

	beh := &mockSSHBehavior{execOutput: "RECOVERED_OK\n"}
	host, port, keyPEM, cleanup := startMockSSHServer(t, beh)
	defer cleanup()

	eng := newTestEngine(t)
	defer eng.pool.CloseAll()

	h, err := eng.CreateManualHost(HostConfig{
		Name:       "mock-wedged",
		Host:       host,
		Port:       port,
		Username:   "root",
		KeyContent: keyPEM,
	})
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}

	// 1. Prime a healthy pooled SSH client.
	res1, err := eng.pool.ExecResult(context.Background(), h.ID, "echo hi", 3*time.Second, 4096)
	if err != nil || res1.Stdout != "RECOVERED_OK\n" {
		t.Fatalf("initial exec failed: err=%v res=%+v", err, res1)
	}

	eng.pool.mu.Lock()
	firstClient := eng.pool.conns[h.ID]
	eng.pool.mu.Unlock()
	if firstClient == nil {
		t.Fatalf("expected pooled client to be cached")
	}

	// 2. Wedge session opens on the cached first connection only; redialed connection #2 stays healthy.
	beh.stallFirstConnSessions.Store(true)

	start := time.Now()
	res2, err := eng.pool.ExecResult(context.Background(), h.ID, "echo after", 5*time.Second, 4096)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected wedged pooled client to evict and redial cleanly, got err=%v (elapsed=%v)", err, elapsed)
	}
	if res2.Stdout != "RECOVERED_OK\n" {
		t.Fatalf("unexpected stdout after recovery: %q", res2.Stdout)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("recovery took too long: %v", elapsed)
	}

	eng.pool.mu.Lock()
	secondClient := eng.pool.conns[h.ID]
	eng.pool.mu.Unlock()
	if secondClient == nil || secondClient == firstClient {
		t.Fatalf("expected pooled client to be replaced after timeout eviction")
	}
}

func TestSSHPoolKeepaliveTimeoutEvictsHalfOpenClient(t *testing.T) {
	origKAInterval := sshKeepaliveInterval
	origKATimeout := sshKeepaliveTimeout
	sshKeepaliveInterval = 60 * time.Millisecond
	sshKeepaliveTimeout = 120 * time.Millisecond
	t.Cleanup(func() {
		sshKeepaliveInterval = origKAInterval
		sshKeepaliveTimeout = origKATimeout
	})

	beh := &mockSSHBehavior{execOutput: "OK\n"}
	beh.stallKeepalives.Store(true)
	host, port, keyPEM, cleanup := startMockSSHServer(t, beh)
	defer cleanup()

	eng := newTestEngine(t)
	defer eng.pool.CloseAll()

	h, err := eng.CreateManualHost(HostConfig{
		Name:       "mock-halfopen",
		Host:       host,
		Port:       port,
		Username:   "root",
		KeyContent: keyPEM,
	})
	if err != nil {
		t.Fatalf("AddHost: %v", err)
	}

	if _, err := eng.pool.ExecResult(context.Background(), h.ID, "echo ok", 3*time.Second, 4096); err != nil {
		t.Fatalf("initial exec failed: %v", err)
	}

	// Keepalive should detect the blackholed connection and evict it from pool within ~500ms.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.pool.mu.Lock()
		_, stillPooled := eng.pool.conns[h.ID]
		eng.pool.mu.Unlock()
		if !stillPooled {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("expected keepalive timeout to evict blackholed client from pool, still present after 2s")
}
