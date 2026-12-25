package agent

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestAgentTunnelManager_EchoLifecycleErrorsAndCloseAll(t *testing.T) {
	// Start local loopback TCP echo server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	var mu sync.Mutex
	frames := make([]protocol.TunnelFramePayload, 0)
	frameCh := make(chan protocol.TunnelFramePayload, 64)
	mgr := newAgentTunnelManager(func(f protocol.TunnelFramePayload) error {
		mu.Lock()
		frames = append(frames, f)
		mu.Unlock()
		select {
		case frameCh <- f:
		default:
		}
		return nil
	})
	defer mgr.CloseAll()

	ctx := context.Background()

	// 1. Invalid target ports must immediately emit close error
	for _, badPort := range []int{0, -1, 70000} {
		mgr.HandleFrame(ctx, protocol.TunnelFramePayload{StreamID: "bad-port", Kind: "open", TargetPort: badPort})
		select {
		case f := <-frameCh:
			if f.Kind != "close" || f.Error == "" {
				t.Fatalf("expected close error for port %d, got %+v", badPort, f)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for close error on port %d", badPort)
		}
	}

	// 2. Open valid stream -> open_ok -> data echo -> close
	mgr.HandleFrame(ctx, protocol.TunnelFramePayload{StreamID: "s1", Kind: "open", TargetPort: port})
	select {
	case f := <-frameCh:
		if f.StreamID != "s1" || f.Kind != "open_ok" {
			t.Fatalf("expected open_ok, got %+v", f)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for open_ok")
	}

	payload := "hello-tunnel-echo"
	mgr.HandleFrame(ctx, protocol.TunnelFramePayload{
		StreamID:   "s1",
		Kind:       "data",
		DataBase64: base64.StdEncoding.EncodeToString([]byte(payload)),
	})
	select {
	case f := <-frameCh:
		if f.StreamID != "s1" || f.Kind != "data" {
			t.Fatalf("expected data frame, got %+v", f)
		}
		got, err := base64.StdEncoding.DecodeString(f.DataBase64)
		if err != nil || string(got) != payload {
			t.Fatalf("echo mismatch: %q err=%v", string(got), err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for echoed data")
	}

	// 3. Invalid base64 closes stream cleanly
	mgr.HandleFrame(ctx, protocol.TunnelFramePayload{
		StreamID:   "s1",
		Kind:       "data",
		DataBase64: "!!!not-base64!!!",
	})
	select {
	case f := <-frameCh:
		if f.Kind != "close" {
			t.Fatalf("expected close on bad base64, got %+v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for close on bad base64")
	}

	// 4. CloseAll generation guard ensures zero leaked streams under concurrent opens
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			mgr.HandleFrame(ctx, protocol.TunnelFramePayload{
				StreamID:   "race-" + string(rune('a'+idx)),
				Kind:       "open",
				TargetPort: port,
			})
		}(i)
	}
	time.Sleep(15 * time.Millisecond)
	mgr.CloseAll()
	wg.Wait()
	// Give any in-flight dials a brief moment to settle, then assert CloseAll leaves 0 streams
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		n := len(mgr.streams)
		mgr.mu.Unlock()
		if n == 0 {
			break
		}
		mgr.CloseAll()
		time.Sleep(10 * time.Millisecond)
	}
	mgr.mu.Lock()
	remaining := len(mgr.streams)
	mgr.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining streams after CloseAll, got %d", remaining)
	}
}
