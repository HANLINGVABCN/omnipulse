package agent

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	agentTunnelChunkBytes   = 16384
	agentTunnelQueueCap     = 256
	agentTunnelMaxStreams    = 128
	agentTunnelDialTimeout  = 6 * time.Second
)

type agentTunnelStream struct {
	id        string
	conn      net.Conn
	writeCh   chan []byte
	done      chan struct{}
	closeOnce sync.Once
	mgr       *agentTunnelManager
}

func (s *agentTunnelStream) close(notifyRemote bool, errMsg string) {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.conn.Close()
		s.mgr.removeStream(s.id, s)
		if notifyRemote {
			_ = s.mgr.sendFrame(protocol.TunnelFramePayload{
				StreamID: s.id,
				Kind:     "close",
				Error:    errMsg,
			})
		}
	})
}

type agentTunnelManager struct {
	mu      sync.Mutex
	gen     uint64
	streams map[string]*agentTunnelStream
	sendFn  func(protocol.TunnelFramePayload) error
}

func newAgentTunnelManager(sendFn func(protocol.TunnelFramePayload) error) *agentTunnelManager {
	return &agentTunnelManager{
		streams: make(map[string]*agentTunnelStream),
		sendFn:  sendFn,
	}
}

func (m *agentTunnelManager) sendFrame(frame protocol.TunnelFramePayload) error {
	if m.sendFn == nil {
		return nil
	}
	return m.sendFn(frame)
}

func (m *agentTunnelManager) removeStream(id string, target *agentTunnelStream) {
	m.mu.Lock()
	if cur, ok := m.streams[id]; ok && cur == target {
		delete(m.streams, id)
	}
	m.mu.Unlock()
}

func (m *agentTunnelManager) CloseAll() {
	m.mu.Lock()
	m.gen++
	list := make([]*agentTunnelStream, 0, len(m.streams))
	for _, st := range m.streams {
		list = append(list, st)
	}
	m.streams = make(map[string]*agentTunnelStream)
	m.mu.Unlock()
	for _, st := range list {
		st.close(false, "")
	}
}

func (m *agentTunnelManager) HandleFrame(ctx context.Context, frame protocol.TunnelFramePayload) {
	sid := strings.TrimSpace(frame.StreamID)
	if sid == "" {
		return
	}
	switch frame.Kind {
	case "open":
		if frame.TargetPort <= 0 || frame.TargetPort > 65535 {
			_ = m.sendFrame(protocol.TunnelFramePayload{
				StreamID: sid,
				Kind:     "close",
				Error:    "invalid target port",
			})
			return
		}
		go m.openStream(ctx, sid, frame.TargetPort)

	case "data":
		m.mu.Lock()
		st := m.streams[sid]
		m.mu.Unlock()
		if st == nil {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(frame.DataBase64)
		if err != nil {
			st.close(true, "invalid data encoding")
			return
		}
		if len(raw) == 0 {
			return
		}
		select {
		case st.writeCh <- raw:
		case <-st.done:
		default:
			st.close(true, "tunnel write buffer overflow")
		}

	case "close":
		m.mu.Lock()
		st := m.streams[sid]
		m.mu.Unlock()
		if st != nil {
			st.close(false, "")
		}
	}
}

func dialLoopbackPort(ctx context.Context, port int) (net.Conn, error) {
	d := &net.Dialer{Timeout: agentTunnelDialTimeout}
	p := strconv.Itoa(port)
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", p))
	if err == nil {
		return conn, nil
	}
	// Fallback to IPv6 loopback ONLY (never external hosts) in case sshd listens on ::1 only.
	conn6, err6 := d.DialContext(ctx, "tcp", net.JoinHostPort("::1", p))
	if err6 == nil {
		return conn6, nil
	}
	return nil, fmt.Errorf("loopback dial :%d failed: %w", port, err)
}

func (m *agentTunnelManager) openStream(ctx context.Context, sid string, port int) {
	m.mu.Lock()
	openGen := m.gen
	tooMany := len(m.streams) >= agentTunnelMaxStreams
	m.mu.Unlock()
	if tooMany {
		_ = m.sendFrame(protocol.TunnelFramePayload{
			StreamID: sid,
			Kind:     "close",
			Error:    "too many concurrent tunnel streams",
		})
		return
	}

	dialCtx, cancel := context.WithTimeout(ctx, agentTunnelDialTimeout)
	conn, err := dialLoopbackPort(dialCtx, port)
	cancel()
	if err != nil {
		_ = m.sendFrame(protocol.TunnelFramePayload{
			StreamID: sid,
			Kind:     "close",
			Error:    err.Error(),
		})
		return
	}

	st := &agentTunnelStream{
		id:      sid,
		conn:    conn,
		writeCh: make(chan []byte, agentTunnelQueueCap),
		done:    make(chan struct{}),
		mgr:     m,
	}

	m.mu.Lock()
	// Abort cleanly if CloseAll() fired while dialing or stream limit was reached concurrently.
	if m.gen != openGen || ctx.Err() != nil {
		m.mu.Unlock()
		_ = conn.Close()
		return
	}
	if _, replacing := m.streams[sid]; !replacing && len(m.streams) >= agentTunnelMaxStreams {
		m.mu.Unlock()
		_ = conn.Close()
		_ = m.sendFrame(protocol.TunnelFramePayload{
			StreamID: sid,
			Kind:     "close",
			Error:    "too many concurrent tunnel streams",
		})
		return
	}
	if prev, exists := m.streams[sid]; exists {
		delete(m.streams, sid)
		m.mu.Unlock()
		prev.close(false, "")
		m.mu.Lock()
		if m.gen != openGen {
			m.mu.Unlock()
			_ = conn.Close()
			return
		}
	}
	m.streams[sid] = st
	m.mu.Unlock()

	if err := m.sendFrame(protocol.TunnelFramePayload{
		StreamID: sid,
		Kind:     "open_ok",
	}); err != nil {
		st.close(false, "")
		return
	}

	// Writer goroutine: Master -> local loopback socket
	go func() {
		defer st.close(true, "")
		for {
			select {
			case <-st.done:
				return
			case data := <-st.writeCh:
				if _, wErr := st.conn.Write(data); wErr != nil {
					st.close(true, wErr.Error())
					return
				}
			}
		}
	}()

	// Reader loop: local loopback socket -> Master
	buf := make([]byte, agentTunnelChunkBytes)
	for {
		n, rErr := st.conn.Read(buf)
		if n > 0 {
			if sErr := m.sendFrame(protocol.TunnelFramePayload{
				StreamID:   sid,
				Kind:       "data",
				DataBase64: base64.StdEncoding.EncodeToString(buf[:n]),
			}); sErr != nil {
				st.close(false, "")
				return
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				st.close(true, "")
			} else {
				st.close(true, rErr.Error())
			}
			return
		}
	}
}
