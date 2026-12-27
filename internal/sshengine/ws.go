package sshengine

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	wsMaxMsgBytes      = 4 * 1024 * 1024
	wsOutboundCap      = 2048
	wsMaxTermInputSize = 256 * 1024
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  8192,
	WriteBufferSize: 8192,
	CheckOrigin: func(r *http.Request) bool {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			return true
		}
		host := strings.ToLower(strings.TrimSpace(r.Host))
		return strings.Contains(strings.ToLower(origin), host)
	},
}

func parseResizeDims(m map[string]any) (int, int, bool) {
	rawCols, hasC := m["cols"]
	rawRows, hasR := m["rows"]
	if !hasC || !hasR {
		return 0, 0, false
	}
	var cols, rows int
	switch v := rawCols.(type) {
	case float64:
		cols = int(v)
	case int:
		cols = v
	default:
		return 0, 0, false
	}
	switch v := rawRows.(type) {
	case float64:
		rows = int(v)
	case int:
		rows = v
	default:
		return 0, 0, false
	}
	if cols <= 0 || rows <= 0 {
		return 0, 0, false
	}
	if cols < 20 {
		cols = 20
	} else if cols > 400 {
		cols = 400
	}
	if rows < 6 {
		rows = 6
	} else if rows > 200 {
		rows = 200
	}
	return cols, rows, true
}

func (e *Engine) HandleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	conn.SetReadLimit(wsMaxMsgBytes)

	outCh := make(chan string, wsOutboundCap)
	doneCh := make(chan struct{})
	e.wsMu.Lock()
	e.wsClients[outCh] = struct{}{}
	e.wsMu.Unlock()

	subSessions := map[string]*termSession{}
	var subMu sync.Mutex

	defer func() {
		e.wsMu.Lock()
		delete(e.wsClients, outCh)
		e.wsMu.Unlock()
		subMu.Lock()
		for _, ts := range subSessions {
			ts.removeSub(outCh)
		}
		subMu.Unlock()
		close(doneCh)
	}()

	// Send initial running chats summary if any active chat exists
	e.agent.mu.Lock()
	activeChatID := e.agent.activeChatID
	activeBusy := false
	if r := e.agent.runs[activeChatID]; r != nil {
		activeBusy = r.busy
	}
	e.agent.mu.Unlock()
	if activeChatID != "" {
		title := "对话"
		if ch := e.GetChat(chatStoreKey, activeChatID); ch != nil && ch.Title != "" {
			title = ch.Title
		}
		sendWSJSON(outCh, map[string]any{"type": "chat-meta", "chatId": activeChatID, "title": title, "busy": activeBusy})
	}

	// Writer pump
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-doneCh:
				return
			case msg := <-outCh:
				_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
				if err := conn.WriteMessage(websocket.TextMessage, []byte(msg)); err != nil {
					return
				}
			case <-ticker.C:
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					return
				}
			}
		}
	}()

	for {
		mt, raw, rErr := conn.ReadMessage()
		if rErr != nil {
			break
		}
		if mt != websocket.TextMessage && mt != websocket.BinaryMessage {
			continue
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		mtype := stringVal(m["type"])
		skey := firstNonEmpty(stringVal(m["sessionId"]), stringVal(m["hostId"]))

		var handleErr error
		switch mtype {
		case "attach":
			sid := stringVal(m["sessionId"])
			hostID := stringVal(m["hostId"])
			if sid != "" && hostID != "" {
				cols, rows, ok := parseResizeDims(m)
				if !ok {
					cols, rows = 120, 30
				}
				cwd := stringVal(m["cwd"])
				ts := e.ensureTermSession(context.Background(), sid, hostID, outCh, cwd, cols, rows)
				if ts != nil {
					subMu.Lock()
					subSessions[sid] = ts
					subMu.Unlock()
				}
			}

		case "term-input":
			data := stringVal(m["data"])
			if len(data) > wsMaxTermInputSize {
				handleErr = &SSHError{Message: "单次终端输入过大，请分段粘贴"}
			} else {
				e.sessMu.Lock()
				ts := e.sessions[skey]
				e.sessMu.Unlock()
				if ts != nil && !ts.dead.Load() {
					select {
					case ts.inputCh <- termInputMsg{data: []byte(data)}:
					default:
					}
				}
			}

		case "term-resize":
			if cols, rows, ok := parseResizeDims(m); ok {
				e.sessMu.Lock()
				ts := e.sessions[skey]
				e.sessMu.Unlock()
				if ts != nil && !ts.dead.Load() {
					select {
					case ts.inputCh <- termInputMsg{cols: cols, rows: rows, isRsz: true}:
					default:
					}
				}
			}

		case "detach":
			sid := stringVal(m["sessionId"])
			hostID := stringVal(m["hostId"])
			if sid != "" {
				existed := e.destroySession(sid, "已关闭终端", true)
				if !existed && hostID != "" {
					e.cleanupRemoteSessionByID(hostID, sid)
				}
				subMu.Lock()
				delete(subSessions, sid)
				subMu.Unlock()
			}

		case "close-host":
			hostID := stringVal(m["hostId"])
			if hostID != "" {
				e.destroySessionsOfHost(hostID, "已在侧栏断开")
				e.pool.CloseHost(hostID)
			}

		case "metrics-sub":
			hostID := stringVal(m["hostId"])
			samples := e.probes.HistoryTail(hostID, 180)
			sendWSJSON(outCh, map[string]any{"type": "metrics-batch", "hostId": hostID, "samples": samples})

		case "chat":
			jobID, chatID, err := e.SubmitChatJob(m)
			if err != nil {
				handleErr = err
			} else {
				sendWSJSON(outCh, map[string]any{"type": "chat-accepted", "jobId": jobID, "chatId": chatID})
			}

		case "chat-pause":
			e.PauseChatQueue(stringVal(m["chatId"]), true)
		case "chat-resume":
			e.PauseChatQueue(stringVal(m["chatId"]), false)
		case "chat-stop":
			e.StopActiveChat(stringVal(m["chatId"]))
		case "chat-queue-remove":
			handleErr = e.EditQueueJob(stringVal(m["chatId"]), stringVal(m["jobId"]), nil)
		case "chat-queue-edit":
			txt := stringVal(m["text"])
			handleErr = e.EditQueueJob(stringVal(m["chatId"]), stringVal(m["jobId"]), &txt)
		case "chat-queue-take":
			job, err := e.TakeQueueJob(stringVal(m["chatId"]), stringVal(m["jobId"]))
			if err != nil {
				handleErr = err
			} else {
				sendWSJSON(outCh, map[string]any{"type": "chat-queue-taken", "chatId": stringVal(m["chatId"]), "jobId": job.ID, "text": job.Text})
			}
		case "chat-queue-clear":
			e.ClearChatQueue(stringVal(m["chatId"]))
		case "chat-clear":
			// Non-blocking: moves focus to a fresh blank chat without interrupting background running chats.
			e.ClearActiveChat()
			sendWSJSON(outCh, map[string]any{"type": "chat-cleared"})
		case "chat-select":
			// Non-blocking: switches view to any chat while other chats continue running safely in background.
			cid := stringVal(m["chatId"])
			if cid != "" {
				e.SelectChat(cid)
			}
		case "agent-scope":
			var reqIDs []string
			if arr, ok := m["hostIds"].([]any); ok {
				for _, v := range arr {
					if s, ok := v.(string); ok {
						reqIDs = append(reqIDs, s)
					}
				}
			}
			scope := normalizeScope(e.ListHosts(), reqIDs)
			e.SetAgentScope(stringVal(m["chatId"]), scope)
			e.BroadcastAll(map[string]any{"type": "agent-scope", "hostIds": scope})
		case "tool-approve":
			e.resolveApproval(stringVal(m["reqId"]), true, boolArg(m, "remember", false))
		case "tool-deny":
			e.resolveApproval(stringVal(m["reqId"]), false, false)
		}

		if handleErr != nil {
			sendWSJSON(outCh, map[string]any{"type": "error", "message": handleErr.Error(), "requestType": mtype})
		}
	}
}
