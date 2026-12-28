package sshengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	chatStoreKey           = "__global__"
	maxToolContextChars    = 32 * 1024
	defaultMaxStepsFallback = 25
)

type ChatJob struct {
	ID              string                `json:"id"`
	ChatID          string                `json:"chatId,omitempty"`
	Text            string                `json:"text"`
	Attachments     []WorkspaceAttachment `json:"attachments,omitempty"`
	Scope           []string              `json:"scope,omitempty"`
	ModelID         string                `json:"modelId,omitempty"`
	ApprovalMode    string                `json:"approvalMode,omitempty"`
	ReasoningEffort string                `json:"reasoningEffort,omitempty"`
	CreatedAt       int64                 `json:"createdAt"`
}

type contextTrimInfo struct {
	Trimmed      bool `json:"trimmed"`
	DroppedTurns int  `json:"droppedTurns"`
	TotalTurns   int  `json:"totalTurns"`
	TotalChars   int  `json:"totalChars"`
	KeptChars    int  `json:"keptChars"`
	BudgetChars  int  `json:"budgetChars"`
	HistoryLimit int  `json:"historyLimit"`
}

type pendingApproval struct {
	ReqID   string         `json:"reqId"`
	ChatID  string         `json:"chatId,omitempty"`
	Command string         `json:"command"`
	Host    string         `json:"host"`
	HostID  string         `json:"hostId"`
	Source  string         `json:"source"`
	Preview map[string]any `json:"preview,omitempty"`
	ch      chan bool
}

type chatRun struct {
	chatID          string
	messages        []map[string]any
	streamParts     []map[string]any
	scope           []string
	approvalMode    string
	reasoningEffort string
	busy            bool
	paused          bool
	activeJob       *ChatJob
	queue           []ChatJob
	cancelFn        context.CancelFunc
	progress        map[string]any
	contextState    map[string]any
	autoTitled      bool
}

type agentRuntime struct {
	mu              sync.Mutex
	chatsMu         sync.Mutex
	activeChatID    string
	runs            map[string]*chatRun
	scope           []string
	approvalMode    string
	reasoningEffort string
	allowed         map[string]bool

	apprMu    sync.Mutex
	approvals map[string]*pendingApproval
}

func newAgentRuntime() *agentRuntime {
	return &agentRuntime{
		runs:            map[string]*chatRun{},
		approvalMode:    "ask",
		reasoningEffort: "off",
		allowed:         map[string]bool{},
		approvals:       map[string]*pendingApproval{},
	}
}

func (e *Engine) resolveTargetChatIDLocked(chatID string) string {
	chatID = strings.TrimSpace(chatID)
	if chatID != "" {
		return chatID
	}
	return e.agent.activeChatID
}

func (e *Engine) getOrCreateRunLocked(chatID string, diskMsgs []map[string]any) *chatRun {
	if r := e.agent.runs[chatID]; r != nil {
		return r
	}
	r := &chatRun{
		chatID:          chatID,
		messages:        cloneMsgSlice(diskMsgs),
		approvalMode:    e.agent.approvalMode,
		reasoningEffort: e.agent.reasoningEffort,
	}
	if e.agent.scope != nil {
		r.scope = append([]string(nil), e.agent.scope...)
	}
	e.agent.runs[chatID] = r
	return r
}

func (e *Engine) runningChatIDsLocked() []string {
	out := make([]string, 0)
	for cid, r := range e.agent.runs {
		if r != nil && (r.busy || len(r.queue) > 0) {
			out = append(out, cid)
		}
	}
	sort.Strings(out)
	return out
}

func cloneMsgSlice(src []map[string]any) []map[string]any {
	if len(src) == 0 {
		return []map[string]any{}
	}
	out := make([]map[string]any, len(src))
	copy(out, src)
	return out
}

func cloneStreamParts(src []map[string]any) []map[string]any {
	if len(src) == 0 {
		return []map[string]any{}
	}
	out := make([]map[string]any, len(src))
	for i, p := range src {
		cp := make(map[string]any, len(p))
		for k, v := range p {
			cp[k] = v
		}
		out[i] = cp
	}
	return out
}

func (e *Engine) isCommandRemembered(key string) bool {
	e.agent.mu.Lock()
	defer e.agent.mu.Unlock()
	return e.agent.allowed[key]
}

func (e *Engine) pendingApprovalsPublic() []map[string]any {
	e.agent.apprMu.Lock()
	defer e.agent.apprMu.Unlock()
	out := make([]map[string]any, 0, len(e.agent.approvals))
	for _, a := range e.agent.approvals {
		item := map[string]any{
			"reqId": a.ReqID, "chatId": a.ChatID, "command": a.Command,
			"host": a.Host, "hostId": a.HostID, "source": a.Source,
		}
		if a.Preview != nil {
			item["preview"] = a.Preview
		}
		out = append(out, item)
	}
	return out
}

func (e *Engine) requestApproval(ctx context.Context, host HostConfig, command string, preview map[string]any, source string, chatID string) bool {
	reqID := randomID("appr")
	ch := make(chan bool, 1)
	pa := &pendingApproval{
		ReqID: reqID, ChatID: chatID, Command: command, Host: host.Name, HostID: host.ID,
		Source: source, Preview: preview, ch: ch,
	}
	e.agent.apprMu.Lock()
	e.agent.approvals[reqID] = pa
	e.agent.apprMu.Unlock()

	ev := map[string]any{
		"type": "tool-request", "reqId": reqID, "chatId": chatID, "command": command,
		"host": host.Name, "hostId": host.ID, "source": source,
	}
	if preview != nil {
		ev["preview"] = preview
	}
	e.BroadcastAll(ev)

	timer := time.NewTimer(10 * time.Minute)
	defer timer.Stop()

	var ok bool
	select {
	case ok = <-ch:
	case <-timer.C:
		ok = false
	case <-ctx.Done():
		ok = false
	}

	e.agent.apprMu.Lock()
	delete(e.agent.approvals, reqID)
	e.agent.apprMu.Unlock()
	e.BroadcastAll(map[string]any{"type": "tool-request-expired", "reqId": reqID, "chatId": chatID, "allowed": ok})
	return ok
}

func (e *Engine) resolveApproval(reqID string, allow bool, remember bool) {
	e.agent.apprMu.Lock()
	pa, ok := e.agent.approvals[reqID]
	if ok {
		delete(e.agent.approvals, reqID)
	}
	e.agent.apprMu.Unlock()
	if !ok || pa == nil {
		return
	}
	if allow && remember && pa.Command != "" {
		e.agent.mu.Lock()
		e.agent.allowed[pa.HostID+"\n"+pa.Command] = true
		e.agent.mu.Unlock()
	}
	select {
	case pa.ch <- allow:
	default:
	}
}

func (e *Engine) cancelAIApprovals(chatID string) {
	e.agent.apprMu.Lock()
	var targets []*pendingApproval
	for id, pa := range e.agent.approvals {
		if pa.Source == "ai" && (chatID == "" || pa.ChatID == chatID) {
			targets = append(targets, pa)
			delete(e.agent.approvals, id)
		}
	}
	e.agent.apprMu.Unlock()
	for _, pa := range targets {
		select {
		case pa.ch <- false:
		default:
		}
	}
}

// ---------- Chats & Memories persistence ----------

type ChatRecord struct {
	ID        string           `json:"id"`
	Title     string           `json:"title"`
	CreatedAt int64            `json:"createdAt"`
	UpdatedAt int64            `json:"updatedAt"`
	Messages  []map[string]any `json:"messages"`
}

func (e *Engine) loadChatsMapLocked() map[string][]ChatRecord {
	m := map[string][]ChatRecord{}
	_, _ = e.store.readJSON("chats.json", &m)
	return m
}

func (e *Engine) saveChatsMapLocked(m map[string][]ChatRecord) {
	_ = e.store.writeJSON("chats.json", m)
}

func (e *Engine) ListChats(key string) []map[string]any {
	if key == "" {
		key = chatStoreKey
	}
	e.agent.chatsMu.Lock()
	m := e.loadChatsMapLocked()
	e.agent.chatsMu.Unlock()

	list := m[key]
	sort.Slice(list, func(i, j int) bool { return list[i].UpdatedAt > list[j].UpdatedAt })

	e.agent.mu.Lock()
	busyMap := make(map[string]bool, len(e.agent.runs))
	queueMap := make(map[string]int, len(e.agent.runs))
	for cid, r := range e.agent.runs {
		if r != nil {
			busyMap[cid] = r.busy
			queueMap[cid] = len(r.queue)
		}
	}
	e.agent.mu.Unlock()

	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, map[string]any{
			"id":         c.ID,
			"title":      c.Title,
			"createdAt":  c.CreatedAt,
			"updatedAt":  c.UpdatedAt,
			"count":      len(c.Messages),
			"busy":       busyMap[c.ID],
			"queueCount": queueMap[c.ID],
		})
	}
	return out
}

func (e *Engine) GetChat(key, chatID string) *ChatRecord {
	if key == "" {
		key = chatStoreKey
	}
	e.agent.chatsMu.Lock()
	m := e.loadChatsMapLocked()
	e.agent.chatsMu.Unlock()
	for i := range m[key] {
		if m[key][i].ID == chatID {
			cp := m[key][i]
			return &cp
		}
	}
	return nil
}

func (e *Engine) upsertChatMessages(key, chatID, title string, msgs []map[string]any) {
	if key == "" {
		key = chatStoreKey
	}
	e.agent.chatsMu.Lock()
	m := e.loadChatsMapLocked()
	list := m[key]
	now := time.Now().UnixMilli()
	found := false
	for i := range list {
		if list[i].ID == chatID {
			if msgs != nil {
				list[i].Messages = msgs
			}
			list[i].UpdatedAt = now
			if title != "" {
				list[i].Title = title
			}
			found = true
			break
		}
	}
	if !found {
		if title == "" {
			title = "新对话"
		}
		if msgs == nil {
			msgs = []map[string]any{}
		}
		list = append([]ChatRecord{{
			ID: chatID, Title: title, CreatedAt: now, UpdatedAt: now, Messages: msgs,
		}}, list...)
		if len(list) > 100 {
			list = list[:100]
		}
	}
	m[key] = list
	e.saveChatsMapLocked(m)
	e.agent.chatsMu.Unlock()
}

func (e *Engine) RenameChat(key, chatID, title string) error {
	if key == "" {
		key = chatStoreKey
	}
	title = strings.TrimSpace(title)
	if title == "" {
		return errors.New("标题不能为空")
	}
	if len([]rune(title)) > 48 {
		title = string([]rune(title)[:48])
	}
	e.agent.chatsMu.Lock()
	m := e.loadChatsMapLocked()
	list := m[key]
	found := false
	for i := range list {
		if list[i].ID == chatID {
			list[i].Title = title
			list[i].UpdatedAt = time.Now().UnixMilli()
			found = true
			break
		}
	}
	if found {
		m[key] = list
		e.saveChatsMapLocked(m)
	}
	e.agent.chatsMu.Unlock()
	if !found {
		return errors.New("对话不存在")
	}

	e.agent.mu.Lock()
	busy := false
	if r := e.agent.runs[chatID]; r != nil {
		r.autoTitled = true
		busy = r.busy
	}
	e.agent.mu.Unlock()

	e.BroadcastAll(map[string]any{"type": "chat-meta", "chatId": chatID, "title": title, "busy": busy})
	e.BroadcastAll(map[string]any{"type": "chat-list-changed"})
	return nil
}

func (e *Engine) DeleteChats(key string, ids []string) (deleted int, skippedBusy int, currentCleared bool) {
	if key == "" {
		key = chatStoreKey
	}
	rm := map[string]bool{}
	e.agent.mu.Lock()
	for _, id := range ids {
		if r := e.agent.runs[id]; r != nil && r.busy {
			skippedBusy++
			continue
		}
		rm[id] = true
	}
	e.agent.mu.Unlock()

	if len(rm) == 0 {
		return 0, skippedBusy, false
	}

	e.agent.chatsMu.Lock()
	m := e.loadChatsMapLocked()
	filtered := make([]ChatRecord, 0, len(m[key]))
	for _, c := range m[key] {
		if rm[c.ID] {
			deleted++
			continue
		}
		filtered = append(filtered, c)
	}
	m[key] = filtered
	e.saveChatsMapLocked(m)
	e.agent.chatsMu.Unlock()

	e.agent.mu.Lock()
	for id := range rm {
		delete(e.agent.runs, id)
	}
	if rm[e.agent.activeChatID] {
		e.agent.activeChatID = ""
		currentCleared = true
	}
	e.agent.mu.Unlock()

	e.BroadcastAll(map[string]any{"type": "chat-list-changed"})
	return deleted, skippedBusy, currentCleared
}

type MemoryRecord struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Category  string `json:"category,omitempty"`
	Enabled   bool   `json:"enabled"`
	Auto      bool   `json:"auto,omitempty"`
	CreatedAt int64  `json:"createdAt"`
	UpdatedAt int64  `json:"updatedAt"`
}

func (e *Engine) ListMemories() []MemoryRecord {
	var list []MemoryRecord
	_, _ = e.store.readJSON("memories.json", &list)
	if list == nil {
		return []MemoryRecord{}
	}
	return list
}

func (e *Engine) SaveMemory(id, content, category string, auto bool) (map[string]any, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, errors.New("记忆内容不能为空")
	}
	if len(content) > 1000 {
		content = content[:1000]
	}
	list := e.ListMemories()
	now := time.Now().UnixMilli()
	if id != "" {
		for i := range list {
			if list[i].ID == id {
				list[i].Content = content
				if category != "" {
					list[i].Category = category
				}
				list[i].UpdatedAt = now
				_ = e.store.writeJSON("memories.json", list)
				return map[string]any{"status": "saved", "memory": list[i]}, nil
			}
		}
	}
	for _, m := range list {
		if strings.EqualFold(strings.TrimSpace(m.Content), content) {
			return map[string]any{"status": "duplicate", "memory": m}, nil
		}
	}
	rec := MemoryRecord{
		ID: randomID("mem"), Content: content, Category: category,
		Enabled: true, Auto: auto, CreatedAt: now, UpdatedAt: now,
	}
	list = append([]MemoryRecord{rec}, list...)
	if len(list) > 200 {
		list = list[:200]
	}
	_ = e.store.writeJSON("memories.json", list)
	return map[string]any{"status": "saved", "memory": rec}, nil
}

func (e *Engine) UpdateMemoriesEnabled(ids []string, enabled bool) int {
	rm := map[string]bool{}
	for _, id := range ids {
		rm[id] = true
	}
	list := e.ListMemories()
	n := 0
	for i := range list {
		if rm[list[i].ID] {
			list[i].Enabled = enabled
			list[i].UpdatedAt = time.Now().UnixMilli()
			n++
		}
	}
	_ = e.store.writeJSON("memories.json", list)
	return n
}

func (e *Engine) DeleteMemories(ids []string) int {
	rm := map[string]bool{}
	for _, id := range ids {
		rm[id] = true
	}
	list := e.ListMemories()
	out := make([]MemoryRecord, 0, len(list))
	n := 0
	for _, m := range list {
		if rm[m.ID] {
			n++
			continue
		}
		out = append(out, m)
	}
	_ = e.store.writeJSON("memories.json", out)
	return n
}

// ---------- Multi-Chat Agent Status, Queue & Execution Loop ----------

func (e *Engine) AgentStatus(reqChatID string) map[string]any {
	reqChatID = strings.TrimSpace(reqChatID)
	e.agent.mu.Lock()
	targetID := reqChatID
	if targetID == "" {
		targetID = e.agent.activeChatID
	}
	runningIDs := e.runningChatIDsLocked()
	run := e.agent.runs[targetID]
	defaultScope := e.agent.scope
	defaultMode := e.agent.approvalMode
	defaultEffort := e.agent.reasoningEffort

	var (
		msgs           []map[string]any
		streamParts    []map[string]any
		scope          []string
		queue          []ChatJob
		activeJob      *ChatJob
		busy           bool
		paused         bool
		progress       map[string]any
		contextState   map[string]any
		approvalMode   = defaultMode
		reasoningEff   = defaultEffort
	)
	if run != nil {
		msgs = cloneMsgSlice(run.messages)
		streamParts = cloneStreamParts(run.streamParts)
		if run.scope != nil {
			scope = append([]string(nil), run.scope...)
		}
		if len(run.queue) > 0 {
			queue = append([]ChatJob(nil), run.queue...)
		}
		if run.activeJob != nil {
			cp := *run.activeJob
			activeJob = &cp
		}
		busy = run.busy
		paused = run.paused
		if run.progress != nil {
			progress = map[string]any{}
			for k, v := range run.progress {
				progress[k] = v
			}
		}
		if run.contextState != nil {
			contextState = map[string]any{}
			for k, v := range run.contextState {
				contextState[k] = v
			}
		}
		if run.approvalMode != "" {
			approvalMode = run.approvalMode
		}
		if run.reasoningEffort != "" {
			reasoningEff = run.reasoningEffort
		}
	}
	e.agent.mu.Unlock()

	title := ""
	if targetID != "" {
		if ch := e.GetChat(chatStoreKey, targetID); ch != nil {
			title = ch.Title
			if len(msgs) == 0 && len(ch.Messages) > 0 {
				msgs = cloneMsgSlice(ch.Messages)
			}
		}
	}
	if msgs == nil {
		msgs = []map[string]any{}
	}
	if streamParts == nil {
		streamParts = []map[string]any{}
	}
	if queue == nil {
		queue = []ChatJob{}
	}
	if scope == nil {
		if defaultScope != nil {
			scope = append([]string(nil), defaultScope...)
		} else {
			scope = []string{}
		}
	}
	activeID := ""
	if activeJob != nil {
		activeID = activeJob.ID
	}

	return map[string]any{
		"chatId":          targetID,
		"title":           title,
		"busy":            busy,
		"paused":          paused,
		"pauseReady":      paused && !busy,
		"activeId":        activeID,
		"activeJob":       activeJob,
		"queue":           queue,
		"messages":        msgs,
		"streamingParts":  streamParts,
		"progress":        progress,
		"contextState":    contextState,
		"scope":           scope,
		"approvalMode":    approvalMode,
		"reasoningEffort": reasoningEff,
		"approvals":       e.pendingApprovalsPublic(),
		"runningChatIds":  runningIDs,
	}
}

func (e *Engine) broadcastQueueState(chatID string) {
	e.agent.mu.Lock()
	targetID := e.resolveTargetChatIDLocked(chatID)
	run := e.agent.runs[targetID]
	runningIDs := e.runningChatIDsLocked()
	var (
		queue     []ChatJob
		activeID  string
		activeJob *ChatJob
		busy      bool
		paused    bool
	)
	if run != nil {
		if len(run.queue) > 0 {
			queue = append([]ChatJob(nil), run.queue...)
		}
		if run.activeJob != nil {
			activeID = run.activeJob.ID
			cp := *run.activeJob
			activeJob = &cp
		}
		busy = run.busy
		paused = run.paused
	}
	if queue == nil {
		queue = []ChatJob{}
	}
	ev := map[string]any{
		"type":           "chat-job-state",
		"chatId":         targetID,
		"busy":           busy,
		"activeId":       activeID,
		"paused":         paused,
		"pauseReady":     paused && !busy,
		"activeJob":      activeJob,
		"queue":          queue,
		"runningChatIds": runningIDs,
	}
	e.agent.mu.Unlock()
	e.BroadcastAll(ev)
}

func (e *Engine) SelectChat(chatID string) {
	chatID = strings.TrimSpace(chatID)
	if chatID == "" {
		return
	}
	ch := e.GetChat(chatStoreKey, chatID)
	e.agent.mu.Lock()
	e.agent.activeChatID = chatID
	if ch != nil {
		r := e.getOrCreateRunLocked(chatID, ch.Messages)
		if !r.busy && len(r.messages) == 0 && len(ch.Messages) > 0 {
			r.messages = cloneMsgSlice(ch.Messages)
		}
	}
	e.agent.mu.Unlock()
	e.broadcastQueueState(chatID)
}

func (e *Engine) ClearActiveChat() {
	e.agent.mu.Lock()
	e.agent.activeChatID = ""
	e.agent.mu.Unlock()
}

func (e *Engine) SetAgentScope(chatID string, scope []string) {
	e.agent.mu.Lock()
	e.agent.scope = append([]string(nil), scope...)
	if cid := strings.TrimSpace(chatID); cid != "" {
		if r := e.agent.runs[cid]; r != nil && !r.busy {
			r.scope = append([]string(nil), scope...)
		}
	}
	e.agent.mu.Unlock()
}

func parseWorkspaceAttachments(raw any) []WorkspaceAttachment {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	out := make([]WorkspaceAttachment, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			continue
		}
		p := strings.TrimSpace(stringVal(m["path"]))
		if p == "" {
			continue
		}
		att := WorkspaceAttachment{
			Path:      p,
			Name:      strings.TrimSpace(stringVal(m["name"])),
			Directory: boolArg(m, "directory", false),
		}
		if sz, ok := m["size"].(float64); ok && sz > 0 {
			att.Size = int64(sz)
		}
		out = append(out, att)
	}
	return out
}

func (e *Engine) SubmitChatJob(msg map[string]any) (string, string, error) {
	text := strings.TrimSpace(stringVal(msg["text"]))
	attachments := parseWorkspaceAttachments(msg["attachments"])
	if text == "" && len(attachments) == 0 {
		return "", "", errors.New("消息不能为空")
	}
	if text == "" && len(attachments) > 0 {
		names := make([]string, 0, min(len(attachments), 3))
		for i, a := range attachments {
			if i >= 3 {
				break
			}
			n := a.Name
			if n == "" {
				n = a.Path
			}
			names = append(names, n)
		}
		text = "请查看附带的工作区文件：" + strings.Join(names, "、")
	}
	var scope []string
	_, hasExplicitScope := msg["hostIds"]
	if rawScope, ok := msg["hostIds"].([]any); ok {
		for _, v := range rawScope {
			if s, ok := v.(string); ok {
				scope = append(scope, s)
			}
		}
		scope = normalizeScope(e.ListHosts(), scope)
	}

	rawMode := firstNonEmpty(strings.TrimSpace(stringVal(msg["approvalMode"])), strings.TrimSpace(stringVal(msg["mode"])))
	switch rawMode {
	case "ask", "ai", "auto", "full", "readonly":
	default:
		rawMode = ""
	}
	rawEffort := firstNonEmpty(strings.TrimSpace(stringVal(msg["reasoningEffort"])), strings.TrimSpace(stringVal(msg["effort"])))
	switch rawEffort {
	case "off", "minimal", "low", "medium", "high":
	default:
		rawEffort = ""
	}

	reqChatID := strings.TrimSpace(stringVal(msg["chatId"]))
	forceNew := boolArg(msg, "newChat", false)
	_, hasChatIDKey := msg["chatId"]

	var existingRec *ChatRecord
	if !forceNew && reqChatID != "" {
		existingRec = e.GetChat(chatStoreKey, reqChatID)
	}

	e.agent.mu.Lock()
	chatID := reqChatID
	createdNew := false
	if forceNew || (hasChatIDKey && reqChatID == "") {
		chatID = randomID("chat")
		createdNew = true
	} else if chatID == "" {
		// Backward-compatible path for clients that never send chatId:
		// reuse activeChatID if present, otherwise create a fresh chat.
		if e.agent.activeChatID != "" {
			chatID = e.agent.activeChatID
		} else {
			chatID = randomID("chat")
			createdNew = true
		}
	}

	var seedMsgs []map[string]any
	if existingRec != nil {
		seedMsgs = existingRec.Messages
	}
	run := e.getOrCreateRunLocked(chatID, seedMsgs)
	e.agent.activeChatID = chatID

	jobScope := scope
	if hasExplicitScope {
		if jobScope == nil {
			jobScope = []string{}
		}
		e.agent.scope = append([]string(nil), jobScope...)
		run.scope = append([]string(nil), jobScope...)
	} else if run.scope != nil {
		jobScope = append([]string(nil), run.scope...)
	} else if e.agent.scope != nil {
		jobScope = append([]string(nil), e.agent.scope...)
		run.scope = append([]string(nil), jobScope...)
	} else {
		allHosts := e.ListHosts()
		allIDs := make([]string, 0, len(allHosts))
		for _, h := range allHosts {
			if h.ID != "" {
				allIDs = append(allIDs, h.ID)
			}
		}
		jobScope = allIDs
		e.agent.scope = append([]string(nil), allIDs...)
		run.scope = append([]string(nil), allIDs...)
	}

	if rawMode != "" {
		e.agent.approvalMode = rawMode
		run.approvalMode = rawMode
	} else if run.approvalMode != "" {
		rawMode = run.approvalMode
	} else {
		rawMode = e.agent.approvalMode
	}

	if rawEffort != "" {
		e.agent.reasoningEffort = rawEffort
		run.reasoningEffort = rawEffort
	} else if run.reasoningEffort != "" {
		rawEffort = run.reasoningEffort
	} else {
		rawEffort = e.agent.reasoningEffort
	}

	job := ChatJob{
		ID:              randomID("job"),
		ChatID:          chatID,
		Text:            text,
		Attachments:     attachments,
		Scope:           jobScope,
		ModelID:         strings.TrimSpace(stringVal(msg["modelId"])),
		ApprovalMode:    rawMode,
		ReasoningEffort: rawEffort,
		CreatedAt:       time.Now().UnixMilli(),
	}

	run.queue = append(run.queue, job)
	shouldStart := !run.busy && !run.paused
	if shouldStart {
		// Reserve busy state immediately so concurrent submissions to the same chat
		// queue cleanly rather than spawning duplicate pump goroutines.
		run.busy = true
	}
	e.agent.mu.Unlock()

	if createdNew || existingRec == nil {
		title := defaultChatTitleFromText(text)
		e.upsertChatMessages(chatStoreKey, chatID, title, seedMsgs)
		e.BroadcastAll(map[string]any{"type": "chat-meta", "chatId": chatID, "title": title, "busy": true})
		e.BroadcastAll(map[string]any{"type": "chat-list-changed"})
	}

	e.broadcastQueueState(chatID)
	if shouldStart {
		go e.pumpChatQueue(chatID)
	}
	return job.ID, chatID, nil
}

func defaultChatTitleFromText(text string) string {
	t := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(text, "\r", " "), "\n", " "))
	runes := []rune(t)
	if len(runes) == 0 {
		return "新对话"
	}
	if len(runes) > 24 {
		return string(runes[:24]) + "…"
	}
	return t
}

func (e *Engine) PauseChatQueue(chatID string, paused bool) {
	e.agent.mu.Lock()
	cid := e.resolveTargetChatIDLocked(chatID)
	run := e.agent.runs[cid]
	if run == nil {
		if cid == "" {
			cid = "__pending__"
		}
		run = e.getOrCreateRunLocked(cid, nil)
	}
	run.paused = paused
	shouldStart := !paused && !run.busy && len(run.queue) > 0
	if shouldStart {
		run.busy = true
	}
	e.agent.mu.Unlock()
	e.broadcastQueueState(cid)
	if shouldStart {
		go e.pumpChatQueue(cid)
	}
}

func (e *Engine) StopActiveChat(chatID string) {
	e.agent.mu.Lock()
	cid := e.resolveTargetChatIDLocked(chatID)
	run := e.agent.runs[cid]
	var cancel context.CancelFunc
	if run != nil {
		cancel = run.cancelFn
		if len(run.queue) > 0 {
			run.paused = true
		}
	}
	e.agent.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cid != "" {
		e.cancelAIApprovals(cid)
		e.broadcastQueueState(cid)
	}
}

func (e *Engine) ClearChatQueue(chatID string) {
	e.agent.mu.Lock()
	cid := e.resolveTargetChatIDLocked(chatID)
	if run := e.agent.runs[cid]; run != nil {
		run.queue = nil
	}
	e.agent.mu.Unlock()
	if cid != "" {
		e.broadcastQueueState(cid)
	}
}

func (e *Engine) EditQueueJob(chatID, jobID string, newText *string) error {
	e.agent.mu.Lock()
	cid := e.resolveTargetChatIDLocked(chatID)
	run := e.agent.runs[cid]
	if run == nil {
		for k, cand := range e.agent.runs {
			for i := range cand.queue {
				if cand.queue[i].ID == jobID {
					run = cand
					cid = k
					break
				}
			}
			if run != nil {
				break
			}
		}
	}
	if run == nil {
		e.agent.mu.Unlock()
		return errors.New("未找到该排队消息")
	}
	for i := range run.queue {
		if run.queue[i].ID == jobID {
			if newText == nil {
				run.queue = append(run.queue[:i], run.queue[i+1:]...)
				e.agent.mu.Unlock()
				e.broadcastQueueState(cid)
				return nil
			}
			t := strings.TrimSpace(*newText)
			if t == "" {
				e.agent.mu.Unlock()
				return errors.New("消息不能为空")
			}
			run.queue[i].Text = t
			e.agent.mu.Unlock()
			e.broadcastQueueState(cid)
			return nil
		}
	}
	e.agent.mu.Unlock()
	return errors.New("未找到该排队消息")
}

func (e *Engine) TakeQueueJob(chatID, jobID string) (*ChatJob, error) {
	e.agent.mu.Lock()
	cid := e.resolveTargetChatIDLocked(chatID)
	run := e.agent.runs[cid]
	if run == nil {
		for k, cand := range e.agent.runs {
			for i := range cand.queue {
				if cand.queue[i].ID == jobID {
					run = cand
					cid = k
					break
				}
			}
			if run != nil {
				break
			}
		}
	}
	if run == nil {
		e.agent.mu.Unlock()
		return nil, errors.New("未找到该排队消息")
	}
	for i := range run.queue {
		if run.queue[i].ID == jobID {
			j := run.queue[i]
			run.queue = append(run.queue[:i], run.queue[i+1:]...)
			e.agent.mu.Unlock()
			e.broadcastQueueState(cid)
			return &j, nil
		}
	}
	e.agent.mu.Unlock()
	return nil, errors.New("未找到该排队消息")
}

func (e *Engine) pumpChatQueue(chatID string) {
	for {
		e.agent.mu.Lock()
		run := e.agent.runs[chatID]
		if run == nil || run.paused || len(run.queue) == 0 {
			if run != nil {
				run.busy = false
				run.activeJob = nil
				run.cancelFn = nil
				run.progress = nil
				run.streamParts = nil
			}
			e.agent.mu.Unlock()
			e.broadcastQueueState(chatID)
			e.BroadcastAll(map[string]any{"type": "chat-list-changed"})
			return
		}
		job := run.queue[0]
		run.queue = run.queue[1:]
		run.busy = true
		cp := job
		run.activeJob = &cp
		run.streamParts = nil
		run.progress = map[string]any{"chatId": chatID, "step": 1, "phase": "thinking"}
		ctx, cancel := context.WithCancel(context.Background())
		run.cancelFn = cancel
		e.agent.mu.Unlock()

		e.broadcastQueueState(chatID)
		e.BroadcastAll(map[string]any{"type": "chat-list-changed"})
		e.executeChatJob(ctx, chatID, job)
		cancel()

		e.agent.mu.Lock()
		if r := e.agent.runs[chatID]; r != nil {
			r.activeJob = nil
			r.cancelFn = nil
			r.progress = nil
			r.streamParts = nil
		}
		e.agent.mu.Unlock()
	}
}

func (e *Engine) resolveAIModel(chosenID string) (provider map[string]any, model map[string]any, err error) {
	settings := e.GetSettingsRaw()
	models, _ := settings["models"].([]any)
	if len(models) == 0 {
		return nil, nil, errors.New("尚未配置 AI 模型，请先在设置中添加服务商与模型")
	}
	if chosenID == "" {
		chosenID = stringVal(settings["defaultModelId"])
	}
	for _, raw := range models {
		m, _ := raw.(map[string]any)
		if m != nil && stringVal(m["id"]) == chosenID {
			model = m
			break
		}
	}
	if model == nil {
		model, _ = models[0].(map[string]any)
	}
	providers, _ := settings["providers"].([]any)
	pid := stringVal(model["providerId"])
	for _, raw := range providers {
		p, _ := raw.(map[string]any)
		if p != nil && stringVal(p["id"]) == pid {
			provider = p
			break
		}
	}
	if provider == nil {
		return nil, nil, errors.New("模型服务商不存在")
	}
	return provider, model, nil
}

func (e *Engine) appendStreamPartDelta(chatID, partType, delta string) {
	e.agent.mu.Lock()
	if run := e.agent.runs[chatID]; run != nil {
		n := len(run.streamParts)
		if n > 0 && run.streamParts[n-1]["type"] == partType {
			run.streamParts[n-1]["text"] = stringVal(run.streamParts[n-1]["text"]) + delta
		} else {
			run.streamParts = append(run.streamParts, map[string]any{"type": partType, "text": delta})
		}
	}
	e.agent.mu.Unlock()
}

func (e *Engine) executeChatJob(ctx context.Context, chatID string, job ChatJob) {
	started := time.Now()
	e.agent.mu.Lock()
	run := e.getOrCreateRunLocked(chatID, nil)
	msgs := cloneMsgSlice(run.messages)
	isFirstRound := len(msgs) == 0 && !run.autoTitled
	e.agent.mu.Unlock()

	if len(msgs) == 0 {
		if ch := e.GetChat(chatStoreKey, chatID); ch != nil && len(ch.Messages) > 0 {
			msgs = cloneMsgSlice(ch.Messages)
			isFirstRound = false
		}
	}

	startEv := map[string]any{"type": "chat-start", "chatId": chatID, "text": job.Text}
	if len(job.Attachments) > 0 {
		startEv["attachments"] = job.Attachments
	}
	e.BroadcastAll(startEv)

	provider, model, err := e.resolveAIModel(job.ModelID)
	stats := map[string]any{
		"startedAt":  started.UnixMilli(),
		"durationMs": int64(0),
	}
	if err == nil {
		stats["provider"] = stringVal(provider["name"])
		stats["model"] = stringVal(model["name"])
		err = e.runAgentLoop(ctx, chatID, job, provider, model, &msgs, stats)
	}
	e.cancelAIApprovals(chatID)
	stats["durationMs"] = time.Since(started).Milliseconds()

	// Ensure every assistant tool_call has a matching tool response even on cancellation.
	if len(msgs) > 0 {
		for i := len(msgs) - 1; i >= 0; i-- {
			if msgs[i]["role"] == "assistant" {
				if tcs, ok := msgs[i]["tool_calls"].([]any); ok && len(tcs) > 0 {
					for _, rawTC := range tcs {
						tc, _ := rawTC.(map[string]any)
						cid := stringVal(tc["id"])
						hasResp := false
						for j := i + 1; j < len(msgs); j++ {
							if msgs[j]["role"] == "tool" && stringVal(msgs[j]["tool_call_id"]) == cid {
								hasResp = true
								break
							}
						}
						if !hasResp {
							msgs = append(msgs, map[string]any{
								"role": "tool", "tool_call_id": cid,
								"content": "本工具未完成或任务已停止，请检查实际状态后再继续",
							})
						}
					}
				}
				break
			}
		}
	}

	var finalAssistantText string
	if err != nil {
		msgs = append(msgs, map[string]any{"role": "assistant", "content": err.Error(), "stats": stats})
	} else {
		for i := len(msgs) - 1; i >= 0; i-- {
			if msgs[i]["role"] == "assistant" {
				msgs[i]["stats"] = stats
				finalAssistantText = stringVal(msgs[i]["content"])
				break
			}
		}
	}

	e.agent.mu.Lock()
	if r := e.agent.runs[chatID]; r != nil {
		r.messages = cloneMsgSlice(msgs)
		r.streamParts = nil
	}
	e.agent.mu.Unlock()
	e.upsertChatMessages(chatStoreKey, chatID, "", msgs)

	var errStr any
	if err != nil {
		errStr = err.Error()
	}
	e.BroadcastAll(map[string]any{"type": "chat-done", "chatId": chatID, "error": errStr, "stats": stats})
	e.BroadcastAll(map[string]any{"type": "chat-list-changed"})

	if err == nil && isFirstRound && strings.TrimSpace(finalAssistantText) != "" {
		go e.maybeAutoTitleChat(chatID, job.Text, finalAssistantText)
	}
}

func (e *Engine) maybeAutoTitleChat(chatID, userText, replyText string) {
	settings := e.GetSettingsRaw()
	titleModelID := strings.TrimSpace(stringVal(settings["titleModelId"]))
	if titleModelID == "" {
		return
	}
	prov, mod, err := e.resolveAIModel(titleModelID)
	if err != nil {
		return
	}
	baseURL := firstNonEmpty(stringVal(prov["baseURL"]), stringVal(prov["baseUrl"]))
	apiKey := e.store.decryptString(stringVal(prov["apiKey"]))
	modelName := stringVal(mod["name"])

	tctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	title, err := generateChatTitle(tctx, baseURL, apiKey, modelName, userText, replyText)
	if err != nil || title == "" {
		return
	}
	// Do not overwrite if user manually renamed the chat in the meantime.
	e.agent.mu.Lock()
	if r := e.agent.runs[chatID]; r != nil {
		if r.autoTitled {
			e.agent.mu.Unlock()
			return
		}
		r.autoTitled = true
	}
	e.agent.mu.Unlock()

	_ = e.RenameChat(chatStoreKey, chatID, title)
}

func (e *Engine) buildAIToolsList(includeWorkspace bool) []map[string]any {
	schemas := ToolSchemas()
	out := make([]map[string]any, 0, len(schemas)+8)
	for _, s := range schemas {
		out = append(out, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        s["name"],
				"description": s["description"],
				"parameters":  s["inputSchema"],
			},
		})
	}
	settings := e.GetSettingsRaw()
	if boolArg(settings, "autoMemory", true) {
		out = append(out, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        "remember_memory",
				"description": "保存长期运维事实或用户偏好到持久记忆库，避免重复保存相同事实",
				"parameters": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"content":  map[string]any{"type": "string"},
						"category": map[string]any{"type": "string"},
					},
					"required": []string{"content"},
				},
			},
		})
	}
	if includeWorkspace {
		out = append(out, workspaceToolSchemas()...)
	}
	return out
}

func extractUsageCounts(u map[string]any) (inTok, cachedTok, outTok int, ok bool) {
	if len(u) == 0 {
		return 0, 0, 0, false
	}
	readInt := func(m map[string]any, keys ...string) (int, bool) {
		for _, k := range keys {
			if raw, exists := m[k]; exists {
				switch n := raw.(type) {
				case float64:
					return int(n), true
				case int:
					return n, true
				case int64:
					return int(n), true
				}
			}
		}
		return 0, false
	}
	var hasIn, hasOut bool
	inTok, hasIn = readInt(u, "prompt_tokens", "input_tokens")
	outTok, hasOut = readInt(u, "completion_tokens", "output_tokens")
	if det, okDet := u["prompt_tokens_details"].(map[string]any); okDet {
		if c, okC := readInt(det, "cached_tokens"); okC {
			cachedTok = c
		}
	}
	if cachedTok == 0 {
		if c, okC := readInt(u, "cached_tokens", "cache_read_input_tokens", "prompt_cache_hit_tokens"); okC {
			cachedTok = c
		}
	}
	return inTok, cachedTok, outTok, hasIn || hasOut
}

func estimateMessageChars(m map[string]any) int {
	n := len(stringVal(m["content"])) + len(stringVal(m["contextText"])) + len(stringVal(m["reasoning"]))
	if tcs, ok := m["tool_calls"].([]any); ok && len(tcs) > 0 {
		n += len(mustJSON(tcs))
	}
	return n + 32
}

func sanitizeMessageForModel(m map[string]any, extraImages []map[string]any) map[string]any {
	cp := make(map[string]any, len(m))
	for k, v := range m {
		switch k {
		case "stats", "attachments", "contextText", "compactSummary", "compactedTurns", "compactedMsgs":
			continue
		}
		cp[k] = v
	}
	if cp["role"] == "user" {
		baseText := stringVal(cp["content"])
		if ctxText := strings.TrimSpace(stringVal(m["contextText"])); ctxText != "" {
			if strings.TrimSpace(baseText) != "" {
				baseText = baseText + "\n\n" + ctxText
			} else {
				baseText = ctxText
			}
		}
		if len(extraImages) > 0 {
			parts := make([]any, 0, 1+len(extraImages))
			parts = append(parts, map[string]any{"type": "text", "text": baseText})
			for _, img := range extraImages {
				parts = append(parts, img)
			}
			cp["content"] = parts
		} else {
			cp["content"] = baseText
		}
	}
	if cp["role"] == "tool" {
		if txt, ok := cp["content"].(string); ok && len(txt) > maxToolContextChars {
			head := txt[:24*1024]
			tail := txt[len(txt)-6*1024:]
			cp["content"] = head + fmt.Sprintf("\n... [上下文已自动截断 %d 字节以防超出窗口] ...\n", len(txt)-30*1024) + tail
		}
	}
	return cp
}

// trimMessagesByContextChars keeps whole logical user-turns from newest to oldest within budget,
// dropping the oldest turns when over budget (never auto-compacting) and reporting trim stats so
// the UI can prompt the user with a manual compact button.
func trimMessagesByContextChars(sysChars int, msgs []map[string]any, historyLimit int, budget int, latestUserImages []map[string]any) ([]map[string]any, contextTrimInfo) {
	info := contextTrimInfo{
		BudgetChars:  budget,
		HistoryLimit: historyLimit,
	}
	if len(msgs) == 0 {
		return nil, info
	}
	lastUserIdx := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i]["role"] == "user" {
			lastUserIdx = i
			break
		}
	}

	type turnGroup struct {
		items []map[string]any
		chars int
	}
	var groups []turnGroup
	totalChars := sysChars
	for i, raw := range msgs {
		var imgs []map[string]any
		if i == lastUserIdx && len(latestUserImages) > 0 {
			imgs = latestUserImages
		}
		m := sanitizeMessageForModel(raw, imgs)
		if m["role"] == "user" || len(groups) == 0 {
			groups = append(groups, turnGroup{})
		}
		g := &groups[len(groups)-1]
		c := estimateMessageChars(raw)
		g.items = append(g.items, m)
		g.chars += c
		totalChars += c
	}
	info.TotalTurns = len(groups)
	info.TotalChars = totalChars

	start := 0
	if historyLimit > 0 && len(groups) > historyLimit {
		start = len(groups) - historyLimit
	}
	if budget > 0 && len(groups)-start > 1 {
		used := sysChars
		budgetStart := len(groups)
		for i := len(groups) - 1; i >= start; i-- {
			if budgetStart < len(groups) && used+groups[i].chars > budget {
				break
			}
			used += groups[i].chars
			budgetStart = i
		}
		if budgetStart > start {
			start = budgetStart
		}
	}

	keptGroups := groups[start:]
	info.DroppedTurns = start
	info.Trimmed = start > 0
	keptChars := sysChars
	out := make([]map[string]any, 0, len(msgs))
	for _, g := range keptGroups {
		keptChars += g.chars
		out = append(out, g.items...)
	}
	info.KeptChars = keptChars
	return out, info
}

// CompactChat manually summarizes older turns into a single compact summary message
// while preserving the most recent turns verbatim. Only triggered by explicit user click.
func (e *Engine) CompactChat(ctx context.Context, key, chatID string) (map[string]any, error) {
	if key == "" {
		key = chatStoreKey
	}
	chatID = strings.TrimSpace(chatID)
	if chatID == "" {
		return nil, errors.New("未指定要压缩的对话")
	}

	e.agent.mu.Lock()
	run := e.agent.runs[chatID]
	if run != nil && run.busy {
		e.agent.mu.Unlock()
		return nil, errors.New("该对话正在执行中，请等待本轮完成后再压缩")
	}
	var msgs []map[string]any
	if run != nil && len(run.messages) > 0 {
		msgs = cloneMsgSlice(run.messages)
	}
	e.agent.mu.Unlock()

	if len(msgs) == 0 {
		ch := e.GetChat(key, chatID)
		if ch == nil {
			return nil, errors.New("对话不存在")
		}
		msgs = cloneMsgSlice(ch.Messages)
	}

	// Group into logical turns by user message boundary.
	type rawGroup struct {
		items []map[string]any
	}
	var groups []rawGroup
	for _, m := range msgs {
		if m["role"] == "user" || len(groups) == 0 {
			groups = append(groups, rawGroup{})
		}
		groups[len(groups)-1].items = append(groups[len(groups)-1].items, m)
	}
	if len(groups) < 2 {
		return nil, errors.New("当前对话轮数较少，暂无需压缩")
	}

	// Keep the latest 2 turns verbatim if possible (otherwise keep latest 1 turn).
	keepTurns := 2
	if len(groups) <= 2 {
		keepTurns = 1
	}
	splitIdx := len(groups) - keepTurns
	olderGroups := groups[:splitIdx]
	recentGroups := groups[splitIdx:]

	var transcript strings.Builder
	oldMsgCount := 0
	oldChars := 0
	for _, g := range olderGroups {
		for _, m := range g.items {
			oldMsgCount++
			role := stringVal(m["role"])
			content := strings.TrimSpace(stringVal(m["content"]))
			ctxTxt := strings.TrimSpace(stringVal(m["contextText"]))
			oldChars += len(content) + len(ctxTxt)
			if len(content) > 4000 {
				content = content[:3000] + "\n...[截断]...\n" + content[len(content)-800:]
			}
			if role == "tool" {
				if len(content) > 1200 {
					content = content[:1200] + "…"
				}
				transcript.WriteString("[工具输出] ")
				transcript.WriteString(content)
				transcript.WriteString("\n")
				continue
			}
			label := "用户"
			if role == "assistant" {
				label = "助手"
			}
			if content != "" {
				transcript.WriteString(label)
				transcript.WriteString("：")
				transcript.WriteString(content)
				transcript.WriteString("\n")
			}
			if ctxTxt != "" {
				if len(ctxTxt) > 1500 {
					ctxTxt = ctxTxt[:1500] + "…"
				}
				transcript.WriteString("[附带工作区上下文] ")
				transcript.WriteString(ctxTxt)
				transcript.WriteString("\n")
			}
		}
	}
	rawTrans := transcript.String()
	if len(rawTrans) > 64*1024 {
		rawTrans = rawTrans[:48*1024] + "\n...[中间记录已节选]...\n" + rawTrans[len(rawTrans)-12*1024:]
	}

	provider, model, err := e.resolveAIModel("")
	if err != nil {
		return nil, err
	}
	baseURL := firstNonEmpty(stringVal(provider["baseURL"]), stringVal(provider["baseUrl"]))
	apiKey := e.store.decryptString(stringVal(provider["apiKey"]))
	modelName := stringVal(model["name"])

	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	temp := 0.2
	maxTok := 1600
	res, err := chatCompletionStream(cctx, streamOpts{
		BaseURL:     baseURL,
		APIKey:      apiKey,
		Model:       modelName,
		Temperature: &temp,
		MaxTokens:   &maxTok,
		Messages: []map[string]any{
			{
				"role": "system",
				"content": "你是严谨的 Linux 运维上下文压缩器。请将以下早期运维对话历史浓缩为高密度中文结构化摘要，务必保留：1）涉及的主机名/IP/路径/端口；2）已查明的关键事实与配置；3）已经执行的变更或结果；4）尚未解决的事项与用户约束。不要编造任何未出现的数据。",
			},
			{
				"role":    "user",
				"content": rawTrans,
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("压缩上下文失败: %w", err)
	}
	summary := strings.TrimSpace(res.Content)
	if summary == "" {
		return nil, errors.New("模型未返回有效摘要内容")
	}

	compactedMsg := map[string]any{
		"role":           "user",
		"compactSummary": true,
		"compactedTurns": len(olderGroups),
		"compactedMsgs":  oldMsgCount,
		"content":        "【早期对话压缩摘要】\n" + summary,
	}
	nextMsgs := make([]map[string]any, 0, len(msgs))
	nextMsgs = append(nextMsgs, compactedMsg)
	for _, g := range recentGroups {
		nextMsgs = append(nextMsgs, g.items...)
	}

	clearedCtx := map[string]any{"trimmed": false, "droppedTurns": 0}
	e.agent.mu.Lock()
	if r := e.agent.runs[chatID]; r != nil {
		if r.busy {
			e.agent.mu.Unlock()
			return nil, errors.New("压缩期间对话启动了新任务，请稍后重试")
		}
		r.messages = cloneMsgSlice(nextMsgs)
		r.contextState = clearedCtx
	}
	e.agent.mu.Unlock()

	e.upsertChatMessages(key, chatID, "", nextMsgs)
	savedChars := oldChars - len(summary)
	if savedChars < 0 {
		savedChars = 0
	}
	e.BroadcastAll(map[string]any{"type": "chat-context-state", "chatId": chatID, "trimmed": false, "droppedTurns": 0})
	e.BroadcastAll(map[string]any{
		"type":           "chat-compacted",
		"chatId":         chatID,
		"beforeMsgs":     len(msgs),
		"afterMsgs":      len(nextMsgs),
		"compactedTurns": len(olderGroups),
		"savedChars":     savedChars,
	})
	e.BroadcastAll(map[string]any{"type": "chat-list-changed"})
	return map[string]any{
		"ok":             true,
		"chatId":         chatID,
		"beforeMsgs":     len(msgs),
		"afterMsgs":      len(nextMsgs),
		"compactedTurns": len(olderGroups),
		"savedChars":     savedChars,
		"summary":        summary,
		"messages":       nextMsgs,
	}, nil
}

func (e *Engine) buildAgentSystemPrompt(settings map[string]any, mode string, wsSnap map[string]any, hostJSON string, nowStr string, step int, maxSteps int) string {
	sysPrompt := strings.TrimSpace(stringVal(settings["systemPrompt"]))
	if sysPrompt == "" {
		sysPrompt = defaultSystemPrompt
	}
	masterHost, _ := os.Hostname()
	if masterHost == "" {
		masterHost = "master"
	}
	if strings.TrimSpace(nowStr) == "" {
		nowStr = time.Now().Format("2006-01-02 15:04 -0700")
	}

	var sb strings.Builder
	sb.WriteString(sysPrompt)
	sb.WriteString("\n\n【运行平台与架构背景】\n")
	sb.WriteString("- 平台：OmniPulse 统一多主机控制面与原生 Go 运维引擎（中枢节点：")
	sb.WriteString(masterHost)
	sb.WriteString("；当前中枢时间：")
	sb.WriteString(nowStr)
	sb.WriteString("）。\n")
	sb.WriteString("- 节点接入与实时拓扑：主机列表中 access=\"omnipulse-agent\" 表示受 OmniPulse Agent 托管，经中枢加密反向隧道 / EasyTier Mesh 免密直连（支持家宽、NAT、WSL2、Android Termux 等无公网入站端口环境）；access=\"direct-ssh\" 表示直接通过 SSH 管理的外部/NAT 主机。字段 isSelf=true 表示中枢控制节点本机；meshIp 为 EasyTier 虚拟内网 IP；activeRoute、wssRttMs、meshRttMs、meshConnType（local/p2p/relay）为中枢持续采集的实时链路状态与延迟（ms）。\n")
	sb.WriteString("- 工具与执行规范：多机巡检优先用 vps_metrics_batch / vps_exec_batch 并行执行（最多 64 台），单机排障用 vps_diagnose / vps_logs，改配置文件用 vps_read_file + vps_write_file（支持自动备份与 diff 校验）。\n")
	sb.WriteString("- 高效收敛与止损纪律（重要）：\n")
	sb.WriteString("  1. 查延迟/连通性时，优先直接使用主机列表中已有的 wssRttMs / meshRttMs / meshIp / meshConnType / activeRoute；仅在需要补充公网 ICMP/TCP 或 direct-ssh 节点实测时，写 1 条并发脚本（ThreadPoolExecutor/asyncio + 合理短超时，严禁串行循环）一次性测完，切勿重复写同类脚本、不要写完脚本却不用、不要重复跑两遍测速。\n")
	sb.WriteString("  2. 常规查询、巡检、测延迟尽量在 1–4 步内完成并直接给出清晰结论；遇到家宽 NAT 无入站、防火墙屏蔽公网端口、容器/Termux 无 et0 网卡等正常拓扑差异，结合主机列表字段直接说明即可，除非用户明确要求排障，严禁为单个节点层层深挖无关配置。\n")
	sb.WriteString("  3. 环境常识与防刷屏：EasyTier CLI 位于 /var/lib/omnipulse/bin/easytier-cli（不在默认 $PATH）；查 nftables 防火墙只查具体 chain（如 nft list chain inet meshguard input），严禁执行 nft list ruleset 或 nft list table 倾倒全量黑名单；探测命令存在性优先直接执行或用 command -v 避免无意义的退出码 1。\n")
	sb.WriteString("  4. 安全红线：严禁读取或打印 agent.yaml、master.yaml、.secret.key、SSH 私钥、/etc/shadow 等凭据或密钥文件内容。\n")

	sb.WriteString("\n【当前会话审批与执行策略（最高优先级）】\n")
	switch mode {
	case "full":
		sb.WriteString("- 模式：完全托管（full）。用户已全权授权自动执行诊断与运维操作，请直接调用工具完成任务，不要在对话中向用户口头请求执行确认。\n")
	case "auto":
		sb.WriteString("- 模式：自动执行（auto）。常规诊断与变更命令可直接调用工具执行，无需口头二次确认；极高危命令会由本地黑名单自动拦截。\n")
	case "ai":
		sb.WriteString("- 模式：AI 审批（ai）。非常规命令在执行前会自动经审批官模型审核放行。\n")
	case "readonly":
		sb.WriteString("- 模式：只读模式（readonly）。仅允许只读诊断与查看操作，禁止任何修改。\n")
	default:
		sb.WriteString("- 模式：审批执行（ask）。只读查询会自动放行；变更/重启/删除类命令会由系统弹审批条请用户确认，调用前请用一句话说明目的。\n")
	}

	sb.WriteString("\n【本机独立工作区状态】\n")
	if boolArg(wsSnap, "enabled", false) {
		netDesc := "允许访问网络"
		if !boolArg(wsSnap, "network", true) {
			netDesc = "已断网隔离（CLONE_NEWNET）"
		}
		sb.WriteString("- 已启用：运行在独立的 Linux Namespace 沙箱内（独立根目录/PID/主机名命名空间、系统目录 /usr 只读复用中枢节点工具链、零特权运行；")
		sb.WriteString(netDesc)
		sb.WriteString("）。沙箱内 /workspace 映射宿主机目录 ")
		sb.WriteString(stringVal(wsSnap["directory"]))
		sb.WriteString("。无需在工作区与中枢主机重复探测工具；临时脚本、数据处理与网络探测（TCP/HTTP，以及宿主机开启无特权 ping_group_range 后的 ICMP ping）优先在工作区执行，不要往宿主机 /tmp 写临时脚本；若沙箱内 ping 报 Operation not permitted，直接改由中枢节点执行，切勿重复试错。\n")
	} else {
		sb.WriteString("- 当前未启用（如需使用可提醒用户在「工作区」配置页启用）。\n")
	}

	sb.WriteString("\n【本次授权可操作主机列表】\n")
	sb.WriteString(hostJSON)

	var memLines []string
	for _, m := range e.ListMemories() {
		if m.Enabled {
			if m.Category != "" {
				memLines = append(memLines, fmt.Sprintf("- [%s] %s", m.Category, m.Content))
			} else {
				memLines = append(memLines, "- "+m.Content)
			}
		}
	}
	if len(memLines) > 0 {
		sb.WriteString("\n\n【用户长期记忆】\n")
		sb.WriteString(strings.Join(memLines, "\n"))
	}
	if boolArg(settings, "autoMemory", true) {
		sb.WriteString("\n（如需通过 remember_memory 保存新记忆，仅记录长期稳定的架构约定、角色分工与用户偏好，不要记录瞬时负载指标。）")
	}
	if maxSteps > 0 && step >= maxSteps {
		sb.WriteString(fmt.Sprintf("\n\n【轮次收敛提醒】当前已是最后一轮（第 %d/%d 轮），请不要再发起工具调用，立即基于已收集的事实汇总清晰结论回复用户。", step, maxSteps))
	} else if step >= 12 && (step == 12 || step%6 == 0) {
		sb.WriteString(fmt.Sprintf("\n\n【轮次收敛提醒】本轮对话已连续执行 %d 轮工具调用。若现有信息已足以回答用户核心问题，请立即停止进一步试探并汇总输出；仅当核心目标尚未达成且确有必要时才继续精准调用。", step))
	}
	return sb.String()
}

func (e *Engine) runAgentLoop(ctx context.Context, chatID string, job ChatJob, provider, model map[string]any, msgs *[]map[string]any, stats map[string]any) error {
	settings := e.GetSettingsRaw()
	params, _ := settings["params"].(map[string]any)
	// maxSteps == 0 means unlimited tool-call rounds (matches Settings UI "0=不限").
	maxSteps := intArg(params, "maxSteps", defaultMaxStepsFallback, 0, 500)
	historyLimit := intArg(params, "historyLimit", 20, 0, 200)
	contextChars := intArg(params, "contextChars", 0, 0, 2000000)
	var tempPtr *float64
	if tv, ok := params["temperature"].(float64); ok {
		tempPtr = &tv
	}
	var maxTokPtr *int
	if mt := intArg(params, "maxTokens", 0, 0, 65536); mt > 0 {
		maxTokPtr = &mt
	}

	attContextText, attImageParts, attMetas := e.BuildWorkspaceAttachmentContext(job.Attachments)
	userMsg := map[string]any{"role": "user", "content": job.Text}
	if len(attMetas) > 0 {
		userMsg["attachments"] = attMetas
	}
	if attContextText != "" {
		userMsg["contextText"] = attContextText
	}
	*msgs = append(*msgs, userMsg)
	e.agent.mu.Lock()
	if r := e.agent.runs[chatID]; r != nil {
		r.messages = cloneMsgSlice(*msgs)
	}
	e.agent.mu.Unlock()
	e.upsertChatMessages(chatStoreKey, chatID, "", *msgs)

	tc := &ToolContext{
		Engine: e,
		Scope:  job.Scope,
		Mode:   job.ApprovalMode,
		Source: "ai",
		ChatID: chatID,
	}
	if tc.Mode == "" {
		tc.Mode = "ask"
	}

	wsSnap := e.WorkspaceStatus()
	includeWS := boolArg(wsSnap, "enabled", false)
	tools := e.buildAIToolsList(includeWS)
	baseURL := firstNonEmpty(stringVal(provider["baseURL"]), stringVal(provider["baseUrl"]))
	apiKey := e.store.decryptString(stringVal(provider["apiKey"]))
	modelName := stringVal(model["name"])
	failures := map[string]int{}
	var totalInTok, totalCachedTok, totalOutTok int
	var hasUsage bool
	var totalGenMs int64

	setProgress := func(ev map[string]any) {
		e.agent.mu.Lock()
		if r := e.agent.runs[chatID]; r != nil {
			cp := make(map[string]any, len(ev))
			for k, v := range ev {
				cp[k] = v
			}
			r.progress = cp
		}
		e.agent.mu.Unlock()
		e.BroadcastAll(ev)
	}

	turnNowStr := time.Now().Format("2006-01-02 15:04 -0700")
	hostListRes, _ := tc.Call(ctx, "vps_list", map[string]any{})
	hostJSON := mustJSON(hostListRes["hosts"])
	hostsDirty := false

	for step := 1; maxSteps == 0 || step <= maxSteps; step++ {
		if ctx.Err() != nil {
			return errors.New("任务已停止；已开始的远程操作请用诊断工具确认实际状态")
		}
		setProgress(map[string]any{
			"type":     "chat-progress",
			"chatId":   chatID,
			"step":     step,
			"maxSteps": maxSteps,
			"phase":    "thinking",
		})
		if hostsDirty {
			hostListRes, _ = tc.Call(ctx, "vps_list", map[string]any{})
			hostJSON = mustJSON(hostListRes["hosts"])
			hostsDirty = false
		}
		sysText := e.buildAgentSystemPrompt(settings, tc.Mode, wsSnap, hostJSON, turnNowStr, step, maxSteps)
		// Only attach raw image base64 parts on step 1 to avoid re-sending large images on subsequent tool rounds.
		var stepImages []map[string]any
		if step == 1 && len(attImageParts) > 0 {
			stepImages = attImageParts
		}
		trimmedHistory, trimInfo := trimMessagesByContextChars(len(sysText), *msgs, historyLimit, contextChars, stepImages)
		if trimInfo.Trimmed {
			ctxEv := map[string]any{
				"type":         "chat-context-state",
				"chatId":       chatID,
				"trimmed":      true,
				"reason":       "trimmed",
				"droppedTurns": trimInfo.DroppedTurns,
				"totalTurns":   trimInfo.TotalTurns,
				"totalChars":   trimInfo.TotalChars,
				"keptChars":    trimInfo.KeptChars,
				"budgetChars":  trimInfo.BudgetChars,
				"historyLimit": trimInfo.HistoryLimit,
			}
			e.agent.mu.Lock()
			if r := e.agent.runs[chatID]; r != nil {
				r.contextState = ctxEv
			}
			e.agent.mu.Unlock()
			e.BroadcastAll(ctxEv)
		}
		reqMsgs := make([]map[string]any, 0, len(trimmedHistory)+1)
		reqMsgs = append(reqMsgs, map[string]any{"role": "system", "content": sysText})
		reqMsgs = append(reqMsgs, trimmedHistory...)

		res, err := chatCompletionStream(ctx, streamOpts{
			BaseURL:         baseURL,
			APIKey:          apiKey,
			Model:           modelName,
			Messages:        reqMsgs,
			Tools:           tools,
			Temperature:     tempPtr,
			MaxTokens:       maxTokPtr,
			ReasoningEffort: job.ReasoningEffort,
			OnReasoning: func(delta string) {
				e.appendStreamPartDelta(chatID, "reasoning", delta)
				e.BroadcastAll(map[string]any{"type": "chat-reasoning-delta", "chatId": chatID, "delta": delta})
			},
			OnDelta: func(delta string) {
				e.appendStreamPartDelta(chatID, "text", delta)
				e.BroadcastAll(map[string]any{"type": "chat-delta", "chatId": chatID, "delta": delta})
			},
		})
		if err != nil {
			if isContextLimitError(err) {
				ctxEv := map[string]any{
					"type":         "chat-context-state",
					"chatId":       chatID,
					"trimmed":      true,
					"reason":       "overflow",
					"droppedTurns": trimInfo.DroppedTurns,
					"totalTurns":   trimInfo.TotalTurns,
					"totalChars":   trimInfo.TotalChars,
				}
				e.agent.mu.Lock()
				if r := e.agent.runs[chatID]; r != nil {
					r.contextState = ctxEv
				}
				e.agent.mu.Unlock()
				e.BroadcastAll(ctxEv)
			}
			return err
		}
		if res.Usage != nil {
			stats["usage"] = res.Usage
			if inT, cacheT, outT, ok := extractUsageCounts(res.Usage); ok {
				hasUsage = true
				totalInTok += inT
				totalCachedTok += cacheT
				totalOutTok += outT
				stats["inputTokens"] = totalInTok
				stats["cachedTokens"] = totalCachedTok
				stats["outputTokens"] = totalOutTok
			}
		}
		if res.GenerationMs > 0 {
			totalGenMs += res.GenerationMs
		}
		if hasUsage && totalOutTok > 0 && totalGenMs > 0 {
			stats["tokensPerSecond"] = float64(totalOutTok) / (float64(totalGenMs) / 1000.0)
		}

		asstMsg := map[string]any{"role": "assistant", "content": res.Content}
		if res.Reasoning != "" {
			asstMsg["reasoning"] = res.Reasoning
		}
		if len(res.ToolCalls) > 0 {
			tcAny := make([]any, len(res.ToolCalls))
			for i, item := range res.ToolCalls {
				tcAny[i] = item
			}
			asstMsg["tool_calls"] = tcAny
		}
		*msgs = append(*msgs, asstMsg)
		e.agent.mu.Lock()
		if r := e.agent.runs[chatID]; r != nil {
			r.messages = cloneMsgSlice(*msgs)
			// asstMsg is now committed into r.messages; clear in-flight streamParts to avoid duplication on reconnect.
			r.streamParts = nil
		}
		e.agent.mu.Unlock()
		e.upsertChatMessages(chatStoreKey, chatID, "", *msgs)

		if len(res.ToolCalls) == 0 {
			return nil
		}

		setProgress(map[string]any{
			"type":     "chat-progress",
			"chatId":   chatID,
			"step":     step,
			"maxSteps": maxSteps,
			"phase":    "tools",
			"tools":    len(res.ToolCalls),
		})

		for _, tcObj := range res.ToolCalls {
			if ctx.Err() != nil {
				return errors.New("任务已停止；已开始的远程操作请用诊断工具确认实际状态")
			}
			fnObj, _ := tcObj["function"].(map[string]any)
			tName := stringVal(fnObj["name"])
			tArgsStr := stringVal(fnObj["arguments"])
			callID := stringVal(tcObj["id"])
			var parsedArgs map[string]any
			parseErr := json.Unmarshal([]byte(tArgsStr), &parsedArgs)
			if parsedArgs == nil {
				parsedArgs = map[string]any{}
			}
			e.BroadcastAll(map[string]any{
				"type": "chat-tool-start", "chatId": chatID, "callId": callID, "name": tName,
				"args": parsedArgs, "host": parsedArgs["host"],
			})

			sig := tName + "|" + tArgsStr
			var toolRes map[string]any
			var toolErr error
			if failures[sig] >= 2 {
				toolErr = errors.New("相同工具调用已重复失败两次，请改变诊断方法或修正参数")
			} else if parseErr != nil {
				toolErr = errors.New("工具参数不是有效 JSON 对象，请修正后重试")
			} else if tName == "remember_memory" {
				toolRes, toolErr = e.SaveMemory("", stringVal(parsedArgs["content"]), stringVal(parsedArgs["category"]), true)
				if toolErr == nil && toolRes["status"] == "saved" {
					e.BroadcastAll(map[string]any{"type": "memory-saved", "chatId": chatID, "memory": toolRes["memory"]})
				}
			} else {
				toolRes, toolErr = tc.Call(ctx, tName, parsedArgs)
				if toolErr == nil && tName == "vps_add_host" {
					hostsDirty = true
				}
			}

			isErr := toolErr != nil
			if toolRes != nil {
				if ec, ok := toolRes["exitCode"].(int); ok && ec != 0 {
					isErr = true
				}
			}
			if isErr {
				failures[sig]++
			}
			var payload any = toolRes
			if toolErr != nil {
				payload = map[string]any{"error": RedactSecretsForAI(toolErr.Error())}
			} else if arr, ok := toolRes["_rawArray"]; ok {
				payload = arr
			} else {
				payload = RedactPayloadForAI(toolRes)
			}
			textOut := mustJSON(payload)
			e.BroadcastAll(map[string]any{
				"type": "chat-tool-end", "chatId": chatID, "callId": callID, "name": tName,
				"args": parsedArgs, "result": textOut,
				"host": parsedArgs["host"], "isError": isErr,
			})
			*msgs = append(*msgs, map[string]any{
				"role": "tool", "tool_call_id": callID, "content": textOut,
			})
			e.agent.mu.Lock()
			if r := e.agent.runs[chatID]; r != nil {
				r.messages = cloneMsgSlice(*msgs)
			}
			e.agent.mu.Unlock()
			e.upsertChatMessages(chatStoreKey, chatID, "", *msgs)
		}
	}
	return fmt.Errorf("已达到 %d 轮工具调用上限，结果已保存；可继续对话完成剩余步骤", maxSteps)
}

func (e *Engine) runAIJudge(ctx context.Context, host HostConfig, command string) (decision, reason string, ok bool) {
	settings := e.GetSettingsRaw()
	provider, model, err := e.resolveAIModel(stringVal(settings["approverModelId"]))
	if err != nil {
		return "", "", false
	}
	baseURL := firstNonEmpty(stringVal(provider["baseURL"]), stringVal(provider["baseUrl"]))
	apiKey := e.store.decryptString(stringVal(provider["apiKey"]))
	modelName := stringVal(model["name"])

	prompt := fmt.Sprintf(`你是严格的 Linux 运维安全审批官。请评估即将执行的命令是否安全可控，且必须返回严格 JSON：{"decision":"allow"|"deny","reason":"简短中文理由"}。
目标主机：%s (%s)
系统环境：%s
实时负载：%s
待审命令：%s`, host.Name, host.ID, e.osInfoOfHost(host.ID), formatMetricsSummary(e.probes.Last(host.ID)), command)

	jctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	res, err := chatCompletionStream(jctx, streamOpts{
		BaseURL: baseURL,
		APIKey:  apiKey,
		Model:   modelName,
		Messages: []map[string]any{
			{"role": "system", "content": "只输出严格 JSON 对象，不要附加 Markdown 代码块。"},
			{"role": "user", "content": prompt},
		},
	})
	if err != nil {
		return "", "", false
	}
	raw := strings.TrimSpace(res.Content)
	if idx := strings.IndexByte(raw, '{'); idx >= 0 {
		if end := strings.LastIndexByte(raw, '}'); end > idx {
			raw = raw[idx : end+1]
		}
	}
	var verdict struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if json.Unmarshal([]byte(raw), &verdict) != nil {
		return "", "", false
	}
	if verdict.Decision != "allow" && verdict.Decision != "deny" {
		return "", "", false
	}
	return verdict.Decision, verdict.Reason, true
}
