package sshengine

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	cliTokensFile = "cli-tokens.json"
	maxCLITokens  = 32
)

type cliHub struct {
	engine *Engine
	mu     sync.Mutex
	sem    chan struct{}
}

func newCLIHub(engine *Engine) *cliHub {
	return &cliHub{
		engine: engine,
		sem:    make(chan struct{}, 6),
	}
}

func (c *cliHub) loadLocked() CLITokenStore {
	var st CLITokenStore
	_, _ = c.engine.store.readJSON(cliTokensFile, &st)
	if st.Tokens == nil {
		st.Tokens = []CLITokenRecord{}
	}
	return st
}

func (c *cliHub) saveLocked(st CLITokenStore) error {
	return c.engine.store.writeJSON(cliTokensFile, st)
}

func publicCLIRecord(rec CLITokenRecord, now int64) map[string]any {
	expired := rec.ExpiresAt != nil && *rec.ExpiresAt <= now
	var hostIDs any
	if rec.HasHostScope || len(rec.HostIDs) > 0 {
		if rec.HostIDs == nil {
			hostIDs = []string{}
		} else {
			hostIDs = rec.HostIDs
		}
	}
	return map[string]any{
		"id":           rec.ID,
		"name":         rec.Name,
		"tokenPreview": rec.TokenPreview,
		"readOnly":     rec.ReadOnly,
		"hostIds":      hostIDs,
		"createdAt":    rec.CreatedAt,
		"expiresAt":    rec.ExpiresAt,
		"lastUsedAt":   rec.LastUsedAt,
		"expired":      expired,
	}
}

func (c *cliHub) ListTokens() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.loadLocked()
	now := time.Now().Unix()
	out := make([]map[string]any, 0, len(st.Tokens))
	for _, r := range st.Tokens {
		out = append(out, publicCLIRecord(r, now))
	}
	return out
}

func (c *cliHub) CreateToken(body map[string]any) (map[string]any, error) {
	name := strings.TrimSpace(stringVal(body["name"]))
	if name == "" {
		name = "CLI 令牌"
	}
	if len([]rune(name)) > 64 {
		name = string([]rune(name)[:64])
	}
	readOnly := boolArg(body, "readOnly", false)
	var hostIDs []string
	hasScope := false
	if rawArr, ok := body["hostIds"].([]any); ok {
		hasScope = true
		var ids []string
		for _, v := range rawArr {
			if s, ok := v.(string); ok {
				ids = append(ids, s)
			}
		}
		hostIDs = normalizeScope(c.engine.ListHosts(), ids)
	}
	var expiresAt *int64
	if ttlH := intArg(body, "ttlHours", 0, 0, 24*3650); ttlH > 0 {
		exp := time.Now().Unix() + int64(ttlH)*3600
		expiresAt = &exp
	}

	plain := "opcli_" + randomHex(24)
	preview := plain[:12] + "…" + plain[len(plain)-4:]
	now := time.Now().Unix()
	rec := CLITokenRecord{
		ID:           randomID("cli"),
		Name:         name,
		TokenHash:    sha256Hex([]byte(plain)),
		TokenPreview: preview,
		ReadOnly:     readOnly,
		HostIDs:      hostIDs,
		HasHostScope: hasScope,
		CreatedAt:    now,
		ExpiresAt:    expiresAt,
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.loadLocked()
	if len(st.Tokens) >= maxCLITokens {
		return nil, errors.New("CLI 令牌数量已达上限（最多 32 个），请先吊销不再使用的令牌")
	}
	st.Tokens = append([]CLITokenRecord{rec}, st.Tokens...)
	if err := c.saveLocked(st); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":     true,
		"token":  plain,
		"record": publicCLIRecord(rec, now),
	}, nil
}

func (c *cliHub) RevokeToken(id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.loadLocked()
	kept := make([]CLITokenRecord, 0, len(st.Tokens))
	for _, r := range st.Tokens {
		if r.ID != id {
			kept = append(kept, r)
		}
	}
	st.Tokens = kept
	return c.saveLocked(st)
}

func (c *cliHub) PruneHostIDs(validIDs map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.loadLocked()
	dirty := false
	for i := range st.Tokens {
		if !st.Tokens[i].HasHostScope && len(st.Tokens[i].HostIDs) == 0 {
			continue
		}
		var kept []string
		for _, id := range st.Tokens[i].HostIDs {
			if validIDs[id] {
				kept = append(kept, id)
			} else {
				dirty = true
			}
		}
		st.Tokens[i].HostIDs = kept
	}
	if dirty {
		_ = c.saveLocked(st)
	}
}

func (c *cliHub) verifyCLIAccess(w http.ResponseWriter, r *http.Request, prefix string) (*CLITokenRecord, *ToolContext, bool) {
	cfg, err := c.engine.mcp.GetAuth()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": err.Error()})
		return nil, nil, false
	}
	if subtle.ConstantTimeCompare([]byte(prefix), []byte(cfg.PathPrefix)) != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
		return nil, nil, false
	}
	if _, ok := c.engine.mcp.resolvePublicOrigin(r, cfg.AllowedDomains); !ok {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "当前域名未加入白名单"})
		return nil, nil, false
	}
	settings := c.engine.GetSettingsRaw()
	if !boolArg(settings, "mcpEnabled", false) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "请先在设置中开启外部 Agent 接口"})
		return nil, nil, false
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	provided := ""
	if strings.HasPrefix(authHdr, "Bearer ") {
		provided = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
	}
	if (!strings.HasPrefix(provided, "opcli_") && !strings.HasPrefix(provided, "spcli_")) || len(provided) < 32 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "CLI 令牌无效（请使用在 CLI 页面签发的独立 opcli_ 令牌）"})
		return nil, nil, false
	}
	h := sha256Hex([]byte(provided))
	now := time.Now().Unix()

	c.mu.Lock()
	st := c.loadLocked()
	var matched *CLITokenRecord
	dirty := false
	for i := range st.Tokens {
		if subtle.ConstantTimeCompare([]byte(st.Tokens[i].TokenHash), []byte(h)) == 1 {
			if st.Tokens[i].ExpiresAt != nil && *st.Tokens[i].ExpiresAt <= now {
				c.mu.Unlock()
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "CLI 令牌已过期，请重新签发"})
				return nil, nil, false
			}
			if st.Tokens[i].LastUsedAt == nil || now-*st.Tokens[i].LastUsedAt >= 60 {
				t := now
				st.Tokens[i].LastUsedAt = &t
				dirty = true
			}
			cp := st.Tokens[i]
			matched = &cp
			break
		}
	}
	if dirty {
		_ = c.saveLocked(st)
	}
	c.mu.Unlock()
	if matched == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "CLI 令牌不存在或已吊销"})
		return nil, nil, false
	}

	tc, err := c.engine.mcp.buildToolContext()
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": err.Error()})
		return nil, nil, false
	}
	if matched.ReadOnly {
		tc.Mode = "readonly"
	}
	if matched.HasHostScope || len(matched.HostIDs) > 0 {
		allowed := map[string]bool{}
		for _, id := range matched.HostIDs {
			allowed[id] = true
		}
		var narrowed []string
		for _, id := range tc.Scope {
			if allowed[id] {
				narrowed = append(narrowed, id)
			}
		}
		tc.Scope = narrowed
	}
	tc.Source = "cli:" + matched.Name
	return matched, tc, true
}

func (c *cliHub) HandleCLI(w http.ResponseWriter, r *http.Request, prefix, action string) {
	rec, tc, ok := c.verifyCLIAccess(w, r, prefix)
	if !ok {
		return
	}
	switch action {
	case "check":
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"tokenId":    rec.ID,
			"tokenName":  rec.Name,
			"mode":       tc.Mode,
			"readOnly":   tc.Mode == "readonly",
			"hostsCount": len(tc.Scope),
			"expiresAt":  rec.ExpiresAt,
		})
		return
	case "hosts":
		res, err := tc.Call(r.Context(), "vps_list", map[string]any{})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": res["hosts"], "result": res["hosts"]})
		return
	}

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	args := map[string]any{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请发送有效的 JSON 对象"})
			return
		}
	}

	toolName := ""
	switch action {
	case "call":
		toolName = stringVal(args["name"])
		if inner, ok := args["arguments"].(map[string]any); ok {
			args = inner
		} else {
			args = map[string]any{}
		}
	case "exec":
		toolName = "vps_exec"
	case "batch":
		toolName = "vps_exec_batch"
	case "read":
		toolName = "vps_read_file"
	case "write":
		toolName = "vps_write_file"
	case "diagnose":
		toolName = "vps_diagnose"
	case "logs":
		toolName = "vps_logs"
	case "add-host":
		toolName = "vps_add_host"
	case "metrics":
		if _, hasSingle := args["host"]; hasSingle {
			toolName = "vps_metrics"
		} else {
			toolName = "vps_metrics_batch"
		}
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未知 CLI 端点: " + action})
		return
	}
	if !isKnownToolName(toolName) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "未知工具：" + toolName})
		return
	}
	c.sem <- struct{}{}
	res, err := tc.Call(r.Context(), toolName, args)
	<-c.sem
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var payload any = res
	if arr, ok := res["_rawArray"]; ok {
		payload = arr
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": payload})
}
