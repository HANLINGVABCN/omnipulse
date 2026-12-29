package sshengine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// RegisterAdminRoutes registers all authenticated SSH workbench REST & WebSocket routes under /api/ssh/ and /ws/ssh.
func (e *Engine) RegisterAdminRoutes(mux *http.ServeMux, wrap func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("/ws/ssh", wrap(e.HandleWS))
	mux.HandleFunc("/api/ssh/workspace/terminal/ws", wrap(e.handleWorkspaceTerminalWS))
	mux.HandleFunc("/api/ssh/", wrap(e.handleAdminAPI))
}

// ServePublicRoute handles unauthenticated/token-authenticated external MCP, OAuth 2.1, discovery, and CLI endpoints
// under `/omnipulsessh/{prefix}/mcp`, `/omnipulsessh/{prefix}/sse`, `/omnipulsessh/{prefix}/oauth/*`,
// `/omnipulsessh/{prefix}/cli/*`, and `/.well-known/oauth-*/omnipulsessh/{prefix}*`.
func (e *Engine) ServePublicRoute(w http.ResponseWriter, r *http.Request) bool {
	if e == nil {
		return false
	}
	p := r.URL.Path

	// RFC 9728 Protected Resource Metadata
	if strings.HasPrefix(p, "/.well-known/oauth-protected-resource/omnipulsessh/") {
		rest := strings.TrimPrefix(p, "/.well-known/oauth-protected-resource/omnipulsessh/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 1 && validMCPPrefix(parts[0]) {
			e.oauth.HandleProtectedResourceMetadata(w, r, parts[0], false)
			return true
		}
		if len(parts) == 2 && validMCPPrefix(parts[0]) && (parts[1] == "mcp" || parts[1] == "sse") {
			e.oauth.HandleProtectedResourceMetadata(w, r, parts[0], parts[1] == "sse")
			return true
		}
		return false
	}

	// RFC 8414 Authorization Server Metadata & OpenID Discovery
	for _, base := range []string{"/.well-known/oauth-authorization-server/omnipulsessh/", "/.well-known/openid-configuration/omnipulsessh/"} {
		if strings.HasPrefix(p, base) {
			rest := strings.TrimPrefix(p, base)
			parts := strings.Split(strings.Trim(rest, "/"), "/")
			if (len(parts) == 1 || (len(parts) == 2 && parts[1] == "oauth")) && validMCPPrefix(parts[0]) {
				e.oauth.HandleAuthServerMetadata(w, r, parts[0])
				return true
			}
			return false
		}
	}

	if !strings.HasPrefix(p, "/omnipulsessh/") {
		return false
	}
	rest := strings.Trim(strings.TrimPrefix(p, "/omnipulsessh/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || !validMCPPrefix(parts[0]) {
		return false
	}
	prefix := parts[0]

	switch parts[1] {
	case "mcp":
		if len(parts) == 2 {
			e.mcp.HandleStreamableHTTP(w, r, prefix)
			return true
		}
	case "sse":
		if len(parts) == 2 {
			e.mcp.HandleLegacySSE(w, r, prefix)
			return true
		}
	case "messages":
		if len(parts) == 2 {
			e.mcp.HandleLegacyMessages(w, r, prefix)
			return true
		}
	case ".well-known":
		if len(parts) == 3 {
			switch parts[2] {
			case "oauth-protected-resource":
				e.oauth.HandleProtectedResourceMetadata(w, r, prefix, false)
				return true
			case "oauth-authorization-server", "openid-configuration":
				e.oauth.HandleAuthServerMetadata(w, r, prefix)
				return true
			}
		}
	case "oauth":
		if len(parts) == 3 {
			switch parts[2] {
			case "authorize":
				e.oauth.HandleAuthorize(w, r, prefix)
				return true
			case "token":
				e.oauth.HandleToken(w, r, prefix)
				return true
			case "register":
				e.oauth.HandleRegister(w, r, prefix)
				return true
			case "revoke":
				e.oauth.HandleRevoke(w, r, prefix)
				return true
			}
		}
		if len(parts) == 4 && parts[2] == ".well-known" && (parts[3] == "oauth-authorization-server" || parts[3] == "openid-configuration") {
			e.oauth.HandleAuthServerMetadata(w, r, prefix)
			return true
		}
	case "cli":
		if len(parts) == 3 {
			e.cli.HandleCLI(w, r, prefix, parts[2])
			return true
		}
	}
	return false
}

func readJSONBody(r *http.Request) (map[string]any, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 24<<20))
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return map[string]any{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (e *Engine) handleAdminAPI(w http.ResponseWriter, r *http.Request) {
	sub := strings.TrimPrefix(r.URL.Path, "/api/ssh/")
	sub = strings.TrimRight(sub, "/")

	switch {
	case sub == "status" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, e.Status())

	case (sub == "storage/status" && r.Method == http.MethodGet) || (sub == "storage/retry" && r.Method == http.MethodPost):
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "error": nil})

	case sub == "pubkey" && r.Method == http.MethodGet:
		pub := ""
		if e.hooks.MasterPublicKey != nil {
			pub = e.hooks.MasterPublicKey()
		}
		writeJSON(w, http.StatusOK, map[string]any{"public_key": pub})

	case sub == "hosts":
		switch r.Method {
		case http.MethodGet:
			hosts := e.ListHosts()
			out := make([]map[string]any, 0, len(hosts))
			for _, h := range hosts {
				out = append(out, h.PublicHost())
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			b, err := readJSONBody(r)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "无效 JSON")
				return
			}
			hc := HostConfig{
				Name:       stringVal(b["name"]),
				Host:       stringVal(b["host"]),
				Port:       intArg(b, "port", 22, 1, 65535),
				Username:   stringVal(b["username"]),
				AuthType:   stringVal(b["authType"]),
				Password:   stringVal(b["password"]),
				KeyPath:    stringVal(b["keyPath"]),
				KeyContent: stringVal(b["keyContent"]),
				Passphrase: stringVal(b["passphrase"]),
				Group:      stringVal(b["group"]),
				JumpHostID: stringVal(b["jumpHostId"]),
			}
			created, err := e.CreateManualHost(hc)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, created.PublicHost())
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case strings.HasPrefix(sub, "hosts/"):
		rest := strings.TrimPrefix(sub, "hosts/")
		if strings.HasSuffix(rest, "/reveal") {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			id := strings.TrimSuffix(rest, "/reveal")
			h, ok := e.GetHost(id)
			if !ok {
				writeErr(w, http.StatusNotFound, "主机不存在")
				return
			}
			if h.Managed {
				writeErr(w, http.StatusBadRequest, "托管节点使用中枢免密密钥，没有手动保存的密码或私钥")
				return
			}
			b, err := readJSONBody(r)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "无效 JSON")
				return
			}
			field := strings.TrimSpace(stringVal(b["field"]))
			var val string
			switch field {
			case "password":
				val = h.Password
			case "keyContent":
				val = h.KeyContent
			case "passphrase":
				val = h.Passphrase
			default:
				writeErr(w, http.StatusBadRequest, "不支持查看该字段")
				return
			}
			if val == "" {
				writeErr(w, http.StatusNotFound, "该字段尚未配置")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "field": field, "value": val})
			return
		}
		if strings.HasSuffix(rest, "/install-tmux") && r.Method == http.MethodPost {
			id := strings.TrimSuffix(rest, "/install-tmux")
			out, err := e.InstallTmuxOnHost(r.Context(), id)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
			return
		}
		id := rest
		switch r.Method {
		case http.MethodPut:
			if h, ok := e.GetHost(id); ok && h.Managed {
				writeErr(w, http.StatusForbidden, "托管节点请在 OmniPulse 节点管理中修改")
				return
			}
			b, err := readJSONBody(r)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "无效 JSON")
				return
			}
			upd, err := e.UpdateManualHost(id, b)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, upd.PublicHost())
		case http.MethodDelete:
			if h, ok := e.GetHost(id); ok && h.Managed {
				writeErr(w, http.StatusForbidden, "托管节点请在 OmniPulse 节点管理中移除")
				return
			}
			if err := e.DeleteManualHost(id); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case (sub == "host-keys" || sub == "ssh/host-keys") && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, e.pool.ListObservedHostKeys())

	case (sub == "trust" || sub == "ssh/trust") && r.Method == http.MethodPost:
		b, _ := readJSONBody(r)
		hid := stringVal(b["hostId"])
		fp := stringVal(b["fingerprint"])
		if err := e.pool.TrustHostKey(hid, fp); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		e.pool.CloseHost(hid)
		e.BroadcastAll(map[string]any{"type": "ssh-host-key-trusted", "hostId": hid})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case sub == "probe" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, e.probes.Snapshot())

	case sub == "audit" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, e.store.readAuditTail(200))

	case sub == "settings/provider-key/reveal":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		b, err := readJSONBody(r)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "无效 JSON")
			return
		}
		pid := strings.TrimSpace(stringVal(b["providerId"]))
		if pid == "" {
			writeErr(w, http.StatusBadRequest, "缺少 providerId")
			return
		}
		var found bool
		var rawKey string
		if provs, ok := e.GetSettingsRaw()["providers"].([]any); ok {
			for _, raw := range provs {
				if p, ok := raw.(map[string]any); ok && stringVal(p["id"]) == pid {
					found = true
					rawKey = stringVal(p["apiKey"])
					break
				}
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, "服务商不存在")
			return
		}
		plain := strings.TrimSpace(e.store.decryptString(rawKey))
		if plain == "" {
			writeErr(w, http.StatusNotFound, "该服务商尚未配置 API Key")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "providerId": pid, "apiKey": plain})

	case sub == "settings":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, e.GetSettingsPublic())
		case http.MethodPut:
			b, err := readJSONBody(r)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "无效 JSON")
				return
			}
			upd, err := e.UpdateSettings(b)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, upd)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case sub == "ai/test" && r.Method == http.MethodPost:
		b, _ := readJSONBody(r)
		baseURL := firstNonEmpty(stringVal(b["baseURL"]), stringVal(b["baseUrl"]))
		apiKey := stringVal(b["apiKey"])
		if apiKey == "" && stringVal(b["providerId"]) != "" {
			if provs, ok := e.GetSettingsRaw()["providers"].([]any); ok {
				for _, raw := range provs {
					if p, ok := raw.(map[string]any); ok && stringVal(p["id"]) == stringVal(b["providerId"]) {
						apiKey = e.store.decryptString(stringVal(p["apiKey"]))
						if baseURL == "" {
							baseURL = firstNonEmpty(stringVal(p["baseURL"]), stringVal(p["baseUrl"]))
						}
					}
				}
			}
		}
		models, err := testProviderModels(r.Context(), baseURL, apiKey)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "models": models})

	case sub == "ai/chat-test" && r.Method == http.MethodPost:
		b, _ := readJSONBody(r)
		baseURL := firstNonEmpty(stringVal(b["baseURL"]), stringVal(b["baseUrl"]))
		apiKey := stringVal(b["apiKey"])
		modelName := stringVal(b["model"])
		if baseURL == "" || modelName == "" {
			prov, mod, err := e.resolveAIModel(stringVal(b["modelId"]))
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if baseURL == "" {
				baseURL = firstNonEmpty(stringVal(prov["baseURL"]), stringVal(prov["baseUrl"]))
			}
			if apiKey == "" {
				apiKey = e.store.decryptString(stringVal(prov["apiKey"]))
			}
			if modelName == "" {
				modelName = stringVal(mod["name"])
			}
		} else if apiKey == "" {
			// Match existing stored provider by providerId first, then baseURL when UI omitted unchanged masked key
			pid := strings.TrimSpace(stringVal(b["providerId"]))
			if provs, ok := e.GetSettingsRaw()["providers"].([]any); ok {
				for _, raw := range provs {
					p, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					if pid != "" && stringVal(p["id"]) == pid {
						apiKey = e.store.decryptString(stringVal(p["apiKey"]))
						break
					}
				}
				if apiKey == "" {
					for _, raw := range provs {
						if p, ok := raw.(map[string]any); ok && firstNonEmpty(stringVal(p["baseURL"]), stringVal(p["baseUrl"])) == baseURL {
							apiKey = e.store.decryptString(stringVal(p["apiKey"]))
							break
						}
					}
				}
			}
		}
		tctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		res, err := chatCompletionStream(tctx, streamOpts{
			BaseURL:  baseURL,
			APIKey:   apiKey,
			Model:    modelName,
			Messages: []map[string]any{{"role": "user", "content": "请回复 OK"}},
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reply": res.Content, "ms": res.GenerationMs})

	case sub == "agent/status" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, e.AgentStatus(r.URL.Query().Get("chatId")))

	case sub == "terminal/history":
		if r.Method == http.MethodGet {
			hist := e.TerminalHistory()
			writeJSON(w, http.StatusOK, map[string]any{"commands": hist, "items": hist})
			return
		}
		if r.Method == http.MethodPost {
			b, _ := readJSONBody(r)
			e.AppendTerminalHistory(stringVal(b["command"]))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)

	case sub == "memories":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{
				"memories":   e.ListMemories(),
				"autoMemory": boolArg(e.GetSettingsRaw(), "autoMemory", true),
			})
		case http.MethodPost:
			b, _ := readJSONBody(r)
			res, err := e.SaveMemory("", stringVal(b["content"]), stringVal(b["category"]), false)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			e.BroadcastAll(map[string]any{"type": "memories-changed"})
			writeJSON(w, http.StatusOK, res)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case sub == "memories/batch" && r.Method == http.MethodPost:
		b, _ := readJSONBody(r)
		var ids []string
		if arr, ok := b["ids"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					ids = append(ids, s)
				}
			}
		}
		act := stringVal(b["action"])
		n := 0
		switch act {
		case "enable":
			n = e.UpdateMemoriesEnabled(ids, true)
		case "disable":
			n = e.UpdateMemoriesEnabled(ids, false)
		case "delete":
			n = e.DeleteMemories(ids)
		default:
			if en, ok := b["enabled"].(bool); ok {
				n = e.UpdateMemoriesEnabled(ids, en)
			}
		}
		e.BroadcastAll(map[string]any{"type": "memories-changed"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed": n})

	case strings.HasPrefix(sub, "memories/"):
		id := strings.TrimPrefix(sub, "memories/")
		switch r.Method {
		case http.MethodPut:
			b, _ := readJSONBody(r)
			if c, ok := b["content"].(string); ok {
				res, err := e.SaveMemory(id, c, stringVal(b["category"]), false)
				if err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
				e.BroadcastAll(map[string]any{"type": "memories-changed"})
				writeJSON(w, http.StatusOK, res)
				return
			}
			if en, ok := b["enabled"].(bool); ok {
				n := e.UpdateMemoriesEnabled([]string{id}, en)
				e.BroadcastAll(map[string]any{"type": "memories-changed"})
				writeJSON(w, http.StatusOK, map[string]any{"changed": n})
				return
			}
			writeErr(w, http.StatusBadRequest, "请输入记忆内容或启用状态")
		case http.MethodDelete:
			n := e.DeleteMemories([]string{id})
			e.BroadcastAll(map[string]any{"type": "memories-changed"})
			writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case strings.HasPrefix(sub, "chats/"):
		rest := strings.TrimPrefix(sub, "chats/")
		parts := strings.Split(rest, "/")
		key := parts[0]
		if len(parts) == 1 && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, e.ListChats(key))
			return
		}
		if len(parts) == 2 && parts[1] == "delete" && r.Method == http.MethodPost {
			b, _ := readJSONBody(r)
			var ids []string
			if boolArg(b, "all", false) {
				for _, ch := range e.ListChats(key) {
					if id := stringVal(ch["id"]); id != "" {
						ids = append(ids, id)
					}
				}
			} else if arr, ok := b["ids"].([]any); ok {
				for _, v := range arr {
					if s, ok := v.(string); ok {
						ids = append(ids, s)
					}
				}
			}
			deleted, skippedBusy, currentCleared := e.DeleteChats(key, ids)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":             true,
				"deleted":        deleted,
				"skippedBusy":    skippedBusy,
				"currentCleared": currentCleared,
			})
			return
		}
		if len(parts) == 2 {
			cid := parts[1]
			if r.Method == http.MethodGet {
				ch := e.GetChat(key, cid)
				if ch == nil {
					writeErr(w, http.StatusNotFound, "对话不存在")
					return
				}
				writeJSON(w, http.StatusOK, ch)
				return
			}
			if r.Method == http.MethodPut || r.Method == http.MethodPatch {
				b, _ := readJSONBody(r)
				if err := e.RenameChat(key, cid, stringVal(b["title"])); err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true})
				return
			}
			if r.Method == http.MethodDelete {
				deleted, skippedBusy, _ := e.DeleteChats(key, []string{cid})
				if skippedBusy > 0 && deleted == 0 {
					writeErr(w, http.StatusConflict, "该对话正在后台执行中，请先停止后再删除")
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
				return
			}
		}
		if len(parts) == 3 && parts[2] == "compact" && r.Method == http.MethodPost {
			cid := parts[1]
			res, err := e.CompactChat(r.Context(), key, cid)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, res)
			return
		}
		w.WriteHeader(http.StatusNotFound)

	// ---- Remote FS APIs ----
	case strings.HasPrefix(sub, "fs/"):
		e.handleFSAPI(w, r, strings.TrimPrefix(sub, "fs/"))

	// ---- Local Workspace APIs ----
	case sub == "workspace" || strings.HasPrefix(sub, "workspace/"):
		e.handleWorkspaceAPI(w, r, strings.TrimPrefix(sub, "workspace"))

	// ---- MCP / OAuth 2.1 / CLI Token Admin APIs ----
	case strings.HasPrefix(sub, "mcp/"):
		e.handleMCPAdminAPI(w, r, strings.TrimPrefix(sub, "mcp/"))

	default:
		writeErr(w, http.StatusNotFound, "unknown ssh endpoint: "+sub)
	}
}

func (e *Engine) handleFSAPI(w http.ResponseWriter, r *http.Request, action string) {
	q := r.URL.Query()
	switch action {
	case "home":
		home, err := e.FSHome(r.Context(), q.Get("host"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"home": home})
	case "list":
		entries, err := e.FSList(r.Context(), q.Get("host"), q.Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
	case "mkdir":
		b, _ := readJSONBody(r)
		if err := e.FSMkdir(r.Context(), stringVal(b["host"]), stringVal(b["path"])); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "newfile":
		b, _ := readJSONBody(r)
		if err := e.FSNewFile(r.Context(), stringVal(b["host"]), stringVal(b["path"])); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "delete":
		b, _ := readJSONBody(r)
		var paths []string
		if arr, ok := b["paths"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					paths = append(paths, s)
				}
			}
		}
		if err := e.FSDelete(r.Context(), stringVal(b["host"]), paths); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "trash":
		items, err := e.FSTrashList(r.Context(), q.Get("host"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case "trash/restore":
		b, _ := readJSONBody(r)
		var tps []string
		if arr, ok := b["trashPaths"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					tps = append(tps, s)
				}
			}
		}
		if single := stringVal(b["trashPath"]); single != "" {
			tps = append(tps, single)
		}
		if err := e.FSTrashRestore(r.Context(), stringVal(b["host"]), tps); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "trash/purge":
		b, _ := readJSONBody(r)
		var tps []string
		if arr, ok := b["trashPaths"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					tps = append(tps, s)
				}
			}
		}
		if single := stringVal(b["trashPath"]); single != "" {
			tps = append(tps, single)
		}
		purgeAll := boolArg(b, "all", false) || len(tps) == 0
		if err := e.FSTrashPurge(r.Context(), stringVal(b["host"]), tps, purgeAll); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "rename":
		b, _ := readJSONBody(r)
		if err := e.FSRename(r.Context(), stringVal(b["host"]), stringVal(b["from"]), stringVal(b["to"])); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "chmod":
		b, _ := readJSONBody(r)
		if err := e.FSChmod(r.Context(), stringVal(b["host"]), stringVal(b["path"]), stringVal(b["mode"]), boolArg(b, "recursive", false)); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "paste":
		b, _ := readJSONBody(r)
		dstHost := firstNonEmpty(stringVal(b["dstHost"]), stringVal(b["host"]))
		defaultSrcHost := firstNonEmpty(stringVal(b["srcHost"]), dstHost)
		dstDir := firstNonEmpty(stringVal(b["destDir"]), stringVal(b["dstDir"]), stringVal(b["dir"]))
		defaultOp := firstNonEmpty(stringVal(b["op"]), stringVal(b["kind"]), "copy")

		var pasteItems []FSPasteItem
		if arr, ok := b["items"].([]any); ok && len(arr) > 0 {
			for _, v := range arr {
				switch item := v.(type) {
				case map[string]any:
					p := stringVal(item["path"])
					if p == "" {
						continue
					}
					pasteItems = append(pasteItems, FSPasteItem{
						SrcHost: firstNonEmpty(stringVal(item["host"]), stringVal(item["srcHost"]), defaultSrcHost),
						Path:    p,
						Op:      firstNonEmpty(stringVal(item["kind"]), stringVal(item["op"]), defaultOp),
						AsName:  stringVal(item["asName"]),
					})
				case string:
					if item != "" {
						pasteItems = append(pasteItems, FSPasteItem{
							SrcHost: defaultSrcHost,
							Path:    item,
							Op:      defaultOp,
						})
					}
				}
			}
		} else if arr, ok := b["paths"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok && s != "" {
					pasteItems = append(pasteItems, FSPasteItem{
						SrcHost: defaultSrcHost,
						Path:    s,
						Op:      defaultOp,
					})
				}
			}
		}
		if err := e.FSPasteItems(r.Context(), dstHost, dstDir, pasteItems); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "stat":
		info, err := e.FSStat(r.Context(), q.Get("host"), q.Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, info)
	case "read":
		data, err := e.FSReadBase64(r.Context(), q.Get("host"), q.Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	case "write":
		b, _ := readJSONBody(r)
		if err := e.FSWriteBase64(r.Context(), stringVal(b["host"]), stringVal(b["path"]), stringVal(b["data"])); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "upload", "upload-chunk":
		b, _ := readJSONBody(r)
		appendMode := action == "upload-chunk" && boolArg(b, "append", false)
		if err := e.FSUpload(r.Context(), stringVal(b["host"]), stringVal(b["dir"]), stringVal(b["name"]), stringVal(b["data"]), appendMode); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "download":
		e.ServeFSDownload(w, r, q.Get("host"), q.Get("path"))
	case "compress":
		b, _ := readJSONBody(r)
		var paths []string
		if arr, ok := b["paths"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					paths = append(paths, s)
				}
			}
		}
		if err := e.FSCompress(r.Context(), stringVal(b["host"]), paths, stringVal(b["destFile"])); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "extract":
		b, _ := readJSONBody(r)
		if err := e.FSExtract(r.Context(), stringVal(b["host"]), stringVal(b["path"]), stringVal(b["destDir"])); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusNotFound, "unknown fs action")
	}
}

func (e *Engine) handleWorkspaceAPI(w http.ResponseWriter, r *http.Request, tail string) {
	tail = strings.TrimPrefix(tail, "/")
	switch tail {
	case "":
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, e.WorkspaceStatus())
			return
		}
		if r.Method == http.MethodPut {
			b, _ := readJSONBody(r)
			var enPtr, netPtr *bool
			if v, ok := b["enabled"].(bool); ok {
				enPtr = &v
			}
			if v, ok := b["network"].(bool); ok {
				netPtr = &v
			}
			st, err := e.ConfigureWorkspace(enPtr, stringVal(b["directory"]), netPtr)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, st)
			return
		}
	case "browse":
		res, err := e.WorkspaceBrowseHost(r.URL.Query().Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "browse/mkdir":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		b, _ := readJSONBody(r)
		res, err := e.WorkspaceBrowseMkdir(stringVal(b["path"]), stringVal(b["name"]))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "files":
		entries, err := e.WorkspaceListFiles(r.URL.Query().Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
	case "action":
		b, _ := readJSONBody(r)
		act := firstNonEmpty(stringVal(b["action"]), stringVal(b["name"]))
		payload := b
		if args, ok := b["arguments"].(map[string]any); ok && args != nil {
			payload = args
		}
		res, err := e.WorkspaceAction(act, payload)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "upload":
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			if err := e.WorkspaceUploadMultipart(r.URL.Query().Get("path"), r); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		b, _ := readJSONBody(r)
		if err := e.WorkspaceUploadBase64(stringVal(b["dir"]), stringVal(b["name"]), stringVal(b["data"]), boolArg(b, "append", false)); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "download":
		e.ServeWorkspaceDownload(w, r.URL.Query().Get("path"))
	case "linux":
		st := e.WorkspaceStatus()
		writeJSON(w, http.StatusOK, map[string]any{
			"installed": st["linuxInstalled"],
			"running":   st["linuxRunning"],
			"engine":    "native",
		})
	default:
		writeErr(w, http.StatusNotFound, "unknown workspace endpoint")
	}
}

func (e *Engine) handleMCPAdminAPI(w http.ResponseWriter, r *http.Request, tail string) {
	switch {
	case tail == "config" && r.Method == http.MethodGet:
		snap, err := e.mcp.ConfigSnapshot()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)

	case tail == "domains" && r.Method == http.MethodPut:
		b, _ := readJSONBody(r)
		var doms []string
		if arr, ok := b["domains"].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok {
					doms = append(doms, s)
				}
			}
		}
		cfg, err := e.mcp.SetAllowedDomains(doms)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "allowedDomains": cfg.AllowedDomains})

	case tail == "rotate" && r.Method == http.MethodPost:
		b, _ := readJSONBody(r)
		target := firstNonEmpty(stringVal(b["target"]), "both")
		var rotP, rotT bool
		switch target {
		case "prefix":
			rotP = true
		case "token":
			rotT = true
		case "both":
			rotP, rotT = true, true
		default:
			writeErr(w, http.StatusBadRequest, "target 仅支持 prefix、token 或 both")
			return
		}
		cfg, err := e.mcp.Rotate(rotP, rotT)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pathPrefix": cfg.PathPrefix, "token": cfg.Token})

	case tail == "test" && r.Method == http.MethodPost:
		initRes := mcpInitializeResult(map[string]any{"protocolVersion": "2025-06-18"})
		toolsRes := mcpListedTools()
		tools, _ := toolsRes["tools"].([]map[string]any)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"tools":           len(tools),
			"serverName":      mcpServerName,
			"protocolVersion": initRes["protocolVersion"],
		})

	case tail == "oauth" && r.Method == http.MethodGet:
		st, err := e.oauth.AdminStatus()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)

	case tail == "oauth/rotate-client" && r.Method == http.MethodPost:
		st, err := e.oauth.RotateStaticClient()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)

	case tail == "oauth/grants" && r.Method == http.MethodDelete:
		if err := e.oauth.RevokeAll(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case strings.HasPrefix(tail, "oauth/grants/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(tail, "oauth/grants/")
		if err := e.oauth.RevokeGrant(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	case tail == "cli-tokens":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{"tokens": e.cli.ListTokens()})
		case http.MethodPost:
			b, _ := readJSONBody(r)
			res, err := e.cli.CreateToken(b)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, res)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	case strings.HasPrefix(tail, "cli-tokens/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(tail, "cli-tokens/")
		if err := e.cli.RevokeToken(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		writeErr(w, http.StatusNotFound, "unknown mcp endpoint")
	}
}
