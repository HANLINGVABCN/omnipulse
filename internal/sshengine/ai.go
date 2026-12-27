package sshengine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	aiClient = &http.Client{
		Timeout: 5 * time.Minute,
	}
	unsupportedThinkingMu sync.Mutex
	unsupportedThinking   = map[string]bool{}
	unsupportedUsageMu    sync.Mutex
	unsupportedUsage      = map[string]bool{}

	reGLM        = regexp.MustCompile(`(?i)glm|chatglm|zhipu`)
	reQwen       = regexp.MustCompile(`(?i)qwen|qwq`)
	reClaude     = regexp.MustCompile(`(?i)claude`)
	reUnkPar     = regexp.MustCompile(`(?i)(unknown|unrecognized|unexpected|unsupported|invalid)[^\n]{0,40}(parameter|argument|field|key)|not\s+support|不支持的参数|无效的参数`)
	reVisionErr  = regexp.MustCompile(`(?i)image_url|multimodal|vision|does not support image|content must be a string|not support.*image`)
	reContextErr = regexp.MustCompile(`(?i)context_length_exceeded|maximum context length|too many tokens|prompt is too long|exceeds.*context|token limit|input.*too long|上下文.*超|超出.*上下文`)
)

func isContextLimitError(err error) bool {
	if err == nil {
		return false
	}
	return reContextErr.MatchString(err.Error())
}

func flattenMultimodalMessages(msgs []map[string]any) ([]map[string]any, bool) {
	changed := false
	out := make([]map[string]any, len(msgs))
	for i, m := range msgs {
		arr, ok := m["content"].([]any)
		if !ok {
			out[i] = m
			continue
		}
		var parts []string
		for _, item := range arr {
			pm, _ := item.(map[string]any)
			if pm == nil {
				continue
			}
			if pm["type"] == "text" {
				if t := stringVal(pm["text"]); t != "" {
					parts = append(parts, t)
				}
			} else if pm["type"] == "image_url" {
				changed = true
			}
		}
		cp := make(map[string]any, len(m))
		for k, v := range m {
			cp[k] = v
		}
		cp["content"] = strings.Join(parts, "\n") + "\n（注：当前模型接口不支持直接接收图片输入，图片内容已降级为上方工作区路径说明）"
		out[i] = cp
	}
	return out, changed
}

type streamOpts struct {
	BaseURL         string
	APIKey          string
	Model           string
	Messages        []map[string]any
	Tools           []map[string]any
	Temperature     *float64
	MaxTokens       *int
	ReasoningEffort string
	OnReasoning     func(string)
	OnDelta         func(string)
}

type streamResult struct {
	Content      string
	Reasoning    string
	ToolCalls    []map[string]any
	Usage        map[string]any
	FinishReason string
	GenerationMs int64
}

func buildThinkingParams(model, effort string) map[string]any {
	if effort == "" || effort == "off" {
		return nil
	}
	level := effort
	switch level {
	case "minimal", "low", "medium", "high":
	default:
		level = "medium"
	}
	budget := 8192
	switch level {
	case "minimal":
		budget = 1024
	case "low":
		budget = 2048
	case "high":
		budget = 16384
	}
	switch {
	case reGLM.MatchString(model):
		return map[string]any{"thinking": map[string]any{"type": "enabled"}}
	case reQwen.MatchString(model):
		return map[string]any{"enable_thinking": true, "thinking_budget": budget}
	case reClaude.MatchString(model):
		return map[string]any{"thinking": map[string]any{"type": "enabled", "budget_tokens": budget}}
	default:
		return map[string]any{"reasoning_effort": level}
	}
}

func extractFriendlyAPIError(status int, raw []byte) string {
	trimmed := strings.TrimSpace(string(raw))
	var parsed map[string]any
	if json.Unmarshal(raw, &parsed) == nil {
		if errObj, ok := parsed["error"].(map[string]any); ok {
			if msg := strings.TrimSpace(stringVal(errObj["message"])); msg != "" {
				trimmed = msg
			}
		} else if msg := strings.TrimSpace(stringVal(parsed["message"])); msg != "" {
			trimmed = msg
		} else if msg := strings.TrimSpace(stringVal(parsed["detail"])); msg != "" {
			trimmed = msg
		}
	}
	if len(trimmed) > 360 {
		trimmed = trimmed[:360] + "…"
	}
	switch status {
	case http.StatusUnauthorized:
		return fmt.Sprintf("API Key 鉴权失败 (HTTP 401)：%s", trimmed)
	case http.StatusForbidden:
		return fmt.Sprintf("模型访问被拒绝 (HTTP 403)：%s", trimmed)
	case http.StatusNotFound:
		return fmt.Sprintf("接口路径或模型不存在 (HTTP 404)：%s", trimmed)
	case http.StatusTooManyRequests:
		return fmt.Sprintf("触发模型限流 (HTTP 429)：%s", trimmed)
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return fmt.Sprintf("模型上游服务暂时不可用 (HTTP %d)：%s", status, trimmed)
	default:
		return fmt.Sprintf("模型接口返回 HTTP %d：%s", status, trimmed)
	}
}

func isRetryableHTTPStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func friendlyHTTPError(err error) string {
	if err == nil {
		return ""
	}
	m := strings.ToLower(err.Error())
	switch {
	case strings.Contains(m, "no such host") || strings.Contains(m, "lookup"):
		return "域名解析失败：检查 Base URL 拼写，或本机网络/DNS 是否正常"
	case strings.Contains(m, "connection refused"):
		return "连接被拒绝：服务未启动或地址/端口不对"
	case strings.Contains(m, "timeout") || strings.Contains(m, "deadline"):
		return "连接超时：网络不通、代理异常或地址写错"
	case strings.Contains(m, "tls") || strings.Contains(m, "x509") || strings.Contains(m, "certificate"):
		return "HTTPS 证书异常：请检查证书或系统时间"
	default:
		return err.Error()
	}
}

func chatCompletionStream(ctx context.Context, opts streamOpts) (*streamResult, error) {
	started := time.Now()
	endpoint := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/") + "/chat/completions"
	cacheKey := endpoint + "|" + opts.Model

	baseBody := map[string]any{
		"model":    opts.Model,
		"messages": opts.Messages,
		"stream":   true,
	}
	if len(opts.Tools) > 0 {
		baseBody["tools"] = opts.Tools
		baseBody["tool_choice"] = "auto"
	}
	lowModel := strings.ToLower(opts.Model)
	nativeReasoning := strings.HasPrefix(lowModel, "o1") || strings.HasPrefix(lowModel, "o3") || strings.HasPrefix(lowModel, "o4") || strings.HasPrefix(lowModel, "gpt-5")
	if opts.Temperature != nil && !nativeReasoning {
		baseBody["temperature"] = *opts.Temperature
	}
	if opts.MaxTokens != nil && *opts.MaxTokens > 0 {
		if nativeReasoning {
			baseBody["max_completion_tokens"] = *opts.MaxTokens
		} else {
			baseBody["max_tokens"] = *opts.MaxTokens
		}
	}

	thinkParams := buildThinkingParams(opts.Model, opts.ReasoningEffort)
	extra := map[string]any{}
	var activeKeys []string
	unsupportedThinkingMu.Lock()
	for k, v := range thinkParams {
		if !unsupportedThinking[cacheKey+"|"+k] {
			extra[k] = v
			activeKeys = append(activeKeys, k)
		}
	}
	unsupportedThinkingMu.Unlock()

	doReq := func(extraFields map[string]any) (*http.Response, error) {
		body := make(map[string]any, len(baseBody)+len(extraFields)+1)
		for k, v := range baseBody {
			body[k] = v
		}
		for k, v := range extraFields {
			body[k] = v
		}
		unsupportedUsageMu.Lock()
		noUsage := unsupportedUsage[cacheKey]
		unsupportedUsageMu.Unlock()
		if !noUsage {
			body["stream_options"] = map[string]any{"include_usage": true}
		}
		raw, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		if opts.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+opts.APIKey)
		}
		resp, err := aiClient.Do(req)
		if err != nil {
			return nil, errors.New(friendlyHTTPError(err))
		}
		return resp, nil
	}

	resp, err := doReq(extra)
	if err != nil {
		return nil, err
	}
	transientRetries := 0
	flattenedVision := false
	for attempt := 0; attempt < 5 && resp.StatusCode >= 400; attempt++ {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		errText := strings.TrimSpace(string(rawErr))
		lowErr := strings.ToLower(errText)
		if resp.StatusCode == http.StatusBadRequest && !flattenedVision && reVisionErr.MatchString(errText) {
			if flat, changed := flattenMultimodalMessages(opts.Messages); changed {
				flattenedVision = true
				baseBody["messages"] = flat
				resp, err = doReq(extra)
				if err != nil {
					return nil, err
				}
				continue
			}
		}
		if isRetryableHTTPStatus(resp.StatusCode) && transientRetries < 2 {
			transientRetries++
			backoff := time.Duration(transientRetries) * 1500 * time.Millisecond
			if sErr := sleepWithContext(ctx, backoff); sErr != nil {
				return nil, errors.New("任务已停止")
			}
			resp, err = doReq(extra)
			if err != nil {
				return nil, err
			}
			continue
		}
		if strings.Contains(lowErr, "stream_options") || strings.Contains(lowErr, "include_usage") {
			unsupportedUsageMu.Lock()
			unsupportedUsage[cacheKey] = true
			unsupportedUsageMu.Unlock()
			resp, err = doReq(extra)
			if err != nil {
				return nil, err
			}
			continue
		}
		mentioned := false
		for _, k := range activeKeys {
			if strings.Contains(lowErr, strings.ToLower(k)) {
				mentioned = true
				break
			}
		}
		if mentioned {
			unsupportedThinkingMu.Lock()
			for _, k := range activeKeys {
				unsupportedThinking[cacheKey+"|"+k] = true
			}
			unsupportedThinkingMu.Unlock()
			extra = nil
			activeKeys = nil
			resp, err = doReq(nil)
			if err != nil {
				return nil, err
			}
			continue
		}
		if len(activeKeys) > 0 && reUnkPar.MatchString(errText) {
			extra = nil
			activeKeys = nil
			resp, err = doReq(nil)
			if err != nil {
				return nil, err
			}
			continue
		}
		return nil, errors.New(extractFriendlyAPIError(resp.StatusCode, rawErr))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return nil, errors.New(extractFriendlyAPIError(resp.StatusCode, rawErr))
	}

	result := &streamResult{}

	// Compatibility fallback: some OpenAI-compatible gateways ignore stream=true and return a single JSON body.
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") && !strings.Contains(ct, "event-stream") {
		rawBody, rErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if rErr != nil {
			return nil, errors.New(friendlyHTTPError(rErr))
		}
		var doc map[string]any
		if json.Unmarshal(rawBody, &doc) != nil {
			return nil, fmt.Errorf("模型响应 JSON 解析失败：%s", strings.TrimSpace(string(rawBody)))
		}
		if errObj, ok := doc["error"].(map[string]any); ok && len(errObj) > 0 {
			return nil, errors.New(extractFriendlyAPIError(resp.StatusCode, rawBody))
		}
		if u, ok := doc["usage"].(map[string]any); ok && len(u) > 0 {
			result.Usage = u
		}
		if choices, _ := doc["choices"].([]any); len(choices) > 0 {
			if c0, ok := choices[0].(map[string]any); ok {
				result.FinishReason = stringVal(c0["finish_reason"])
				if msgObj, ok := c0["message"].(map[string]any); ok {
					for _, rk := range []string{"reasoning_content", "reasoning"} {
						if rc, ok := msgObj[rk].(string); ok && rc != "" {
							result.Reasoning += rc
							if opts.OnReasoning != nil {
								opts.OnReasoning(rc)
							}
						}
					}
					if content, ok := msgObj["content"].(string); ok && content != "" {
						result.Content = content
						if opts.OnDelta != nil {
							opts.OnDelta(content)
						}
					}
					if tcs, ok := msgObj["tool_calls"].([]any); ok {
						for _, rawTC := range tcs {
							if tcm, ok := rawTC.(map[string]any); ok && tcm != nil {
								if stringVal(tcm["id"]) == "" {
									tcm["id"] = randomID("call")
								}
								result.ToolCalls = append(result.ToolCalls, tcm)
							}
						}
					}
				}
			}
		}
		result.GenerationMs = time.Since(started).Milliseconds()
		return result, nil
	}

	toolBuilders := map[int]map[string]any{}
	maxToolIdx := -1

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var chunk map[string]any
		if json.Unmarshal([]byte(payload), &chunk) != nil {
			continue
		}
		if u, ok := chunk["usage"].(map[string]any); ok && len(u) > 0 {
			result.Usage = u
		}
		choices, _ := chunk["choices"].([]any)
		if len(choices) == 0 {
			continue
		}
		c0, _ := choices[0].(map[string]any)
		if fr, ok := c0["finish_reason"].(string); ok && fr != "" {
			result.FinishReason = fr
		}
		delta, _ := c0["delta"].(map[string]any)
		if delta == nil {
			continue
		}
		for _, rk := range []string{"reasoning_content", "reasoning"} {
			if rc, ok := delta[rk].(string); ok && rc != "" {
				result.Reasoning += rc
				if opts.OnReasoning != nil {
					opts.OnReasoning(rc)
				}
			}
		}
		if content, ok := delta["content"].(string); ok && content != "" {
			result.Content += content
			if opts.OnDelta != nil {
				opts.OnDelta(content)
			}
		}
		if tcs, ok := delta["tool_calls"].([]any); ok {
			for _, rawTC := range tcs {
				tcm, _ := rawTC.(map[string]any)
				if tcm == nil {
					continue
				}
				idx := intArg(tcm, "index", 0, 0, 128)
				if idx > maxToolIdx {
					maxToolIdx = idx
				}
				entry, exists := toolBuilders[idx]
				if !exists {
					entry = map[string]any{
						"id":       "",
						"type":     "function",
						"function": map[string]any{"name": "", "arguments": ""},
					}
					toolBuilders[idx] = entry
				}
				if id, ok := tcm["id"].(string); ok && id != "" {
					entry["id"] = id
				}
				if fn, ok := tcm["function"].(map[string]any); ok {
					dstFn := entry["function"].(map[string]any)
					if n, ok := fn["name"].(string); ok && n != "" {
						dstFn["name"] = dstFn["name"].(string) + n
					}
					if a, ok := fn["arguments"].(string); ok && a != "" {
						dstFn["arguments"] = dstFn["arguments"].(string) + a
					}
				}
			}
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return nil, errors.New(friendlyHTTPError(err))
	}
	for i := 0; i <= maxToolIdx; i++ {
		if entry, ok := toolBuilders[i]; ok {
			if entry["id"] == "" {
				entry["id"] = randomID("call")
			}
			result.ToolCalls = append(result.ToolCalls, entry)
		}
	}
	result.GenerationMs = time.Since(started).Milliseconds()
	return result, nil
}

func testProviderModels(ctx context.Context, baseURL, apiKey string) ([]string, error) {
	url := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := aiClient.Do(req)
	if err != nil {
		return nil, errors.New(friendlyHTTPError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var payload struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("模型列表解析失败: %w", err)
	}
	out := make([]string, 0, len(payload.Data))
	for _, m := range payload.Data {
		if m.ID != "" {
			out = append(out, m.ID)
		}
	}
	return out, nil
}

func generateChatTitle(ctx context.Context, baseURL, apiKey, modelName, userText, replyText string) (string, error) {
	u := strings.TrimSpace(userText)
	if len([]rune(u)) > 300 {
		u = string([]rune(u)[:300])
	}
	r := strings.TrimSpace(replyText)
	if len([]rune(r)) > 400 {
		r = string([]rune(r)[:400])
	}
	temp := 0.2
	maxTok := 40
	res, err := chatCompletionStream(ctx, streamOpts{
		BaseURL:     baseURL,
		APIKey:      apiKey,
		Model:       modelName,
		Temperature: &temp,
		MaxTokens:   &maxTok,
		Messages: []map[string]any{
			{
				"role":    "system",
				"content": "为这段服务器运维对话起一个极简中文标题（4到14个字），不要加引号、书名号、序号、标点或解释，只输出标题本身。",
			},
			{
				"role":    "user",
				"content": fmt.Sprintf("用户：%s\n助手：%s", u, r),
			},
		},
	})
	if err != nil {
		return "", err
	}
	title := strings.TrimSpace(res.Content)
	if idx := strings.IndexAny(title, "\r\n"); idx >= 0 {
		title = strings.TrimSpace(title[:idx])
	}
	title = strings.Trim(title, "\"'`“”‘’《》【】[]()（）:：。,.，!！?？-— ")
	runes := []rune(title)
	if len(runes) == 0 {
		return "", errors.New("empty generated title")
	}
	if len(runes) > 24 {
		title = string(runes[:24])
	}
	return title, nil
}
