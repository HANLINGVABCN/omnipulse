package sshmgmt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

type ShellPilotHostPayload struct {
	Name           string   `json:"name"`
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	Username       string   `json:"username"`
	AuthType       string   `json:"authType"`
	PrivateKey     string   `json:"keyContent,omitempty"`
	Group          string   `json:"group,omitempty"`
	ManagedBy      string   `json:"managedBy,omitempty"`
	ManagedNodeID  string   `json:"managedNodeId,omitempty"`
	MigrateFromIDs []string `json:"migrateFromIds,omitempty"`
}

type ShellPilotHostRecord struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	AuthType      string `json:"authType"`
	Group         string `json:"group"`
	ManagedBy     string `json:"managedBy,omitempty"`
	ManagedNodeID string `json:"managedNodeId,omitempty"`
}

// ShellPilotStatusError represents a non-2xx HTTP status returned by ShellPilot.
type ShellPilotStatusError struct {
	Method string
	Path   string
	Status int
	Body   string
}

func (e *ShellPilotStatusError) Error() string {
	return fmt.Sprintf("shellpilot %s %s status %d: %s", e.Method, e.Path, e.Status, e.Body)
}

func IsShellPilotNotFound(err error) bool {
	var se *ShellPilotStatusError
	return errors.As(err, &se) && se.Status == http.StatusNotFound
}

// ShellPilotClient optionally syncs OmniPulse-managed servers into an external/embedded ShellPilot instance.
type ShellPilotClient struct {
	baseURL        string
	user           string
	pass           string
	internalSecret string
	http           *http.Client
}

func NewShellPilotClient(cfg config.ShellPilotSyncConfig) (*ShellPilotClient, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" && strings.TrimSpace(cfg.UnixSocket) != "" {
		base = "unix://" + strings.TrimSpace(cfg.UnixSocket)
	}
	if base == "" {
		return nil, errors.New("shellpilot base_url or unix_socket is required")
	}
	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{Timeout: 12 * time.Second, Jar: jar}
	if strings.HasPrefix(base, "unix://") {
		sockPath := strings.TrimPrefix(base, "unix://")
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		httpClient.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		}
		base = "http://shellpilot.local"
	}
	return &ShellPilotClient{
		baseURL:        base,
		user:           cfg.Username,
		pass:           cfg.Password,
		internalSecret: strings.TrimSpace(cfg.InternalSecret),
		http:           httpClient,
	}, nil
}

func (c *ShellPilotClient) Login(ctx context.Context) error {
	if c.internalSecret != "" || c.user == "" || c.pass == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{
		"username": c.user,
		"password": c.pass,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return &ShellPilotStatusError{
			Method: http.MethodPost,
			Path:   "/api/auth/login",
			Status: resp.StatusCode,
			Body:   strings.TrimSpace(string(raw)),
		}
	}
	return nil
}

func (c *ShellPilotClient) ListHosts(ctx context.Context) ([]ShellPilotHostRecord, error) {
	var raw json.RawMessage
	if err := c.doJSON(ctx, http.MethodGet, "/api/hosts", nil, &raw); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var list []ShellPilotHostRecord
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var wrapped struct {
		Hosts []ShellPilotHostRecord `json:"hosts"`
		Data  []ShellPilotHostRecord `json:"data"`
	}
	if err := json.Unmarshal(trimmed, &wrapped); err != nil {
		return nil, err
	}
	if len(wrapped.Hosts) > 0 {
		return wrapped.Hosts, nil
	}
	return wrapped.Data, nil
}

func (c *ShellPilotClient) CreateHost(ctx context.Context, p ShellPilotHostPayload) (string, error) {
	var out struct {
		OK    bool   `json:"ok"`
		ID    string `json:"id"`
		Error string `json:"error"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/hosts", p, &out); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", fmt.Errorf("shellpilot create host failed: %s", out.Error)
	}
	return out.ID, nil
}

func (c *ShellPilotClient) UpdateHost(ctx context.Context, extID string, p ShellPilotHostPayload) error {
	return c.doJSON(ctx, http.MethodPut, "/api/hosts/"+url.PathEscape(extID), p, nil)
}

func (c *ShellPilotClient) DeleteHost(ctx context.Context, extID string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/hosts/"+url.PathEscape(extID), nil, nil)
}

// EnsureMCPHostAuthorized adds hostID to ShellPilot's settings.mcpHostIds allowlist when
// ShellPilot is configured with an explicit allowlist array (leaving null/"all hosts" untouched).
// Intended to be called right after creating a brand-new synced host so newly enrolled nodes
// are immediately ticked for MCP access without overriding later manual unchecks.
func (c *ShellPilotClient) EnsureMCPHostAuthorized(ctx context.Context, hostID string) error {
	hostID = strings.TrimSpace(hostID)
	if hostID == "" {
		return nil
	}
	var settings map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/settings", nil, &settings); err != nil {
		return err
	}
	if len(settings) == 0 {
		return nil
	}
	// Safety check: ShellPilot's PUT /api/settings validates providers & models as arrays.
	if _, ok := settings["providers"].([]any); !ok {
		return nil
	}
	if _, ok := settings["models"].([]any); !ok {
		return nil
	}
	rawIDs, exists := settings["mcpHostIds"]
	if !exists || rawIDs == nil {
		// null means "all hosts authorized" — preserve that behavior.
		return nil
	}
	arr, ok := rawIDs.([]any)
	if !ok {
		return nil
	}
	for _, item := range arr {
		if s, ok := item.(string); ok && strings.TrimSpace(s) == hostID {
			return nil
		}
	}
	settings["mcpHostIds"] = append(arr, hostID)
	return c.doJSON(ctx, http.MethodPut, "/api/settings", settings, nil)
}

func (c *ShellPilotClient) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var bodyReader io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.internalSecret != "" {
		req.Header.Set("X-OmniPulse-Secret", c.internalSecret)
		req.Header.Set("X-OmniPulse-Sync", "1")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized && c.internalSecret == "" && c.user != "" {
		_ = resp.Body.Close()
		if err := c.Login(ctx); err != nil {
			return err
		}
		if in != nil {
			raw, _ := json.Marshal(in)
			bodyReader = bytes.NewReader(raw)
		}
		req, _ = http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err = c.http.Do(req)
		if err != nil {
			return err
		}
	}
	defer func() { _ = resp.Body.Close() }()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 300 {
		return &ShellPilotStatusError{
			Method: method,
			Path:   path,
			Status: resp.StatusCode,
			Body:   strings.TrimSpace(string(rawResp)),
		}
	}
	if out != nil && len(rawResp) > 0 {
		return json.Unmarshal(rawResp, out)
	}
	return nil
}
