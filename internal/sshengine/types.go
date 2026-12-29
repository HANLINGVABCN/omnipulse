package sshengine

import (
	"context"
	"net"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

// ManagedNodeInfo is the live projection of an OmniPulse-managed agent node into the SSH workbench.
type ManagedNodeInfo struct {
	NodeID        string
	Alias         string
	Group         string
	Tags          []string
	Status        string
	SSHPort       int
	SSHUser       string
	PublicIPv4    string
	PublicIPv6    string
	MeshIP        string
	ActiveRoute   string
	WSSRTTMs      float64
	MeshRTTMs     float64
	MeshConnType  string
	SysMetrics    *protocol.SysMetrics
	IsSelf        bool
	AgentOnline   bool
	LastHeartbeat time.Time
}

// HostConfig represents any SSH host in the unified workbench (either OmniPulse-managed or manually added).
type HostConfig struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	Username      string   `json:"username"`
	AuthType      string   `json:"authType"` // "password" | "key"
	Password      string   `json:"password,omitempty"`
	KeyPath       string   `json:"keyPath,omitempty"`
	KeyContent    string   `json:"keyContent,omitempty"`
	Passphrase    string   `json:"passphrase,omitempty"`
	Group         string   `json:"group,omitempty"`
	Tags          []string `json:"tags,omitempty"`
	JumpHostID    string   `json:"jumpHostId,omitempty"`
	Managed       bool     `json:"managed,omitempty"`
	ManagedNodeID string   `json:"managedNodeId,omitempty"`
	Online        *bool    `json:"online,omitempty"`
	PublicIPv6    string   `json:"publicIpv6,omitempty"`
	MeshIP        string   `json:"meshIp,omitempty"`
	ActiveRoute   string   `json:"activeRoute,omitempty"`
	WSSRTTMs      float64  `json:"wssRttMs,omitempty"`
	MeshRTTMs     float64  `json:"meshRttMs,omitempty"`
	MeshConnType  string   `json:"meshConnType,omitempty"`
	IsSelf        bool     `json:"isSelf,omitempty"`
	CreatedAt     int64    `json:"createdAt,omitempty"`
}

// PublicHost strips sensitive credentials before returning to UI or external callers.
func (h HostConfig) PublicHost() map[string]any {
	out := map[string]any{
		"id":            h.ID,
		"name":          h.Name,
		"host":          h.Host,
		"port":          h.Port,
		"username":      h.Username,
		"authType":      h.AuthType,
		"group":         h.Group,
		"tags":          h.Tags,
		"jumpHostId":    h.JumpHostID,
		"managed":       h.Managed,
		"managedNodeId": h.ManagedNodeID,
		"hasPassword":   h.Password != "",
		"hasKey":        h.KeyContent != "" || h.KeyPath != "",
		"hasKeyContent": h.KeyContent != "",
		"hasPassphrase": h.Passphrase != "",
	}
	if h.Managed {
		out["managedBy"] = "omnipulse"
	}
	if h.KeyPath != "" {
		out["keyPath"] = h.KeyPath
	}
	if h.Online != nil {
		out["online"] = *h.Online
	}
	if h.IsSelf {
		out["isSelf"] = true
	}
	if h.PublicIPv6 != "" && h.PublicIPv6 != h.Host {
		out["publicIpv6"] = h.PublicIPv6
	}
	if h.MeshIP != "" {
		out["meshIp"] = h.MeshIP
	}
	if h.ActiveRoute != "" {
		out["activeRoute"] = h.ActiveRoute
	}
	if h.WSSRTTMs > 0 {
		out["wssRttMs"] = h.WSSRTTMs
	}
	if h.MeshRTTMs > 0 {
		out["meshRttMs"] = h.MeshRTTMs
	}
	if h.MeshConnType != "" {
		out["meshConnType"] = h.MeshConnType
	}
	return out
}

// ManagedHostHooks bridges OmniPulse Master's node registry, SSH tunnel dialer, and ED25519 keypair
// directly into the native SSH engine without any subprocess sync or loopback proxy daemon.
type ManagedHostHooks struct {
	ListNodes         func() []ManagedNodeInfo
	DialManagedSSH    func(ctx context.Context, nodeID string, sshPort int) (net.Conn, error)
	MasterPrivateKey  func() string
	MasterPublicKey   func() string
	LocalBaseURL      func() string
	PublicBaseURL     func() string
	AuthenticateAdmin func(r any) (username string, ok bool)
	OnMCPAuthEvent    func(ip string, ok bool)
}

type ExecResult struct {
	ExitCode   int    `json:"exitCode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	DurationMs int64  `json:"durationMs"`
}

type HostKeyRecord struct {
	Key          string `json:"key"`
	HostID       string `json:"hostId"`
	Name         string `json:"name"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Fingerprint  string `json:"fingerprint"`
	Previous     string `json:"previous,omitempty"`
	Changed      bool   `json:"changed"`
	StorageError string `json:"storageError,omitempty"`
}

type SSHError struct {
	Message string
	HostKey *HostKeyRecord
}

func (e *SSHError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

type ProbeSample struct {
	T           int64   `json:"t"`
	tMs         int64
	CPU         float64 `json:"cpu"`
	CPUTotal    float64 `json:"cpuTotal,omitempty"`
	CPUIdle     float64 `json:"cpuIdle,omitempty"`
	MemTotal    float64 `json:"memTotal"`
	MemUsed     float64 `json:"memUsed"`
	MemPct      float64 `json:"memPct"`
	Load1       float64 `json:"load1"`
	Rx          float64 `json:"rx"`
	Tx          float64 `json:"tx"`
	RxSum       float64 `json:"rxSum"`
	TxSum       float64 `json:"txSum"`
	RxS         float64 `json:"rxS"`
	TxS         float64 `json:"txS"`
	DiskPct     float64 `json:"diskPct"`
	DiskTotalKB float64 `json:"diskTotalKB"`
	DiskUsedKB  float64 `json:"diskUsedKB"`
	Uptime      float64 `json:"uptime"`
	OS          string  `json:"os,omitempty"`
	Platform    string  `json:"platform,omitempty"`
}

type MCPAuthConfig struct {
	Token          string   `json:"token"`
	PathPrefix     string   `json:"pathPrefix"`
	AllowedDomains []string `json:"allowedDomains"`
}

type StaticOAuthClient struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	CreatedAt    int64  `json:"createdAt"`
}

type DynamicOAuthClient struct {
	ClientID                string   `json:"clientId"`
	ClientSecretHash        string   `json:"clientSecretHash,omitempty"`
	ClientName              string   `json:"clientName"`
	RedirectURIs            []string `json:"redirectUris"`
	TokenEndpointAuthMethod string   `json:"tokenEndpointAuthMethod"`
	CreatedAt               int64    `json:"createdAt"`
	LastUsedAt              int64    `json:"lastUsedAt,omitempty"`
}

type OAuthTokenRecord struct {
	ID               string `json:"id"`
	ClientID         string `json:"clientId"`
	ClientName       string `json:"clientName"`
	PathPrefix       string `json:"pathPrefix"`
	Resource         string `json:"resource"`
	Scope            string `json:"scope"`
	AdminUser        string `json:"adminUser"`
	AccessTokenHash  string `json:"accessTokenHash"`
	AccessExpiresAt  int64  `json:"accessExpiresAt"`
	RefreshTokenHash string `json:"refreshTokenHash"`
	RefreshExpiresAt int64  `json:"refreshExpiresAt"`
	CreatedAt        int64  `json:"createdAt"`
	LastUsedAt       int64  `json:"lastUsedAt,omitempty"`
	RedirectOrigin   string `json:"redirectOrigin,omitempty"`
}

type OAuthStore struct {
	StaticClient StaticOAuthClient    `json:"staticClient"`
	Clients      []DynamicOAuthClient `json:"clients"`
	Tokens       []OAuthTokenRecord   `json:"tokens"`
}

type CLITokenRecord struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	TokenHash    string   `json:"tokenHash"`
	TokenPreview string   `json:"tokenPreview"`
	ReadOnly     bool     `json:"readOnly"`
	HostIDs      []string `json:"hostIds,omitempty"`
	HasHostScope bool     `json:"hasHostScope,omitempty"`
	CreatedAt    int64    `json:"createdAt"`
	ExpiresAt    *int64   `json:"expiresAt,omitempty"`
	LastUsedAt   *int64   `json:"lastUsedAt,omitempty"`
}

type CLITokenStore struct {
	Tokens []CLITokenRecord `json:"tokens"`
}
