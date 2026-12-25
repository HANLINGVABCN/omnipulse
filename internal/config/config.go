package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// MasterConfig defines declarative configuration for the OmniPulse Master Control Plane.
type MasterConfig struct {
	ConfigPath        string               `yaml:"-" json:"-"`
	Listen            string               `yaml:"listen"`
	PublicURL         string               `yaml:"public_url,omitempty"`
	TransportPriority string               `yaml:"transport_priority,omitempty" json:"transport_priority,omitempty"`
	AgentCertSHA256   string               `yaml:"agent_cert_sha256,omitempty"`
	ReleasesDir     string               `yaml:"releases_dir"`
	TenantID        string               `yaml:"tenant_id"`
	DatabasePath    string               `yaml:"database_path"`
	Web             WebConfig            `yaml:"web"`
	TLS             TLSConfig            `yaml:"tls"`
	Auth            MasterAuthConfig     `yaml:"auth"`
	Heartbeat       HeartbeatConfig      `yaml:"heartbeat"`
	AlertRules      AlertRulesConfig     `yaml:"alert_rules"`
	Telegram        TelegramConfig       `yaml:"telegram"`
	DailyReport     DailyReportConfig    `yaml:"daily_report,omitempty"`
	Notifiers       NotifiersConfig      `yaml:"notifiers"`
	Mesh            MeshConfig           `yaml:"mesh,omitempty"`
	Firewall        FirewallConfig       `yaml:"firewall,omitempty"`
	SSH             SSHConfig            `yaml:"ssh,omitempty"`
	ShellPilotSync  ShellPilotSyncConfig `yaml:"shellpilot_sync,omitempty"`
}

const (
	TransportPriorityWSSFirst  = "wss_first"
	TransportPriorityMeshFirst = "mesh_first"
	TransportPrioritySmart     = "smart"
)

func ParseTransportPriority(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", TransportPriorityWSSFirst, "wss":
		return TransportPriorityWSSFirst, true
	case TransportPriorityMeshFirst, "mesh", "easytier":
		return TransportPriorityMeshFirst, true
	case TransportPrioritySmart, "auto":
		return TransportPrioritySmart, true
	default:
		return "", false
	}
}

func NormalizeTransportPriority(v string) string {
	if mode, ok := ParseTransportPriority(v); ok {
		return mode
	}
	return TransportPriorityWSSFirst
}

type MeshConfig struct {
	Enabled           bool   `yaml:"enabled" json:"enabled"`
	Subnet            string `yaml:"subnet" json:"subnet"`
	NetworkName       string `yaml:"network_name" json:"network_name"`
	NetworkSecret     string `yaml:"network_secret" json:"network_secret"`
	DefaultListenPort int    `yaml:"default_listen_port" json:"default_listen_port"`
}

type FirewallConfig struct {
	ConfirmTimeoutSec      int      `yaml:"confirm_timeout_sec" json:"confirm_timeout_sec"`
	DefaultBanHours        int      `yaml:"default_ban_hours" json:"default_ban_hours"`
	CrossNodeWindowMin     int      `yaml:"cross_node_window_min" json:"cross_node_window_min"`
	CrossNodeMinNodes      int      `yaml:"cross_node_min_nodes" json:"cross_node_min_nodes"`
	CBlockAutoBanThreshold int      `yaml:"cblock_auto_ban_threshold" json:"cblock_auto_ban_threshold"`
	ProtectedCIDRs         []string `yaml:"protected_cidrs,omitempty" json:"protected_cidrs,omitempty"`
}

type SSHConfig struct {
	KeyPath string `yaml:"key_path" json:"key_path"`
}

type ShellPilotSyncConfig struct {
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	Mode           string `yaml:"mode,omitempty" json:"mode,omitempty"`
	BinaryPath     string `yaml:"binary_path,omitempty" json:"binary_path,omitempty"`
	DataDir        string `yaml:"data_dir,omitempty" json:"data_dir,omitempty"`
	UnixSocket     string `yaml:"unix_socket,omitempty" json:"unix_socket,omitempty"`
	BaseURL        string `yaml:"base_url" json:"base_url"`
	Username       string `yaml:"username" json:"username"`
	Password       string `yaml:"password" json:"password,omitempty"`
	PreferMeshIP   bool   `yaml:"prefer_mesh_ip" json:"prefer_mesh_ip"`
	InternalSecret string `yaml:"-" json:"-"`
}

type DailyReportConfig struct {
	Enabled  *bool  `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Hour     int    `yaml:"hour" json:"hour"`         // 0..23 in Timezone (default 0 -> 00:00)
	Minute   int    `yaml:"minute" json:"minute"`     // 0..59 (default 0)
	Timezone string `yaml:"timezone" json:"timezone"` // default "Asia/Shanghai"
}

func (d DailyReportConfig) IsEnabled() bool {
	if d.Enabled != nil {
		return *d.Enabled
	}
	return true
}

type WebConfig struct {
	Enabled       bool     `yaml:"enabled" json:"enabled"`
	Username      string   `yaml:"username" json:"username"`
	PasswordHash  string   `yaml:"password_hash" json:"-"`
	TOTPEnabled   bool     `yaml:"totp_enabled,omitempty" json:"totp_enabled"`
	TOTPSecret    string   `yaml:"totp_secret,omitempty" json:"-"`
	RecoveryHashes []string `yaml:"recovery_hashes,omitempty" json:"-"`
	DefaultTheme  string   `yaml:"default_theme,omitempty" json:"default_theme"`
	DefaultMode   string   `yaml:"default_mode,omitempty" json:"default_mode"`
	SessionEpoch  int64    `yaml:"session_epoch,omitempty" json:"-"`
}


type TLSConfig struct {
	Enabled        bool   `yaml:"enabled"`
	AutoSelfSigned bool   `yaml:"auto_self_signed,omitempty"`
	CertFile       string `yaml:"cert_file"`
	KeyFile        string `yaml:"key_file"`
}

type MasterAuthConfig struct {
	AgentSecret     string            `yaml:"agent_secret"` // Optional global fallback secret; per-node DB secrets take precedence
	NodeSecrets     map[string]string `yaml:"node_secrets"`
	WebToken        string            `yaml:"web_token"`
	MaxClockSkewSec int               `yaml:"max_clock_skew_sec"`
}

type HeartbeatConfig struct {
	OfflineTimeoutSec int `yaml:"offline_timeout_sec"`
	CheckIntervalSec  int `yaml:"check_interval_sec"`
}

type AlertRulesConfig struct {
	RiskScoreHigh   int `yaml:"risk_score_high"`
	RiskScoreDelta  int `yaml:"risk_score_delta"`
	CooldownMinutes int `yaml:"cooldown_minutes"`
}

type TelegramConfig struct {
	Enabled      bool    `yaml:"enabled"`
	BotToken     string  `yaml:"bot_token"`
	AdminChatIDs []int64 `yaml:"admin_chat_ids"`
	APIBaseURL   string  `yaml:"api_base_url,omitempty"`
}

type NotifiersConfig struct {
	Webhook WebhookNotifierConfig `yaml:"webhook"`
	Bark    BarkNotifierConfig    `yaml:"bark"`
	Discord DiscordNotifierConfig `yaml:"discord"`
	Feishu  FeishuNotifierConfig  `yaml:"feishu"`
}

type WebhookNotifierConfig struct {
	Enabled      bool   `yaml:"enabled"`
	URL          string `yaml:"url"`
	Secret       string `yaml:"secret"`
	AllowPrivate bool   `yaml:"allow_private,omitempty"`
}

type BarkNotifierConfig struct {
	Enabled   bool   `yaml:"enabled"`
	ServerURL string `yaml:"server_url"`
	DeviceKey string `yaml:"device_key"`
}

type DiscordNotifierConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url"`
}

type FeishuNotifierConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url"`
}

// AgentConfig defines minimal bootstrap configuration for a Zero-Config Edge Agent.
// All egress Profiles are managed centrally on Master and hot-pushed via WSS config_sync;
// local Profiles are optional (used only if running standalone or overriding bootstrap).
type AgentConfig struct {
	NodeID    string             `yaml:"node_id"`
	NodeAlias string             `yaml:"node_alias,omitempty"`
	Tags      []string           `yaml:"tags,omitempty"`
	Master    AgentMasterConfig  `yaml:"master"`
	Storage   AgentStorageConfig `yaml:"storage,omitempty"`
	OTA       OTAConfig          `yaml:"ota,omitempty"`
	Profiles  []ProfileConfig    `yaml:"profiles,omitempty"`
}

type AgentMasterConfig struct {
	URL                  string `yaml:"url"`
	Secret               string `yaml:"secret"`
	CertSHA256           string `yaml:"cert_sha256,omitempty"`
	HeartbeatIntervalSec int    `yaml:"heartbeat_interval_sec,omitempty"`
	ReconnectMinSec      int    `yaml:"reconnect_min_sec,omitempty"`
	ReconnectMaxSec      int    `yaml:"reconnect_max_sec,omitempty"`
}

type AgentStorageConfig struct {
	DataDir string `yaml:"data_dir"`
}

type OTAConfig struct {
	Enabled     bool   `yaml:"enabled"`
	ManifestURL string `yaml:"manifest_url,omitempty"`
}

type ProfileConfig struct {
	ID          string            `yaml:"id" json:"id"`
	Name        string            `yaml:"name" json:"name"`
	Tags        []string          `yaml:"tags" json:"tags"`
	Egress      EgressConfig      `yaml:"egress" json:"egress"`
	Region      RegionConfig      `yaml:"region" json:"region"`
	Probe       ProbeConfig       `yaml:"probe" json:"probe"`
	Maintenance MaintenanceConfig `yaml:"maintenance" json:"maintenance"`
}

type EgressConfig struct {
	Mode       string `yaml:"mode" json:"mode"`               // direct | proxy
	BindIP     string `yaml:"bind_ip" json:"bind_ip"`         // optional local interface IP
	IPVersion  int    `yaml:"ip_version" json:"ip_version"`   // 0 (auto), 4, or 6
	StrictBind bool   `yaml:"strict_bind" json:"strict_bind"` // fail closed if bind_ip disappears
	ProxyURL   string `yaml:"proxy_url" json:"proxy_url"`
}

type RegionConfig struct {
	ID             string  `yaml:"id,omitempty" json:"id,omitempty"` // e.g. US-CA-Los_Angeles, JP-Tokyo
	Code           string  `yaml:"code" json:"code"`                 // 2-letter ISO e.g. US, JP, TW
	State          string  `yaml:"state,omitempty" json:"state,omitempty"`
	City           string  `yaml:"city,omitempty" json:"city,omitempty"`
	Name           string  `yaml:"name" json:"name"`
	Lat            float64 `yaml:"lat,omitempty" json:"lat,omitempty"`
	Lon            float64 `yaml:"lon,omitempty" json:"lon,omitempty"`
	Timezone       string  `yaml:"timezone" json:"timezone"`
	Locale         string  `yaml:"locale" json:"locale"`
	AcceptLanguage string  `yaml:"accept_language" json:"accept_language"`
}

type ProbeConfig struct {
	Enabled                bool           `yaml:"enabled" json:"enabled"`
	IntervalMinutes        int            `yaml:"interval_minutes" json:"interval_minutes"`
	WatchIPChange          bool           `yaml:"watch_ip_change" json:"watch_ip_change"`
	IPWatchIntervalMinutes int            `yaml:"ip_watch_interval_minutes" json:"ip_watch_interval_minutes"`
	EnableDNSCheck         bool           `yaml:"enable_dns_check" json:"enable_dns_check"`
	EnableAICheck          bool           `yaml:"enable_ai_check" json:"enable_ai_check"`
	EnableMediaCheck       bool           `yaml:"enable_media_check" json:"enable_media_check"`
	EnableCaptchaCheck     bool           `yaml:"enable_captcha_check" json:"enable_captcha_check"`
	AbuseIPDBKey           string         `yaml:"abuseipdb_key,omitempty" json:"abuseipdb_key,omitempty"`
	IPQSKey                string         `yaml:"ipqs_key,omitempty" json:"ipqs_key,omitempty"`
	Endpoints              ProbeEndpoints `yaml:"endpoints,omitempty" json:"endpoints,omitempty"`
}

type ProbeEndpoints struct {
	PublicIPURL   string `yaml:"public_ip_url,omitempty" json:"public_ip_url,omitempty"`
	GoogleJumpURL string `yaml:"google_jump_url,omitempty" json:"google_jump_url,omitempty"`
	GoogleSearch  string `yaml:"google_search_url,omitempty" json:"google_search_url,omitempty"`
	YTPremiumURL  string `yaml:"yt_premium_url,omitempty" json:"yt_premium_url,omitempty"`
	YTMusicURL    string `yaml:"yt_music_url,omitempty" json:"yt_music_url,omitempty"`
	OpenAIURL     string `yaml:"openai_url,omitempty" json:"openai_url,omitempty"`
	ClaudeURL     string `yaml:"claude_url,omitempty" json:"claude_url,omitempty"`
	GeminiURL     string `yaml:"gemini_url,omitempty" json:"gemini_url,omitempty"`
	NetflixURL    string `yaml:"netflix_url,omitempty" json:"netflix_url,omitempty"`
	DisneyURL     string `yaml:"disney_url,omitempty" json:"disney_url,omitempty"`
	CFTraceURL    string `yaml:"cf_trace_url,omitempty" json:"cf_trace_url,omitempty"`
	DNSCheckURL   string `yaml:"dns_check_url,omitempty" json:"dns_check_url,omitempty"`
	IPInfoURL     string `yaml:"ipinfo_url,omitempty" json:"ipinfo_url,omitempty"`
}

type MaintenanceConfig struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	Mode                   string   `yaml:"mode" json:"mode"` // adaptive | monitor_only
	GoogleRemediation      *bool    `yaml:"google_remediation,omitempty" json:"google_remediation,omitempty"` // 谷歌送中纠偏
	IPMaintenance          *bool    `yaml:"ip_maintenance,omitempty" json:"ip_maintenance,omitempty"`         // IP 养护 (本土信任流量)
	Circadian              bool     `yaml:"circadian" json:"circadian"`
	DeviceSlots            int      `yaml:"device_slots" json:"device_slots"`
	HealthyIntervalMinutes int      `yaml:"healthy_interval_minutes" json:"healthy_interval_minutes"`
	DriftedIntervalMinutes int      `yaml:"drifted_interval_minutes" json:"drifted_interval_minutes"`
	IPMaintIntervalMinutes int      `yaml:"ip_maint_interval_minutes,omitempty" json:"ip_maint_interval_minutes,omitempty"`
	RecoveryThreshold      int      `yaml:"recovery_threshold" json:"recovery_threshold"`
	BackoffBaseHours       int      `yaml:"backoff_base_hours" json:"backoff_base_hours"`
	BackoffMaxHours        int      `yaml:"backoff_max_hours" json:"backoff_max_hours"`
	CustomTargets          []string `yaml:"custom_targets" json:"custom_targets"`
}

func BoolPtr(v bool) *bool { return &v }

func (m MaintenanceConfig) GoogleRemediationEnabled() bool {
	if m.GoogleRemediation != nil {
		return *m.GoogleRemediation
	}
	return m.Enabled && m.Mode != "monitor_only"
}

func (m MaintenanceConfig) IPMaintenanceEnabled() bool {
	if m.IPMaintenance != nil {
		return *m.IPMaintenance
	}
	return m.Enabled && m.Mode != "monitor_only"
}

func (m MaintenanceConfig) AnyActive() bool {
	return m.GoogleRemediationEnabled() || m.IPMaintenanceEnabled()
}

// FeatureToggles represents the independent multi-select capability pills shown in Web UI and Bot.
type FeatureToggles struct {
	GoogleRemediation bool `json:"google_remediation"` // 谷歌送中纠偏
	IPMaintenance     bool `json:"ip_maintenance"`     // IP 养护
	ScheduledProbe    bool `json:"scheduled_probe"`    // 定时体检
	DNSCheck          bool `json:"dns_check"`          // DNS 对齐检测
	WatchIPChange     bool `json:"watch_ip_change"`    // IP 变动监控
}

func DefaultFeatureToggles() FeatureToggles {
	return FeatureToggles{
		GoogleRemediation: true,
		IPMaintenance:     true,
		ScheduledProbe:    true,
		DNSCheck:          true,
		WatchIPChange:     true,
	}
}

func (p *ProfileConfig) ApplyFeatures(f FeatureToggles) {
	p.Maintenance.GoogleRemediation = BoolPtr(f.GoogleRemediation)
	p.Maintenance.IPMaintenance = BoolPtr(f.IPMaintenance)
	if f.GoogleRemediation || f.IPMaintenance {
		p.Maintenance.Enabled = true
		p.Maintenance.Mode = "adaptive"
	} else {
		p.Maintenance.Enabled = false
		p.Maintenance.Mode = "monitor_only"
	}
	p.Probe.Enabled = f.ScheduledProbe
	p.Probe.EnableDNSCheck = f.DNSCheck
	p.Probe.WatchIPChange = f.WatchIPChange
}

func LoadMasterConfig(path string) (*MasterConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master config: %w", err)
	}
	var cfg MasterConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse master config: %w", err)
	}
	cfg.ConfigPath = path
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *MasterConfig) ApplyDefaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8443"
	}
	if c.ReleasesDir == "" {
		c.ReleasesDir = "./dist"
	}
	if c.TenantID == "" {
		c.TenantID = "default"
	}
	if c.DatabasePath == "" {
		c.DatabasePath = "./data/master.db"
	}
	if c.TLS.CertFile == "" {
		c.TLS.CertFile = "./certs/master.crt"
	}
	if c.TLS.KeyFile == "" {
		c.TLS.KeyFile = "./certs/master.key"
	}
	if c.Web.Username == "" {
		c.Web.Username = "admin"
	}
	// Backward compatibility: if neither web nor telegram explicitly configured but web_token is set, default web enabled.
	if !c.Web.Enabled && !c.Telegram.Enabled && c.Auth.WebToken != "" {
		c.Web.Enabled = true
	}
	if c.Auth.MaxClockSkewSec <= 0 {
		c.Auth.MaxClockSkewSec = 60
	}
	if c.Heartbeat.OfflineTimeoutSec <= 0 {
		c.Heartbeat.OfflineTimeoutSec = 90
	}
	if c.Heartbeat.CheckIntervalSec <= 0 {
		c.Heartbeat.CheckIntervalSec = 30
	}
	if c.AlertRules.RiskScoreHigh <= 0 {
		c.AlertRules.RiskScoreHigh = 60
	}
	if c.AlertRules.RiskScoreDelta <= 0 {
		c.AlertRules.RiskScoreDelta = 15
	}
	if c.AlertRules.CooldownMinutes <= 0 {
		c.AlertRules.CooldownMinutes = 30
	}
	if c.Telegram.APIBaseURL == "" {
		c.Telegram.APIBaseURL = "https://api.telegram.org"
	}
	if c.DailyReport.Timezone == "" {
		c.DailyReport.Timezone = "Asia/Shanghai"
	}
	if c.DailyReport.Hour < 0 || c.DailyReport.Hour > 23 {
		c.DailyReport.Hour = 0
	}
	if c.DailyReport.Minute < 0 || c.DailyReport.Minute > 59 {
		c.DailyReport.Minute = 0
	}
	if c.Web.DefaultTheme == "" {
		c.Web.DefaultTheme = "amber"
	}
	if c.Web.DefaultMode == "" {
		c.Web.DefaultMode = "dark"
	}
	if c.Mesh.Subnet == "" {
		c.Mesh.Subnet = "10.66.0.0/16"
	}
	if c.Mesh.NetworkName == "" {
		c.Mesh.NetworkName = "omnipulse-net"
	}
	if c.Mesh.DefaultListenPort <= 0 {
		c.Mesh.DefaultListenPort = 11010
	}
	if c.Firewall.ConfirmTimeoutSec <= 0 {
		c.Firewall.ConfirmTimeoutSec = 60
	}
	if c.Firewall.DefaultBanHours <= 0 {
		c.Firewall.DefaultBanHours = 24
	}
	if c.Firewall.CrossNodeWindowMin <= 0 {
		c.Firewall.CrossNodeWindowMin = 30
	}
	if c.Firewall.CrossNodeMinNodes <= 0 {
		c.Firewall.CrossNodeMinNodes = 2
	}
	if c.SSH.KeyPath == "" {
		c.SSH.KeyPath = filepath.Join(filepath.Dir(c.DatabasePath), "id_ed25519")
	}
	c.TransportPriority = NormalizeTransportPriority(c.TransportPriority)
}

func (c *MasterConfig) Validate() error {
	if !c.Web.Enabled && !c.Telegram.Enabled {
		return errors.New("at least one control interface (web.enabled or telegram.enabled) must be enabled")
	}
	if c.Web.Enabled && c.Web.PasswordHash == "" && len(c.Auth.WebToken) < 16 {
		return errors.New("when web.enabled=true, either web.password_hash or auth.web_token (>=16 chars) is required")
	}
	if c.Telegram.Enabled {
		if strings.TrimSpace(c.Telegram.BotToken) == "" {
			return errors.New("telegram.bot_token is required when telegram.enabled=true")
		}
		if len(c.Telegram.AdminChatIDs) == 0 {
			return errors.New("telegram.admin_chat_ids allowlist must not be empty when telegram.enabled=true")
		}
	}
	return nil
}

func (c *MasterConfig) StaticSecretForNode(nodeID string) string {
	if s, ok := c.Auth.NodeSecrets[nodeID]; ok && s != "" {
		return s
	}
	return c.Auth.AgentSecret
}

func LoadAgentConfig(path string) (*AgentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agent config: %w", err)
	}
	var cfg AgentConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse agent config: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *AgentConfig) ApplyDefaults() {
	if c.NodeAlias == "" {
		c.NodeAlias = c.NodeID
	}
	if c.Master.HeartbeatIntervalSec <= 0 {
		c.Master.HeartbeatIntervalSec = 5
	}
	if c.Master.ReconnectMinSec <= 0 {
		c.Master.ReconnectMinSec = 3
	}
	if c.Master.ReconnectMaxSec <= 0 {
		c.Master.ReconnectMaxSec = 60
	}
	if c.Storage.DataDir == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			c.Storage.DataDir = filepath.Join(home, ".local", "share", "omnipulse")
		} else {
			c.Storage.DataDir = "./omnipulse_data"
		}
	}
	for i := range c.Profiles {
		NormalizeProfile(&c.Profiles[i])
	}
}

func (c *AgentConfig) Validate() error {
	if strings.TrimSpace(c.NodeID) == "" {
		return errors.New("node_id is required")
	}
	if len(c.Master.Secret) < 32 {
		return errors.New("master.secret must be at least 32 characters")
	}
	if strings.TrimSpace(c.Master.URL) == "" {
		return errors.New("master.url is required")
	}
	// Profiles are optional on Edge Agents because Master pushes desired profiles via WSS config_sync.
	if len(c.Profiles) > 0 {
		return ValidateProfiles(c.Profiles)
	}
	return nil
}

// NormalizeProfile populates sensible defaults on a single ProfileConfig.
func NormalizeProfile(p *ProfileConfig) {
	p.ID = strings.TrimSpace(p.ID)
	if p.Name == "" {
		p.Name = p.ID
	}
	if p.Egress.Mode == "" {
		p.Egress.Mode = "direct"
	}
	if strings.TrimSpace(p.Egress.BindIP) != "" {
		p.Egress.BindIP = strings.TrimSpace(p.Egress.BindIP)
		if strings.Contains(p.Egress.BindIP, ":") {
			p.Egress.IPVersion = 6
		} else {
			p.Egress.IPVersion = 4
		}
		p.Egress.StrictBind = true
	}
	// Resolve state/city region catalog entry if Region.ID or Region.Code matches
	lookupKey := strings.TrimSpace(p.Region.ID)
	if lookupKey == "" && strings.Contains(p.Region.Code, "-") {
		lookupKey = strings.TrimSpace(p.Region.Code)
	}
	if lookupKey != "" {
		if entry := LookupRegionEntry(lookupKey); entry != nil {
			p.Region.ID = entry.ID
			p.Region.Code = entry.CountryCode
			if p.Region.State == "" && entry.StateID != "Default" {
				p.Region.State = entry.StateID
			}
			if p.Region.City == "" {
				p.Region.City = entry.CityID
			}
			if p.Region.Name == "" {
				p.Region.Name = entry.Label
			}
			if p.Region.Lat == 0 && p.Region.Lon == 0 {
				p.Region.Lat = entry.Lat
				p.Region.Lon = entry.Lon
			}
			if p.Region.Timezone == "" {
				p.Region.Timezone = entry.Timezone
			}
		}
	}
	if p.Region.Code == "" {
		p.Region.Code = "US"
	}
	p.Region.Code = strings.ToUpper(strings.TrimSpace(p.Region.Code))
	if p.Region.ID == "" {
		if entry := LookupRegionEntry(p.Region.Code); entry != nil {
			p.Region.ID = entry.ID
			if p.Region.Name == "" {
				p.Region.Name = entry.Label
			}
			if p.Region.Lat == 0 && p.Region.Lon == 0 {
				p.Region.Lat = entry.Lat
				p.Region.Lon = entry.Lon
			}
		}
	}
	if p.Region.Timezone == "" {
		p.Region.Timezone = DefaultTimezone(p.Region.Code)
	}
	if p.Region.Locale == "" {
		p.Region.Locale = DefaultLocale(p.Region.Code)
	}
	if p.Region.AcceptLanguage == "" {
		p.Region.AcceptLanguage = DefaultAcceptLanguage(p.Region.Code)
	}
	if p.Probe.IntervalMinutes <= 0 {
		p.Probe.IntervalMinutes = 720
	}
	if p.Probe.IPWatchIntervalMinutes <= 0 {
		p.Probe.IPWatchIntervalMinutes = 10
	}
	if p.Maintenance.Mode == "" {
		p.Maintenance.Mode = "adaptive"
	}
	if p.Maintenance.DeviceSlots <= 0 {
		p.Maintenance.DeviceSlots = 3
	}
	if p.Maintenance.HealthyIntervalMinutes <= 0 {
		p.Maintenance.HealthyIntervalMinutes = 90
	}
	if p.Maintenance.DriftedIntervalMinutes <= 0 {
		p.Maintenance.DriftedIntervalMinutes = 20
	}
	if p.Maintenance.IPMaintIntervalMinutes <= 0 {
		p.Maintenance.IPMaintIntervalMinutes = p.Maintenance.HealthyIntervalMinutes
	}
	if p.Maintenance.RecoveryThreshold <= 0 {
		p.Maintenance.RecoveryThreshold = 2
	}
	if p.Maintenance.BackoffBaseHours <= 0 {
		p.Maintenance.BackoffBaseHours = 6
	}
	if p.Maintenance.BackoffMaxHours <= 0 {
		p.Maintenance.BackoffMaxHours = 24
	}
}

// ValidateProfiles validates a slice of egress profiles (used by both Master API and Agent sync).
func ValidateProfiles(profiles []ProfileConfig) error {
	seen := make(map[string]bool)
	for i := range profiles {
		NormalizeProfile(&profiles[i])
		p := profiles[i]
		if p.ID == "" {
			return errors.New("profile.id is required")
		}
		if seen[p.ID] {
			return fmt.Errorf("duplicate profile.id: %s", p.ID)
		}
		seen[p.ID] = true
		if p.Egress.Mode != "direct" && p.Egress.Mode != "proxy" {
			return fmt.Errorf("profile %s: unsupported egress.mode %q", p.ID, p.Egress.Mode)
		}
		if p.Egress.Mode == "proxy" && strings.TrimSpace(p.Egress.ProxyURL) != "" {
			u := strings.TrimSpace(p.Egress.ProxyURL)
			if !strings.Contains(u, "://") {
				return fmt.Errorf("profile %s: proxy_url must include scheme (e.g. socks5h:// or http://)", p.ID)
			}
		}
		if _, err := time.LoadLocation(p.Region.Timezone); err != nil {
			return fmt.Errorf("profile %s: invalid timezone %q: %w", p.ID, p.Region.Timezone, err)
		}
		if p.Maintenance.Mode != "adaptive" && p.Maintenance.Mode != "monitor_only" {
			return fmt.Errorf("profile %s: invalid maintenance.mode %q", p.ID, p.Maintenance.Mode)
		}
	}
	return nil
}

// DefaultInitialProfile creates a sensible initial egress profile when provisioning a node on Master.
// regionIDOrCode can be a state/city ID like "US-CA-Los_Angeles" or a 2-letter country code like "US".
func DefaultInitialProfile(regionIDOrCode, maintMode string) ProfileConfig {
	if strings.TrimSpace(regionIDOrCode) == "" {
		regionIDOrCode = "US-CA-Los_Angeles"
	}
	if maintMode != "monitor_only" {
		maintMode = "adaptive"
	}
	active := maintMode != "monitor_only"
	rc := RegionConfig{}
	if strings.Contains(regionIDOrCode, "-") {
		rc.ID = strings.TrimSpace(regionIDOrCode)
	} else {
		rc.Code = strings.ToUpper(strings.TrimSpace(regionIDOrCode))
	}
	p := ProfileConfig{
		ID:   "default-v4",
		Name: "默认出口",
		Tags: []string{"ipv4"},
		Egress: EgressConfig{
			Mode:       "direct",
			IPVersion:  4,
			StrictBind: false,
		},
		Region: rc,
		Probe: ProbeConfig{
			Enabled:                true,
			IntervalMinutes:        360,
			WatchIPChange:          true,
			IPWatchIntervalMinutes: 10,
			EnableDNSCheck:         true,
			EnableAICheck:          true,
			EnableMediaCheck:       true,
			EnableCaptchaCheck:     true,
		},
		Maintenance: MaintenanceConfig{
			Enabled:           active,
			Mode:              maintMode,
			GoogleRemediation: BoolPtr(active),
			IPMaintenance:     BoolPtr(active),
			Circadian:         true,
		},
	}
	NormalizeProfile(&p)
	return p
}

// SaveYAMLAtomic writes YAML config safely with 0600 permissions using a unique temp file.
func SaveYAMLAtomic(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".omnipulse-yaml-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func DefaultTimezone(cc string) string {
	switch strings.ToUpper(cc) {
	case "US":
		return "America/Los_Angeles"
	case "JP":
		return "Asia/Tokyo"
	case "TW":
		return "Asia/Taipei"
	case "HK":
		return "Asia/Hong_Kong"
	case "SG":
		return "Asia/Singapore"
	case "GB", "UK":
		return "Europe/London"
	case "DE":
		return "Europe/Berlin"
	case "FR":
		return "Europe/Paris"
	case "KR":
		return "Asia/Seoul"
	case "AU":
		return "Australia/Sydney"
	default:
		return "UTC"
	}
}

func DefaultLocale(cc string) string {
	switch strings.ToUpper(cc) {
	case "US":
		return "en-US"
	case "JP":
		return "ja-JP"
	case "TW":
		return "zh-TW"
	case "HK":
		return "zh-HK"
	case "SG":
		return "en-SG"
	case "GB", "UK":
		return "en-GB"
	case "DE":
		return "de-DE"
	case "FR":
		return "fr-FR"
	case "KR":
		return "ko-KR"
	default:
		return "en-US"
	}
}

func DefaultAcceptLanguage(cc string) string {
	switch strings.ToUpper(cc) {
	case "JP":
		return "ja-JP,ja;q=0.9,en-US;q=0.5,en;q=0.4"
	case "TW":
		return "zh-TW,zh;q=0.9,en-US;q=0.6,en;q=0.5"
	case "HK":
		return "zh-HK,zh-TW;q=0.9,zh;q=0.8,en-US;q=0.6"
	case "DE":
		return "de-DE,de;q=0.9,en;q=0.6"
	case "FR":
		return "fr-FR,fr;q=0.9,en;q=0.6"
	case "KR":
		return "ko-KR,ko;q=0.9,en-US;q=0.5"
	case "GB", "UK":
		return "en-GB,en;q=0.9"
	default:
		return "en-US,en;q=0.9"
	}
}
