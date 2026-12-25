package master

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/mesh"
	"github.com/HANLINGVABCN/omnipulse/internal/metrics"
	"github.com/HANLINGVABCN/omnipulse/internal/notifier"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

//go:embed all:web
var webFS embed.FS

// Strict Zero-Leak CSP: completely blocks external fonts, Google telemetry, or CDN scripts.
const strictCSP = "default-src 'self'; script-src 'self'; worker-src 'self'; manifest-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self'; frame-ancestors 'self'; base-uri 'self';"
const embedCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-src 'self'; frame-ancestors 'self'; base-uri 'self';"
const oauthCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'; base-uri 'self';"

var safeNodeIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,40}$`)

type ProvisionResult struct {
	NodeID         string    `json:"node_id"`
	NodeType       string    `json:"node_type"`
	Alias          string    `json:"alias"`
	MeshIP         string    `json:"mesh_ip,omitempty"`
	PrivilegeTier  string    `json:"privilege_tier,omitempty"`
	InstallURL     string    `json:"install_url,omitempty"`
	InstallCommand string    `json:"install_command,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
}

type SettingsUpdate struct {
	WebEnabled         *bool   `json:"web_enabled,omitempty"`
	WebUsername        string  `json:"web_username,omitempty"`
	WebPassword        string  `json:"web_password,omitempty"`
	TelegramEnabled    *bool   `json:"telegram_enabled,omitempty"`
	BotToken           string  `json:"bot_token,omitempty"`
	AdminChatIDs       []int64 `json:"admin_chat_ids,omitempty"`
	PublicURL          *string `json:"public_url,omitempty"`
	TransportPriority  *string `json:"transport_priority,omitempty"`
	DailyReportEnabled *bool   `json:"daily_report_enabled,omitempty"`
	DailyReportHour    *int    `json:"daily_report_hour,omitempty"`
}

type Server struct {
	cfg           *config.MasterConfig
	store         *storage.Store
	hub           *Hub
	ipam          *mesh.IPAM
	localRunner   *LocalRunner
	logger        *slog.Logger
	mux           *http.ServeMux
	sessionSecret string
	subToken      string
	pendingTOTP   string

	rtMu           sync.RWMutex
	runCtx         context.Context
	tgCancel       context.CancelFunc
	autoPublicBase string
	certPin        string
	buildVersion   string

	shellPilotEngine *ShellPilotEngine
	guard            *security.AccessGuard

	usedTOTPMu sync.Mutex
	usedTOTP   map[string]time.Time

	spCookieMu sync.Mutex
	spCookie   string

	installDLMu  sync.Mutex
	installDLIPs map[string]time.Time

	masterOTAMu     sync.Mutex
	masterOTACache  masterReleaseInfo
	masterUpgrading bool

	cloudUpMu    sync.Mutex
	cloudUploads map[string]*cloudUploadSession

	cloudShareMu sync.Mutex

	cloudTaskMu    sync.Mutex
	cloudTasks     map[string]*cloudRemoteTask
	cloudTaskTrash map[string]*cloudRemoteTask

	cloudQuotaMu    sync.RWMutex
	cloudQuotaCache map[string]cloudQuotaEntry

	cloudProvMu    sync.Mutex
	cloudProviders map[string]cachedCloudProvider

	cloudArchiveMu   sync.Mutex
	cloudArchiveJobs map[string]*cloudArchiveJob

	transferMu   sync.Mutex
	transferJobs map[string]*driveTransferJob
	shelfMu      sync.Mutex

	knockMu            sync.Mutex
	knockUsedCodes     map[string]time.Time
	knockGlobalFails   []time.Time
	knockCooldownUntil time.Time
	knockSessions      map[string]*knockSession
	knockBannedFails   map[string]*knockBannedFailState
	ddnsLookupIP       func(ctx context.Context, host string) ([]net.IP, error)
}

func NewServer(cfg *config.MasterConfig, store *storage.Store, logger *slog.Logger) *Server {
	disp := notifier.NewDispatcher(cfg, logger)
	hub := NewHub(cfg, store, disp, logger)
	cfg.TransportPriority = hub.TransportPriority()
	localRunner := NewLocalRunner(hub, filepath.Join(filepath.Dir(cfg.DatabasePath), "local_runner"), logger)
	hub.SetLocalRunner(localRunner)

	if cfg.SSH.KeyPath == "" {
		cfg.SSH.KeyPath = filepath.Join(filepath.Dir(cfg.DatabasePath), "id_ed25519")
	}
	if kp, err := sshmgmt.EnsureKeyPair(cfg.SSH.KeyPath); err == nil {
		hub.SetSSHKeyPair(kp)
	} else if logger != nil {
		logger.Warn("failed to initialize hub ssh keypair", "error", err)
	}

	meshSubnet := cfg.Mesh.Subnet
	if v, ok, _ := store.GetKV("mesh_subnet"); ok && v != "" {
		meshSubnet = v
		cfg.Mesh.Subnet = v
	}
	ipam, err := mesh.NewIPAM(store, meshSubnet)
	if err != nil {
		ipam, _ = mesh.NewIPAM(store, "10.66.0.0/16")
	}

	subTok, ok, _ := store.GetKV("proxy_sub_token")
	if !ok || subTok == "" {
		subTok, _ = security.GenerateSecretHex(16)
		_ = store.SetKV("proxy_sub_token", subTok)
	}

	sessSecret := cfg.Auth.WebToken
	if sessSecret == "" {
		sessSecret = cfg.Auth.AgentSecret
	}
	if sessSecret == "" {
		sessSecret, _ = security.GenerateSecretHex(32)
	}

	spEngine := NewShellPilotEngine(cfg, logger)
	guard := security.NewAccessGuard(store)
	s := &Server{
		cfg:              cfg,
		store:            store,
		hub:              hub,
		ipam:             ipam,
		localRunner:      localRunner,
		logger:           logger,
		mux:              http.NewServeMux(),
		sessionSecret:    sessSecret,
		subToken:         subTok,
		certPin:          cfg.AgentCertSHA256,
		shellPilotEngine: spEngine,
		guard:            guard,
		usedTOTP:         make(map[string]time.Time),
		installDLIPs:     make(map[string]time.Time),
	}
	guard.SetOnAutoBanIP(func(ip, reason string, ttlMin int, permanent bool) {
		checkIP := ip
		if idx := strings.IndexByte(checkIP, '/'); idx > 0 { checkIP = checkIP[:idx] }
		if _, err := security.ValidatePublicIP(checkIP); err != nil { return }
		isManual := reason == "manual" || reason == "master_manual_ban"
		if isManual {
			if s.guard != nil && (s.guard.IsWhitelisted(checkIP) || s.guard.OverlapsWhitelist(ip)) { return }
		} else if s.hub.correlator != nil && s.hub.correlator.IsProtected(ip, s.allProtectedCIDRs()) {
			return
		}
		var exp *time.Time
		if !permanent && ttlMin > 0 {
			t := time.Now().UTC().Add(time.Duration(ttlMin) * time.Minute)
			exp = &t
		}
		var (
			ver    int64
			effExp *time.Time
			uErr   error
		)
		if isManual {
			ver, uErr = s.store.UpsertFirewallBlacklist(ip, reason, "master-guard", exp)
			effExp = exp
		} else {
			ver, effExp, uErr = s.store.UpsertFirewallBlacklistNoDowngrade(ip, reason, "master-guard", exp)
		}
		if uErr == nil {
			var ttlSec int64
			if effExp != nil {
				ttlSec = int64(time.Until(*effExp).Seconds())
				if ttlSec < 1 {
					ttlSec = 1
				}
			}
			diff := protocol.BlacklistDiffPayload{
				Version: ver,
				Add:     []protocol.BlacklistEntry{{CIDR: ip, TTLSec: ttlSec, ExpiresAt: effExp, Reason: reason}},
			}
			if isManual {
				s.hub.BroadcastBlacklistDiff(diff)
			} else {
				s.hub.EnqueueUrgentBlacklistDiff(diff)
			}
			s.refreshGuardFirewallMemory()
		}
	})
	guard.SetOnUnbanIP(func(ip string) {
		if ver, err := s.store.RemoveFirewallBlacklist(ip); err == nil {
			s.hub.BroadcastBlacklistDiff(protocol.BlacklistDiffPayload{Version: ver, Remove: []string{ip}})
			s.refreshGuardFirewallMemory()
		}
	})
	guard.SetOnWhitelistChanged(func(action, cidr, remark string) {
		if action == "remove" {
			_ = s.store.RemoveFirewallWhitelistByCIDR("global", cidr)
		} else {
			if remark == "" { remark = "网站安全白名单同步" }
			_ = s.store.AddFirewallWhitelist("global", cidr, remark, true)
			s.purgeConflictingBlacklistForCIDRs([]string{cidr})
		}
		s.hub.BroadcastMeshWhitelist()
	})
	hub.SetOnClusterBanFunc(func(entry protocol.BlacklistEntry) {
		ttlMin := int(entry.TTLSec / 60)
		perm := entry.TTLSec <= 0 && entry.ExpiresAt == nil
		if !perm && entry.ExpiresAt != nil {
			if rem := int(time.Until(*entry.ExpiresAt).Minutes()); rem > 0 { ttlMin = rem }
		}
		guard.SyncBanFromFirewall(entry.CIDR, "防火墙联防联动："+entry.Reason, ttlMin, perm)
	})
	hub.SetOnNodesChangedFunc(func() { s.refreshGuardDynamicNodeIPs() })
	hub.SetExtractClientIPFunc(func(r *http.Request) string { return guard.ExtractClient(r).IP })
	guard.SetStrictWhitelistBypass(func(r *http.Request, ip string) bool {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			return false
		}
		if strings.HasPrefix(r.URL.Path, "/install/") {
			rawTok := strings.TrimSpace(strings.Split(strings.TrimPrefix(r.URL.Path, "/install/"), "/")[0])
			if s.hasValidInstallToken(rawTok) {
				s.rememberTempInstallDLIP(ip)
				return true
			}
			return false
		}
		if strings.HasPrefix(r.URL.Path, "/dl/") {
			if s.isClusterOrLocalIP(ip) || s.isTempInstallDLIP(ip) {
				return true
			}
			if qTok := strings.TrimSpace(r.URL.Query().Get("t")); qTok != "" && s.hasValidInstallToken(qTok) {
				s.rememberTempInstallDLIP(ip)
				return true
			}
		}
		return false
	})
	s.initialSyncSecurityAndFirewall()
	hub.SetProtectedCIDRsFunc(s.allProtectedCIDRs)
	hub.SetSecretDecryptor(s.decryptSecret)
	if spEngine.HasBinary() {
		hub.SetShellPilotEmbedded(spEngine.SocketPath(), spEngine.Secret())
	}
	hub.SetReportLocationFunc(s.reportLocation)
	s.routes()
	return s
}

func (s *Server) LocalRunner() *LocalRunner {
	return s.localRunner
}

func (s *Server) Hub() *Hub {
	return s.hub
}

func (s *Server) SetBuildVersion(v string) {
	s.rtMu.Lock()
	s.buildVersion = strings.TrimSpace(v)
	s.rtMu.Unlock()
}

func (s *Server) BuildVersion() string {
	s.rtMu.RLock()
	v := s.buildVersion
	s.rtMu.RUnlock()
	if v == "" {
		return "1.0.0"
	}
	return v
}

// BuildSelfUpdateCommand computes live SHA256 digests of the release binaries in ReleasesDir
// and constructs a verified CmdSelfUpdate payload for remote Agents.
func (s *Server) BuildSelfUpdateCommand() (protocol.CommandPayload, error) {
	params := map[string]string{
		"target_version": s.BuildVersion(),
	}
	found := 0
	for _, arch := range []string{"amd64", "arm64"} {
		fullPath := filepath.Join(s.cfg.ReleasesDir, "omnipulse-linux-"+arch)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		params["sha256_"+arch] = hex.EncodeToString(sum[:])
		found++
	}
	if found == 0 {
		return protocol.CommandPayload{}, fmt.Errorf("中枢 %s 目录中未找到可分发的子机二进制文件 (omnipulse-linux-amd64 / arm64)", s.cfg.ReleasesDir)
	}
	return protocol.CommandPayload{
		Action: protocol.CmdSelfUpdate,
		Params: params,
	}, nil
}

// TriggerAgentsSelfUpdate dispatches verified OTA self-update to one agent node (if nodeID != "")
// or all currently online agent nodes (if nodeID == "").
func (s *Server) TriggerAgentsSelfUpdate(nodeID string) (sent int, failed []string, err error) {
	cmd, err := s.BuildSelfUpdateCommand()
	if err != nil {
		return 0, nil, err
	}
	if strings.TrimSpace(nodeID) != "" {
		nt, gErr := s.store.GetNodeType(s.cfg.TenantID, nodeID)
		if gErr == nil && nt == "proxy" {
			return 0, nil, errors.New("代理节点由中枢本机直接运行，无需子机更新")
		}
		if sErr := s.hub.SendCommand(nodeID, cmd); sErr != nil {
			return 0, []string{nodeID}, sErr
		}
		return 1, nil, nil
	}
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		return 0, nil, err
	}
	targetVer := strings.TrimSpace(cmd.Params["target_version"])
	var outdatedNodes, allNodes []storage.NodeRecord
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		allNodes = append(allNodes, n)
		_, liveSHA, liveArch, _ := s.hub.AgentBuildInfo(n.ID)
		arch := liveArch
		if arch == "" && n.SysMetrics != nil && n.SysMetrics.Arch != "" {
			arch = n.SysMetrics.Arch
		}
		if arch == "" {
			arch = "amd64"
		}
		targetSHA := strings.TrimSpace(cmd.Params["sha256_"+arch])
		if targetSHA != "" {
			if liveSHA == "" || !strings.EqualFold(liveSHA, targetSHA) {
				outdatedNodes = append(outdatedNodes, n)
			}
		} else if targetVer != "" && strings.TrimSpace(n.AgentVersion) != targetVer {
			outdatedNodes = append(outdatedNodes, n)
		}
	}
	targets := outdatedNodes
	if len(targets) == 0 {
		// All nodes already match SHA256/version; user explicitly requested force re-dispatch.
		targets = allNodes
	}
	for _, n := range targets {
		if targetVer != "" && s.hub.isUpdatingRecently(n.ID, targetVer, 15*time.Second) {
			sent++
			continue
		}
		if sErr := s.hub.SendCommand(n.ID, cmd); sErr != nil {
			// Node is likely still reconnecting right after a Master upgrade; queue OTA for automatic delivery on connect.
			if n.Status != "pending" {
				s.hub.QueueSelfUpdate(n.ID, cmd)
			}
			failed = append(failed, n.ID)
		} else {
			sent++
		}
	}
	return sent, failed, nil
}

func (s *Server) IsWebEnabled() bool {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	return s.cfg.Web.Enabled
}

func (s *Server) IsTelegramEnabled() bool {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	return s.cfg.Telegram.Enabled
}

// SetWebEnabled hot-toggles the Web Dashboard & /api/* routes live without touching Agent WSS connections.
func (s *Server) SetWebEnabled(enabled bool) error {
	s.rtMu.Lock()
	defer s.rtMu.Unlock()
	if !enabled && !s.cfg.Telegram.Enabled {
		return errors.New("无法关闭 Web：Telegram Bot 当前未启用，必须至少保留一个控制入口以防锁死")
	}
	if enabled && s.cfg.Web.PasswordHash == "" && s.cfg.Auth.WebToken == "" {
		return errors.New("无法开启 Web：尚未设置 Web 管理员密码（请运行 geopulse setup 设置账号密码）")
	}
	s.cfg.Web.Enabled = enabled
	s.persistConfigLocked()
	s.logger.Info("web control interface toggled live", "enabled", enabled)
	return nil
}

// UpdateSettings hot-reloads Web and Telegram settings live (starting/stopping Bot goroutine cleanly)
// and persists changes atomically to master.yaml.
func (s *Server) UpdateSettings(upd SettingsUpdate) error {
	s.rtMu.Lock()
	defer s.rtMu.Unlock()

	nextWeb := s.cfg.Web.Enabled
	if upd.WebEnabled != nil {
		nextWeb = *upd.WebEnabled
	}
	nextTG := s.cfg.Telegram.Enabled
	if upd.TelegramEnabled != nil {
		nextTG = *upd.TelegramEnabled
	}
	if !nextWeb && !nextTG {
		return errors.New("Web 与 Telegram Bot 不能同时关闭，请至少保留一个控制入口")
	}

	nextUser := s.cfg.Web.Username
	if strings.TrimSpace(upd.WebUsername) != "" {
		nextUser = strings.TrimSpace(upd.WebUsername)
	}
	nextPassHash := s.cfg.Web.PasswordHash
	passChanged := false
	if upd.WebPassword != "" {
		h, err := security.HashPassword(upd.WebPassword)
		if err != nil {
			return err
		}
		nextPassHash = h
		passChanged = true
	}
	if nextWeb && nextPassHash == "" && s.cfg.Auth.WebToken == "" {
		return errors.New("开启 Web 面板必须设置管理员密码")
	}

	nextToken := s.cfg.Telegram.BotToken
	if strings.TrimSpace(upd.BotToken) != "" {
		nextToken = strings.TrimSpace(upd.BotToken)
	}
	nextAdmins := s.cfg.Telegram.AdminChatIDs
	if upd.AdminChatIDs != nil {
		nextAdmins = upd.AdminChatIDs
	}
	if nextTG && (nextToken == "" || len(nextAdmins) == 0) {
		return errors.New("开启 Telegram Bot 必须填写 Bot Token 与至少一个 Admin Chat ID")
	}

	tgChanged := s.cfg.Telegram.Enabled != nextTG ||
		s.cfg.Telegram.BotToken != nextToken ||
		!int64SliceEqual(s.cfg.Telegram.AdminChatIDs, nextAdmins)

	s.cfg.Web.Enabled = nextWeb
	s.cfg.Web.Username = nextUser
	s.cfg.Web.PasswordHash = nextPassHash
	if passChanged {
		s.cfg.Web.SessionEpoch++
	}
	s.cfg.Telegram.Enabled = nextTG
	s.cfg.Telegram.BotToken = nextToken
	s.cfg.Telegram.AdminChatIDs = nextAdmins
	if upd.PublicURL != nil {
		s.cfg.PublicURL = strings.TrimSpace(*upd.PublicURL)
	}
	if upd.TransportPriority != nil {
		mode, ok := config.ParseTransportPriority(*upd.TransportPriority)
		if !ok {
			return fmt.Errorf("无效的传输通道策略: %q（仅支持 smart、wss_first 或 mesh_first）", *upd.TransportPriority)
		}
		s.cfg.TransportPriority = mode
		if s.store != nil {
			_ = s.store.SetKV("transport_priority", mode)
		}
		if s.hub != nil {
			s.hub.SetTransportPriority(mode)
		}
	}
	if upd.DailyReportEnabled != nil {
		s.cfg.DailyReport.Enabled = config.BoolPtr(*upd.DailyReportEnabled)
	}
	if upd.DailyReportHour != nil && *upd.DailyReportHour >= 0 && *upd.DailyReportHour <= 23 {
		s.cfg.DailyReport.Hour = *upd.DailyReportHour
	}

	// Refresh alert notifier dispatcher with updated Telegram config
	s.hub.SetDispatcher(notifier.NewDispatcher(s.cfg, s.logger))

	if tgChanged && s.runCtx != nil {
		s.restartTelegramLocked()
	}
	s.persistConfigLocked()
	return nil
}

func (s *Server) restartTelegramLocked() {
	if s.tgCancel != nil {
		s.tgCancel()
		s.tgCancel = nil
	}
	if s.cfg.Telegram.Enabled && s.cfg.Telegram.BotToken != "" && len(s.cfg.Telegram.AdminChatIDs) > 0 {
		botCtx, cancel := context.WithCancel(s.runCtx)
		s.tgCancel = cancel
		bot := NewTelegramBot(s.cfg, s, s.hub, s.store, s.logger)
		go bot.Run(botCtx)
		s.logger.Info("telegram bot hot-restarted", "admins", len(s.cfg.Telegram.AdminChatIDs))
	} else {
		s.logger.Info("telegram bot stopped live")
	}
}

func (s *Server) persistConfigLocked() {
	if s.cfg.ConfigPath != "" {
		if err := config.SaveYAMLAtomic(s.cfg.ConfigPath, s.cfg); err != nil {
			s.logger.Warn("failed to persist master.yaml", "error", err)
		}
	}
}

func (s *Server) allProtectedCIDRs() []string {
	out := append([]string(nil), s.cfg.Firewall.ProtectedCIDRs...)
	if s.guard != nil {
		out = append(out, s.guard.ProtectedCIDRs()...)
	}
	return out
}

func (s *Server) currentSessionEpoch() int64 {
	s.rtMu.RLock()
	defer s.rtMu.RUnlock()
	return s.cfg.Web.SessionEpoch
}

const (
	sessionTTL           = security.DefaultSessionTTL
	sessionRenewInterval = security.SessionRenewInterval
	sessionRenewHeader   = "X-OmniPulse-Session-Token"
)

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string) {
	secure := r.TLS != nil || s.cfg.TLS.Enabled || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     "op_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *Server) checkSameOriginWS(r *http.Request) bool {
	orig := strings.TrimSpace(r.Header.Get("Origin"))
	if orig == "" {
		return true
	}
	if !strings.Contains(orig, "://") {
		return false
	}
	rest := orig[strings.Index(orig, "://")+3:]
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		rest = rest[:idx]
	}
	return strings.EqualFold(strings.TrimSpace(rest), strings.TrimSpace(r.Host))
}

func (s *Server) encryptSecret(plain string) string {
	if plain == "" {
		return ""
	}
	enc, err := security.EncryptString(s.sessionSecret, plain)
	if err != nil {
		return plain
	}
	return enc
}

func (s *Server) decryptSecret(stored string) string {
	if stored == "" {
		return ""
	}
	dec, err := security.DecryptString(s.sessionSecret, stored)
	if err != nil {
		return stored
	}
	return dec
}

func (s *Server) consumeTOTPCode(code string) bool {
	code = strings.TrimSpace(code)
	if code == "" {
		return false
	}
	now := time.Now().UTC()
	s.usedTOTPMu.Lock()
	defer s.usedTOTPMu.Unlock()
	for k, exp := range s.usedTOTP {
		if now.After(exp) {
			delete(s.usedTOTP, k)
		}
	}
	if _, used := s.usedTOTP[code]; used {
		return false
	}
	s.usedTOTP[code] = now.Add(95 * time.Second)
	return true
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/embed/") {
			w.Header().Set("Content-Security-Policy", embedCSP)
		} else if isShellPilotOAuthAuthorizePath(r.URL.Path) {
			w.Header().Set("Content-Security-Policy", oauthCSP)
		} else {
			w.Header().Set("Content-Security-Policy", strictCSP)
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Global Access Guard: IP/CIDR & Device blacklist + Strict Whitelist + bad-UA, scanner/trap, CC flood, and 404 enum defense
		if s.guard != nil && r.URL.Path != "/ws/agent" && r.URL.Path != "/healthz" {
			if s.tryHandleStealthKnock(w, r) {
				return
			}
			allowed, _, client := s.guard.CheckRequest(r)
			if !allowed {
				s.rejectBlockedRequest(w, r)
				return
			}
			authed := s.isRequestAuthenticated(r)
			if !authed && !s.guard.IsWhitelisted(client.IP) {
				isWebDAV := isWebDAVPath(r.URL.Path)
				isShellPilotPublic := isValidShellPilotMCPPath(r.URL.Path)
				allowEmptyUA := isWebDAV || isShellPilotPublic || strings.HasPrefix(r.URL.Path, "/install/") || strings.HasPrefix(r.URL.Path, "/dl/")
				if isBadUA, uaReason := s.guard.CheckBadUserAgent(client.UserAgent, allowEmptyUA); isBadUA {
					s.guard.RecordFailure(client, "bad_ua", r.Method, r.URL.Path, uaReason)
					s.rejectBlockedRequest(w, r)
					return
				}
				if isScan, sig := s.guard.CheckScannerPath(r.URL.Path, r.URL.RawQuery); isScan {
					s.guard.RecordFailure(client, "scanner", r.Method, r.URL.Path, sig)
					s.rejectBlockedRequest(w, r)
					return
				}
				if !isWebDAV {
					if flooded, _ := s.guard.CheckFlood(client, r.Method, r.URL.Path); flooded {
						s.rejectBlockedRequest(w, r)
						return
					}
				}
				sw := &guardStatusWriter{ResponseWriter: w, status: http.StatusOK}
				s.mux.ServeHTTP(sw, r)
				if !isWebDAV && sw.status == http.StatusNotFound && !isBenignStaticPath(r.URL.Path) {
					s.guard.RecordFailure(client, "notfound", r.Method, r.URL.Path, "未授权高频 404 路径探测")
				}
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}


type guardStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *guardStatusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *guardStatusWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *guardStatusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	return hj.Hijack()
}

func (w *guardStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func isWebDAVPath(p string) bool {
	low := strings.ToLower(p)
	return strings.Contains(low, "/webdav/") || strings.HasSuffix(low, "/webdav")
}

func isBenignStaticPath(p string) bool {
	low := strings.ToLower(p)
	return low == "/favicon.ico" || low == "/robots.txt" || low == "/apple-touch-icon.png" ||
		low == "/manifest.webmanifest" || low == "/sw.js" ||
		strings.HasPrefix(low, "/icons/") ||
		strings.HasPrefix(low, "/css/") || strings.HasPrefix(low, "/js/")
}

func (s *Server) routes() {
	// Always-on machine channels (unaffected when Web Dashboard is disabled!)
	s.mux.HandleFunc("/ws/agent", s.hub.HandleAgentWS)
	s.mux.HandleFunc("/install/", s.handleInstallScript)
	s.mux.HandleFunc("/dl/", s.handleDownloadBinary)
	s.mux.HandleFunc("/shellpilot/", s.handleShellPilotPublicMCP)
	s.mux.HandleFunc("/.well-known/oauth-protected-resource/", s.handleShellPilotPublicMCP)
	s.mux.HandleFunc("/.well-known/oauth-authorization-server/", s.handleShellPilotPublicMCP)
	s.mux.HandleFunc("/.well-known/openid-configuration/", s.handleShellPilotPublicMCP)
	s.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "online_nodes": s.hub.OnlineCount()})
	})
	s.mux.HandleFunc("/metrics", s.requireAPIAuth(metrics.Handler(s.store, s.cfg.TenantID)))

	// Web Dashboard & Management API (strictly gated by live web.enabled toggle -> 404 when off!)
	s.mux.HandleFunc("/api/login", s.requireWebEnabled(s.handleLogin))
	s.mux.HandleFunc("/api/logout", s.requireWebEnabled(s.handleLogout))
	s.mux.HandleFunc("/api/auth/status", s.requireWebEnabled(s.handleAuthStatus))
	s.mux.HandleFunc("/api/settings", s.requireWebEnabled(s.requireAPIAuth(s.handleSettings)))
	s.mux.HandleFunc("/api/settings/2fa/setup", s.requireWebEnabled(s.requireAPIAuth(s.handle2FASetup)))
	s.mux.HandleFunc("/api/settings/2fa/confirm", s.requireWebEnabled(s.requireAPIAuth(s.handle2FAConfirm)))
	s.mux.HandleFunc("/api/settings/2fa/disable", s.requireWebEnabled(s.requireAPIAuth(s.handle2FADisable)))
	s.mux.HandleFunc("/api/overview", s.requireWebEnabled(s.requireAPIAuth(s.handleOverview)))
	s.mux.HandleFunc("/api/nodes", s.requireWebEnabled(s.requireAPIAuth(s.handleNodes)))
	s.mux.HandleFunc("/api/nodes/provision", s.requireWebEnabled(s.requireAPIAuth(s.handleProvisionNode)))
	s.mux.HandleFunc("/api/nodes/reissue-install", s.requireWebEnabled(s.requireAPIAuth(s.handleReissueInstall)))
	s.mux.HandleFunc("/api/nodes/config", s.requireWebEnabled(s.requireAPIAuth(s.handleNodeConfig)))
	s.mux.HandleFunc("/api/nodes/features", s.requireWebEnabled(s.requireAPIAuth(s.handleToggleFeature)))
	s.mux.HandleFunc("/api/proxy/test", s.requireWebEnabled(s.requireAPIAuth(s.handleProxyTest)))
	s.mux.HandleFunc("/api/regions", s.requireWebEnabled(s.requireAPIAuth(s.handleRegions)))
	s.mux.HandleFunc("/api/timeline", s.requireWebEnabled(s.requireAPIAuth(s.handleTimeline)))
	s.mux.HandleFunc("/api/snapshots", s.requireWebEnabled(s.requireAPIAuth(s.handleSnapshots)))
	s.mux.HandleFunc("/api/alerts", s.requireWebEnabled(s.requireAPIAuth(s.handleAlerts)))
	s.mux.HandleFunc("/api/reports", s.requireWebEnabled(s.requireAPIAuth(s.handleDailyReports)))
	s.mux.HandleFunc("/api/reports/export", s.requireWebEnabled(s.requireAPIAuth(s.handleExportDailyReports)))
	s.mux.HandleFunc("/api/command", s.requireWebEnabled(s.requireAPIAuth(s.handleCommand)))
	s.mux.HandleFunc("/api/export", s.requireWebEnabled(s.requireAPIAuth(s.handleExport)))
	s.registerHubRoutes()
	s.registerSecurityRoutes()

	sub, err := fs.Sub(webFS, "web")
	if err == nil {
		fileSrv := http.FileServer(http.FS(sub))
		indexHTML, _ := fs.ReadFile(sub, "index.html")
		serveIndex := func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			w.Header().Set("Pragma", "no-cache")
			if auth := s.authenticateAdmin(r); auth.authenticated {
				s.maybeRenewSession(w, r, auth)
			}
			rendered := s.renderIndexHTML(indexHTML, r.URL.Path)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			writeMaybeGzip(w, r, rendered)
		}
		s.mux.HandleFunc("/", s.requireWebEnabled(func(w http.ResponseWriter, r *http.Request) {
			if s.tryServeDriveWebDAV(w, r) {
				return
			}
			clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
			if (clean == "" || clean == "index.html") && (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(indexHTML) > 0 {
				serveIndex(w, r)
				return
			}
			if st, statErr := fs.Stat(sub, clean); statErr == nil && !st.IsDir() {
				ext := strings.ToLower(path.Ext(clean))
				if clean == "sw.js" {
					w.Header().Set("Service-Worker-Allowed", "/")
				}
				isVersionedAsset := clean != "sw.js" && strings.TrimSpace(r.URL.Query().Get("v")) != "" &&
					(ext == ".js" || ext == ".css" || ext == ".svg" || ext == ".png" || ext == ".woff2" || ext == ".ico")
				if isVersionedAsset {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
					w.Header().Set("Pragma", "no-cache")
				}
				// Compress text assets (JS/CSS/SVG/HTML/JSON/WebManifest) when client supports gzip to cut high-RTT tunnel latency.
				if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
					strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") &&
					(ext == ".js" || ext == ".css" || ext == ".svg" || ext == ".html" || ext == ".json" || ext == ".webmanifest") {
					if rawAsset, rErr := fs.ReadFile(sub, clean); rErr == nil {
						setStaticContentType(w, ext)
						writeMaybeGzip(w, r, rawAsset)
						return
					}
				}
				if ext == ".webmanifest" {
					setStaticContentType(w, ext)
				}
				fileSrv.ServeHTTP(w, r)
				return
			}
			if (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
				!strings.Contains(path.Base(clean), ".") &&
				!strings.HasPrefix(clean, "api/") &&
				!strings.HasPrefix(clean, "ws/") &&
				!strings.HasPrefix(clean, "embed/") &&
				!strings.HasPrefix(clean, "shellpilot/") &&
				!strings.HasPrefix(clean, ".well-known/") &&
				len(indexHTML) > 0 {
				serveIndex(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			http.NotFound(w, r)
		}))
	}
}

func (s *Server) requireWebEnabled(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.IsWebEnabled() {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

type authCandidate struct {
	token  string
	source string // "bearer" | "cookie" | "query"
}

type adminAuthResult struct {
	user                string
	authenticated       bool
	isSessionToken      bool
	expiresAt           time.Time
	source              string
	staleBearerFallback bool
	hasCookie           bool
}

func (s *Server) extractAuthCandidates(r *http.Request) ([]authCandidate, bool) {
	var cands []authCandidate
	seen := make(map[string]struct{}, 3)
	add := func(tok, src string) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return
		}
		if _, dup := seen[tok]; dup {
			return
		}
		seen[tok] = struct{}{}
		cands = append(cands, authCandidate{token: tok, source: src})
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		add(strings.TrimPrefix(auth, "Bearer "), "bearer")
	}
	hasCookie := false
	if c, err := r.Cookie("op_session"); err == nil && strings.TrimSpace(c.Value) != "" {
		hasCookie = true
		add(c.Value, "cookie")
	}
	add(r.URL.Query().Get("token"), "query")
	return cands, hasCookie
}

func (s *Server) extractAuthToken(r *http.Request) string {
	cands, _ := s.extractAuthCandidates(r)
	if len(cands) == 0 {
		return ""
	}
	return cands[0].token
}

func (s *Server) authenticateAdmin(r *http.Request) adminAuthResult {
	cands, hasCookie := s.extractAuthCandidates(r)
	if len(cands) == 0 {
		return adminAuthResult{hasCookie: hasCookie}
	}
	epoch := s.currentSessionEpoch()
	hasBearer := false
	for _, c := range cands {
		if c.source == "bearer" {
			hasBearer = true
		}
		if user, exp, ok := security.VerifySessionTokenEpochWithExpiry(s.sessionSecret, c.token, epoch); ok {
			if s.guard != nil {
				s.guard.ProtectAdminIP(s.guard.ExtractClient(r).IP)
			}
			return adminAuthResult{
				user:                user,
				authenticated:       true,
				isSessionToken:      true,
				expiresAt:           exp,
				source:              c.source,
				staleBearerFallback: hasBearer && c.source != "bearer",
				hasCookie:           hasCookie,
			}
		}
	}
	s.rtMu.RLock()
	hasPass := s.cfg.Web.PasswordHash != ""
	staticTok := s.cfg.Auth.WebToken
	wantUser := s.cfg.Web.Username
	s.rtMu.RUnlock()
	if !hasPass && staticTok != "" {
		for _, c := range cands {
			if subtle.ConstantTimeCompare([]byte(c.token), []byte(staticTok)) == 1 {
				if s.guard != nil {
					s.guard.ProtectAdminIP(s.guard.ExtractClient(r).IP)
				}
				if strings.TrimSpace(wantUser) == "" {
					wantUser = "admin"
				}
				return adminAuthResult{
					user:          wantUser,
					authenticated: true,
					source:        c.source,
					hasCookie:     hasCookie,
				}
			}
		}
	}
	return adminAuthResult{hasCookie: hasCookie}
}

func (s *Server) maybeRenewSession(w http.ResponseWriter, r *http.Request, auth adminAuthResult) string {
	if !auth.authenticated || !auth.isSessionToken {
		return ""
	}
	remaining := time.Until(auth.expiresAt)
	needRenew := auth.staleBearerFallback || !auth.hasCookie || remaining <= sessionTTL-sessionRenewInterval
	if !needRenew {
		return ""
	}
	epoch := s.currentSessionEpoch()
	newTok := security.IssueSessionTokenEpoch(s.sessionSecret, auth.user, sessionTTL, epoch)
	s.setSessionCookie(w, r, newTok)
	w.Header().Set(sessionRenewHeader, newTok)
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	return newTok
}

func (s *Server) authenticatedAdminUser(r *http.Request) (string, bool) {
	res := s.authenticateAdmin(r)
	return res.user, res.authenticated
}

func (s *Server) isRequestAuthenticated(r *http.Request) bool {
	_, ok := s.authenticatedAdminUser(r)
	return ok
}

func (s *Server) requireAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := s.authenticateAdmin(r)
		if auth.authenticated {
			s.maybeRenewSession(w, r, auth)
			next(w, r)
			return
		}
		if s.guard != nil {
			client := s.guard.ExtractClient(r)
			s.guard.RecordFailure(client, "api", r.Method, r.URL.Path, "未授权访问受保护接口")
		}
		http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	var client security.ClientInfo
	if s.guard != nil {
		client = s.guard.ExtractClient(r)
	}

	s.rtMu.RLock()
	wantUser := s.cfg.Web.Username
	passHash := s.cfg.Web.PasswordHash
	staticTok := s.cfg.Auth.WebToken
	totpOn := s.cfg.Web.TOTPEnabled
	totpSec := s.cfg.Web.TOTPSecret
	epoch := s.cfg.Web.SessionEpoch
	recHashes := append([]string(nil), s.cfg.Web.RecoveryHashes...)
	s.rtMu.RUnlock()

	userMatch := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Username)), []byte(wantUser)) == 1
	passOK := false
	if passHash != "" {
		passOK = userMatch && security.VerifyPassword(passHash, req.Password)
	} else if staticTok != "" {
		passOK = subtle.ConstantTimeCompare([]byte(req.Password), []byte(staticTok)) == 1
	}

	if !passOK {
		if s.guard != nil {
			banned, reason := s.guard.RecordFailure(client, "login", r.Method, r.URL.Path, "登录账号或密码错误（尝试账号: "+strings.TrimSpace(req.Username)+"）")
			if banned {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "登录失败次数过多，已触发自动封禁：" + reason, "banned": true})
				return
			}
		}
		http.Error(w, "401 Invalid credentials", http.StatusUnauthorized)
		return
	}

	if totpOn && totpSec != "" {
		code := strings.TrimSpace(req.TOTPCode)
		if code == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"totp_required": true, "error": "需要输入 2FA 验证码"})
			return
		}
		ok2fa := security.VerifyTOTP(totpSec, code, time.Now().UTC()) && s.consumeTOTPCode(code)
		if !ok2fa {
			for _, rh := range recHashes {
				if security.VerifyPassword(rh, code) {
					s.rtMu.Lock()
					for curIdx, curHash := range s.cfg.Web.RecoveryHashes {
						if curHash == rh {
							s.cfg.Web.RecoveryHashes = append(s.cfg.Web.RecoveryHashes[:curIdx], s.cfg.Web.RecoveryHashes[curIdx+1:]...)
							s.persistConfigLocked()
							ok2fa = true
							break
						}
					}
					s.rtMu.Unlock()
					break
				}
			}
		}
		if !ok2fa {
			if s.guard != nil {
				banned, reason := s.guard.RecordFailure(client, "2fa", r.Method, r.URL.Path, "2FA 动态码错误或重复使用")
				if banned {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "2FA 验证失败过多，已触发自动封禁：" + reason, "banned": true})
					return
				}
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"totp_required": true, "error": "2FA 验证码错误或已使用"})
			return
		}
	}

	if s.guard != nil {
		s.guard.ClearIPFailures(client.IP, "login")
		s.guard.ClearIPFailures(client.IP, "2fa")
		s.guard.ProtectAdminIP(client.IP)
		s.guard.RecordEvent(security.GuardEvent{
			IP: client.IP, DeviceID: client.DeviceID, DeviceLabel: client.DeviceLabel, UserAgent: client.UserAgent,
			Method: r.Method, Path: r.URL.Path, Category: "login", Severity: "info", Action: "allowed",
			Detail: "管理员 " + wantUser + " 登录成功",
		})
	}

	tok := security.IssueSessionTokenEpoch(s.sessionSecret, wantUser, sessionTTL, epoch)
	s.setSessionCookie(w, r, tok)
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        tok,
		"username":     wantUser,
		"totp_enabled": totpOn,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil || s.cfg.TLS.Enabled || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{Name: "op_session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	auth := s.authenticateAdmin(r)
	if !auth.authenticated {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": false,
			"totp_enabled":  false,
		})
		return
	}
	renewed := s.maybeRenewSession(w, r, auth)
	s.rtMu.RLock()
	totpOn := s.cfg.Web.TOTPEnabled
	user := s.cfg.Web.Username
	s.rtMu.RUnlock()
	resp := map[string]any{
		"authenticated": true,
		"username":      user,
		"totp_enabled":  totpOn,
	}
	if renewed != "" {
		resp["token"] = renewed
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.rtMu.RLock()
		resp := map[string]any{
			"web_enabled":          s.cfg.Web.Enabled,
			"web_username":         s.cfg.Web.Username,
			"telegram_enabled":     s.cfg.Telegram.Enabled,
			"bot_token_set":        s.cfg.Telegram.BotToken != "",
			"admin_chat_ids":       s.cfg.Telegram.AdminChatIDs,
			"public_url":           s.cfg.PublicURL,
			"transport_priority":   s.hub.TransportPriority(),
			"auto_public_base":     s.autoPublicBase,
			"listen":               s.cfg.Listen,
			"daily_report_enabled": s.cfg.DailyReport.IsEnabled(),
			"daily_report_hour":    s.cfg.DailyReport.Hour,
		}
		s.rtMu.RUnlock()
		writeJSON(w, http.StatusOK, resp)

	case http.MethodPut, http.MethodPost:
		var upd SettingsUpdate
		if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := s.UpdateSettings(upd); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp := map[string]any{"ok": true}
		if upd.WebPassword != "" {
			s.rtMu.RLock()
			user := s.cfg.Web.Username
			epoch := s.cfg.Web.SessionEpoch
			s.rtMu.RUnlock()
			tok := security.IssueSessionTokenEpoch(s.sessionSecret, user, sessionTTL, epoch)
			s.setSessionCookie(w, r, tok)
			w.Header().Set(sessionRenewHeader, tok)
			resp["token"] = tok
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) DefaultInstallBaseURL() string {
	s.rtMu.RLock()
	pub := strings.TrimSpace(s.cfg.PublicURL)
	auto := s.autoPublicBase
	listen := s.cfg.Listen
	tlsOn := s.cfg.TLS.Enabled
	s.rtMu.RUnlock()

	if pub != "" {
		return strings.TrimRight(pub, "/")
	}
	if auto != "" {
		return auto
	}
	scheme := "http"
	if tlsOn {
		scheme = "https"
	}
	return scheme + "://" + listen
}

func isSafeHostHeader(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > 255 {
		return false
	}
	return !strings.ContainsAny(h, " \t\r\n/\\'\"`$;|&<>")
}

func (s *Server) resolvePublicBaseURL(r *http.Request) string {
	s.rtMu.RLock()
	pub := strings.TrimSpace(s.cfg.PublicURL)
	tlsOn := s.cfg.TLS.Enabled
	s.rtMu.RUnlock()

	if pub != "" {
		return strings.TrimRight(pub, "/")
	}
	trustedProxy := s.guard != nil && s.guard.IsTrustedRemote(r.RemoteAddr)
	scheme := "http"
	if r.TLS != nil || tlsOn || (trustedProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
		scheme = "https"
	}
	host := r.Host
	if trustedProxy {
		if xfh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); isSafeHostHeader(xfh) {
			host = xfh
		}
	}
	if !isSafeHostHeader(host) {
		return s.DefaultInstallBaseURL()
	}
	return scheme + "://" + strings.TrimRight(host, "/")
}

func baseToWSURL(publicBase string) string {
	if strings.HasPrefix(publicBase, "https://") {
		return "wss://" + strings.TrimPrefix(publicBase, "https://") + "/ws/agent"
	}
	return "ws://" + strings.TrimPrefix(publicBase, "http://") + "/ws/agent"
}

func (s *Server) formatCurlInstallCmd(installURL string) string {
	s.rtMu.RLock()
	hasSelfPin := s.certPin != "" && strings.HasPrefix(installURL, "https://")
	s.rtMu.RUnlock()
	if hasSelfPin {
		return fmt.Sprintf("curl -fsSLk %q | bash", installURL)
	}
	return fmt.Sprintf("curl -fsSL %q | bash", installURL)
}

// ProvisionNode creates a centrally-managed node of type "agent" (机器节点) or "proxy" (代理节点).
// Supports state/city-level regionID (e.g. "US-CA-Los_Angeles") and independent multi-select feature toggles.
func (s *Server) ProvisionNode(nodeID, nodeType, alias string, tags []string, regionIDOrCode, maintMode, proxyURL string, features *config.FeatureToggles, profiles []config.ProfileConfig, baseURL string) (*ProvisionResult, error) {
	nodeType = strings.ToLower(strings.TrimSpace(nodeType))
	if nodeType == "" {
		nodeType = "agent"
	}
	if nodeType != "agent" && nodeType != "proxy" {
		return nil, errors.New("invalid node_type (must be 'proxy' or 'agent')")
	}

	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		rnd, _ := security.GenerateSecretHex(16)
		if len(rnd) > 8 {
			rnd = rnd[:8]
		}
		if nodeType == "proxy" {
			nodeID = "proxy-" + rnd
		} else {
			nodeID = "node-" + rnd
		}
	}
	if !safeNodeIDRegex.MatchString(nodeID) {
		return nil, errors.New("invalid node_id (use 2-40 chars: a-z, 0-9, ., _, -)")
	}
	alias = strings.TrimSpace(alias)
	if alias == "" {
		alias = nodeID
	}

	if nodeType == "proxy" {
		proxyURL = strings.TrimSpace(proxyURL)
		if len(profiles) == 0 && (proxyURL != "" || strings.TrimSpace(regionIDOrCode) != "" || features != nil) {
			np := config.DefaultInitialProfile(regionIDOrCode, maintMode)
			np.ID = "proxy-1"
			np.Name = alias
			np.Egress.Mode = "proxy"
			np.Egress.ProxyURL = proxyURL
			if features != nil {
				np.ApplyFeatures(*features)
			}
			profiles = []config.ProfileConfig{np}
		}
		if len(profiles) > 0 {
			if err := config.ValidateProfiles(profiles); err != nil {
				return nil, err
			}
		}
		if err := s.store.ProvisionNode(s.cfg.TenantID, nodeID, "proxy", alias, tags, "", "", time.Time{}, profiles); err != nil {
			return nil, err
		}
		_ = s.hub.PushConfigSync(nodeID)
		return &ProvisionResult{
			NodeID:   nodeID,
			NodeType: "proxy",
			Alias:    alias,
		}, nil
	}

	// Agent node (机器节点)
	if len(profiles) == 0 && (strings.TrimSpace(regionIDOrCode) != "" || features != nil) {
		np := config.DefaultInitialProfile(regionIDOrCode, maintMode)
		if features != nil {
			np.ApplyFeatures(*features)
		}
		profiles = []config.ProfileConfig{np}
	}
	if len(profiles) > 0 {
		if err := config.ValidateProfiles(profiles); err != nil {
			return nil, err
		}
	}

	nodeSecret, err := security.GenerateSecretHex(32)
	if err != nil {
		return nil, err
	}
	rawToken, err := security.GenerateSecretHex(24)
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := s.store.ProvisionNode(s.cfg.TenantID, nodeID, "agent", alias, tags, nodeSecret, hashInstallToken(rawToken), expiresAt, profiles); err != nil {
		return nil, err
	}
	if baseURL == "" {
		baseURL = s.DefaultInstallBaseURL()
	}
	installURL := fmt.Sprintf("%s/install/%s", strings.TrimRight(baseURL, "/"), rawToken)
	return &ProvisionResult{
		NodeID:         nodeID,
		NodeType:       "agent",
		Alias:          alias,
		InstallURL:     installURL,
		InstallCommand: s.formatCurlInstallCmd(installURL),
		ExpiresAt:      expiresAt,
	}, nil
}

// ReissueInstall generates a fresh one-time install command for an existing agent node (rejected for proxy nodes).
func (s *Server) ReissueInstall(nodeID, baseURL string) (*ProvisionResult, error) {
	nt, err := s.store.GetNodeType(s.cfg.TenantID, nodeID)
	if err != nil {
		return nil, err
	}
	if nt == "proxy" {
		return nil, errors.New("代理节点由中枢直接运行，无需安装命令")
	}
	rawToken, err := security.GenerateSecretHex(24)
	if err != nil {
		return nil, err
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := s.store.ReissueInstallToken(s.cfg.TenantID, nodeID, hashInstallToken(rawToken), expiresAt); err != nil {
		return nil, err
	}
	if baseURL == "" {
		baseURL = s.DefaultInstallBaseURL()
	}
	installURL := fmt.Sprintf("%s/install/%s", strings.TrimRight(baseURL, "/"), rawToken)
	return &ProvisionResult{
		NodeID:         nodeID,
		NodeType:       "agent",
		InstallURL:     installURL,
		InstallCommand: s.formatCurlInstallCmd(installURL),
		ExpiresAt:      expiresAt,
	}, nil
}

func (s *Server) handleProvisionNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID          string                     `json:"node_id"`
		NodeType        string                     `json:"node_type"`
		Alias           string                     `json:"alias"`
		Tags            []string                   `json:"tags"`
		RegionID        string                     `json:"region_id"`
		DefaultRegion   string                     `json:"default_region"`
		MaintenanceMode string                     `json:"maintenance_mode"`
		ProxyURL        string                     `json:"proxy_url"`
		Features        *config.FeatureToggles     `json:"features,omitempty"`
		Profiles        []config.ProfileConfig     `json:"profiles"`
		Capabilities    *protocol.NodeCapabilities `json:"capabilities,omitempty"`
		ProtectedLock   bool                       `json:"protected_lock"`
		StrictWhitelist bool                       `json:"strict_whitelist"`
		DriveRootDir    string                     `json:"drive_root_dir"`
		SSHPort         int                        `json:"ssh_port"`
		SSHUser         string                     `json:"ssh_user"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	reg := strings.TrimSpace(req.RegionID)
	if reg == "" {
		reg = strings.TrimSpace(req.DefaultRegion)
	}
	nodeTypeNorm := strings.ToLower(strings.TrimSpace(req.NodeType))
	var caps protocol.NodeCapabilities
	if nodeTypeNorm != "proxy" {
		caps = protocol.NodeCapabilities{IPCare: true, ShellPilot: true}
		if req.Capabilities != nil {
			caps = *req.Capabilities
		}
		if req.ProtectedLock {
			caps.Firewall = false
			caps.ProxyDeploy = false
			caps.Mesh = false
		}
	}
	provReg := reg
	provMode := req.MaintenanceMode
	provFeatures := req.Features
	provProfiles := req.Profiles
	if nodeTypeNorm != "proxy" && !caps.IPCare {
		// User explicitly disabled IP Care during deployment: do not create any default IP Care profile.
		provReg = ""
		provMode = ""
		provFeatures = nil
		provProfiles = nil
	}
	res, err := s.ProvisionNode(req.NodeID, req.NodeType, req.Alias, req.Tags, provReg, provMode, req.ProxyURL, provFeatures, provProfiles, s.resolvePublicBaseURL(r))
	if err != nil {
		http.Error(w, "provision failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	if res.NodeType == "agent" {
		tier := caps.PrivilegeTier()
		_ = s.store.SetNodeCapabilities(s.cfg.TenantID, res.NodeID, caps, req.ProtectedLock, tier, req.SSHPort, req.SSHUser)
		res.PrivilegeTier = tier

		if caps.Mesh && s.ipam != nil {
			if meshIP, err := s.ipam.Allocate(res.NodeID); err == nil {
				_ = s.store.UpsertMeshNode(storage.MeshNodeRecord{
					NodeID: res.NodeID, Enabled: true, MeshIP: meshIP, Role: "peer", ListenPort: s.cfg.Mesh.DefaultListenPort, Status: "stopped",
				})
				res.MeshIP = meshIP
			}
		}
		if caps.Firewall {
			_ = s.store.SaveFirewallPolicy(storage.FirewallPolicyRecord{
				NodeID:          res.NodeID,
				TakeoverEnabled: true,
				StrictWhitelist: false, // Strict whitelist must only be turned on explicitly after verifying access & exemptions
				PublicPorts:     []protocol.FirewallPortRule{},
				Sensors:         protocol.FirewallSensorsConfig{SSH: true, PortScan: true},
				State:           "inactive",
			})
		}
		if caps.Drive {
			root := strings.TrimSpace(req.DriveRootDir)
			if root == "" {
				root = "/srv/omnipulse-drive"
			}
			_ = s.store.UpsertDriveInstance(storage.DriveInstanceRecord{
				NodeID: res.NodeID, Enabled: true, RootDir: root, WebDAVEnabled: true, Status: "stopped",
			})
		}
	}
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleRegions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(config.RawRegionCatalogJSON())
}

// handleProxyTest tests live proxy connectivity, latency, and exit IP/Geo right from the Add/Edit Node modal.
func (s *Server) handleProxyTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ProxyURL string `json:"proxy_url"`
		TestURL  string `json:"test_url,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	proxyURL := strings.TrimSpace(req.ProxyURL)
	if proxyURL == "" || !strings.Contains(proxyURL, "://") {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "请填写完整的代理地址（如 socks5h://user:pass@ip:port 或 http://...）"})
		return
	}
	if _, err := security.ValidateProxyURL(proxyURL, false); err != nil {
		if s.guard != nil {
			c := s.guard.ExtractClient(r)
			s.guard.RecordEvent(security.GuardEvent{IP: c.IP, DeviceID: c.DeviceID, DeviceLabel: c.DeviceLabel, Method: r.Method, Path: r.URL.Path, Category: "ssrf", Severity: "high", Action: "blocked", Detail: "拦截内网/保留代理地址测试: " + err.Error()})
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "禁止探测回环/内网/云元数据代理地址: " + err.Error()})
		return
	}

	dialer := egress.NewDialer(config.EgressConfig{
		Mode:     "proxy",
		ProxyURL: proxyURL,
	}, 9*time.Second)
	client := dialer.HTTPClient(9 * time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	endpoints := []string{
		"https://ipinfo.io/json",
		"https://api.ip.sb/geoip",
		"http://ip-api.com/json/?fields=status,countryCode,city,isp,query",
	}
	if tu := strings.TrimSpace(req.TestURL); tu != "" {
		if _, err := security.ValidateExternalURL(tu, false); err != nil {
			if s.guard != nil {
				c := s.guard.ExtractClient(r)
				s.guard.RecordEvent(security.GuardEvent{IP: c.IP, DeviceID: c.DeviceID, DeviceLabel: c.DeviceLabel, Method: r.Method, Path: r.URL.Path, Category: "ssrf", Severity: "high", Action: "blocked", Detail: "拦截内网测试目标 URL: " + err.Error()})
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "禁止探测内网/保留目标 URL: " + err.Error()})
			return
		}
		endpoints = []string{tu}
	}

	var lastErr string
	for _, ep := range endpoints {
		t0 := time.Now()
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		httpReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0 Safari/537.36")
		resp, err := client.Do(httpReq)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		var parsed map[string]any
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&parsed)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		rtt := time.Since(t0).Milliseconds()
		str := func(keys ...string) string {
			for _, k := range keys {
				if v, ok := parsed[k].(string); ok && strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			}
			return ""
		}
		ip := str("ip", "query")
		country := str("country", "country_code", "countryCode")
		city := str("city")
		org := str("org", "organization", "isp")
		if ip == "" {
			lastErr = "empty ip response"
			continue
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"latency_ms": rtt,
			"ip":         ip,
			"country":    country,
			"city":       city,
			"org":        org,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    false,
		"error": lastErr,
	})
}

// handleToggleFeature flips a single independent capability chip live from the outer Fleet table or Bot.
func (s *Server) handleToggleFeature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID    string `json:"node_id"`
		ProfileID string `json:"profile_id"`
		Feature   string `json:"feature"`
		Enabled   bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
		http.Error(w, "node_id and feature required", http.StatusBadRequest)
		return
	}
	alias, tags, _, profs, err := s.store.GetNodeConfig(s.cfg.TenantID, req.NodeID)
	if err != nil {
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	if len(profs) == 0 {
		nt, _ := s.store.GetNodeType(s.cfg.TenantID, req.NodeID)
		np := config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")
		if nt == "proxy" {
			np.ID = "proxy-1"
			np.Name = alias
			np.Egress.Mode = "proxy"
		}
		profs = []config.ProfileConfig{np}
	}
	applyFeat := func(p *config.ProfileConfig) bool {
		switch req.Feature {
		case "google_remediation":
			p.Maintenance.GoogleRemediation = config.BoolPtr(req.Enabled)
			if p.Maintenance.AnyActive() {
				p.Maintenance.Enabled = true
				p.Maintenance.Mode = "adaptive"
			} else {
				p.Maintenance.Enabled = false
				p.Maintenance.Mode = "monitor_only"
			}
		case "ip_maintenance":
			p.Maintenance.IPMaintenance = config.BoolPtr(req.Enabled)
			if p.Maintenance.AnyActive() {
				p.Maintenance.Enabled = true
				p.Maintenance.Mode = "adaptive"
			} else {
				p.Maintenance.Enabled = false
				p.Maintenance.Mode = "monitor_only"
			}
		case "scheduled_probe":
			p.Probe.Enabled = req.Enabled
		case "dns_check":
			p.Probe.EnableDNSCheck = req.Enabled
		case "watch_ip_change":
			p.Probe.WatchIPChange = req.Enabled
		default:
			return false
		}
		return true
	}

	if req.ProfileID == "" {
		for i := range profs {
			if !applyFeat(&profs[i]) {
				http.Error(w, "unknown feature: "+req.Feature, http.StatusBadRequest)
				return
			}
		}
	} else {
		targetIdx := 0
		for i := range profs {
			if profs[i].ID == req.ProfileID {
				targetIdx = i
				break
			}
		}
		if !applyFeat(&profs[targetIdx]) {
			http.Error(w, "unknown feature: "+req.Feature, http.StatusBadRequest)
			return
		}
	}
	rev, err := s.store.UpdateNodeConfig(s.cfg.TenantID, req.NodeID, alias, tags, profs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.hub.PushConfigSync(req.NodeID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"revision": rev,
		"feature":  req.Feature,
		"enabled":  req.Enabled,
	})
}

func (s *Server) handleReissueInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.NodeID) == "" {
		http.Error(w, "node_id required", http.StatusBadRequest)
		return
	}
	res, err := s.ReissueInstall(req.NodeID, s.resolvePublicBaseURL(r))
	if err != nil {
		if strings.Contains(err.Error(), "无需安装命令") {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Error(w, "node not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	rawToken := strings.TrimPrefix(r.URL.Path, "/install/")
	rawToken = strings.TrimSpace(strings.Split(rawToken, "/")[0])
	if len(rawToken) < 32 {
		http.Error(w, "404 Invalid Install Token", http.StatusNotFound)
		return
	}
	nodeID, nodeSecret, ok, err := s.store.ValidateInstallToken(s.cfg.TenantID, hashInstallToken(rawToken), time.Now().UTC())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "#!/bin/sh\necho '❌ 安装令牌无效、已过期或已被使用，请在中枢面板或 Bot 重新签发。' >&2\nexit 1\n", http.StatusGone)
		return
	}
	baseURL := s.resolvePublicBaseURL(r)
	s.rtMu.RLock()
	pin := s.certPin
	s.rtMu.RUnlock()
	tier := "nonroot"
	if n, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID); err == nil {
		if n.PrivilegeTier != "" {
			tier = n.PrivilegeTier
		}
		if tier != "managed" && n.Capabilities.RequiresManagedPrivilege() {
			tier = "managed"
		}
	}
	amd64SHA, _ := security.FileSHA256Hex(filepath.Join(s.cfg.ReleasesDir, "omnipulse-linux-amd64"))
	arm64SHA, _ := security.FileSHA256Hex(filepath.Join(s.cfg.ReleasesDir, "omnipulse-linux-arm64"))
	script := renderInstallScript(baseURL, baseToWSURL(baseURL), nodeID, nodeSecret, pin, tier, amd64SHA, arm64SHA, rawToken)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(script))
}

func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/dl/")
	artifacts := []string{
		"omnipulse-linux-amd64",
		"omnipulse-linux-arm64",
		"easytier-linux-amd64",
		"easytier-linux-arm64",
		"easytier-cli-linux-amd64",
		"easytier-cli-linux-arm64",
		"sing-box-linux-amd64",
		"sing-box-linux-arm64",
		"caddy-linux-amd64",
		"caddy-linux-arm64",
		"shellpilot-linux-amd64",
		"shellpilot-linux-arm64",
	}
	allowed := map[string]bool{"checksums.sha256": true}
	for _, a := range artifacts {
		allowed[a] = true
	}
	if !allowed[name] {
		http.Error(w, "404 Not Found", http.StatusNotFound)
		return
	}
	if name == "checksums.sha256" {
		var sb strings.Builder
		seen := make(map[string]bool)
		for _, a := range artifacts {
			full := filepath.Join(s.cfg.ReleasesDir, a)
			if sum, err := security.FileSHA256Hex(full); err == nil && sum != "" {
				sb.WriteString(sum + "  " + a + "\n")
				seen[a] = true
			}
		}
		if raw, err := os.ReadFile(filepath.Join(s.cfg.ReleasesDir, "checksums.sha256")); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) >= 2 && !seen[filepath.Base(strings.TrimPrefix(fields[1], "*"))] {
					sb.WriteString(strings.TrimSpace(line) + "\n")
				}
			}
		}
		if sb.Len() == 0 {
			http.Error(w, "checksums.sha256 not found on master", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	fullPath := filepath.Join(s.cfg.ReleasesDir, name)
	if _, err := os.Stat(fullPath); err != nil {
		http.Error(w, "binary artifact not found on master (run `make build-all`)", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, fullPath)
}

func (s *Server) handleNodeConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		nodeType, err := s.store.GetNodeType(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		alias, tags, rev, profs, err := s.store.GetNodeConfig(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"node_id":   nodeID,
			"node_type": nodeType,
			"alias":     alias,
			"tags":      tags,
			"revision":  rev,
			"profiles":  profs,
		})

	case http.MethodPut, http.MethodPost:
		var req struct {
			NodeID   string                 `json:"node_id"`
			Alias    string                 `json:"alias"`
			Tags     []string               `json:"tags"`
			Profiles []config.ProfileConfig `json:"profiles"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.NodeID) == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		if len(req.Profiles) > 0 {
			if err := config.ValidateProfiles(req.Profiles); err != nil {
				http.Error(w, "invalid profiles: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		nodeType, _ := s.store.GetNodeType(s.cfg.TenantID, req.NodeID)
		newRev, err := s.store.UpdateNodeConfig(s.cfg.TenantID, req.NodeID, req.Alias, req.Tags, req.Profiles)
		if err != nil {
			http.Error(w, "update failed: "+err.Error(), http.StatusNotFound)
			return
		}
		pushed := true
		syncMsg := "pushed live via WSS"
		if nodeType == "proxy" {
			syncMsg = "proxy node synced locally"
		}
		if err := s.hub.PushConfigSync(req.NodeID); err != nil {
			pushed = false
			syncMsg = err.Error()
		}
		if nodeType != "proxy" {
			go s.hub.SyncNodeToShellPilot(req.NodeID)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"revision":     newRev,
			"pushed_live":  pushed,
			"sync_message": syncMsg,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func filterIPCareNodes(nodes []storage.NodeRecord) []storage.NodeRecord {
	out := make([]storage.NodeRecord, 0, len(nodes))
	for _, n := range nodes {
		if n.IsIPCareEnabled() {
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	allNodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ipCareScope := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare")
	nodes := allNodes
	var excludedIDs []string
	if ipCareScope {
		nodes = make([]storage.NodeRecord, 0, len(allNodes))
		for _, n := range allNodes {
			if n.IsIPCareEnabled() {
				nodes = append(nodes, n)
			} else {
				excludedIDs = append(excludedIDs, n.ID)
			}
		}
	}
	online, profiles, cnLocked, highRisk := 0, 0, 0, 0
	for _, n := range nodes {
		if n.Status == "online" {
			online++
		}
		for _, p := range n.Profiles {
			profiles++
			if strings.EqualFold(p.LatestGoogleRegion, "CN") {
				cnLocked++
			}
			if p.LatestRiskScore >= s.cfg.AlertRules.RiskScoreHigh {
				highRisk++
			}
		}
	}
	alertsTotal, maintOK, maintBlocked := s.store.CountStats(s.cfg.TenantID)
	if ipCareScope && len(excludedIDs) > 0 {
		alertsTotal = s.store.CountAlertsExcludingNodes(s.cfg.TenantID, excludedIDs)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"master_version":      s.BuildVersion(),
		"nodes_total":         len(nodes),
		"nodes_online":        online,
		"profiles_total":      profiles,
		"cn_locked_profiles":  cnLocked,
		"high_risk_profiles":  highRisk,
		"alerts_total":        alertsTotal,
		"maintenance_ok":      maintOK,
		"maintenance_blocked": maintBlocked,
	})
}

// DeleteNodeWithUninstall removes a node from Master (preserving permanent daily_reports)
// and, for online agent nodes when uninstall=true, dispatches CmdSelfUninstall first.
func (s *Server) DeleteNodeWithUninstall(nodeID string, uninstall bool) (uninstallSent bool, err error) {
	if uninstall {
		if nt, gErr := s.store.GetNodeType(s.cfg.TenantID, nodeID); gErr == nil && nt != "proxy" {
			if sErr := s.hub.SendCommand(nodeID, protocol.CommandPayload{Action: protocol.CmdSelfUninstall}); sErr == nil {
				uninstallSent = true
				time.Sleep(400 * time.Millisecond)
			}
		}
	}
	s.localRunner.RemoveNode(nodeID)
	s.hub.DeleteNodeFromShellPilot(nodeID)
	_ = s.store.DeleteDriveMountByNodeID(nodeID)
	if err := s.store.DeleteNode(s.cfg.TenantID, nodeID); err != nil {
		return uninstallSent, err
	}
	return uninstallSent, nil
}

func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		if nodeID == "" {
			http.Error(w, "node_id required", http.StatusBadRequest)
			return
		}
		uninstall := r.URL.Query().Get("uninstall") != "0"
		sent, err := s.DeleteNodeWithUninstall(nodeID, uninstall)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": nodeID, "uninstall_sent": sent})
		return
	}
	tag := r.URL.Query().Get("tag")
	nodes, err := s.store.ListNodes(s.cfg.TenantID, tag)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare") {
		nodes = filterIPCareNodes(nodes)
	}
	s.hub.EnrichNodesWithLiveTasks(nodes)
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	profileID := r.URL.Query().Get("profile_id")
	if nodeID == "" || profileID == "" {
		http.Error(w, "node_id and profile_id required", http.StatusBadRequest)
		return
	}
	pts, err := s.store.GetAttributionTimeline(s.cfg.TenantID, nodeID, profileID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

func (s *Server) handleSnapshots(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node_id")
	profileID := r.URL.Query().Get("profile_id")
	if nodeID == "" || profileID == "" {
		http.Error(w, "node_id and profile_id required", http.StatusBadRequest)
		return
	}
	snaps, err := s.store.ListSnapshots(s.cfg.TenantID, nodeID, profileID, 30)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, snaps)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	alerts, err := s.store.ListAlerts(s.cfg.TenantID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare") {
		if allNodes, nErr := s.store.ListNodes(s.cfg.TenantID, ""); nErr == nil {
			excluded := make(map[string]bool)
			for _, n := range allNodes {
				if !n.IsIPCareEnabled() {
					excluded[n.ID] = true
				}
			}
			if len(excluded) > 0 {
				filtered := alerts[:0]
				for _, a := range alerts {
					if !excluded[a.NodeID] {
						filtered = append(filtered, a)
					}
				}
				alerts = filtered
			}
		}
	}
	writeJSON(w, http.StatusOK, alerts)
}

func (s *Server) handleCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID    string            `json:"node_id"`
		Tag       string            `json:"tag"`
		ProfileID string            `json:"profile_id"`
		Action    string            `json:"action"`
		Params    map[string]string `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if protocol.CommandAction(req.Action) == protocol.CmdSelfUpdate {
		sent, failed, uErr := s.TriggerAgentsSelfUpdate(req.NodeID)
		if uErr != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": uErr.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": sent, "failed": failed, "target_version": s.BuildVersion()})
		return
	}
	cmd := protocol.CommandPayload{
		Action:    protocol.CommandAction(req.Action),
		ProfileID: req.ProfileID,
		Params:    req.Params,
	}
	if req.NodeID != "" {
		if err := s.hub.SendCommand(req.NodeID, cmd); err != nil {
			// Return 409 Conflict instead of 502 Bad Gateway so Cloudflare Tunnel does NOT hijack JSON into an HTML 502 error page!
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": 1})
		return
	}
	sent, failed, err := s.hub.BatchCommand(req.Tag, cmd)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sent": sent, "failed": failed})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(r.URL.Query().Get("format"))
	nodes, err := s.store.ListNodes(s.cfg.TenantID, r.URL.Query().Get("tag"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("scope")), "ipcare") {
		nodes = filterIPCareNodes(nodes)
	}
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="geopulse-fleet.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"node_id", "node_type", "alias", "status", "profile_id", "egress_mode", "current_ip", "region", "state", "risk_score", "google_region", "captcha", "dns_aligned"})
		for _, n := range nodes {
			for _, p := range n.Profiles {
				_ = cw.Write([]string{
					n.ID, n.NodeType, n.Alias, n.Status, p.ID, p.EgressMode, p.CurrentIP, p.RegionCode,
					p.State, fmt.Sprintf("%d", p.LatestRiskScore), p.LatestGoogleRegion,
					fmt.Sprintf("%v", p.LatestCaptcha), fmt.Sprintf("%v", p.LatestDNSAligned),
				})
			}
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="geopulse-fleet.json"`)
	writeJSON(w, http.StatusOK, nodes)
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	s.rtMu.Lock()
	s.runCtx = ctx
	s.hub.StartThreatFeedLoop(ctx)
	s.startExpiredBlacklistReaper(ctx)
	s.rtMu.Unlock()

	// Auto-detect host public IPv4 in background so Bot `/add` works without ever asking for public_url.
	pubIP := ""
	if s.cfg.PublicURL == "" {
		detCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		pubIP = security.DetectPublicIPv4(detCtx)
		cancel()
		if pubIP != "" {
			_, port, _ := net.SplitHostPort(s.cfg.Listen)
			scheme := "http"
			if s.cfg.TLS.Enabled || s.cfg.TLS.AutoSelfSigned {
				scheme = "https"
			}
			s.rtMu.Lock()
			s.autoPublicBase = fmt.Sprintf("%s://%s:%s", scheme, pubIP, port)
			s.rtMu.Unlock()
			s.logger.Info("auto-detected master public endpoint", "url", s.autoPublicBase)
		}
	}

	// Auto-generate self-signed TLS cert & compute SHA256 pin if enabled
	if s.cfg.TLS.Enabled && s.cfg.TLS.AutoSelfSigned {
		pin, err := security.EnsureSelfSignedCert(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile, pubIP)
		if err != nil {
			return fmt.Errorf("auto self-signed cert failed: %w", err)
		}
		s.rtMu.Lock()
		s.certPin = pin
		s.rtMu.Unlock()
		s.logger.Info("auto self-signed TLS ready with cert pinning", "sha256", pin[:16]+"...")
	}

	s.localRunner.Start(ctx)
	if s.shouldStartEmbeddedShellPilot() {
		s.hub.WarmupSSHTunnelBridges()
		s.shellPilotEngine.Start(ctx)
	}
	go s.hub.RunLivenessLoop(ctx)
	go s.hub.RunTransportProberLoop(ctx)
	go s.RunDailyReportScheduler(ctx)
	go s.RunSiteCertAutoRenewLoop(ctx)
	go s.RunDynamicWhitelistLoop(ctx)

	s.rtMu.Lock()
	s.restartTelegramLocked()
	s.rtMu.Unlock()

	httpSrv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("geopulse master listening", "addr", s.cfg.Listen, "tls", s.cfg.TLS.Enabled, "web", s.IsWebEnabled(), "telegram", s.IsTelegramEnabled())
		var err error
		if s.cfg.TLS.Enabled {
			err = httpSrv.ListenAndServeTLS(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		s.rtMu.Lock()
		if s.tgCancel != nil {
			s.tgCancel()
		}
		s.rtMu.Unlock()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.hub.CloseAll()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func int64SliceEqual(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) refreshGuardDynamicNodeIPs() {
	if s.guard == nil || s.store == nil {
		return
	}
	seen := make(map[string]struct{})
	ips := make([]string, 0, 16)
	addIP := func(raw string) {
		ip := canonicalIP(raw)
		if ip == "" {
			return
		}
		if _, ok := seen[ip]; ok {
			return
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	if nodes, err := s.store.ListNodes(s.cfg.TenantID, ""); err == nil {
		for _, n := range nodes {
			addIP(n.PublicIPv4)
			addIP(n.PublicIPv6)
			for _, dip := range n.DetectedIPs {
				addIP(dip)
			}
		}
	}
	if meshList, err := s.store.ListMeshNodes(); err == nil {
		for _, m := range meshList {
			addIP(m.MeshIP)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsUnspecified() {
				addIP(ipn.IP.String())
			}
		}
	}
	s.guard.SetDynamicNodeIPs(ips)
}

func (s *Server) refreshGuardFirewallMemory() {
	if s.guard == nil || s.store == nil { return }
	if purged, err := s.store.PurgeOrphanFirewallGuardBans(); err == nil && purged > 0 {
		_ = s.guard.Reload()
	}
	fwBL, _, err := s.store.ListFirewallBlacklist(true)
	if err != nil { return }
	cidrs := make([]string, 0, len(fwBL))
	for _, b := range fwBL {
		cidrs = append(cidrs, b.CIDR)
	}
	s.guard.SetFirewallMemoryBlacklist(cidrs)
}

func (s *Server) isBehindTrustedProxy(r *http.Request) bool {
	if s.guard == nil || r == nil || !s.guard.IsTrustedRemote(r.RemoteAddr) {
		return false
	}
	return strings.TrimSpace(r.Header.Get("CF-Connecting-IP")) != "" ||
		strings.TrimSpace(r.Header.Get("CF-Ray")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Real-IP")) != ""
}

// rejectBlockedRequest exposes ZERO diagnostic details to blocked visitors:
// - Direct connections: hijacks and immediately closes the TCP socket (Nginx 444 style: browser cannot load page).
// - Behind Cloudflare Tunnel / reverse proxy: returns an empty 0-byte 403 (no text leak, no Cloudflare 502 retry storm).
func (s *Server) rejectBlockedRequest(w http.ResponseWriter, r *http.Request) {
	if !s.isBehindTrustedProxy(r) {
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil && conn != nil {
				_ = conn.Close()
				return
			}
		}
	}
	w.Header().Del("Content-Type")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusForbidden)
}

func (s *Server) initialSyncSecurityAndFirewall() {
	if s.guard == nil || s.store == nil { return }
	s.store.NormalizeFirewallBlacklistReasons()
	_, _ = s.store.SyncGuardBansPermanentFromFirewall()
	_ = s.store.PurgeBulkFirewallGuardBans()
	_, _ = s.store.PurgeOrphanFirewallGuardBans()
	s.refreshGuardDynamicNodeIPs()
	if fwWL, err := s.store.ListFirewallWhitelist(""); err == nil {
		for _, w := range fwWL {
			if (w.Scope == "global" || w.Scope == "") && (w.EntryType == "" || w.EntryType == "static") {
				s.guard.SyncWhitelistFromFirewallNoReload("add", w.CIDR, w.Remark)
			}
		}
	}
	s.refreshGuardDynamicWhitelist()
	if secWL, err := s.store.ListGuardWhitelist(); err == nil {
		for _, w := range secWL { _ = s.store.AddFirewallWhitelist("global", w.CIDR, w.Remark, true) }
	}
	_ = s.guard.Reload()
	if fwBL, _, err := s.store.ListFirewallBlacklist(true); err == nil {
		cidrs := make([]string, 0, len(fwBL))
		mirrored := 0
		for _, b := range fwBL {
			cidrs = append(cidrs, b.CIDR)
			if strings.HasPrefix(b.Reason, "feed:") || b.Reason == "batch_import" || mirrored >= 200 {
				continue
			}
			ttlMin := 0
			perm := b.ExpiresAt == nil
			if b.ExpiresAt != nil {
				rem := int(time.Until(*b.ExpiresAt).Minutes())
				if rem <= 0 { continue }
				ttlMin = rem
			}
			s.guard.SyncBanFromFirewallNoReload(b.CIDR, b.Reason, ttlMin, perm)
			mirrored++
		}
		s.guard.SetFirewallMemoryBlacklist(cidrs)
		if mirrored > 0 {
			_ = s.guard.Reload()
		}
	}
	// One-time upgrade sync: if security_guard_policy has never explicitly saved `strict_whitelist`
	// and the Master host node already has Firewall Strict Whitelist ON (with a non-empty whitelist),
	// automatically enable Web Guard Strict Whitelist so Cloudflare Tunnel / reverse proxy is protected too.
	if rawPol, ok, _ := s.store.GetKV("security_guard_policy"); !ok || !strings.Contains(rawPol, `"strict_whitelist"`) {
		if secWL, err := s.store.ListGuardWhitelist(); err == nil && len(secWL) > 0 {
			if policies, err := s.store.ListFirewallPolicies(); err == nil {
				for _, fp := range policies {
					if fp.TakeoverEnabled && fp.StrictWhitelist && s.isMasterHostNode(fp.NodeID) {
						pol := s.guard.Policy()
						pol.StrictWhitelist = true
						_, _ = s.guard.UpdatePolicy(pol)
						break
					}
				}
			}
		}
	}
}

func canonicalIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap().String()
	}
	return s
}

func (s *Server) isClusterOrLocalIP(ip string) bool {
	target := canonicalIP(ip)
	if target == "" {
		return false
	}
	if s.hub != nil && s.hub.IsConnectedAgentIP(target) {
		return true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && canonicalIP(ipn.IP.String()) == target {
				return true
			}
		}
	}
	if s.store != nil {
		if nodes, err := s.store.ListNodes(s.cfg.TenantID, ""); err == nil {
			for _, n := range nodes {
				if canonicalIP(n.PublicIPv4) == target || canonicalIP(n.PublicIPv6) == target {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) isMasterHostNode(nodeID string) bool {
	if s.store == nil || strings.TrimSpace(nodeID) == "" {
		return false
	}
	node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
	if err != nil || node == nil {
		return false
	}
	localIPs := make(map[string]bool)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil {
				localIPs[ipn.IP.String()] = true
			}
		}
	}
	if ip4 := strings.TrimSpace(node.PublicIPv4); ip4 != "" && localIPs[ip4] {
		return true
	}
	if ip6 := strings.TrimSpace(node.PublicIPv6); ip6 != "" && localIPs[ip6] {
		return true
	}
	if host, err := os.Hostname(); err == nil && host != "" && node.SysMetrics != nil && strings.EqualFold(strings.TrimSpace(node.SysMetrics.Hostname), strings.TrimSpace(host)) {
		return true
	}
	return false
}

// ensureClientWhitelisted guarantees enabling Strict Whitelist never locks out the current admin.
func (s *Server) ensureClientWhitelisted(r *http.Request, remark string) string {
	if s.guard == nil || r == nil {
		return ""
	}
	ci := s.guard.ExtractClient(r)
	ip := strings.TrimSpace(ci.IP)
	if ip == "" {
		return ""
	}
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsLoopback() {
		return ""
	}
	if s.guard.IsWhitelisted(ip) {
		return ip
	}
	if remark == "" {
		remark = "开启严格白名单自动加白当前 IP"
	}
	_, _ = s.guard.AddWhitelist(ip, remark, ci)
	return ip
}

func resolveInitialWebView(urlPath string) (view string, title string) {
	titles := map[string]string{
		"nodes":     "节点",
		"processes": "进程管理",
		"docker":    "容器管理",
		"sites":     "网站托管",
		"mesh":      "私有组网",
		"firewall":  "防火墙联防",
		"proxy":     "代理协议",
		"drive":     "多机网盘",
		"ipcare":    "IP 养护",
		"terminal":  "SSH 终端",
		"settings":  "系统设置",
	}
	trimmed := strings.Trim(path.Clean("/"+urlPath), "/")
	if trimmed == "" || trimmed == "index.html" {
		return "nodes", titles["nodes"]
	}
	parts := strings.Split(trimmed, "/")
	p0 := parts[0]
	p1 := ""
	if len(parts) > 1 {
		p1 = parts[1]
	}
	switch p0 {
	case "security":
		return "settings", titles["settings"]
	case "settings":
		switch p1 {
		case "shellpilot":
			return "terminal", titles["terminal"]
		case "notifications", "telegram":
			return "ipcare", titles["ipcare"]
		default:
			return "settings", titles["settings"]
		}
	default:
		if t, ok := titles[p0]; ok {
			return p0, t
		}
		return "nodes", titles["nodes"]
	}
}

func (s *Server) renderIndexHTML(raw []byte, urlPath string) []byte {
	theme := s.cfg.Web.DefaultTheme
	mode := s.cfg.Web.DefaultMode
	if s.store != nil {
		if t, ok, _ := s.store.GetKV("ui_theme"); ok && strings.TrimSpace(t) != "" {
			theme = strings.TrimSpace(t)
		}
		if m, ok, _ := s.store.GetKV("ui_mode"); ok && strings.TrimSpace(m) != "" {
			mode = strings.TrimSpace(m)
		}
	}
	switch theme {
	case "amber", "cobalt", "emerald", "violet", "mono":
	default:
		theme = "amber"
	}
	switch mode {
	case "dark", "light", "system":
	default:
		mode = "dark"
	}
	resolvedMode := "dark"
	if mode == "light" {
		resolvedMode = "light"
	}

	view, title := resolveInitialWebView(urlPath)
	html := string(raw)
	html = strings.Replace(
		html,
		`data-theme="amber" data-mode="dark" data-resolved-mode="dark"`,
		fmt.Sprintf(`data-theme="%s" data-mode="%s" data-resolved-mode="%s"`, theme, mode, resolvedMode),
		1,
	)
	html = strings.Replace(
		html,
		`<title>OmniPulse — 个人多机基础设施中枢</title>`,
		fmt.Sprintf(`<title>OmniPulse — %s</title>`, title),
		1,
	)
	html = strings.Replace(
		html,
		`<strong id="mobileViewTitle">OmniPulse</strong>`,
		fmt.Sprintf(`<strong id="mobileViewTitle">%s</strong>`, title),
		1,
	)
	navNeedle := fmt.Sprintf(`<a class="nav-btn" href="/%s" data-view="%s"`, view, view)
	navRepl := fmt.Sprintf(`<a class="nav-btn active" href="/%s" data-view="%s"`, view, view)
	html = strings.Replace(html, navNeedle, navRepl, 1)

	swatchNeedle := fmt.Sprintf(`<button class="swatch" data-theme-pick="%s"`, theme)
	swatchRepl := fmt.Sprintf(`<button class="swatch active" data-theme-pick="%s"`, theme)
	html = strings.Replace(html, swatchNeedle, swatchRepl, 1)

	return []byte(html)
}

func (s *Server) hasValidInstallToken(rawToken string) bool {
	tok := strings.TrimSpace(rawToken)
	if len(tok) < 32 || s.store == nil {
		return false
	}
	_, _, ok, err := s.store.ValidateInstallToken(s.cfg.TenantID, hashInstallToken(tok), time.Now().UTC())
	return err == nil && ok
}

func (s *Server) rememberTempInstallDLIP(ip string) {
	key := strings.TrimSpace(ip)
	if key == "" {
		return
	}
	now := time.Now().UTC()
	s.installDLMu.Lock()
	if s.installDLIPs == nil {
		s.installDLIPs = make(map[string]time.Time)
	}
	for k, exp := range s.installDLIPs {
		if now.After(exp) {
			delete(s.installDLIPs, k)
		}
	}
	s.installDLIPs[key] = now.Add(10 * time.Minute)
	s.installDLMu.Unlock()
}

func (s *Server) isTempInstallDLIP(ip string) bool {
	key := strings.TrimSpace(ip)
	if key == "" {
		return false
	}
	now := time.Now().UTC()
	s.installDLMu.Lock()
	defer s.installDLMu.Unlock()
	exp, ok := s.installDLIPs[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.installDLIPs, key)
		return false
	}
	return true
}

func setStaticContentType(w http.ResponseWriter, ext string) {
	switch ext {
	case ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	case ".webmanifest":
		w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
}

func writeMaybeGzip(w http.ResponseWriter, r *http.Request, data []byte) {
	w.Header().Add("Vary", "Accept-Encoding")
	if len(data) >= 512 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err != nil {
			_, _ = w.Write(data)
			return
		}
		_, _ = io.Writer(gz).Write(data)
		_ = gz.Close()
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
