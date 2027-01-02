package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/mesh"
	"github.com/HANLINGVABCN/omnipulse/internal/metrics"
	"github.com/HANLINGVABCN/omnipulse/internal/notifier"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sshengine"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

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

	sshEngine          *sshengine.Engine
	guard              *security.AccessGuard
	metricsAlertEngine *MetricsAlertEngine
	serviceHealth      *ServiceHealthMonitor
	backupCenter       *BackupCenter

	usedTOTPMu sync.Mutex
	usedTOTP   map[string]time.Time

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

	transferMu       sync.Mutex
	transferJobs     map[string]*driveTransferJob
	transferReserved map[string]map[string]int
	transferPlanMus  map[string]*sync.Mutex
	shelfMu          sync.Mutex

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

	guard := security.NewAccessGuard(store)
	s := &Server{
		cfg:           cfg,
		store:         store,
		hub:           hub,
		ipam:          ipam,
		localRunner:   localRunner,
		logger:        logger,
		mux:           http.NewServeMux(),
		sessionSecret: sessSecret,
		subToken:      subTok,
		certPin:       cfg.AgentCertSHA256,
		guard:         guard,
		usedTOTP:      make(map[string]time.Time),
		installDLIPs:  make(map[string]time.Time),
	}
	s.sshEngine = s.newNativeSSHEngine()
	s.metricsAlertEngine = NewMetricsAlertEngine(s)
	s.serviceHealth = NewServiceHealthMonitor(s)
	s.backupCenter = NewBackupCenter(s)
	hub.SetOnMetricsSample(s.metricsAlertEngine.OnMetricsSample)
	hub.SetPublicBaseURLProvider(s.DefaultInstallBaseURL)
	guard.SetOnAutoBanIP(func(ip, reason string, ttlMin int, permanent bool) {
		checkIP := ip
		if idx := strings.IndexByte(checkIP, '/'); idx > 0 {
			checkIP = checkIP[:idx]
		}
		if _, err := security.ValidatePublicIP(checkIP); err != nil {
			return
		}
		isManual := reason == "manual" || reason == "master_manual_ban"
		if isManual {
			if s.guard != nil && (s.guard.IsWhitelisted(checkIP) || s.guard.OverlapsWhitelist(ip)) {
				return
			}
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
			if remark == "" {
				remark = "网站安全白名单同步"
			}
			_ = s.store.AddFirewallWhitelist("global", cidr, remark, true)
			s.purgeConflictingBlacklistForCIDRs([]string{cidr})
		}
		s.hub.BroadcastMeshWhitelist()
	})
	hub.SetOnClusterBanFunc(func(entry protocol.BlacklistEntry) {
		ttlMin := int(entry.TTLSec / 60)
		perm := entry.TTLSec <= 0 && entry.ExpiresAt == nil
		if !perm && entry.ExpiresAt != nil {
			if rem := int(time.Until(*entry.ExpiresAt).Minutes()); rem > 0 {
				ttlMin = rem
			}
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
	hub.SetSSHNodesChangedFunc(func(addedNodeID string) {
		if s.sshEngine != nil {
			s.sshEngine.NotifyManagedNodesChanged(addedNodeID)
		}
	})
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
		return errors.New("无法开启 Web：尚未设置 Web 管理员密码（请运行 omnipulse setup 设置账号密码）")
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

func (s *Server) routes() {
	// Always-on machine channels (unaffected when Web Dashboard is disabled!)
	s.mux.HandleFunc("/ws/agent", s.hub.HandleAgentWS)
	s.mux.HandleFunc("/ws/mesh/", s.handleMeshWSSRelay)
	s.mux.HandleFunc("/install/", s.handleInstallScript)
	s.mux.HandleFunc("/dl/", s.handleDownloadBinary)
	s.mux.HandleFunc("/omnipulsessh/", s.handlePublicMCP)
	s.mux.HandleFunc("/.well-known/oauth-protected-resource/", s.handlePublicMCP)
	s.mux.HandleFunc("/.well-known/oauth-authorization-server/", s.handlePublicMCP)
	s.mux.HandleFunc("/.well-known/openid-configuration/", s.handlePublicMCP)
	s.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "online_nodes": s.hub.OnlineCount()})
	})
	s.mux.HandleFunc("/metrics", s.requireAPIAuth(metrics.Handler(s.store, s.cfg.TenantID)))

	// Web Dashboard & Management API (strictly gated by live web.enabled toggle -> 404 when off!)
	s.mux.HandleFunc("/api/login", s.requireWebEnabled(s.handleLogin))
	s.mux.HandleFunc("/api/logout", s.requireWebEnabled(s.handleLogout))
	s.mux.HandleFunc("/api/auth/status", s.requireWebEnabled(s.handleAuthStatus))
	s.mux.HandleFunc("/api/settings", s.requireWebEnabled(s.requireAPIAuth(s.handleSettings)))
	s.mux.HandleFunc("/api/settings/telegram-token/reveal", s.requireWebEnabled(s.requireAPIAuth(s.handleSettingsTelegramTokenReveal)))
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
	s.registerWebRoutes()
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
	if s.sshEngine != nil {
		s.sshEngine.Start(ctx)
	}
	go s.hub.RunLivenessLoop(ctx)
	go s.hub.RunTransportProberLoop(ctx)
	go s.RunDailyReportScheduler(ctx)
	go s.RunSiteCertAutoRenewLoop(ctx)
	go s.RunDynamicWhitelistLoop(ctx)
	go s.metricsAlertEngine.RunLoop(ctx)
	go s.serviceHealth.RunLoop(ctx)
	go s.backupCenter.RunLoop(ctx)

	s.rtMu.Lock()
	s.restartTelegramLocked()
	s.rtMu.Unlock()

	stopAdminSock := s.startAdminUnixSocket(ctx)
	defer stopAdminSock()

	httpSrv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("omnipulse master listening", "addr", s.cfg.Listen, "tls", s.cfg.TLS.Enabled, "web", s.IsWebEnabled(), "telegram", s.IsTelegramEnabled())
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
