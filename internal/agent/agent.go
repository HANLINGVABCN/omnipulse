package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/drive"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/firewall"
	"github.com/HANLINGVABCN/omnipulse/internal/maintainer"
	"github.com/HANLINGVABCN/omnipulse/internal/mesh"
	"github.com/HANLINGVABCN/omnipulse/internal/probe"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/docker"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/sites"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sshmgmt"
)

type profileRuntime struct {
	cfg     config.ProfileConfig
	dialer  *egress.Dialer
	watcher *egress.IPWatcher
	prober  *probe.Suite
	maint   *maintainer.Engine
	cancel  context.CancelFunc

	taskMu sync.Mutex
	tasks  map[string]int
}

func (rt *profileRuntime) beginTask(kind string) {
	rt.taskMu.Lock()
	if rt.tasks == nil {
		rt.tasks = make(map[string]int)
	}
	rt.tasks[kind]++
	rt.taskMu.Unlock()
}

func (rt *profileRuntime) endTask(kind string) {
	rt.taskMu.Lock()
	if rt.tasks != nil {
		rt.tasks[kind]--
		if rt.tasks[kind] <= 0 {
			delete(rt.tasks, kind)
		}
	}
	rt.taskMu.Unlock()
}

func (rt *profileRuntime) activeTaskList() []string {
	rt.taskMu.Lock()
	defer rt.taskMu.Unlock()
	if len(rt.tasks) == 0 {
		return nil
	}
	out := make([]string, 0, len(rt.tasks))
	for k, v := range rt.tasks {
		if v > 0 {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Agent runs on edge VPSes with ZERO inbound listening ports, ZERO root privileges,
// and ZERO required local business config. All egress profiles are pushed live by Master via WSS config_sync.
type Agent struct {
	cfg                *config.AgentConfig
	version            string
	binarySHA256       string
	logger             *slog.Logger
	startedAt          time.Time
	insecureSkipVerify bool
	clockOffsetSec     atomic.Int64

	runCtx context.Context

	profMu             sync.RWMutex
	hubSyncMu          sync.Mutex
	hubCacheMu         sync.Mutex
	hubCacheClosed     bool
	proxyApplySeq      atomic.Uint64
	hbSlowMu           sync.Mutex
	lastSlowProbe      time.Time
	cachedDocker       *protocol.DockerRuntimeStatus
	cachedSSHPort      int
	cachedSSHUser      string
	cachedSSHListeners []protocol.SSHListener
	profiles           map[string]*profileRuntime
	configRevision     int64
	syncedProfilesJSON string
	nodeAlias          string
	nodeTags           []string
	protectedLock      bool
	capabilities       protocol.NodeCapabilities

	sysMetrics    *MetricsCollector
	procCollector *ProcessCollector
	meshMgr       *mesh.Manager
	fwCtrl     *firewall.AgentController
	fwSensor     *firewall.SensorAnalyzer
	sensorCancel context.CancelFunc
	jailMu       sync.Mutex
	jailCancel   context.CancelFunc
	jailSig      string
	driveSvc   *drive.Service
	proxyMgr   *proxydeploy.Manager
	dockerMgr  *docker.Manager
	sitesMgr   *sites.Manager
	tunnels    *agentTunnelManager

	connMu  sync.Mutex
	conn    *websocket.Conn
	writeMu sync.Mutex

	detectedMu   sync.Mutex
	detectedIPs  []string
	detectedAt   time.Time
	detectedBusy bool
	updating     atomic.Bool
}

type Options struct {
	Version            string
	Logger             *slog.Logger
	InsecureSkipVerify bool
	FirewallDriver     firewall.Driver
}

func New(cfg *config.AgentConfig, opts Options) (*Agent, error) {
	InitAndroidDNSFallback()
	if opts.Version == "" {
		opts.Version = "1.0.0"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	ag := &Agent{
		cfg:                cfg,
		version:            opts.Version,
		logger:             opts.Logger,
		startedAt:          time.Now().UTC(),
		insecureSkipVerify: opts.InsecureSkipVerify,
		profiles:           make(map[string]*profileRuntime),
		nodeAlias:          cfg.NodeAlias,
		nodeTags:           cfg.Tags,
	}
	ag.tunnels = newAgentTunnelManager(func(frame protocol.TunnelFramePayload) error {
		return ag.sendMessage(protocol.MsgTunnelFrame, frame.StreamID, frame)
	})
	ag.initHubSubsystems(opts)

	// Load initial profiles from local config (if any) or offline cache until Master pushes config_sync
	initial := cfg.Profiles
	if len(initial) == 0 {
		initial = ag.loadCachedProfiles()
	}
	if len(initial) > 0 {
		if err := ag.buildProfilesLocked(initial); err != nil {
			return nil, err
		}
		if raw, mErr := json.Marshal(normalizedProfilesCopy(initial)); mErr == nil {
			ag.syncedProfilesJSON = string(raw)
		}
	}
	return ag, nil
}

func normalizedProfilesCopy(cfgs []config.ProfileConfig) []config.ProfileConfig {
	out := make([]config.ProfileConfig, len(cfgs))
	for i := range cfgs {
		cp := cfgs[i]
		config.NormalizeProfile(&cp)
		out[i] = cp
	}
	return out
}

func (a *Agent) buildProfilesLocked(cfgs []config.ProfileConfig) error {
	cookieDir := filepath.Join(a.cfg.Storage.DataDir, "cookies")
	next := make(map[string]*profileRuntime, len(cfgs))
	for _, p := range cfgs {
		config.NormalizeProfile(&p)
		d := egress.NewDialer(p.Egress, 12*time.Second)
		w := egress.NewIPWatcher(d, p.Probe.Endpoints.PublicIPURL)
		pr := probe.NewSuite(a.cfg.NodeID, p, d)
		m, err := maintainer.NewEngine(maintainer.EngineOptions{
			NodeID:             a.cfg.NodeID,
			Profile:            p,
			Dialer:             d,
			CookieDir:          cookieDir,
			InsecureSkipVerify: a.insecureSkipVerify,
		})
		if err != nil {
			return fmt.Errorf("init maintainer for profile %s: %w", p.ID, err)
		}
		next[p.ID] = &profileRuntime{
			cfg:     p,
			dialer:  d,
			watcher: w,
			prober:  pr,
			maint:   m,
		}
	}
	a.profiles = next
	return nil
}

// Run starts any cached/initial profile loops and maintains the persistent outbound WSS link to Master.
func (a *Agent) Run(ctx context.Context) error {
	reapExecInheritedChildren(a.cfg.Storage.DataDir, a.logger)
	a.runCtx = ctx
	a.restoreCachedHubSubsystems(ctx)
	a.startThreatSensorLoop(ctx)

	a.profMu.Lock()
	for _, rt := range a.profiles {
		a.startProfileGoroutineLocked(rt)
	}
	a.profMu.Unlock()

	minBackoff := time.Duration(a.cfg.Master.ReconnectMinSec) * time.Second
	if minBackoff <= 0 {
		minBackoff = 2 * time.Second
	}
	maxBackoff := time.Duration(a.cfg.Master.ReconnectMaxSec) * time.Second
	if maxBackoff < minBackoff {
		maxBackoff = 30 * time.Second
	}
	backoff := minBackoff

	for {
		if ctx.Err() != nil {
			break
		}
		connStart := time.Now()
		err := a.connectAndServe(ctx)
		if ctx.Err() != nil {
			break
		}
		if a.updating.Load() {
			// Intentional close right before in-place OTA syscall.Exec
			time.Sleep(500 * time.Millisecond)
			continue
		}
		// Reset backoff whenever the session stayed healthy for >=15s so transient tunnel
		// hiccups reconnect in 2s instead of getting permanently stuck at 60s!
		if time.Since(connStart) >= 15*time.Second {
			backoff = minBackoff
		}
		a.logger.Warn("master wss disconnected, retrying", "error", err, "backoff", backoff.String())
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}

	a.stopAllProfiles()
	a.CleanupSubsystems()
	return nil
}

func (a *Agent) startProfileGoroutineLocked(rt *profileRuntime) {
	if a.runCtx == nil {
		return
	}
	pCtx, cancel := context.WithCancel(a.runCtx)
	rt.cancel = cancel
	cfgSnap := rt.cfg
	go a.runProfileLoop(pCtx, rt, cfgSnap)
}

func (a *Agent) stopAllProfiles() {
	a.profMu.Lock()
	defer a.profMu.Unlock()
	for _, rt := range a.profiles {
		if rt.cancel != nil {
			rt.cancel()
		}
	}
}

func parseServerTimeFromResponse(resp *http.Response) (int64, bool) {
	if resp == nil {
		return 0, false
	}
	if raw := strings.TrimSpace(resp.Header.Get(protocol.HeaderServerTime)); raw != "" {
		if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec > 1_500_000_000 {
			return sec, true
		}
	}
	if rawDate := strings.TrimSpace(resp.Header.Get("Date")); rawDate != "" {
		if t, err := http.ParseTime(rawDate); err == nil {
			return t.UTC().Unix(), true
		}
	}
	return 0, false
}

func (a *Agent) syncClockOffsetFromResponse(resp *http.Response) {
	serverSec, ok := parseServerTimeFromResponse(resp)
	if !ok {
		return
	}
	localSec := time.Now().UTC().Unix()
	diff := serverSec - localSec
	prev := a.clockOffsetSec.Load()
	if diff >= -15 && diff <= 15 {
		if prev != 0 {
			a.clockOffsetSec.Store(0)
			a.logger.Info("local clock aligned with master; cleared handshake clock offset")
		}
		return
	}
	delta := diff - prev
	if delta < 0 {
		delta = -delta
	}
	if delta > 5 {
		a.clockOffsetSec.Store(diff)
		a.logger.Warn("detected clock skew against master; applying automatic handshake time offset",
			"offset_sec", diff, "local_unix", localSec, "master_unix", serverSec)
	}
}

func (a *Agent) connectAndServe(ctx context.Context) error {
	nonce, err := security.GenerateSecretHex(16)
	if err != nil {
		return err
	}
	ts := time.Now().UTC().Unix() + a.clockOffsetSec.Load()
	sig := security.ComputeHandshakeHMAC(a.cfg.Master.Secret, a.cfg.NodeID, ts, nonce)

	headers := http.Header{}
	headers.Set(protocol.HeaderNodeID, a.cfg.NodeID)
	headers.Set(protocol.HeaderTimestamp, strconv.FormatInt(ts, 10))
	headers.Set(protocol.HeaderNonce, nonce)
	headers.Set(protocol.HeaderSignature, sig)

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.cfg.Master.CertSHA256 != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = security.VerifyCertSHA256(a.cfg.Master.CertSHA256)
	} else if a.insecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		TLSClientConfig:  tlsCfg,
	}

	ws, resp, err := dialer.DialContext(ctx, a.cfg.Master.URL, headers)
	if err != nil {
		if resp != nil {
			if resp.StatusCode == http.StatusUnauthorized {
				a.syncClockOffsetFromResponse(resp)
			}
			return fmt.Errorf("wss dial status %d: %w", resp.StatusCode, err)
		}
		return err
	}
	ws.SetReadLimit(64 << 20)

	a.connMu.Lock()
	a.conn = ws
	a.connMu.Unlock()
	defer func() {
		if a.tunnels != nil {
			a.tunnels.CloseAll()
		}
		a.connMu.Lock()
		if a.conn == ws {
			a.conn = nil
		}
		a.connMu.Unlock()
		_ = ws.Close()
	}()

	a.logger.Info("connected outbound to master", "url", a.cfg.Master.URL, "node_id", a.cfg.NodeID)
	_ = a.sendHeartbeat()

	hbCtx, cancelHB := context.WithCancel(ctx)
	defer cancelHB()
	go func() {
		<-hbCtx.Done()
		_ = ws.Close()
	}()
	go func() {
		interval := time.Duration(a.cfg.Master.HeartbeatIntervalSec) * time.Second
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-tk.C:
				if err := a.sendHeartbeat(); err != nil {
					a.logger.Warn("heartbeat send failed", "error", err)
					return
				}
			}
		}
	}()

	for {
		_, raw, err := ws.ReadMessage()
		if err != nil {
			return err
		}
		a.handleInbound(hbCtx, raw)
	}
}

func (a *Agent) sendMessage(msgType protocol.MessageType, id string, payload any) error {
	a.connMu.Lock()
	ws := a.conn
	a.connMu.Unlock()
	if ws == nil {
		return errors.New("master not connected")
	}
	raw, err := protocol.Wrap(msgType, id, payload)
	if err != nil {
		return err
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	_ = ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return ws.WriteMessage(websocket.TextMessage, raw)
}

func (a *Agent) sendHeartbeat() error {
	a.profMu.RLock()
	statuses := make([]protocol.ProfileStatus, 0, len(a.profiles))
	nodeTaskSet := make(map[string]bool)
	if a.updating.Load() {
		nodeTaskSet["updating"] = true
	}
	for _, rt := range a.profiles {
		st, bo := rt.maint.State()
		pTasks := rt.activeTaskList()
		for _, tk := range pTasks {
			nodeTaskSet[tk] = true
		}
		statuses = append(statuses, protocol.ProfileStatus{
			ProfileID:          rt.cfg.ID,
			Name:               rt.cfg.Name,
			Tags:               rt.cfg.Tags,
			EgressMode:         rt.cfg.Egress.Mode,
			CurrentIP:          rt.watcher.CurrentIP(),
			RegionCode:         rt.cfg.Region.Code,
			Timezone:           rt.cfg.Region.Timezone,
			State:              st,
			BackoffUntil:       bo,
			MaintenanceEnabled: rt.cfg.Maintenance.Enabled,
			MaintenanceMode:    rt.cfg.Maintenance.Mode,
			ActiveTasks:        pTasks,
		})
	}
	alias := a.nodeAlias
	tags := append([]string(nil), a.nodeTags...)
	rev := a.configRevision
	a.profMu.RUnlock()

	var nodeTasks []string
	for tk := range nodeTaskSet {
		nodeTasks = append(nodeTasks, tk)
	}
	sort.Strings(nodeTasks)

	detectedIPs := a.getDetectedEgressIPs()
	var pubV4, pubV6 string
	for _, st := range statuses {
		if st.CurrentIP != "" {
			if strings.Contains(st.CurrentIP, ":") {
				if pubV6 == "" {
					pubV6 = st.CurrentIP
				}
			} else if pubV4 == "" {
				pubV4 = st.CurrentIP
			}
		}
	}
	for _, entry := range detectedIPs {
		cand := strings.TrimSpace(strings.SplitN(entry, "@", 2)[0])
		if ip, err := security.ValidatePublicIP(cand); err == nil {
			if ip.Is4() && pubV4 == "" {
				pubV4 = ip.String()
			} else if ip.Is6() && pubV6 == "" {
				pubV6 = ip.String()
			}
		}
	}

	var sysM *protocol.SysMetrics
	if a.sysMetrics != nil {
		sysM = a.sysMetrics.CollectWithPublic(pubV4, pubV6)
		if pubV4 == "" && sysM != nil {
			for _, cand := range sysM.LocalIPv4s {
				if ip, err := security.ValidatePublicIP(cand); err == nil && ip.Is4() {
					pubV4 = ip.String()
					break
				}
			}
		}
	}
	a.hbSlowMu.Lock()
	runSlowProbe := a.lastSlowProbe.IsZero() || time.Since(a.lastSlowProbe) >= 20*time.Second
	if runSlowProbe {
		a.lastSlowProbe = time.Now()
	}
	dockerSt := a.cachedDocker
	sshPort, sshUser := a.cachedSSHPort, a.cachedSSHUser
	sshListeners := append([]protocol.SSHListener(nil), a.cachedSSHListeners...)
	a.hbSlowMu.Unlock()

	var meshSt *protocol.MeshRuntimeStatus
	if a.meshMgr != nil {
		if runSlowProbe && a.runCtx != nil {
			a.meshMgr.RefreshPeers(a.runCtx)
		}
		meshSt = a.meshMgr.Status()
	}
	var fwSt *protocol.FirewallRuntimeStatus
	if a.fwCtrl != nil {
		ctx := a.runCtx
		if ctx == nil {
			ctx = context.Background()
		}
		fwSt = a.fwCtrl.Status(ctx)
	}
	var driveSt *protocol.DriveRuntimeStatus
	if a.driveSvc != nil {
		if runSlowProbe && meshSt != nil {
			a.driveSvc.ReconcileWebDAV(meshSt.Running, meshSt.MeshIP)
		}
		driveSt = a.driveSvc.Status()
	}
	var proxySt *protocol.ProxyRuntimeStatus
	if a.proxyMgr != nil {
		proxySt = a.proxyMgr.Status()
	}
	var sitesSt *protocol.SiteRuntimeStatus
	if a.sitesMgr != nil {
		sitesSt = a.sitesMgr.Status()
	}
	if runSlowProbe {
		if a.dockerMgr != nil {
			dockerSt = a.dockerMgr.Status(context.Background())
		}
		sshPort, sshUser, sshListeners = sshmgmt.DetectLocalSSHFull()
		a.hbSlowMu.Lock()
		a.cachedDocker = dockerSt
		a.cachedSSHPort = sshPort
		a.cachedSSHUser = sshUser
		a.cachedSSHListeners = append([]protocol.SSHListener(nil), sshListeners...)
		a.hbSlowMu.Unlock()
	}

	hb := protocol.HeartbeatPayload{
		NodeID:               a.cfg.NodeID,
		NodeAlias:            alias,
		Tags:                 tags,
		AgentVersion:         a.version,
		BinarySHA256:         a.selfBinarySHA256(),
		Arch:                 runtime.GOARCH,
		UptimeSec:            int64(time.Since(a.startedAt).Seconds()),
		ConfigRevision:       rev,
		PublicIPv4:           pubV4,
		PublicIPv6:           pubV6,
		DetectedIPs:          detectedIPs,
		DetectedSSHPort:      sshPort,
		DetectedSSHUser:      sshUser,
		DetectedSSHListeners: sshListeners,
		ActiveTasks:          nodeTasks,
		SysMetrics:     sysM,
		Mesh:           meshSt,
		Firewall:       fwSt,
		Drive:          driveSt,
		Proxy:          proxySt,
		Sites:          sitesSt,
		Docker:         dockerSt,
		Profiles:       statuses,
	}
	return a.sendMessage(protocol.MsgHeartbeat, "", hb)
}

func (a *Agent) handleInbound(ctx context.Context, raw []byte) {
	var env protocol.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}
	if a.handleHubMessage(ctx, env) {
		return
	}
	switch env.Type {
	case protocol.MsgConfigSync:
		var syncPayload protocol.ConfigSyncPayload
		if err := json.Unmarshal(env.Payload, &syncPayload); err != nil {
			a.logger.Warn("invalid config_sync payload", "error", err)
			return
		}
		go a.applyConfigSync(env.ID, syncPayload)

	case protocol.MsgCommand:
		var cmd protocol.CommandPayload
		if err := json.Unmarshal(env.Payload, &cmd); err != nil {
			return
		}
		go a.executeCommand(ctx, env.ID, cmd)
	}
}

// applyConfigSync atomically hot-reloads all egress profiles & hub subsystems pushed from Master over WSS.
func (a *Agent) applyConfigSync(syncID string, p protocol.ConfigSyncPayload) {
	if err := config.ValidateProfiles(p.Profiles); err != nil {
		a.logger.Warn("rejected invalid config_sync from master", "revision", p.Revision, "error", err)
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: syncID, NodeID: a.cfg.NodeID, OK: false, Message: "invalid profiles: " + err.Error(),
		})
		return
	}

	ctx := a.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	a.applyHubConfigSync(ctx, p)

	nextRawBytes, _ := json.Marshal(normalizedProfilesCopy(p.Profiles))
	nextRaw := string(nextRawBytes)

	a.profMu.Lock()
	if len(a.profiles) > 0 && a.syncedProfilesJSON != "" && a.syncedProfilesJSON == nextRaw {
		if p.NodeAlias != "" {
			a.nodeAlias = p.NodeAlias
		}
		if p.Tags != nil {
			a.nodeTags = p.Tags
		}
		a.configRevision = p.Revision
		a.profMu.Unlock()
		a.logger.Info("config_sync profiles unchanged, updated hub subsystems", "revision", p.Revision, "profiles", len(p.Profiles))
		_ = a.sendHeartbeat()
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: syncID, NodeID: a.cfg.NodeID, OK: true, Message: fmt.Sprintf("synced rev=%d profiles=%d", p.Revision, len(p.Profiles)),
		})
		return
	}

	for _, old := range a.profiles {
		if old.cancel != nil {
			old.cancel()
		}
	}
	if err := a.buildProfilesLocked(p.Profiles); err != nil {
		a.profMu.Unlock()
		a.logger.Error("apply config_sync failed", "error", err)
		return
	}
	if p.NodeAlias != "" {
		a.nodeAlias = p.NodeAlias
	}
	if p.Tags != nil {
		a.nodeTags = p.Tags
	}
	a.configRevision = p.Revision
	a.syncedProfilesJSON = nextRaw
	for _, rt := range a.profiles {
		a.startProfileGoroutineLocked(rt)
	}
	a.profMu.Unlock()

	a.saveCachedProfiles(p.Profiles)
	a.logger.Info("hot-reloaded profiles from master config_sync", "revision", p.Revision, "profiles", len(p.Profiles))
	_ = a.sendHeartbeat()
	_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
		CommandID: syncID, NodeID: a.cfg.NodeID, OK: true, Message: fmt.Sprintf("synced rev=%d profiles=%d", p.Revision, len(p.Profiles)),
	})
}

func (a *Agent) executeCommand(ctx context.Context, cmdID string, cmd protocol.CommandPayload) {
	if isHubCommandAction(cmd.Action) {
		a.handleHubCommand(ctx, cmdID, cmd)
		return
	}
	targets := a.selectProfiles(cmd.ProfileID)
	if len(targets) == 0 && cmd.Action != protocol.CmdRenameAlias && cmd.Action != protocol.CmdSelfUpdate && cmd.Action != protocol.CmdSelfUninstall {
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: false, Message: "profile not found",
		})
		return
	}

	switch cmd.Action {
	case protocol.CmdTriggerProbe:
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: fmt.Sprintf("probe started for %d profile(s)", len(targets)),
		})
		for _, rt := range targets {
			a.runProbeOnce(ctx, rt, "manual")
		}

	case protocol.CmdTriggerMaintenance:
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: fmt.Sprintf("google remediation started for %d profile(s)", len(targets)),
		})
		for _, rt := range targets {
			go a.runGoogleMaintenanceOnce(ctx, rt, "manual", true)
		}

	case protocol.CmdTriggerIPMaintenance:
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: fmt.Sprintf("ip maintenance started for %d profile(s)", len(targets)),
		})
		for _, rt := range targets {
			go a.runIPMaintenanceOnce(ctx, rt, "manual", true)
		}

	case protocol.CmdToggleMaintenance:
		enabled := strings.EqualFold(cmd.Params["enabled"], "true")
		a.profMu.Lock()
		for _, rt := range targets {
			rt.cfg.Maintenance.Enabled = enabled
			rt.maint.SetEnabled(enabled)
		}
		a.profMu.Unlock()
		_ = a.sendHeartbeat()
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: fmt.Sprintf("maintenance enabled=%v", enabled),
		})

	case protocol.CmdSetMaintenanceMode:
		mode := cmd.Params["mode"]
		if mode != "adaptive" && mode != "monitor_only" {
			_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
				CommandID: cmdID, NodeID: a.cfg.NodeID, OK: false, Message: "invalid mode",
			})
			return
		}
		a.profMu.Lock()
		for _, rt := range targets {
			rt.cfg.Maintenance.Mode = mode
			rt.maint.SetMode(mode)
		}
		a.profMu.Unlock()
		_ = a.sendHeartbeat()
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: "mode updated to " + mode,
		})

	case protocol.CmdSelfUpdate:
		a.handleSelfUpdate(ctx, cmdID, cmd)

	case protocol.CmdSelfUninstall:
		a.handleSelfUninstall(cmdID)

	case protocol.CmdRenameAlias:
		if alias := strings.TrimSpace(cmd.Params["alias"]); alias != "" {
			a.profMu.Lock()
			a.nodeAlias = alias
			a.profMu.Unlock()
			_ = a.sendHeartbeat()
			_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
				CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: "alias updated",
			})
		}
	}
}

func (a *Agent) selectProfiles(profileID string) []*profileRuntime {
	a.profMu.RLock()
	defer a.profMu.RUnlock()
	if profileID != "" {
		if rt, ok := a.profiles[profileID]; ok {
			return []*profileRuntime{rt}
		}
		return nil
	}
	out := make([]*profileRuntime, 0, len(a.profiles))
	for _, rt := range a.profiles {
		out = append(out, rt)
	}
	return out
}

func (a *Agent) runProfileLoop(ctx context.Context, rt *profileRuntime, cfg config.ProfileConfig) {
	var ipTick <-chan time.Time
	if cfg.Probe.WatchIPChange {
		tk := time.NewTicker(time.Duration(cfg.Probe.IPWatchIntervalMinutes) * time.Minute)
		defer tk.Stop()
		ipTick = tk.C
	}

	var probeTick <-chan time.Time
	if cfg.Probe.Enabled {
		tk := time.NewTicker(time.Duration(cfg.Probe.IntervalMinutes) * time.Minute)
		defer tk.Stop()
		probeTick = tk.C
	}

	googleTimer := time.NewTimer(rt.maint.NextGoogleInterval())
	defer googleTimer.Stop()

	// Independent timer for IP Credit Maintenance ("IP 信用养护"), staggered so it never collides or competes with Google remediation.
	ipMaintFirst := rt.maint.NextIPMaintInterval()
	if cfg.Maintenance.IPMaintenanceEnabled() && ipMaintFirst > 15*time.Minute {
		ipMaintFirst = time.Duration(8+time.Now().UnixNano()%10) * time.Minute
	}
	ipMaintTimer := time.NewTimer(ipMaintFirst)
	defer ipMaintTimer.Stop()

	// Stagger initial startup probe (25-40s) so cold boot / OTA restart never collides
	// with EasyTier/Drive startup on low-RAM VPSes, while still catching CN-locked IPs promptly.
	var initProbeCh <-chan time.Time
	if cfg.Probe.Enabled {
		initDelay := time.Duration(25+time.Now().UnixNano()%15) * time.Second
		initTk := time.NewTimer(initDelay)
		defer initTk.Stop()
		initProbeCh = initTk.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-initProbeCh:
			initProbeCh = nil
			a.runProbeOnce(ctx, rt, "startup")
			st, _ := rt.maint.State()
			if st == maintainer.StateCNLocked || st == maintainer.StateDrifted {
				// Start first remediation cycle within 60-120s instead of waiting for the initial healthy timer!
				if !googleTimer.Stop() {
					select {
					case <-googleTimer.C:
					default:
					}
				}
				googleTimer.Reset(time.Duration(60+time.Now().UnixNano()%60) * time.Second)
			}
		case <-ipTick:
			newIP, oldIP, changed, err := rt.watcher.Check(ctx)
			if err == nil && changed {
				a.logger.Info("dynamic egress IP changed", "profile", rt.cfg.ID, "old", oldIP, "new", newIP)
				_ = a.sendMessage(protocol.MsgIPChanged, "", protocol.IPChangedPayload{
					NodeID:    a.cfg.NodeID,
					ProfileID: rt.cfg.ID,
					OldIP:     oldIP,
					NewIP:     newIP,
					ChangedAt: time.Now().UTC(),
				})
				a.runProbeOnce(ctx, rt, "ip_changed")
			}
		case <-probeTick:
			a.runProbeOnce(ctx, rt, "scheduled")
		case <-googleTimer.C:
			a.runGoogleMaintenanceOnce(ctx, rt, "scheduled", false)
			googleTimer.Reset(rt.maint.NextGoogleInterval())
		case <-ipMaintTimer.C:
			a.runIPMaintenanceOnce(ctx, rt, "scheduled", false)
			ipMaintTimer.Reset(rt.maint.NextIPMaintInterval())
		}
	}
}

func (a *Agent) runProbeOnce(ctx context.Context, rt *profileRuntime, trigger string) {
	rt.beginTask("probe")
	_ = a.sendHeartbeat()
	defer func() {
		rt.endTask("probe")
		_ = a.sendHeartbeat()
	}()
	res := rt.prober.Run(ctx, trigger)
	rt.maint.FeedProbeResult(res)
	if err := a.sendMessage(protocol.MsgProbeResult, "", res); err != nil {
		a.logger.Warn("failed to upload probe result", "profile", rt.cfg.ID, "error", err)
	}
}

func (a *Agent) runGoogleMaintenanceOnce(ctx context.Context, rt *profileRuntime, reason string, force bool) {
	rt.beginTask("google_remediate")
	_ = a.sendHeartbeat()
	ev, err := rt.maint.RunGoogleSession(ctx, reason, force)
	rt.endTask("google_remediate")
	if err != nil {
		a.logger.Warn("google remediation session error", "profile", rt.cfg.ID, "error", err)
		_ = a.sendHeartbeat()
		return
	}
	if ev != nil {
		_ = a.sendMessage(protocol.MsgMaintenanceEvent, "", *ev)
		if ev.StateBefore == maintainer.StateCNLocked || ev.StateBefore == maintainer.StateDrifted {
			// Automatically verify whether CN_LOCKED/DRIFTED recovered after remediation session
			a.runProbeOnce(ctx, rt, "post_remediation")
		} else {
			_ = a.sendHeartbeat()
		}
	} else {
		_ = a.sendHeartbeat()
	}
}

func (a *Agent) runIPMaintenanceOnce(ctx context.Context, rt *profileRuntime, reason string, force bool) {
	rt.beginTask("ip_maintenance")
	_ = a.sendHeartbeat()
	defer func() {
		rt.endTask("ip_maintenance")
		_ = a.sendHeartbeat()
	}()
	ev, err := rt.maint.RunIPMaintenanceSession(ctx, reason, force)
	if err != nil {
		a.logger.Warn("ip maintenance session error", "profile", rt.cfg.ID, "error", err)
		return
	}
	if ev != nil {
		_ = a.sendMessage(protocol.MsgMaintenanceEvent, "", *ev)
	}
}

func (a *Agent) cachePath() string {
	return filepath.Join(a.cfg.Storage.DataDir, "synced_profiles.json")
}

func (a *Agent) saveCachedProfiles(profs []config.ProfileConfig) {
	if a.cfg.Storage.DataDir == "" {
		return
	}
	_ = os.MkdirAll(a.cfg.Storage.DataDir, 0700)
	if raw, err := json.Marshal(profs); err == nil {
		tmp := a.cachePath() + ".tmp"
		if os.WriteFile(tmp, raw, 0600) == nil {
			_ = os.Rename(tmp, a.cachePath())
		}
	}
}

func (a *Agent) loadCachedProfiles() []config.ProfileConfig {
	raw, err := os.ReadFile(a.cachePath())
	if err != nil {
		return nil
	}
	var profs []config.ProfileConfig
	if json.Unmarshal(raw, &profs) != nil {
		return nil
	}
	return profs
}

func (a *Agent) getDetectedEgressIPs() []string {
	a.detectedMu.Lock()
	cp := append([]string(nil), a.detectedIPs...)
	ttl := 5 * time.Minute
	if len(a.detectedIPs) == 0 {
		ttl = 60 * time.Second
	}
	shouldRefresh := !a.detectedBusy && (a.detectedAt.IsZero() || time.Since(a.detectedAt) >= ttl)
	if shouldRefresh {
		a.detectedBusy = true
	}
	a.detectedMu.Unlock()

	if shouldRefresh {
		go func() {
			found := discoverEgressIPs()
			a.detectedMu.Lock()
			changed := strings.Join(a.detectedIPs, ",") != strings.Join(found, ",")
			a.detectedIPs = found
			a.detectedAt = time.Now()
			a.detectedBusy = false
			a.detectedMu.Unlock()
			if changed && len(found) > 0 {
				_ = a.sendHeartbeat()
			}
		}()
	}
	return cp
}

func isVirtualContainerIface(name string) bool {
	low := strings.ToLower(name)
	if isEasyTierIface(low) {
		return true
	}
	prefixes := []string{"lo", "docker", "br-", "veth", "cni", "flannel", "virbr", "podman", "kube", "calico", "cilium", "lxc", "incus"}
	for _, p := range prefixes {
		if low == p || strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func isPrivateOrCGNAT(addr netip.Addr) bool {
	if addr.IsPrivate() {
		return true
	}
	// RFC 6598 CGNAT 100.64.0.0/10
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	// In IPv6, only IANA Global Unicast 2000::/3 is publicly routable.
	// Cloud VPC internal IPv6 ranges outside 2000::/3 (e.g. Azure's ace:cab:deca:deed::/64)
	// are NAT-backed internal addresses that must be probed externally to find the real public IPv6.
	if addr.Is6() {
		b := addr.As16()
		if (b[0] & 0xe0) != 0x20 {
			return true
		}
	}
	return false
}

func probePublicIP(localBind string, ipVer int) string {
	endpoints := []string{"https://api4.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip"}
	netProto := "tcp4"
	if ipVer == 6 {
		endpoints = []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com"}
		netProto = "tcp6"
	}
	nd := &net.Dialer{Timeout: 3 * time.Second}
	if localBind != "" {
		if ip := net.ParseIP(localBind); ip != nil {
			nd.LocalAddr = &net.TCPAddr{IP: ip}
		}
	}
	client := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return nd.DialContext(ctx, netProto, addr)
			},
			DisableKeepAlives: true,
		},
	}
	for _, ep := range endpoints {
		req, err := http.NewRequest(http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8.5.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		ipStr := strings.TrimSpace(string(body))
		if parsed, err := netip.ParseAddr(ipStr); err == nil {
			parsed = parsed.Unmap()
			if (ipVer == 4 && parsed.Is4()) || (ipVer == 6 && parsed.Is6()) {
				return parsed.String()
			}
		}
	}
	return ""
}

// discoverEgressIPs discovers ALL real outbound public IPv4 & IPv6 addresses on the host:
// - Filters out virtual container/bridge NICs (docker0, br-*, veth*, etc.)
// - Directly lists public unicast NIC IPs (e.g. multi-IP dedicated/VPS machines)
// - For Cloud VPC NAT machines (Oracle OCI, GCP, AWS, Azure) where NICs only hold private IPs like 10.0.0.176,
//   probes the real external public IP and encodes it as "publicIP@localBindIP" so Web UI displays the real public IP
//   while Agent binds cleanly to the kernel-owned local IP!
func discoverEgressIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	var publicV4, publicV6 []string
	var privV4, privV6 []string
	seenLocal := make(map[string]bool)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualContainerIface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			s := addr.String()
			if seenLocal[s] {
				continue
			}
			seenLocal[s] = true
			if isPrivateOrCGNAT(addr) {
				if addr.Is4() {
					privV4 = append(privV4, s)
				} else {
					privV6 = append(privV6, s)
				}
			} else {
				if addr.Is4() {
					publicV4 = append(publicV4, s)
				} else {
					publicV6 = append(publicV6, s)
				}
			}
		}
	}

	type resultItem struct {
		pub  string
		bind string
	}
	var resMu sync.Mutex
	seenPub := make(map[string]bool)
	var items []resultItem
	addItem := func(pub, bind string) {
		resMu.Lock()
		defer resMu.Unlock()
		if pub == "" || seenPub[pub] {
			return
		}
		seenPub[pub] = true
		items = append(items, resultItem{pub: pub, bind: bind})
	}

	for _, ip := range publicV4 {
		addItem(ip, ip)
	}
	for _, ip := range publicV6 {
		addItem(ip, ip)
	}

	// Probe Cloud VPC NAT private NICs + default v4/v6 stacks concurrently (max 4s wall time!)
	var wg sync.WaitGroup
	for _, lip := range privV4 {
		wg.Add(1)
		go func(local string) {
			defer wg.Done()
			if pub := probePublicIP(local, 4); pub != "" {
				addItem(pub, local)
			}
		}(lip)
	}
	for _, lip := range privV6 {
		wg.Add(1)
		go func(local string) {
			defer wg.Done()
			if pub := probePublicIP(local, 6); pub != "" {
				addItem(pub, local)
			}
		}(lip)
	}
	if len(publicV4) == 0 && len(privV4) == 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if pub := probePublicIP("", 4); pub != "" {
				addItem(pub, "")
			}
		}()
	}
	if len(publicV6) == 0 && len(privV6) == 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if pub := probePublicIP("", 6); pub != "" {
				addItem(pub, "")
			}
		}()
	}
	wg.Wait()

	var out []string
	for _, it := range items {
		if it.bind == it.pub {
			out = append(out, it.pub)
		} else {
			out = append(out, it.pub+"@"+it.bind)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		iV6 := strings.Contains(strings.SplitN(out[i], "@", 2)[0], ":")
		jV6 := strings.Contains(strings.SplitN(out[j], "@", 2)[0], ":")
		if iV6 != jV6 {
			return !iV6 // IPv4 first, IPv6 second
		}
		return out[i] < out[j]
	})
	return out
}

func (a *Agent) masterDownloadURL(filename string) (string, error) {
	u, err := url.Parse(a.cfg.Master.URL)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	case "https", "http":
	default:
		return "", fmt.Errorf("unsupported master url scheme %q", u.Scheme)
	}
	u.Path = "/dl/" + strings.TrimLeft(filename, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// handleSelfUpdate downloads the matching architecture binary directly from the connected Master /dl/ endpoint,
// verifies its SHA256 digest strictly, atomically replaces the current executable, and restarts in-place via syscall.Exec.
func (a *Agent) handleSelfUpdate(ctx context.Context, cmdID string, cmd protocol.CommandPayload) {
	goos := runtime.GOOS
	arch := runtime.GOARCH
	binName := fmt.Sprintf("omnipulse-%s-%s", goos, arch)
	expectedSHA := strings.TrimSpace(cmd.Params["sha256_"+goos+"_"+arch])
	if expectedSHA == "" && goos == "linux" {
		expectedSHA = strings.TrimSpace(cmd.Params["sha256_"+arch])
	}
	if expectedSHA == "" {
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: false, Message: fmt.Sprintf("missing sha256 for %s/%s", goos, arch),
		})
		return
	}
	dlURL, err := a.masterDownloadURL(binName)
	if err != nil {
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: false, Message: "invalid master url: " + err.Error(),
		})
		return
	}

	if !a.updating.CompareAndSwap(false, true) {
		a.logger.Info("ignoring duplicate OTA self-update while another update is already running", "cmd_id", cmdID, "target_version", cmd.Params["target_version"])
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: "OTA update already in progress",
		})
		return
	}
	a.logger.Info("starting OTA self-update from master", "url", dlURL, "arch", arch, "target_version", cmd.Params["target_version"])
	_ = a.sendHeartbeat()
	otaSucceeded := false
	defer func() {
		if !otaSucceeded {
			a.updating.Store(false)
			_ = a.sendHeartbeat()
		}
	}()
	failOTA := func(msg string) {
		a.updating.Store(false)
		_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
			CommandID: cmdID, NodeID: a.cfg.NodeID, OK: false, Message: msg,
		})
	}

	// Decouple OTA binary download from the per-WebSocket session context (hbCtx):
	// if a co-hosted master/gateway agent restarts its forwarders during bulk OTA and causes
	// a transient 0.5s WSS disconnect, in-flight HTTP downloads must NOT be canceled!
	_ = ctx
	baseCtx := a.runCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dlCtx, cancelDL := context.WithTimeout(baseCtx, 5*time.Minute)
	defer cancelDL()

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if a.cfg.Master.CertSHA256 != "" {
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = security.VerifyCertSHA256(a.cfg.Master.CertSHA256)
	} else if a.insecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
	}
	httpClient := &http.Client{
		Timeout: 180 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: false,
			TLSNextProto:      make(map[string]func(string, *tls.Conn) http.RoundTripper),
		},
	}

	exePath, err := resolveSelfExecutablePath(a.cfg.Storage.DataDir)
	if err != nil {
		failOTA("cannot resolve executable: " + err.Error())
		return
	}

	// Stream OTA binary directly to a unique temp path on disk (with Range resume) instead of buffering 20-40MB in RAM,
	// preventing Swap thrashing and eliminating any shared temp-file contention.
	suffix := cmdID
	if len(suffix) > 12 {
		suffix = suffix[:12]
	}
	if suffix == "" {
		suffix = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	tmpPath := fmt.Sprintf("%s.ota.%s.new", exePath, suffix)
	_ = os.Remove(tmpPath)
	var downloaded int64
	var dlErr error
	sleepBackoff := func() bool {
		select {
		case <-dlCtx.Done():
			dlErr = dlCtx.Err()
			return false
		case <-time.After(2 * time.Second):
			return true
		}
	}
	for attempt := 1; attempt <= 6; attempt++ {
		if dlCtx.Err() != nil {
			dlErr = dlCtx.Err()
			break
		}
		req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, dlURL, nil)
		if err != nil {
			dlErr = err
			break
		}
		if downloaded > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", downloaded))
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			dlErr = err
			if !sleepBackoff() {
				break
			}
			continue
		}
		openFlags := os.O_CREATE | os.O_WRONLY
		if resp.StatusCode == http.StatusOK {
			openFlags |= os.O_TRUNC
			downloaded = 0
		} else if resp.StatusCode == http.StatusPartialContent {
			openFlags |= os.O_APPEND
		} else {
			_ = resp.Body.Close()
			dlErr = fmt.Errorf("download HTTP %d", resp.StatusCode)
			if !sleepBackoff() {
				break
			}
			continue
		}
		f, fErr := os.OpenFile(tmpPath, openFlags, 0755)
		if fErr != nil {
			_ = resp.Body.Close()
			dlErr = fErr
			break
		}
		const maxOTASize = 100 * 1024 * 1024
		n, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxOTASize-downloaded))
		closeErr := f.Close()
		_ = resp.Body.Close()
		downloaded += n
		if copyErr == nil && closeErr == nil {
			dlErr = nil
			break
		}
		if copyErr != nil {
			dlErr = copyErr
		} else {
			dlErr = closeErr
		}
		a.logger.Warn("OTA download interrupted, resuming", "attempt", attempt, "bytes_so_far", downloaded, "error", dlErr)
		if !sleepBackoff() {
			break
		}
	}
	if dlErr != nil {
		_ = os.Remove(tmpPath)
		a.logger.Error("OTA download failed", "error", dlErr)
		failOTA("download failed: " + dlErr.Error())
		return
	}
	actualSHA, shaErr := security.FileSHA256Hex(tmpPath)
	if shaErr != nil || !strings.EqualFold(actualSHA, expectedSHA) {
		_ = os.Remove(tmpPath)
		a.logger.Error("OTA sha256 mismatch, aborting update")
		failOTA("sha256 mismatch: aborting OTA")
		return
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		_ = os.Remove(tmpPath)
		failOTA("chmod temp binary failed: " + err.Error())
		return
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		_ = os.Remove(tmpPath)
		failOTA("atomic replace failed: " + err.Error())
		return
	}

	otaSucceeded = true
	a.logger.Info("OTA binary verified & replaced, re-executing in-place", "path", exePath, "target_version", cmd.Params["target_version"])
	_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
		CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: "OTA updated to " + cmd.Params["target_version"] + ", restarting",
	})
	time.Sleep(350 * time.Millisecond)

	a.connMu.Lock()
	if a.conn != nil {
		_ = a.conn.Close()
	}
	a.connMu.Unlock()

	a.stopAllProfiles()
	a.DetachSubsystemsForOTA()

	execArgs := make([]string, 0, len(os.Args)+1)
	execArgs = append(execArgs, exePath)
	if len(os.Args) > 1 {
		rest := os.Args[1:]
		if len(rest) > 0 && rest[0] == exePath {
			rest = rest[1:]
		}
		execArgs = append(execArgs, rest...)
	}

	var execErr error
	for try := 0; try < 3; try++ {
		execErr = syscall.Exec(exePath, execArgs, os.Environ())
		if execErr == nil {
			return
		}
		// Google Play Termux enforces Android W^X SELinux (EACCES on direct execve in app data dir);
		// re-execute through Android's dynamic linker64 exactly as termux-exec does.
		if errors.Is(execErr, syscall.EACCES) && (runtime.GOOS == "android" || DetectPlatformEnv() == "termux") {
			for _, linker := range []string{"/system/bin/linker64", "/apex/com.android.runtime/bin/linker64"} {
				if _, sErr := os.Stat(linker); sErr == nil {
					linkerArgs := append([]string{exePath, exePath}, execArgs[1:]...)
					if lErr := syscall.Exec(linker, linkerArgs, os.Environ()); lErr == nil {
						return
					} else {
						execErr = lErr
					}
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	a.logger.Error("syscall.Exec after OTA failed, exiting non-zero for supervisor restart", "error", execErr)
	os.Exit(1)
}

// handleSelfUninstall cleanly removes OmniPulse from this machine when deleted from Master:
// - Root-installed systemd sandbox: touches .uninstall_requested so root-owned omnipulse-uninstall.path wipes everything cleanly.
// - Non-root user install: spawns a detached shell cleanup script removing ~/.local/share/omnipulse, ~/.local/bin/omnipulse, and user systemd unit.
// - Always exits with code 0 so Restart=on-failure never restarts the removed agent.
func (a *Agent) handleSelfUninstall(cmdID string) {
	a.logger.Info("received remote self_uninstall command from master, cleaning up")
	_ = a.sendMessage(protocol.MsgCommandAck, "", protocol.CommandAckPayload{
		CommandID: cmdID, NodeID: a.cfg.NodeID, OK: true, Message: "self_uninstall started",
	})
	time.Sleep(350 * time.Millisecond)

	a.connMu.Lock()
	if a.conn != nil {
		_ = a.conn.Close()
	}
	a.connMu.Unlock()
	a.stopAllProfiles()
	a.CleanupSubsystems()

	dataDir := a.cfg.Storage.DataDir
	if _, err := os.Stat("/etc/systemd/system/omnipulse-uninstall.path"); err == nil {
		// Trigger the immutable root-owned systemd.path uninstaller
		trigger := filepath.Join(dataDir, ".uninstall_requested")
		if dataDir == "" {
			trigger = "/var/lib/omnipulse/.uninstall_requested"
		}
		_ = os.WriteFile(trigger, []byte("uninstall\n"), 0600)
		time.Sleep(3 * time.Second)
		os.Exit(0)
	}

	// Non-root user install (or legacy root install without path trigger)
	exePath, _ := resolveSelfExecutablePath(dataDir)
	homeDir, _ := os.UserHomeDir()
	// Termux self-uninstall
	if DetectPlatformEnv() == "termux" && homeDir != "" {
		termuxBase := filepath.Join(homeDir, ".omnipulse")
		cleanCmd := fmt.Sprintf("sleep 1; rm -rf %q", termuxBase)
		shellBin := "/system/bin/sh"
		if _, err := os.Stat(shellBin); err != nil {
			shellBin = "/bin/sh"
			if p := strings.TrimSpace(os.Getenv("PREFIX")); p != "" {
				if _, err := os.Stat(filepath.Join(p, "bin", "sh")); err == nil {
					shellBin = filepath.Join(p, "bin", "sh")
				}
			}
		}
		c := exec.Command(shellBin, "-c", cleanCmd)
		_ = c.Start()
		os.Exit(0)
	}
	// macOS launchd self-uninstall
	if runtime.GOOS == "darwin" && homeDir != "" {
		if os.Geteuid() == 0 {
			cleanCmd := "sleep 1; launchctl bootout system /Library/LaunchDaemons/com.omnipulse.agent.plist 2>/dev/null || true; rm -rf /Library/LaunchDaemons/com.omnipulse.agent.plist /etc/omnipulse /var/lib/omnipulse /usr/local/bin/omnipulse"
			_ = exec.Command("/bin/sh", "-c", cleanCmd).Start()
		} else {
			plist := filepath.Join(homeDir, "Library", "LaunchAgents", "com.omnipulse.agent.plist")
			base := filepath.Join(homeDir, ".local", "share", "omnipulse")
			bin := filepath.Join(homeDir, ".local", "bin", "omnipulse")
			cleanCmd := fmt.Sprintf("sleep 1; launchctl unload -w %q 2>/dev/null || true; rm -rf %q %q %q", plist, plist, base, bin)
			_ = exec.Command("/bin/sh", "-c", cleanCmd).Start()
		}
		os.Exit(0)
	}
	userBase := filepath.Join(homeDir, ".local", "share", "omnipulse")
	userBin := filepath.Join(homeDir, ".local", "bin", "omnipulse")
	userUnit := filepath.Join(homeDir, ".config", "systemd", "user", "omnipulse-agent.service")

	if os.Geteuid() != 0 && homeDir != "" && (strings.HasPrefix(dataDir, userBase) || exePath == userBin) {
		cleanCmd := fmt.Sprintf(
			"sleep 1; systemctl --user disable --now omnipulse-agent.service 2>/dev/null || true; rm -rf %q %q %q; systemctl --user daemon-reload 2>/dev/null || true",
			userBase, userBin, userUnit,
		)
		c := exec.Command("/bin/sh", "-c", cleanCmd)
		_ = c.Start()
		os.Exit(0)
	}

	// Fallback (legacy root install without path trigger): clean own writable dataDir & exit cleanly (0 so Restart=on-failure stops it)
	if dataDir != "" && dataDir != "/" {
		_ = os.RemoveAll(filepath.Join(dataDir, "cookies"))
		_ = os.Remove(filepath.Join(dataDir, "synced_profiles.json"))
		_ = os.Remove(filepath.Join(dataDir, "cached_hub_config.json"))
		if exePath != "" && strings.HasPrefix(exePath, dataDir) {
			_ = os.Remove(exePath)
		}
	}
	os.Exit(0)
}

// VerifyReleaseArtifact validates a downloaded binary against an expected SHA256 checksum
// before any atomic replacement.
func VerifyReleaseArtifact(ctx context.Context, url, expectedSHA256, destPath string) error {
	if _, err := security.ValidateExternalURL(url, false); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := security.NewSafeHTTPClient(60*time.Second, false).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download failed: status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 100*1024*1024))
	if err != nil {
		return err
	}
	if !security.VerifySHA256Bytes(data, expectedSHA256) {
		return errors.New("sha256 checksum mismatch: aborting OTA")
	}
	tmp := destPath + ".new"
	if err := os.WriteFile(tmp, data, 0755); err != nil {
		return err
	}
	return os.Rename(tmp, destPath)
}

func isAndroidSystemLinker(p string) bool {
	if p == "" {
		return false
	}
	base := filepath.Base(p)
	if base == "linker" || base == "linker64" {
		return true
	}
	return strings.HasPrefix(p, "/apex/") || strings.HasPrefix(p, "/system/bin/linker")
}

// resolveSelfExecutablePath returns the real writable binary path of the running Agent.
// On Android/Termux (especially Google Play Termux under Android W^X), os.Executable() can
// resolve /proc/self/exe to /apex/com.android.runtime/bin/linker64 on a read-only partition.
func resolveSelfExecutablePath(dataDir string) (string, error) {
	if exe, err := os.Executable(); err == nil && exe != "" {
		resolved := exe
		if r, rErr := filepath.EvalSymlinks(exe); rErr == nil && r != "" {
			resolved = r
		}
		if !isAndroidSystemLinker(resolved) {
			return resolved, nil
		}
	}
	if len(os.Args) > 0 {
		arg0 := strings.TrimSpace(os.Args[0])
		var cand string
		switch {
		case arg0 == "":
		case filepath.IsAbs(arg0):
			cand = arg0
		case strings.Contains(arg0, string(os.PathSeparator)):
			if abs, err := filepath.Abs(arg0); err == nil {
				cand = abs
			}
		default:
			if looked, err := exec.LookPath(arg0); err == nil {
				cand = looked
			}
		}
		if cand != "" {
			if r, err := filepath.EvalSymlinks(cand); err == nil && r != "" {
				cand = r
			}
			if st, err := os.Stat(cand); err == nil && !st.IsDir() && !isAndroidSystemLinker(cand) {
				return cand, nil
			}
		}
	}
	var cands []string
	if strings.TrimSpace(dataDir) != "" {
		cleaned := strings.TrimRight(strings.TrimSpace(dataDir), "/")
		cands = append(cands,
			filepath.Join(filepath.Dir(cleaned), "omnipulse"),
			filepath.Join(cleaned, "omnipulse"),
		)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cands = append(cands,
			filepath.Join(home, ".omnipulse", "omnipulse"),
			filepath.Join(home, ".local", "bin", "omnipulse"),
		)
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() && !isAndroidSystemLinker(c) {
			return c, nil
		}
	}
	return os.Executable()
}

func (a *Agent) selfBinarySHA256() string {
	a.hbSlowMu.Lock()
	cached := a.binarySHA256
	a.hbSlowMu.Unlock()
	if cached != "" {
		return cached
	}
	exe, err := resolveSelfExecutablePath(a.cfg.Storage.DataDir)
	if err != nil {
		return ""
	}
	raw, err := os.ReadFile(exe)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	a.hbSlowMu.Lock()
	a.binarySHA256 = digest
	a.hbSlowMu.Unlock()
	return digest
}
