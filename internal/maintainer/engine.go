package maintainer

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/browserfp"
	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	StateHealthy     = "HEALTHY"
	StateDrifted     = "DRIFTED"
	StateCNLocked    = "CN_LOCKED"
	StateBackoff     = "BACKOFF"
	StateMonitorOnly = "MONITOR_ONLY"
)

// DefaultRegionalTargets provides direct reachable regional non-Google trust sites (no Google News JS shells).
var DefaultRegionalTargets = map[string][]string{
	"US": {"https://www.wikipedia.org/", "https://www.apple.com/", "https://www.microsoft.com/en-us/", "https://www.harvard.edu/", "https://www.mit.edu/", "https://www.stanford.edu/", "https://www.nasa.gov/", "https://www.weather.gov/"},
	"JP": {"https://ja.wikipedia.org/", "https://www.apple.com/jp/", "https://www.amazon.co.jp/", "https://www.smbc.co.jp/", "https://www.japan.go.jp/", "https://www.kantei.go.jp/", "https://www.ntt.com/", "https://www.nikkei.com/"},
	"TW": {"https://zh.wikipedia.org/", "https://www.apple.com/tw/", "https://www.gov.tw/", "https://www.cwa.gov.tw/", "https://www.cht.com.tw/"},
	"HK": {"https://zh.wikipedia.org/", "https://www.apple.com/hk/", "https://www.gov.hk/", "https://www.cloudflare.com/"},
	"SG": {"https://en.wikipedia.org/", "https://www.apple.com/sg/", "https://www.gov.sg/", "https://www.cloudflare.com/"},
	"GB": {"https://en.wikipedia.org/", "https://www.apple.com/uk/", "https://www.gov.uk/", "https://www.cloudflare.com/"},
	"DE": {"https://de.wikipedia.org/", "https://www.tagesschau.de/", "https://www.apple.com/de/", "https://www.cloudflare.com/"},
	"KR": {"https://ko.wikipedia.org/", "https://www.apple.com/kr/", "https://www.cloudflare.com/", "https://www.mozilla.org/"},
}

// DefaultIPv6RegionalTargets lists verified dual-stack (AAAA-enabled) high-trust regional sites
// so IPv6-only profiles never waste attempts dialing IPv4-only websites.
var DefaultIPv6RegionalTargets = map[string][]string{
	"US":     {"https://www.harvard.edu/", "https://www.irs.gov/", "https://www.usa.gov/", "https://www.mit.edu/", "https://www.stanford.edu/", "https://www.nih.gov/", "https://www.nasa.gov/", "https://www.weather.gov/", "https://www.wikipedia.org/", "https://www.apple.com/", "https://www.microsoft.com/", "https://www.cloudflare.com/"},
	"JP":     {"https://www.amazon.co.jp/", "https://www.smbc.co.jp/", "https://www.japan.go.jp/", "https://www.kantei.go.jp/", "https://www.ntt.com/", "https://www.nikkei.com/", "https://ja.wikipedia.org/", "https://www.apple.com/jp/"},
	"TW":     {"https://zh.wikipedia.org/", "https://www.gov.tw/", "https://www.apple.com/tw/", "https://www.cht.com.tw/", "https://www.cwa.gov.tw/"},
	"HK":     {"https://www.gov.hk/", "https://www.apple.com/hk/", "https://zh.wikipedia.org/", "https://www.cloudflare.com/"},
	"SG":     {"https://www.gov.sg/", "https://www.apple.com/sg/", "https://en.wikipedia.org/", "https://www.cloudflare.com/"},
	"GB":     {"https://www.gov.uk/", "https://www.apple.com/uk/", "https://en.wikipedia.org/", "https://www.cloudflare.com/"},
	"DE":     {"https://de.wikipedia.org/", "https://www.apple.com/de/", "https://www.tagesschau.de/", "https://www.cloudflare.com/"},
	"KR":     {"https://ko.wikipedia.org/", "https://www.apple.com/kr/", "https://www.cloudflare.com/", "https://www.mozilla.org/"},
	"GLOBAL": {"https://www.wikipedia.org/", "https://www.apple.com/", "https://www.cloudflare.com/", "https://www.mozilla.org/", "https://www.ietf.org/"},
}

type ipv6CacheEntry struct {
	hasV6     bool
	checkedAt time.Time
}

var (
	ipv6CacheMu sync.Mutex
	ipv6Cache   = make(map[string]ipv6CacheEntry)
)

func hostHasIPv6(ctx context.Context, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() == nil
	}

	ipv6CacheMu.Lock()
	if ent, ok := ipv6Cache[host]; ok && time.Since(ent.checkedAt) < time.Hour {
		ipv6CacheMu.Unlock()
		return ent.hasV6
	}
	ipv6CacheMu.Unlock()

	lookupCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(lookupCtx, "ip6", host)
	hasV6 := err == nil && len(ips) > 0

	ipv6CacheMu.Lock()
	ipv6Cache[host] = ipv6CacheEntry{hasV6: hasV6, checkedAt: time.Now()}
	ipv6CacheMu.Unlock()
	return hasV6
}

func (e *Engine) isIPv6Profile() bool {
	if e.profile.Egress.IPVersion == 6 {
		return true
	}
	return strings.Contains(e.profile.Egress.BindIP, ":")
}

func buildIPMaintenanceCandidates(ctx context.Context, regionCfg config.RegionConfig, isIPv6 bool, skipDNSFilter bool) []string {
	cc := LookupRegionGeo(regionCfg.Code).Code
	seen := make(map[string]bool)
	var raw []string
	addList := func(urls []string) {
		for _, u := range urls {
			u = strings.TrimSpace(u)
			if u == "" || seen[u] {
				continue
			}
			seen[u] = true
			raw = append(raw, u)
		}
	}

	if isIPv6 {
		// Prioritize verified dual-stack regional trust sites first, then catalog entries, then global dual-stack fallback
		addList(DefaultIPv6RegionalTargets[cc])
		if entry := config.LookupRegionEntry(regionCfg.ID); entry != nil {
			addList(entry.StaticURLs)
		}
		addList(DefaultRegionalTargets[cc])
		addList(DefaultIPv6RegionalTargets["GLOBAL"])
	} else {
		if entry := config.LookupRegionEntry(regionCfg.ID); entry != nil {
			addList(entry.StaticURLs)
		}
		addList(DefaultRegionalTargets[cc])
		if len(raw) == 0 {
			addList(DefaultRegionalTargets["US"])
		}
	}

	if len(raw) == 0 {
		return nil
	}
	// Shuffle candidates before filtering so traffic stays naturally varied across runs
	perm := rand.Perm(len(raw))
	shuffled := make([]string, len(raw))
	for i, idx := range perm {
		shuffled[i] = raw[idx]
	}

	if !isIPv6 || skipDNSFilter {
		return shuffled
	}

	var v6Only []string
	for _, u := range shuffled {
		if hostHasIPv6(ctx, u) {
			v6Only = append(v6Only, u)
			if len(v6Only) >= 8 {
				break
			}
		}
	}
	if len(v6Only) > 0 {
		return v6Only
	}
	return shuffled
}

// Engine implements a closed-loop adaptive Google CN-remediation ("送中纠正") + regional trust engine.
type Engine struct {
	mu                 sync.Mutex
	nodeID             string
	profile            config.ProfileConfig
	dialer             *egress.Dialer
	clients            []*browserfp.Client
	state              string
	consecutiveClean   int
	backoffLevel       int
	backoffUntil       *time.Time
	nowFn              func() time.Time
	sleepFn            func(ctx context.Context, d time.Duration) error
	insecureSkipVerify bool
	googleBaseOverride string // for offline deterministic unit/E2E tests
}

type EngineOptions struct {
	NodeID             string
	Profile            config.ProfileConfig
	Dialer             *egress.Dialer
	CookieDir          string
	InsecureSkipVerify bool
	GoogleBaseOverride string
}

func NewEngine(opts EngineOptions) (*Engine, error) {
	slots := opts.Profile.Maintenance.DeviceSlots
	if slots <= 0 {
		slots = 3
	}
	personas := browserfp.PersonasForProfile(opts.NodeID+":"+opts.Profile.ID, slots)
	clients := make([]*browserfp.Client, 0, len(personas))
	for i, p := range personas {
		var jar *browserfp.PersistentJar
		if opts.CookieDir != "" {
			var err error
			jarPath := filepath.Join(opts.CookieDir, fmt.Sprintf("%s_slot%d.json", opts.Profile.ID, i))
			jar, err = browserfp.NewPersistentJar(jarPath)
			if err != nil {
				return nil, err
			}
		}
		clients = append(clients, browserfp.NewClient(browserfp.Options{
			Persona:            p,
			AcceptLanguage:     opts.Profile.Region.AcceptLanguage,
			Dialer:             opts.Dialer,
			Jar:                jar,
			Timeout:            15 * time.Second,
			InsecureSkipVerify: opts.InsecureSkipVerify,
		}))
	}

	initState := StateHealthy
	if !opts.Profile.Maintenance.AnyActive() {
		initState = StateMonitorOnly
	}

	return &Engine{
		nodeID:             opts.NodeID,
		profile:            opts.Profile,
		dialer:             opts.Dialer,
		clients:            clients,
		state:              initState,
		nowFn:              time.Now,
		sleepFn:            defaultSleep,
		insecureSkipVerify: opts.InsecureSkipVerify,
		googleBaseOverride: opts.GoogleBaseOverride,
	}, nil
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (e *Engine) State() (string, *time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.backoffUntil == nil {
		return e.state, nil
	}
	cp := *e.backoffUntil
	return e.state, &cp
}

func (e *Engine) SetEnabled(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.profile.Maintenance.Enabled = enabled
	if !enabled {
		e.state = StateMonitorOnly
	} else if e.profile.Maintenance.Mode == "adaptive" && e.state == StateMonitorOnly {
		e.state = StateHealthy
	}
}

func (e *Engine) SetMode(mode string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.profile.Maintenance.Mode = mode
	if mode == "monitor_only" {
		e.state = StateMonitorOnly
	} else if e.profile.Maintenance.Enabled && e.state == StateMonitorOnly {
		e.state = StateHealthy
	}
}

// FeedProbeResult closes the detect -> remediate feedback loop.
func (e *Engine) FeedProbeResult(res protocol.ProbeResultPayload) string {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.profile.Maintenance.AnyActive() {
		e.state = StateMonitorOnly
		return e.state
	}

	now := e.nowFn().UTC()
	targetCC := strings.ToUpper(e.profile.Region.Code)
	if targetCC == "UK" {
		targetCC = "GB"
	}

	if res.GoogleCaptcha {
		e.enterBackoffLocked(now)
		return e.state
	}

	if strings.EqualFold(res.GoogleRegion, "CN") || strings.EqualFold(res.YTPremium, "CN") || strings.EqualFold(res.YTMusic, "CN") {
		e.consecutiveClean = 0
		if e.state != StateBackoff || (e.backoffUntil != nil && now.After(*e.backoffUntil)) {
			e.state = StateCNLocked
			e.backoffUntil = nil
		}
		return e.state
	}

	matched := strings.EqualFold(res.GoogleRegion, targetCC) ||
		strings.EqualFold(res.YTPremium, targetCC) ||
		strings.EqualFold(res.YTMusic, targetCC)

	if !matched && res.GoogleRegion != "" && res.GoogleRegion != "UNKNOWN" {
		e.consecutiveClean = 0
		if e.state != StateBackoff || (e.backoffUntil != nil && now.After(*e.backoffUntil)) {
			e.state = StateDrifted
			e.backoffUntil = nil
		}
		return e.state
	}

	e.consecutiveClean++
	if e.state == StateBackoff && e.backoffUntil != nil && now.Before(*e.backoffUntil) {
		return e.state
	}
	if e.consecutiveClean >= e.profile.Maintenance.RecoveryThreshold || e.state == StateHealthy {
		e.state = StateHealthy
		e.backoffLevel = 0
		e.backoffUntil = nil
	}
	return e.state
}

func (e *Engine) enterBackoffLocked(now time.Time) {
	e.backoffLevel++
	baseHours := e.profile.Maintenance.BackoffBaseHours
	if baseHours <= 0 {
		baseHours = 6
	}
	maxHours := e.profile.Maintenance.BackoffMaxHours
	if maxHours < baseHours {
		maxHours = 24
	}
	hours := baseHours * (1 << (e.backoffLevel - 1))
	if hours > maxHours {
		hours = maxHours
	}
	until := now.Add(time.Duration(hours) * time.Hour)
	e.backoffUntil = &until
	e.state = StateBackoff
	e.consecutiveClean = 0
}

func (e *Engine) NextInterval() time.Duration {
	return e.NextGoogleInterval()
}

// NextGoogleInterval returns the independent scheduling interval for Google Geo-Remediation ("谷歌送中纠偏").
func (e *Engine) NextGoogleInterval() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	if !e.profile.Maintenance.GoogleRemediationEnabled() && len(e.profile.Maintenance.CustomTargets) == 0 {
		return 12 * time.Hour
	}

	if e.state == StateBackoff && e.backoffUntil != nil {
		rem := e.backoffUntil.Sub(now)
		if rem > 0 {
			return rem
		}
	}

	var baseMin int
	switch e.state {
	case StateCNLocked, StateDrifted:
		baseMin = e.profile.Maintenance.DriftedIntervalMinutes
	default:
		baseMin = e.profile.Maintenance.HealthyIntervalMinutes
	}
	if baseMin <= 0 {
		baseMin = 90
	}

	mult := 1.0
	// During active CN_LOCKED / DRIFTED remediation, keep steady 20-min cadence around the clock (matching IP-Sentinel *:0/20).
	// Apply circadian quiet-hour slowdown only when already HEALTHY.
	if e.profile.Maintenance.Circadian && e.state == StateHealthy {
		mult = e.circadianMultiplierLocked(now)
	}
	jitter := 0.85 + rand.Float64()*0.30
	return time.Duration(float64(baseMin)*mult*jitter) * time.Minute
}

// NextIPMaintInterval returns the independent scheduling interval for IP Credit Maintenance ("IP 信用养护").
// Runs on its own schedule completely independent of Google remediation (zero coin-flipping!).
func (e *Engine) NextIPMaintInterval() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	if !e.profile.Maintenance.IPMaintenanceEnabled() {
		return 12 * time.Hour
	}
	baseMin := e.profile.Maintenance.IPMaintIntervalMinutes
	if baseMin <= 0 {
		baseMin = e.profile.Maintenance.HealthyIntervalMinutes
	}
	if baseMin <= 0 {
		baseMin = 90
	}
	mult := 1.0
	if e.profile.Maintenance.Circadian {
		mult = e.circadianMultiplierLocked(now)
	}
	jitter := 0.85 + rand.Float64()*0.30
	return time.Duration(float64(baseMin)*mult*jitter) * time.Minute
}

func (e *Engine) IsNightQuietHour(t time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.circadianMultiplierLocked(t) > 2.0
}

func (e *Engine) circadianMultiplierLocked(now time.Time) float64 {
	loc, err := time.LoadLocation(e.profile.Region.Timezone)
	if err != nil {
		loc = time.UTC
	}
	hour := now.In(loc).Hour()
	switch {
	case hour >= 1 && hour < 7:
		return 3.0
	case hour >= 7 && hour < 9:
		return 1.3
	case hour >= 23 || hour == 0:
		return 1.8
	default:
		return 1.0
	}
}

// RunSession executes a Google remediation session (or IP maintenance if only IP maintenance is enabled).
// Prefer calling RunGoogleSession or RunIPMaintenanceSession explicitly for deterministic execution.
func (e *Engine) RunSession(ctx context.Context, reason string, force bool) (*protocol.MaintenanceEventPayload, error) {
	e.mu.Lock()
	doGoogle := e.profile.Maintenance.GoogleRemediationEnabled() || len(e.profile.Maintenance.CustomTargets) > 0
	doIP := e.profile.Maintenance.IPMaintenanceEnabled()
	e.mu.Unlock()
	if !doGoogle && doIP && !force {
		return e.RunIPMaintenanceSession(ctx, reason, force)
	}
	return e.RunGoogleSession(ctx, reason, force)
}

// RunGoogleSession deterministically executes a Google Geo-Remediation ("谷歌送中纠偏") session.
// Never randomly switches to IP maintenance!
func (e *Engine) RunGoogleSession(ctx context.Context, reason string, force bool) (*protocol.MaintenanceEventPayload, error) {
	return e.runTypedSession(ctx, "google_remediate", reason, force)
}

// RunIPMaintenanceSession deterministically executes an IP Credit Maintenance ("IP 信用养护") session
// visiting authentic regional non-Google local trust sites for the configured State/City.
func (e *Engine) RunIPMaintenanceSession(ctx context.Context, reason string, force bool) (*protocol.MaintenanceEventPayload, error) {
	return e.runTypedSession(ctx, "ip_maintenance", reason, force)
}

func (e *Engine) runTypedSession(ctx context.Context, targetKind, reason string, force bool) (*protocol.MaintenanceEventPayload, error) {
	e.mu.Lock()
	stateBefore := e.state
	now := e.nowFn().UTC()

	if !force {
		if targetKind == "ip_maintenance" {
			if !e.profile.Maintenance.IPMaintenanceEnabled() {
				e.mu.Unlock()
				return nil, nil
			}
			if e.profile.Maintenance.Circadian && e.circadianMultiplierLocked(now) >= 3.0 {
				e.mu.Unlock()
				return nil, nil
			}
		} else {
			if !e.profile.Maintenance.GoogleRemediationEnabled() && len(e.profile.Maintenance.CustomTargets) == 0 {
				e.mu.Unlock()
				return nil, nil
			}
			if e.state == StateBackoff && e.backoffUntil != nil && now.Before(*e.backoffUntil) {
				e.mu.Unlock()
				return nil, nil
			}
			if e.profile.Maintenance.Circadian && e.circadianMultiplierLocked(now) >= 3.0 && e.state == StateHealthy {
				e.mu.Unlock()
				return nil, nil
			}
		}
	}

	if targetKind != "ip_maintenance" && e.state == StateBackoff && (e.backoffUntil == nil || !now.Before(*e.backoffUntil)) {
		e.backoffUntil = nil
	}

	client := e.clients[rand.Intn(len(e.clients))]
	customTargets := append([]string(nil), e.profile.Maintenance.CustomTargets...)
	regionCfg := e.profile.Region
	gOverride := e.googleBaseOverride
	e.mu.Unlock()

	var plan []googleAction
	sessionKind := targetKind

	desiredOK := 0
	if targetKind == "ip_maintenance" {
		sessionKind = "ip_maintenance"
		desiredOK = 4
		candidates := buildIPMaintenanceCandidates(ctx, regionCfg, e.isIPv6Profile(), gOverride != "")
		maxTry := 8
		if maxTry > len(candidates) {
			maxTry = len(candidates)
		}
		for i := 0; i < maxTry; i++ {
			plan = append(plan, googleAction{Domain: "trust", URL: candidates[i]})
		}
	} else if len(customTargets) > 0 {
		sessionKind = "custom"
		cnt := 2
		if stateBefore == StateDrifted || stateBefore == StateCNLocked {
			cnt = 4
		}
		if cnt > len(customTargets) {
			cnt = len(customTargets)
		}
		perm := rand.Perm(len(customTargets))
		for i := 0; i < cnt; i++ {
			plan = append(plan, googleAction{Domain: "custom", URL: customTargets[perm[i]]})
		}
	} else {
		sessionKind = "google_remediate"
		cnt := 3 + rand.Intn(2) // 3-4 actions in healthy keepalive
		if stateBefore == StateCNLocked || stateBefore == StateDrifted {
			cnt = 5 + rand.Intn(4) // 5-8 actions during CN/drift remediation (matching IP-Sentinel)
		}
		geo := LookupRegionGeoFromConfig(regionCfg)
		keywords := geo.Keywords
		if gOverride == "" {
			keywords = globalTrends.Keywords(ctx, regionCfg.Code, e.dialer, "")
		}
		plan = buildGoogleActionPlan(geo, client.Persona().Platform, keywords, cnt, gOverride)
	}

	if len(plan) == 0 {
		return nil, nil
	}

	// Domain-isolated Referer map (never send an Apple probe Referer to Google Maps!)
	domainRef := make(map[string]string)
	okCount := 0
	blockedCount := 0
	realChallengeHit := false

	netErrCount := 0
	for i, act := range plan {
		ref := ""
		if prev, ok := domainRef[act.Domain]; ok && rand.Intn(100) < 70 {
			ref = prev
		}
		res, err := client.Get(ctx, act.URL, ref)
		if err != nil {
			domainRef[act.Domain] = ""
			if sessionKind == "ip_maintenance" {
				// Transient network / no-route / IPv6-unsupported error on one site: seamlessly try next backup target!
				netErrCount++
				continue
			}
			blockedCount++
			continue
		}
		if res.Blocked {
			blockedCount++
			if sessionKind != "ip_maintenance" {
				realChallengeHit = true
				domainRef[act.Domain] = ""
				// Immediate circuit breaker ONLY on real 429 / Google /sorry/ captcha / CF challenge!
				break
			}
			domainRef[act.Domain] = ""
			continue
		}
		if res.StatusCode >= 200 && res.StatusCode < 400 {
			okCount++
			domainRef[act.Domain] = act.URL
		} else {
			// Non-challenge 4xx/5xx (e.g. a local gov/news site returning 403 to DC IP) does NOT trip global backoff
			domainRef[act.Domain] = ""
		}
		if desiredOK > 0 && okCount >= desiredOK {
			break
		}
		if i+1 < len(plan) {
			// Realistic human reading dwell: 45-75s during CN remediation (matching IP-Sentinel), 8-20s for IP maintenance, 15-35s for Google keepalive
			var dwell time.Duration
			switch {
			case sessionKind == "ip_maintenance":
				dwell = time.Duration(8+rand.Intn(13)) * time.Second
			case stateBefore == StateCNLocked || stateBefore == StateDrifted:
				dwell = time.Duration(45+rand.Intn(31)) * time.Second
			default:
				dwell = time.Duration(15+rand.Intn(21)) * time.Second
			}
			if err := e.sleepFn(ctx, dwell); err != nil {
				break
			}
		}
	}
	if sessionKind == "ip_maintenance" && okCount == 0 && blockedCount == 0 && netErrCount > 0 {
		// All attempted targets failed at network level -> report as blocked/failed so outage is visible
		blockedCount = netErrCount
	}

	if client.Jar() != nil {
		_ = client.Jar().Save()
	}

	e.mu.Lock()
	if realChallengeHit {
		e.enterBackoffLocked(e.nowFn().UTC())
	} else if sessionKind != "ip_maintenance" && e.state == StateBackoff && okCount > 0 {
		e.state = StateHealthy
		e.backoffLevel = 0
		e.backoffUntil = nil
	}
	stateAfter := e.state
	var boCopy *time.Time
	if e.backoffUntil != nil {
		cp := *e.backoffUntil
		boCopy = &cp
	}
	e.mu.Unlock()

	return &protocol.MaintenanceEventPayload{
		NodeID:         e.nodeID,
		ProfileID:      e.profile.ID,
		OccurredAt:     e.nowFn().UTC(),
		StateBefore:    stateBefore,
		StateAfter:     stateAfter,
		ActionsOK:      okCount,
		ActionsBlocked: blockedCount,
		PersonaSummary: fmt.Sprintf("%s/%s", sessionKind, client.Persona().ID),
		TriggerReason:  reason,
		BackoffUntil:   boCopy,
	}, nil
}
