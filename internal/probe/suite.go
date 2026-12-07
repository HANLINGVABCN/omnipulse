package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const modernChromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"

var (
	ytRegionRegex = regexp.MustCompile(`"(?:contentRegion|countryCode|INNERTUBE_CONTEXT_GL|GL)":"([A-Za-z]{2})"`)
	glParamRegex  = regexp.MustCompile(`[?&]gl=([A-Za-z]{2})`)
	dnsblZones    = []string{
		"zen.spamhaus.org",
		"bl.spamcop.net",
		"dnsbl.sorbs.net",
		"b.barracudacentral.org",
	}
)

// Suite executes multi-dimensional IP quality, geo, AI, streaming, captcha, and DNS checks.
type Suite struct {
	nodeID  string
	profile config.ProfileConfig
	dialer  *egress.Dialer
	client  *http.Client
	noRedir *http.Client
}

func NewSuite(nodeID string, profile config.ProfileConfig, dialer *egress.Dialer) *Suite {
	baseClient := dialer.HTTPClient(12 * time.Second)
	noRedir := &http.Client{
		Transport: baseClient.Transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Suite{
		nodeID:  nodeID,
		profile: profile,
		dialer:  dialer,
		client:  baseClient,
		noRedir: noRedir,
	}
}

// Run executes all enabled probes concurrently and returns a unified ProbeResultPayload.
func (s *Suite) Run(ctx context.Context, trigger string) protocol.ProbeResultPayload {
	start := time.Now()
	res := protocol.ProbeResultPayload{
		NodeID:        s.nodeID,
		ProfileID:     s.profile.ID,
		CheckedAt:     start.UTC(),
		IPType:        "unknown",
		GoogleRegion:  "UNKNOWN",
		DNSAligned:    true,
		AIServices:    make(map[string]string),
		MediaServices: make(map[string]string),
		DNSBLHits:     []string{},
		Trigger:       trigger,
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// 1. Public IP + IPInfo/ASN + IP Type + Risk heuristics
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.probeIPAndReputation(ctx, &res, &mu)
	}()

	// 2. Google Geo (Jump + YT Premium + YT Music) + /sorry/ Captcha
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.probeGoogle(ctx, &res, &mu)
	}()

	// 3. AI Services (OpenAI, Claude, Gemini)
	if s.profile.Probe.EnableAICheck {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.probeAI(ctx, &res, &mu)
		}()
	}

	// 4. Streaming & Cloudflare trace
	if s.profile.Probe.EnableMediaCheck {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.probeMediaAndCF(ctx, &res, &mu)
		}()
	}

	// 5. DNS Exit Alignment Check
	if s.profile.Probe.EnableDNSCheck {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.probeDNSAlignment(ctx, &res, &mu)
		}()
	}

	wg.Wait()

	// Run DNSBL check if we have a valid IPv4 address and no custom test override
	if s.profile.Probe.Endpoints.IPInfoURL == "" {
		if addr, err := netip.ParseAddr(res.PublicIP); err == nil && addr.Is4() {
			hits := checkDNSBL(ctx, addr)
			res.DNSBLHits = hits
		}
	}

	res.RiskScore = computeRiskScore(res)
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

func (s *Suite) probeIPAndReputation(ctx context.Context, res *protocol.ProbeResultPayload, mu *sync.Mutex) {
	if ep := s.profile.Probe.Endpoints.IPInfoURL; ep != "" {
		if s.tryIPInfoJSON(ctx, ep, res, mu) {
			return
		}
	} else {
		// Multi-source GeoIP/ASN fallback chain for datacenter rate-limit resilience
		if s.tryIPInfoJSON(ctx, "https://ipinfo.io/json", res, mu) {
			return
		}
		if s.tryIPSBGeoIP(ctx, "https://api.ip.sb/geoip", res, mu) {
			return
		}
		if s.tryIPAPIJSON(ctx, "http://ip-api.com/json/?fields=status,countryCode,city,isp,org,as,hosting,proxy,query", res, mu) {
			return
		}
	}

	// Final fallback: plain public IP watcher
	w := egress.NewIPWatcher(s.dialer, s.profile.Probe.Endpoints.PublicIPURL)
	if ip, _, _, ipErr := w.Check(ctx); ipErr == nil {
		mu.Lock()
		res.PublicIP = ip
		mu.Unlock()
	}
}

func (s *Suite) tryIPInfoJSON(ctx context.Context, ep string, res *protocol.ProbeResultPayload, mu *sync.Mutex) bool {
	body, status, err := s.fetchText(ctx, ep, 32*1024)
	if err != nil || status != 200 {
		return false
	}
	var info struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Region  string `json:"region"`
		Country string `json:"country"`
		Org     string `json:"org"`
		Hosting bool   `json:"hosting"`
		Proxy   bool   `json:"proxy"`
		Risk    int    `json:"risk_score"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.IP == "" {
		return false
	}
	asn, org := splitASNOrg(info.Org)
	ipType := classifyIPType(org, info.Hosting, info.Proxy)
	mu.Lock()
	res.PublicIP = info.IP
	res.ASN = asn
	res.Org = org
	res.Country = strings.ToUpper(info.Country)
	res.City = info.City
	res.IPType = ipType
	if info.Risk > 0 {
		res.RiskScore = info.Risk
	}
	mu.Unlock()
	return true
}

func (s *Suite) tryIPSBGeoIP(ctx context.Context, ep string, res *protocol.ProbeResultPayload, mu *sync.Mutex) bool {
	body, status, err := s.fetchText(ctx, ep, 32*1024)
	if err != nil || status != 200 {
		return false
	}
	var info struct {
		IP          string `json:"ip"`
		ASN         int    `json:"asn"`
		ASNOrg      string `json:"asn_organization"`
		Org         string `json:"organization"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.IP == "" {
		return false
	}
	org := info.ASNOrg
	if org == "" {
		org = info.Org
	}
	asn := ""
	if info.ASN > 0 {
		asn = fmt.Sprintf("AS%d", info.ASN)
	}
	mu.Lock()
	res.PublicIP = info.IP
	res.ASN = asn
	res.Org = org
	res.Country = strings.ToUpper(info.CountryCode)
	res.City = info.City
	res.IPType = classifyIPType(org, false, false)
	mu.Unlock()
	return true
}

func (s *Suite) tryIPAPIJSON(ctx context.Context, ep string, res *protocol.ProbeResultPayload, mu *sync.Mutex) bool {
	body, status, err := s.fetchText(ctx, ep, 32*1024)
	if err != nil || status != 200 {
		return false
	}
	var info struct {
		Status      string `json:"status"`
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Hosting     bool   `json:"hosting"`
		Proxy       bool   `json:"proxy"`
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.Status != "success" || info.Query == "" {
		return false
	}
	asn, _ := splitASNOrg(info.AS)
	org := info.Org
	if org == "" {
		org = info.ISP
	}
	mu.Lock()
	res.PublicIP = info.Query
	res.ASN = asn
	res.Org = org
	res.Country = strings.ToUpper(info.CountryCode)
	res.City = info.City
	res.IPType = classifyIPType(org, info.Hosting, info.Proxy)
	mu.Unlock()
	return true
}

func (s *Suite) probeGoogle(ctx context.Context, res *protocol.ProbeResultPayload, mu *sync.Mutex) {
	eps := s.profile.Probe.Endpoints

	// A. Google Redirect Jump (use HTTP like IP-Sentinel so Google emits authentic regional 302 Location)
	jumpURL := eps.GoogleJumpURL
	if jumpURL == "" {
		jumpURL = "http://www.google.com/"
	}
	jumpGL := s.probeGoogleJump(ctx, jumpURL)

	// B. YouTube Premium
	ytPremURL := eps.YTPremiumURL
	if ytPremURL == "" {
		ytPremURL = "https://www.youtube.com/premium"
	}
	ytPremGL := s.probeYTRegion(ctx, ytPremURL)

	// C. YouTube Music
	ytMusURL := eps.YTMusicURL
	if ytMusURL == "" {
		ytMusURL = "https://music.youtube.com/"
	}
	ytMusGL := s.probeYTRegion(ctx, ytMusURL)

	// D. Google Search /sorry/ Captcha detection
	captcha := false
	if s.profile.Probe.EnableCaptchaCheck {
		searchURL := eps.GoogleSearch
		if searchURL == "" {
			searchURL = "https://www.google.com/search?q=weather&hl=en"
		}
		captcha = s.probeGoogleCaptcha(ctx, searchURL)
	}

	// Arbitration: CN veto first, then YT Premium/Music primary, Jump fallback, YT home final fallback
	finalRegion := "UNKNOWN"
	if jumpGL == "CN" || ytPremGL == "CN" || ytMusGL == "CN" {
		finalRegion = "CN"
	} else if ytPremGL != "" {
		finalRegion = ytPremGL
	} else if ytMusGL != "" {
		finalRegion = ytMusGL
	} else if jumpGL != "" {
		finalRegion = jumpGL
	} else if eps.YTPremiumURL == "" {
		// Final fallback on YouTube home with non-personalized SOCS consent cookie (fixes EU/IPv6 consent wall UNKNOWN)
		if ytHomeGL := s.probeYTRegion(ctx, "https://www.youtube.com/"); ytHomeGL != "" {
			finalRegion = ytHomeGL
		}
	}

	mu.Lock()
	res.GoogleRegion = finalRegion
	res.YTPremium = ytPremGL
	res.YTMusic = ytMusGL
	res.GoogleCaptcha = captcha
	mu.Unlock()
}

func (s *Suite) probeGoogleJump(ctx context.Context, targetURL string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", modernChromeUA)
	resp, err := s.noRedir.Do(req)
	if err != nil {
		return ""
	}
	_ = resp.Body.Close()

	loc := resp.Header.Get("Location")
	if loc == "" {
		// On real Google endpoints, bare 200 without Location does NOT reliably guarantee US; let YT Premium/Music arbitrate.
		if resp.StatusCode == 200 && !strings.Contains(strings.ToLower(targetURL), "google.com") {
			return "US"
		}
		return ""
	}
	lower := strings.ToLower(loc)
	if strings.Contains(lower, "google.cn") || strings.Contains(lower, "gl=cn") {
		return "CN"
	}
	if m := glParamRegex.FindStringSubmatch(loc); len(m) == 2 {
		return strings.ToUpper(m[1])
	}
	switch {
	case strings.Contains(lower, "google.co.jp"):
		return "JP"
	case strings.Contains(lower, "google.com.tw"):
		return "TW"
	case strings.Contains(lower, "google.com.hk"):
		return "HK"
	case strings.Contains(lower, "google.co.uk"):
		return "GB"
	case strings.Contains(lower, "google.com.sg"):
		return "SG"
	case strings.Contains(lower, "google.de"):
		return "DE"
	case strings.Contains(lower, "google.com"):
		return "US"
	default:
		return ""
	}
}

func (s *Suite) probeYTRegion(ctx context.Context, targetURL string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", modernChromeUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	// Standard Google consent-declined cookie prevents EU/datacenter IPv6 ranges from landing on consent.youtube.com without GL metadata
	req.Header.Set("Cookie", "SOCS=CAI")
	resp, err := s.client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == 0 {
		return ""
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	body := string(raw)
	if strings.Contains(body, "www.google.cn") {
		return "CN"
	}
	if m := ytRegionRegex.FindStringSubmatch(body); len(m) == 2 {
		return strings.ToUpper(m[1])
	}
	return ""
}

func (s *Suite) probeGoogleCaptcha(ctx context.Context, targetURL string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", modernChromeUA)
	resp, err := s.client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = strings.ToLower(resp.Request.URL.String())
	}
	lowerBody := strings.ToLower(string(snippet))
	return resp.StatusCode == http.StatusTooManyRequests ||
		strings.Contains(finalURL, "/sorry/") ||
		strings.Contains(lowerBody, "unusual traffic from your computer network") ||
		strings.Contains(lowerBody, "g-recaptcha")
}

func (s *Suite) probeAI(ctx context.Context, res *protocol.ProbeResultPayload, mu *sync.Mutex) {
	eps := s.profile.Probe.Endpoints

	// OpenAI / ChatGPT
	oaiURL := eps.OpenAIURL
	if oaiURL == "" {
		oaiURL = "https://chatgpt.com/cdn-cgi/trace"
	}
	oaiStatus := s.probeEndpointUnlock(ctx, oaiURL, []string{"unsupported_country", "access denied", "blocked"})

	// Claude
	claudeURL := eps.ClaudeURL
	if claudeURL == "" {
		claudeURL = "https://claude.ai/cdn-cgi/trace"
	}
	claudeStatus := s.probeEndpointUnlock(ctx, claudeURL, []string{"app_unavailable", "access denied", "unavailable in your"})

	// Gemini
	geminiURL := eps.GeminiURL
	if geminiURL == "" {
		geminiURL = "https://gemini.google.com/"
	}
	geminiStatus := s.probeEndpointUnlock(ctx, geminiURL, []string{"not currently supported in your country", "google.cn"})

	mu.Lock()
	res.AIServices["openai"] = oaiStatus
	res.AIServices["claude"] = claudeStatus
	res.AIServices["gemini"] = geminiStatus
	mu.Unlock()
}

func (s *Suite) probeMediaAndCF(ctx context.Context, res *protocol.ProbeResultPayload, mu *sync.Mutex) {
	eps := s.profile.Probe.Endpoints

	// Netflix full title probe (non-original title 70143836 -> 200=Full, 404=OriginalsOnly, 403=Blocked)
	nfURL := eps.NetflixURL
	if nfURL == "" {
		nfURL = "https://www.netflix.com/title/70143836"
	}
	nfStatus := "Unknown"
	if body, code, err := s.fetchText(ctx, nfURL, 16*1024); err == nil {
		switch {
		case code == 200 && !strings.Contains(strings.ToLower(body), "not available"):
			nfStatus = "Full"
		case code == 404:
			nfStatus = "OriginalsOnly"
		case code == 403:
			nfStatus = "Blocked"
		default:
			nfStatus = fmt.Sprintf("HTTP_%d", code)
		}
	}

	// Disney+
	dpURL := eps.DisneyURL
	if dpURL == "" {
		dpURL = "https://www.disneyplus.com/"
	}
	dpStatus := s.probeEndpointUnlock(ctx, dpURL, []string{"unavailable", "not available in your region"})

	// Cloudflare trace
	cfURL := eps.CFTraceURL
	if cfURL == "" {
		cfURL = "https://www.cloudflare.com/cdn-cgi/trace"
	}
	cfSummary := "Unknown"
	if body, code, err := s.fetchText(ctx, cfURL, 8*1024); err == nil && code == 200 {
		kv := parseCFTrace(body)
		cfSummary = fmt.Sprintf("loc=%s,colo=%s,warp=%s", kv["loc"], kv["colo"], kv["warp"])
	}

	mu.Lock()
	res.MediaServices["netflix"] = nfStatus
	res.MediaServices["disney"] = dpStatus
	res.MediaServices["cf_trace"] = cfSummary
	mu.Unlock()
}

func (s *Suite) probeDNSAlignment(ctx context.Context, res *protocol.ProbeResultPayload, mu *sync.Mutex) {
	dnsURL := s.profile.Probe.Endpoints.DNSCheckURL
	if dnsURL == "" {
		dnsURL = "https://edns.ip-api.com/json"
	}
	body, code, err := s.fetchText(ctx, dnsURL, 16*1024)
	if err != nil || code != 200 {
		return
	}
	var payload struct {
		DNS struct {
			Geo string `json:"geo"`
			IP  string `json:"ip"`
		} `json:"dns"`
		EDNS struct {
			Geo string `json:"geo"`
			IP  string `json:"ip"`
		} `json:"edns"`
		CountryCode string `json:"country_code"` // optional mock field
	}
	if json.Unmarshal([]byte(body), &payload) != nil {
		return
	}

	exitGeo := payload.DNS.Geo
	if exitGeo == "" {
		exitGeo = payload.CountryCode
	}
	targetCC := strings.ToUpper(s.profile.Region.Code)
	if targetCC == "UK" {
		targetCC = "GB"
	}
	aligned := true
	if exitGeo != "" && targetCC != "" {
		detectedCC := extractCountryCode(exitGeo)
		if detectedCC != "" && detectedCC != targetCC {
			aligned = false
		}
	}

	mu.Lock()
	res.DNSAligned = aligned
	if payload.DNS.IP != "" {
		res.DNSExitInfo = fmt.Sprintf("%s (%s)", payload.DNS.IP, exitGeo)
	} else {
		res.DNSExitInfo = exitGeo
	}
	mu.Unlock()
}

func extractCountryCode(geo string) string {
	upper := strings.ToUpper(strings.TrimSpace(geo))
	if len(upper) == 2 {
		if upper == "UK" {
			return "GB"
		}
		return upper
	}
	// Strip provider suffix like "Australia - Google LLC" -> "AUSTRALIA"
	countryPart := strings.TrimSpace(strings.SplitN(upper, "-", 2)[0])
	nameMap := map[string]string{
		"UNITED STATES": "US", "USA": "US",
		"CHINA": "CN", "PEOPLE'S REPUBLIC OF CHINA": "CN",
		"HONG KONG": "HK", "TAIWAN": "TW",
		"JAPAN": "JP", "SINGAPORE": "SG",
		"SOUTH KOREA": "KR", "KOREA": "KR",
		"AUSTRALIA": "AU", "UNITED KINGDOM": "GB",
		"GERMANY": "DE", "FRANCE": "FR",
		"NETHERLANDS": "NL", "CANADA": "CA",
		"INDIA": "IN", "BRAZIL": "BR",
	}
	if cc, ok := nameMap[countryPart]; ok {
		return cc
	}
	for name, cc := range nameMap {
		if strings.Contains(upper, name) {
			return cc
		}
	}
	return ""
}

func (s *Suite) probeEndpointUnlock(ctx context.Context, targetURL string, blockMarkers []string) string {
	body, code, err := s.fetchText(ctx, targetURL, 24*1024)
	if err != nil {
		return "Error"
	}
	lower := strings.ToLower(body)
	if code == 403 || code == 451 {
		return "Blocked"
	}
	for _, m := range blockMarkers {
		if strings.Contains(lower, m) {
			return "Blocked"
		}
	}
	if code >= 200 && code < 400 {
		return "Unlocked"
	}
	return fmt.Sprintf("HTTP_%d", code)
}

func (s *Suite) fetchText(ctx context.Context, targetURL string, maxBytes int64) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", modernChromeUA)
	req.Header.Set("Accept-Language", s.profile.Region.AcceptLanguage)
	resp, err := s.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	return string(data), resp.StatusCode, err
}

func splitASNOrg(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	parts := strings.SplitN(raw, " ", 2)
	if strings.HasPrefix(strings.ToUpper(parts[0]), "AS") {
		if len(parts) == 2 {
			return strings.ToUpper(parts[0]), strings.TrimSpace(parts[1])
		}
		return strings.ToUpper(parts[0]), ""
	}
	return "", raw
}

func classifyIPType(org string, hosting, proxy bool) string {
	if proxy {
		return "proxy"
	}
	if hosting {
		return "hosting"
	}
	lower := strings.ToLower(org)
	dcMarkers := []string{"cloud", "datacenter", "hosting", "server", "digitalocean", "amazon", "google llc", "oracle", "microsoft", "vultr", "linode", "hetzner", "ovh", "hostdzire", "cloudcone"}
	for _, m := range dcMarkers {
		if strings.Contains(lower, m) {
			return "hosting"
		}
	}
	resMarkers := []string{"hinet", "chunghwa", "comcast", "verizon", "at&t", "ntt", "kddi", "telecom", "broadband", "residential", "isp"}
	for _, m := range resMarkers {
		if strings.Contains(lower, m) {
			return "residential"
		}
	}
	if org != "" {
		return "isp"
	}
	return "unknown"
}

func parseCFTrace(body string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out
}

func isRealDNSBLHit(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !addr.Is4() {
		return false
	}
	b := addr.As4()
	// Standard RFC 5782 / Spamhaus return codes are 127.0.0.2..127.0.0.20 (or 127.0.1.x).
	// Ignore Spamhaus open-resolver / rate-limit error codes (127.255.255.252 / .254 / .255)!
	if b[0] != 127 || b[1] != 0 {
		return false
	}
	return b[2] <= 1 && b[3] >= 2 && b[3] <= 30
}

func checkDNSBL(ctx context.Context, ip4 netip.Addr) []string {
	b := ip4.As4()
	rev := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	var hits []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	resolver := &net.Resolver{}

	for _, zone := range dnsblZones {
		wg.Add(1)
		go func(z string) {
			defer wg.Done()
			qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			addrs, err := resolver.LookupHost(qCtx, rev+"."+z)
			if err == nil {
				for _, a := range addrs {
					if isRealDNSBLHit(a) {
						mu.Lock()
						hits = append(hits, z)
						mu.Unlock()
						break
					}
				}
			}
		}(zone)
	}
	wg.Wait()
	return hits
}

func computeRiskScore(r protocol.ProbeResultPayload) int {
	score := r.RiskScore
	if score == 0 {
		switch r.IPType {
		case "hosting":
			score += 20
		case "proxy":
			score += 45
		case "residential":
			score += 5
		default:
			score += 10
		}
	}
	if r.GoogleRegion == "CN" {
		score += 30
	}
	if r.GoogleCaptcha {
		score += 25
	}
	if !r.DNSAligned {
		score += 10
	}
	score += len(r.DNSBLHits) * 15
	for _, st := range r.AIServices {
		if st == "Blocked" {
			score += 5
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}
