package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
)

func TestProbeSuiteCleanAndCNLocked(t *testing.T) {
	mode := "clean"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipinfo":
			_, _ = w.Write([]byte(`{"ip":"93.184.216.34","city":"Los Angeles","country":"US","org":"AS64512 Example Cloud"}`))
		case "/gjump":
			if mode == "cn" {
				w.Header().Set("Location", "https://www.google.cn/?gl=CN")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/ytprem", "/ytmusic":
			if mode == "cn" {
				_, _ = w.Write([]byte(`redirect to www.google.cn`))
				return
			}
			_, _ = w.Write([]byte(`{"INNERTUBE_CONTEXT_GL":"US"}`))
		case "/gsearch":
			if mode == "cn" {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`Our systems have detected unusual traffic from your computer network`))
				return
			}
			_, _ = w.Write([]byte(`<html>normal results</html>`))
		case "/openai", "/claude", "/gemini", "/disney":
			if mode == "cn" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`access denied`))
				return
			}
			_, _ = w.Write([]byte(`ok`))
		case "/netflix":
			if mode == "cn" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`<html>Breaking Bad</html>`))
		case "/cftrace":
			_, _ = w.Write([]byte("ip=93.184.216.34\nloc=US\ncolo=LAX\nwarp=off\n"))
		case "/dns":
			if mode == "cn" {
				_, _ = w.Write([]byte(`{"dns":{"ip":"114.114.114.114","geo":"China"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"dns":{"ip":"1.1.1.1","geo":"US"}}`))
		}
	}))
	defer srv.Close()

	profile := config.ProfileConfig{
		ID:     "us-v4",
		Egress: config.EgressConfig{Mode: "direct", IPVersion: 4},
		Region: config.RegionConfig{Code: "US", AcceptLanguage: "en-US,en;q=0.9"},
		Probe: config.ProbeConfig{
			Enabled:            true,
			EnableDNSCheck:     true,
			EnableAICheck:      true,
			EnableMediaCheck:   true,
			EnableCaptchaCheck: true,
			Endpoints: config.ProbeEndpoints{
				IPInfoURL:     srv.URL + "/ipinfo",
				GoogleJumpURL: srv.URL + "/gjump",
				YTPremiumURL:  srv.URL + "/ytprem",
				YTMusicURL:    srv.URL + "/ytmusic",
				GoogleSearch:  srv.URL + "/gsearch",
				OpenAIURL:     srv.URL + "/openai",
				ClaudeURL:     srv.URL + "/claude",
				GeminiURL:     srv.URL + "/gemini",
				NetflixURL:    srv.URL + "/netflix",
				DisneyURL:     srv.URL + "/disney",
				CFTraceURL:    srv.URL + "/cftrace",
				DNSCheckURL:   srv.URL + "/dns",
			},
		},
	}

	d := egress.NewDialer(profile.Egress, 5*time.Second)
	suite := NewSuite("node-1", profile, d)

	// 1. Clean run
	res1 := suite.Run(context.Background(), "manual")
	if res1.PublicIP != "93.184.216.34" || res1.GoogleRegion != "US" || res1.GoogleCaptcha || !res1.DNSAligned {
		t.Fatalf("unexpected clean probe result: %+v", res1)
	}
	if res1.AIServices["openai"] != "Unlocked" || res1.MediaServices["netflix"] != "Full" {
		t.Fatalf("expected AI & Netflix unlocked, got ai=%v media=%v", res1.AIServices, res1.MediaServices)
	}

	// 2. CN-locked + Captcha + DNS leak + AI blocked
	mode = "cn"
	res2 := suite.Run(context.Background(), "scheduled")
	if res2.GoogleRegion != "CN" || !res2.GoogleCaptcha || res2.DNSAligned {
		t.Fatalf("expected CN lock + captcha + DNS mismatch, got %+v", res2)
	}
	if res2.AIServices["openai"] != "Blocked" || res2.MediaServices["netflix"] != "OriginalsOnly" {
		t.Fatalf("expected blocked AI / OriginalsOnly NF, got ai=%v media=%v", res2.AIServices, res2.MediaServices)
	}
	if res2.RiskScore <= res1.RiskScore {
		t.Fatalf("expected higher risk score on degraded probe (%d <= %d)", res2.RiskScore, res1.RiskScore)
	}
}

func TestExtractCountryCodeFromEDNS(t *testing.T) {
	cases := map[string]string{
		"Australia - Google LLC":      "AU",
		"United States - Cloudflare":  "US",
		"Taiwan - Chunghwa Telecom":   "TW",
		"China - ChinaNet":            "CN",
		"US":                          "US",
		"UK":                          "GB",
	}
	for raw, want := range cases {
		if got := extractCountryCode(raw); got != want {
			t.Errorf("extractCountryCode(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestIsRealDNSBLHitFiltersSpamhausOpenResolverErrors(t *testing.T) {
	if !isRealDNSBLHit("127.0.0.2") || !isRealDNSBLHit("127.0.0.10") {
		t.Fatalf("expected 127.0.0.2 and 127.0.0.10 to count as real DNSBL hits")
	}
	for _, fake := range []string{"127.255.255.254", "127.255.255.255", "127.255.255.252", "127.0.0.1"} {
		if isRealDNSBLHit(fake) {
			t.Fatalf("expected %s to be ignored (not a real blacklist hit)", fake)
		}
	}
}
