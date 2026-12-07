package maintainer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/egress"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestAdaptiveStateMachineAndCircuitBreaker(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok1", "/ok2":
			_, _ = w.Write([]byte("<html><body>normal news page</body></html>"))
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden local site"))
		case "/captcha":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("Our systems have detected unusual traffic"))
		}
	}))
	defer srv.Close()

	profile := config.ProfileConfig{
		ID:     "us-v4",
		Egress: config.EgressConfig{Mode: "direct", IPVersion: 4},
		Region: config.RegionConfig{
			Code:           "US",
			Timezone:       "America/Los_Angeles",
			AcceptLanguage: "en-US,en;q=0.9",
		},
		Maintenance: config.MaintenanceConfig{
			Enabled:                true,
			Mode:                   "adaptive",
			Circadian:              true,
			DeviceSlots:            2,
			HealthyIntervalMinutes: 360,
			DriftedIntervalMinutes: 45,
			RecoveryThreshold:      2,
			BackoffBaseHours:       6,
			BackoffMaxHours:        24,
			CustomTargets:          []string{srv.URL + "/ok1", srv.URL + "/ok2"},
		},
	}

	d := egress.NewDialer(profile.Egress, 5*time.Second)
	eng, err := NewEngine(EngineOptions{
		NodeID:             "node-1",
		Profile:            profile,
		Dialer:             d,
		CookieDir:          t.TempDir(),
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	eng.sleepFn = func(ctx context.Context, d time.Duration) error { return nil }

	// Set clock to 14:00 Los Angeles time (daytime)
	laLoc, _ := time.LoadLocation("America/Los_Angeles")
	daytime := time.Date(2026, 11, 26, 14, 0, 0, 0, laLoc)
	nighttime := time.Date(2026, 11, 26, 3, 0, 0, 0, laLoc)
	eng.nowFn = func() time.Time { return daytime }

	if eng.IsNightQuietHour(daytime) {
		t.Fatalf("expected 14:00 LA to be daytime")
	}
	if !eng.IsNightQuietHour(nighttime) {
		t.Fatalf("expected 03:00 LA to be quiet night hour")
	}

	// 1. Feed CN lock -> transitions HEALTHY -> CN_LOCKED
	st := eng.FeedProbeResult(protocol.ProbeResultPayload{GoogleRegion: "CN"})
	if st != StateCNLocked {
		t.Fatalf("expected StateCNLocked, got %s", st)
	}
	// Drifted interval should be much shorter than healthy interval
	if eng.NextInterval() > 90*time.Minute {
		t.Fatalf("expected elevated cadence in CN_LOCKED, got %v", eng.NextInterval())
	}

	// 2. Two clean probe results recover back to HEALTHY
	st = eng.FeedProbeResult(protocol.ProbeResultPayload{GoogleRegion: "US"})
	if st != StateCNLocked {
		t.Fatalf("should require recovery_threshold=2 clean checks, got %s", st)
	}
	st = eng.FeedProbeResult(protocol.ProbeResultPayload{GoogleRegion: "US"})
	if st != StateHealthy {
		t.Fatalf("expected recovery to StateHealthy, got %s", st)
	}

	// 3. Normal session succeeds
	ev, err := eng.RunSession(context.Background(), "scheduled", false)
	if err != nil || ev == nil || ev.ActionsOK != 2 || ev.StateAfter != StateHealthy {
		t.Fatalf("expected clean session, got ev=%+v err=%v", ev, err)
	}

	// 3b. Plain 403 on a regional site must NOT trip global BACKOFF circuit breaker
	eng.profile.Maintenance.CustomTargets = []string{srv.URL + "/forbidden"}
	ev403, err := eng.RunSession(context.Background(), "scheduled", true)
	if err != nil || ev403 == nil || ev403.StateAfter == StateBackoff {
		t.Fatalf("plain HTTP 403 should NOT trigger backoff, got ev=%+v err=%v", ev403, err)
	}

	// 4. Hit captcha target -> immediately enters BACKOFF circuit breaker (6h)
	eng.profile.Maintenance.CustomTargets = []string{srv.URL + "/captcha"}
	evBlock, err := eng.RunSession(context.Background(), "scheduled", true)
	if err != nil || evBlock == nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if evBlock.StateAfter != StateBackoff || evBlock.BackoffUntil == nil {
		t.Fatalf("expected StateBackoff on 429/captcha, got %+v", evBlock)
	}
	if evBlock.BackoffUntil.Sub(daytime.UTC()) != 6*time.Hour {
		t.Fatalf("expected 6h backoff, got %v", evBlock.BackoffUntil.Sub(daytime.UTC()))
	}

	// 5. While in backoff, non-forced RunSession skips cleanly
	skipped, err := eng.RunSession(context.Background(), "scheduled", false)
	if err != nil || skipped != nil {
		t.Fatalf("expected skipped session during backoff, got %+v", skipped)
	}
}

func TestGoogleCNRemediationActionMatrix(t *testing.T) {
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		_, _ = w.Write([]byte("<html><body>Google US localized page</body></html>"))
	}))
	defer srv.Close()

	profile := config.ProfileConfig{
		ID:     "us-remediate",
		Egress: config.EgressConfig{Mode: "direct", IPVersion: 4},
		Region: config.RegionConfig{Code: "US", Timezone: "America/Los_Angeles", AcceptLanguage: "en-US,en;q=0.9"},
		Maintenance: config.MaintenanceConfig{
			Enabled:                true,
			Mode:                   "adaptive",
			Circadian:              false,
			DeviceSlots:            2,
			DriftedIntervalMinutes: 30,
			RecoveryThreshold:      2,
		},
	}

	d := egress.NewDialer(profile.Egress, 5*time.Second)
	eng, err := NewEngine(EngineOptions{
		NodeID:             "node-us",
		Profile:            profile,
		Dialer:             d,
		CookieDir:          t.TempDir(),
		InsecureSkipVerify: true,
		GoogleBaseOverride: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	eng.sleepFn = func(ctx context.Context, d time.Duration) error { return nil }

	// Mark profile as CN_LOCKED -> must run 5-7 Google remediation actions (Search/News/Maps with hl=en&gl=US)
	if st := eng.FeedProbeResult(protocol.ProbeResultPayload{GoogleRegion: "CN"}); st != StateCNLocked {
		t.Fatalf("expected StateCNLocked, got %s", st)
	}
	ev, err := eng.RunSession(context.Background(), "remediate", true)
	if err != nil || ev == nil {
		t.Fatalf("RunSession failed: ev=%+v err=%v", ev, err)
	}
	if ev.ActionsOK < 5 || ev.ActionsBlocked != 0 {
		t.Fatalf("expected >=5 Google remediation actions in CN_LOCKED, got ok=%d blk=%d", ev.ActionsOK, ev.ActionsBlocked)
	}
	if len(paths) < 5 {
		t.Fatalf("expected >=5 HTTP requests to Google endpoints, got %v", paths)
	}
	foundGeoParam := false
	for _, p := range paths {
		if containsAny(p, "hl=en&gl=US", "hl=en", "/maps/search/", "/search?q=", "/home?") {
			foundGeoParam = true
			break
		}
	}
	if !foundGeoParam {
		t.Fatalf("expected Google localized remediation URLs, got %v", paths)
	}
}

func TestDeterministicGoogleAndIPMaintenanceSeparation(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()

	// Point DefaultRegionalTargets["US"] temporarily at our local test server
	origUS := DefaultRegionalTargets["US"]
	DefaultRegionalTargets["US"] = []string{srv.URL + "/a", srv.URL + "/b", srv.URL + "/c"}
	defer func() { DefaultRegionalTargets["US"] = origUS }()

	tr := true
	profile := config.ProfileConfig{
		ID:     "us-sep",
		Egress: config.EgressConfig{Mode: "direct", IPVersion: 4},
		Region: config.RegionConfig{Code: "US", Timezone: "America/Los_Angeles", AcceptLanguage: "en-US,en;q=0.9"},
		Maintenance: config.MaintenanceConfig{
			Enabled:                true,
			Mode:                   "adaptive",
			GoogleRemediation:      &tr,
			IPMaintenance:          &tr,
			Circadian:              false,
			DeviceSlots:            2,
			HealthyIntervalMinutes: 90,
			DriftedIntervalMinutes: 20,
			RecoveryThreshold:      2,
		},
	}

	d := egress.NewDialer(profile.Egress, 5*time.Second)
	eng, err := NewEngine(EngineOptions{
		NodeID:             "node-sep",
		Profile:            profile,
		Dialer:             d,
		CookieDir:          t.TempDir(),
		InsecureSkipVerify: true,
		GoogleBaseOverride: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	eng.sleepFn = func(ctx context.Context, d time.Duration) error { return nil }

	for i := 0; i < 5; i++ {
		evG, err := eng.RunGoogleSession(context.Background(), "manual", true)
		if err != nil || evG == nil || !containsAny(evG.PersonaSummary, "google_remediate/") {
			t.Fatalf("RunGoogleSession must always run google_remediate, got ev=%+v err=%v", evG, err)
		}
		evIP, err := eng.RunIPMaintenanceSession(context.Background(), "manual", true)
		if err != nil || evIP == nil || !containsAny(evIP.PersonaSummary, "ip_maintenance/") {
			t.Fatalf("RunIPMaintenanceSession must always run ip_maintenance, got ev=%+v err=%v", evIP, err)
		}
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}
