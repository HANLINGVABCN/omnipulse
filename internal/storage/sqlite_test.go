package storage

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestSQLiteMultiTenantIsolationAndTimeline(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	hbA := protocol.HeartbeatPayload{
		NodeID:       "shared-node-name",
		NodeAlias:    "TenantA-US",
		Tags:         []string{"us", "core"},
		AgentVersion: "1.0.0",
		DetectedIPs:  []string{"93.184.216.34"},
		Profiles: []protocol.ProfileStatus{{
			ProfileID:  "us-v4",
			Name:       "Primary",
			RegionCode: "US",
			State:      "HEALTHY",
		}},
	}
	hbB := protocol.HeartbeatPayload{
		NodeID:       "shared-node-name",
		NodeAlias:    "TenantB-JP",
		Tags:         []string{"jp"},
		AgentVersion: "1.0.0",
		Profiles: []protocol.ProfileStatus{{
			ProfileID:  "jp-v4",
			Name:       "Japan",
			RegionCode: "JP",
			State:      "HEALTHY",
		}},
	}

	if err := st.UpsertHeartbeat("tenant-A", hbA, now); err != nil {
		t.Fatalf("UpsertHeartbeat A failed: %v", err)
	}
	if err := st.UpsertHeartbeat("tenant-B", hbB, now); err != nil {
		t.Fatalf("UpsertHeartbeat B failed: %v", err)
	}

	if err := st.SaveProbeResult("tenant-A", protocol.ProbeResultPayload{
		NodeID:       "shared-node-name",
		ProfileID:    "us-v4",
		CheckedAt:    now,
		PublicIP:     "93.184.216.34",
		RiskScore:    18,
		GoogleRegion: "US",
		DNSAligned:   true,
		Trigger:      "scheduled",
	}); err != nil {
		t.Fatalf("SaveProbeResult A failed: %v", err)
	}

	if err := st.SaveMaintenanceEvent("tenant-A", protocol.MaintenanceEventPayload{
		NodeID:         "shared-node-name",
		ProfileID:      "us-v4",
		OccurredAt:     now.Add(time.Minute),
		StateBefore:    "DRIFTED",
		StateAfter:     "HEALTHY",
		ActionsOK:      3,
		PersonaSummary: "chrome-135-win11",
		TriggerReason:  "scheduled",
	}); err != nil {
		t.Fatalf("SaveMaintenanceEvent A failed: %v", err)
	}

	snapB, err := st.GetLatestSnapshot("tenant-B", "shared-node-name", "us-v4")
	if err != nil || snapB != nil {
		t.Fatalf("tenant isolation violated: snapB=%+v err=%v", snapB, err)
	}

	nodesCore, err := st.ListNodes("tenant-A", "core")
	if err != nil || len(nodesCore) != 1 || len(nodesCore[0].DetectedIPs) != 1 {
		t.Fatalf("expected 1 core node with detected IP, got %+v err=%v", nodesCore, err)
	}

	tl, err := st.GetAttributionTimeline("tenant-A", "shared-node-name", "us-v4", 10)
	if err != nil || len(tl) != 2 {
		t.Fatalf("expected 2 timeline points, got %d err=%v", len(tl), err)
	}

	if err := st.DeleteNode("tenant-B", "shared-node-name"); err != nil {
		t.Fatalf("DeleteNode B failed: %v", err)
	}
	snapA, err := st.GetLatestSnapshot("tenant-A", "shared-node-name", "us-v4")
	if err != nil || snapA == nil || snapA.PublicIP != "93.184.216.34" {
		t.Fatalf("tenant-A data was impacted by tenant-B delete: snap=%+v err=%v", snapA, err)
	}
}

func TestProvisioningOneTimeTokenAndConfigSync(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "prov.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	initProf := config.DefaultInitialProfile("JP", "adaptive")
	err = st.ProvisionNode("default", "jp-edge-01", "agent", "东京节点", []string{"jp"}, "secret64chars000000000000000000000000000000000000000000000000000", "tokhash123", now.Add(time.Hour), []config.ProfileConfig{initProf})
	if err != nil {
		t.Fatalf("ProvisionNode failed: %v", err)
	}

	// Verify per-node auth secret retrieval
	sec, exists, err := st.GetNodeAuth("default", "jp-edge-01")
	if err != nil || !exists || sec == "" {
		t.Fatalf("GetNodeAuth failed: sec=%q exists=%v err=%v", sec, exists, err)
	}

	// First consume succeeds
	nid, nsec, ok, err := st.ConsumeInstallToken("default", "tokhash123", now)
	if err != nil || !ok || nid != "jp-edge-01" || nsec != sec {
		t.Fatalf("first ConsumeInstallToken failed: nid=%s ok=%v err=%v", nid, ok, err)
	}

	// Second consume MUST fail (strictly one-time use)
	_, _, ok2, err := st.ConsumeInstallToken("default", "tokhash123", now)
	if err != nil || ok2 {
		t.Fatalf("expected one-time token burned on second use, got ok=%v err=%v", ok2, err)
	}

	// Update desired config and verify revision increments
	p2 := config.DefaultInitialProfile("TW", "monitor_only")
	p2.ID = "tw-proxy"
	p2.Egress.Mode = "proxy"
	p2.Egress.ProxyURL = "socks5://127.0.0.1:1080"
	rev, err := st.UpdateNodeConfig("default", "jp-edge-01", "东京双出口", []string{"jp", "tw"}, []config.ProfileConfig{initProf, p2})
	if err != nil || rev != 2 {
		t.Fatalf("UpdateNodeConfig failed: rev=%d err=%v", rev, err)
	}
	alias, tags, gotRev, profs, err := st.GetNodeConfig("default", "jp-edge-01")
	if err != nil || alias != "东京双出口" || len(tags) != 2 || gotRev != 2 || len(profs) != 2 {
		t.Fatalf("GetNodeConfig mismatch: alias=%s tags=%v rev=%d profs=%d err=%v", alias, tags, gotRev, len(profs), err)
	}
}

func TestDailyReportsPermanentArchiveSurvivesNodeDelete(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "reports.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	loc := time.FixedZone("CST", 8*3600)
	now := time.Now().In(loc)
	today := now.Format("2006-01-02")

	profV4 := config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")
	profV4.ID = "ip-v4"
	profV4.Egress.BindIP = "93.184.216.38"
	profV6 := config.DefaultInitialProfile("US-CA-Los_Angeles", "adaptive")
	profV6.ID = "ip-v6"
	profV6.Egress.BindIP = "2606:2800:220:1::38"
	if err := st.ProvisionNode("t1", "la-01", "agent", "洛杉矶", []string{"us"}, "sec", "", time.Time{}, []config.ProfileConfig{profV4, profV6}); err != nil {
		t.Fatalf("ProvisionNode failed: %v", err)
	}
	// IPv4: 1 auto probe (DNS aligned) + 1 manual probe (DNS leak) + 1 auto google + 1 manual google + 1 manual ip_maint + 1 ip_changed alert
	_ = st.SaveProbeResult("t1", protocol.ProbeResultPayload{
		NodeID: "la-01", ProfileID: profV4.ID, CheckedAt: now.UTC().Add(-2 * time.Minute), Trigger: "scheduled",
		PublicIP: "93.184.216.38", Org: "EXAMPLE-DC", IPType: "hosting",
		RiskScore: 20, GoogleRegion: "US", YTPremium: "US", YTMusic: "US", DNSAligned: true,
	})
	_ = st.SaveProbeResult("t1", protocol.ProbeResultPayload{
		NodeID: "la-01", ProfileID: profV4.ID, CheckedAt: now.UTC().Add(-1 * time.Minute), Trigger: "manual",
		PublicIP: "93.184.216.38", Org: "EXAMPLE-DC", IPType: "hosting",
		RiskScore: 30, GoogleRegion: "US", YTPremium: "US", YTMusic: "US", DNSAligned: false,
	})
	_ = st.SaveMaintenanceEvent("t1", protocol.MaintenanceEventPayload{
		NodeID: "la-01", ProfileID: profV4.ID, OccurredAt: now.UTC(), TriggerReason: "scheduled",
		StateBefore: "HEALTHY", StateAfter: "HEALTHY", ActionsOK: 5, ActionsBlocked: 0, PersonaSummary: "google_remediate/chrome-win",
	})
	_ = st.SaveMaintenanceEvent("t1", protocol.MaintenanceEventPayload{
		NodeID: "la-01", ProfileID: profV4.ID, OccurredAt: now.UTC(), TriggerReason: "manual",
		StateBefore: "HEALTHY", StateAfter: "HEALTHY", ActionsOK: 4, ActionsBlocked: 0, PersonaSummary: "google_remediate/chrome-win",
	})
	_ = st.SaveMaintenanceEvent("t1", protocol.MaintenanceEventPayload{
		NodeID: "la-01", ProfileID: profV4.ID, OccurredAt: now.UTC(), TriggerReason: "manual",
		StateBefore: "HEALTHY", StateAfter: "HEALTHY", ActionsOK: 3, ActionsBlocked: 0, PersonaSummary: "ip_maintenance/chrome-win",
	})
	_ = st.SaveAlert(diffalert.Alert{
		TenantID: "t1", NodeID: "la-01", ProfileID: profV4.ID, Severity: "INFO", Kind: "ip_changed",
		Title: "IP 变动", Message: "old -> new", CreatedAt: now.UTC(),
	})

	// IPv6: 1 auto probe only
	_ = st.SaveProbeResult("t1", protocol.ProbeResultPayload{
		NodeID: "la-01", ProfileID: profV6.ID, CheckedAt: now.UTC(), Trigger: "startup",
		PublicIP: "2606:2800:220:1::38", Org: "EXAMPLE-DC", IPType: "hosting",
		RiskScore: 10, GoogleRegion: "US", YTPremium: "US", YTMusic: "US", DNSAligned: true,
	})

	recs, err := st.BuildAndSaveDailyReports("t1", today, loc)
	if err != nil || len(recs) != 2 {
		t.Fatalf("BuildAndSaveDailyReports failed: recs=%d err=%v", len(recs), err)
	}

	// Verify profile_id filter strictly separates IPv4 and IPv6
	v4Only, err := st.ListDailyReports("t1", today, "la-01", profV4.ID, 10)
	if err != nil || len(v4Only) != 1 {
		t.Fatalf("ListDailyReports(ip-v4) failed: %+v err=%v", v4Only, err)
	}
	r4 := v4Only[0]
	if r4.GoogleRuns != 2 || r4.GoogleAutoRuns != 1 || r4.GoogleManualRuns != 1 ||
		r4.IPMaintRuns != 1 || r4.IPMaintManualRuns != 1 ||
		r4.ProbeRuns != 2 || r4.ProbeAutoRuns != 1 || r4.ProbeManualRuns != 1 ||
		r4.DNSLeakCount != 1 || r4.IPChangeCount != 1 || r4.AlertCount != 1 ||
		r4.TotalActions != 6 || r4.AutoActions != 3 || r4.ManualActions != 3 || len(r4.ActionLogs) != 6 {
		t.Fatalf("unexpected v4 daily breakdown: %+v", r4)
	}

	v6Only, err := st.ListDailyReports("t1", today, "la-01", profV6.ID, 10)
	if err != nil || len(v6Only) != 1 || v6Only[0].ProbeRuns != 1 || v6Only[0].TotalActions != 1 {
		t.Fatalf("ListDailyReports(ip-v6) failed: %+v err=%v", v6Only, err)
	}

	// Delete the node -> permanent daily_reports archive MUST still survive!
	if err := st.DeleteNode("t1", "la-01"); err != nil {
		t.Fatalf("DeleteNode failed: %v", err)
	}
	kept, err := st.ListDailyReports("t1", today, "la-01", profV4.ID, 10)
	if err != nil || len(kept) != 1 || kept[0].PublicIP != "93.184.216.38" || len(kept[0].ActionLogs) != 6 {
		t.Fatalf("expected permanent daily report to survive node deletion, got %+v err=%v", kept, err)
	}

	// Facets MUST still include deleted node and its archived IP profiles marked Deleted=true
	nFacets, pFacets, err := st.ListDailyReportFacets("t1")
	if err != nil || len(nFacets) != 1 || !nFacets[0].Deleted || nFacets[0].NodeID != "la-01" {
		t.Fatalf("expected deleted node facet for la-01, got %+v err=%v", nFacets, err)
	}
	if len(pFacets) != 2 || !pFacets[0].Deleted || !pFacets[1].Deleted {
		t.Fatalf("expected 2 deleted profile facets for la-01, got %+v", pFacets)
	}
}
