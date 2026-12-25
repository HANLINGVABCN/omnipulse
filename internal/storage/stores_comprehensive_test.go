package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func openBenchStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestHubStoreNodesMeshAndSSHDrift(t *testing.T) {
	st := openBenchStore(t)
	now := time.Now().UTC()

	if err := st.ProvisionNode("default", "n1", "agent", "Tokyo", []string{"jp"}, "sec1", "th1", now.Add(time.Hour), nil); err != nil {
		t.Fatalf("ProvisionNode: %v", err)
	}
	if nt, err := st.GetNodeType("default", "n1"); err != nil || nt != "agent" {
		t.Fatalf("GetNodeType: %q %v", nt, err)
	}
	// Validate & Revoke install token
	if nid, sec, ok, err := st.ValidateInstallToken("default", "th1", now); err != nil || !ok || nid != "n1" || sec != "sec1" {
		t.Fatalf("ValidateInstallToken: %s %v %v", nid, ok, err)
	}
	if err := st.RevokeInstallToken("default", "n1"); err != nil {
		t.Fatalf("RevokeInstallToken: %v", err)
	}
	if _, _, ok, _ := st.ValidateInstallToken("default", "th1", now); ok {
		t.Fatal("revoked token should not validate")
	}
	if err := st.ReissueInstallToken("default", "n1", "th2", now.Add(-time.Minute)); err != nil {
		t.Fatalf("ReissueInstallToken: %v", err)
	}
	if _, _, ok, _ := st.ValidateInstallToken("default", "th2", now); ok {
		t.Fatal("expired token should not validate")
	}

	// Capabilities, Lock, Meta, Detected SSH & Port Drift
	caps := protocol.NodeCapabilities{Mesh: true, Firewall: true, Drive: true, IPCare: false}
	if err := st.SetNodeCapabilities("default", "n1", caps, true, "", 0, ""); err != nil {
		t.Fatalf("SetNodeCapabilities: %v", err)
	}
	changed, err := st.ApplyDetectedSSH("default", "n1", 0, "ubuntu", []protocol.SSHListener{{Port: 2222, IPFamily: "ipv4"}}, false)
	if err != nil || !changed {
		t.Fatalf("ApplyDetectedSSH adopt failed: changed=%v err=%v", changed, err)
	}
	// Drift to 22022 when 2222 is no longer listening
	drifted, err := st.ApplyDetectedSSH("default", "n1", 22022, "ubuntu", []protocol.SSHListener{{Port: 22022, IPFamily: "ipv4"}}, true)
	if err != nil || !drifted {
		t.Fatalf("ApplyDetectedSSH drift failed: drifted=%v err=%v", drifted, err)
	}
	rec, err := st.GetNodeByID("default", "n1")
	if err != nil || rec.SSHPort != 22022 || rec.SSHUser != "ubuntu" || !rec.ProtectedLock || rec.PrivilegeTier != "managed" || rec.IsIPCareEnabled() {
		t.Fatalf("GetNodeByID mismatch: %+v err=%v", rec, err)
	}
	if err := st.SetNodeProtectedLock("default", "n1", false); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeMeta("default", "n1", "Tokyo-Renamed", 22, "root"); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearNodeRuntimeProfiles("default", "n1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetNodeByID("default", "missing"); err != sql.ErrNoRows {
		t.Fatalf("expected ErrNoRows for missing node, got %v", err)
	}

	// Mesh nodes + forwards + overlapping BatchUpdateMeshIPs swap
	for _, m := range []MeshNodeRecord{
		{NodeID: "n1", Enabled: true, MeshIP: "10.66.0.2", Role: "relay", ListenPort: 11010, PublicEndpoint: "1.2.3.4:11010", Status: "running"},
		{NodeID: "n2", Enabled: true, MeshIP: "10.66.0.3", Role: "peer", ListenPort: 11010, Status: "running"},
	} {
		if err := st.UpsertMeshNode(m); err != nil {
			t.Fatalf("UpsertMeshNode %s: %v", m.NodeID, err)
		}
	}
	if err := st.UpdateMeshRuntime("n1", "running", []protocol.MeshPeerInfo{{Hostname: "n2", MeshIP: "10.66.0.3"}}, "1.2.3.4:11010"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateMeshNodeForwards("n1", []protocol.MeshPortForwardRule{{ID: "f1", ListenPort: 8080, Proto: "tcp", TargetAddr: "127.0.0.1:80", Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	// Swap IPs atomically (would fail UNIQUE without two-phase placeholder rewrite)
	if err := st.BatchUpdateMeshIPs(map[string]string{"n1": "10.66.0.3", "n2": "10.66.0.2"}); err != nil {
		t.Fatalf("BatchUpdateMeshIPs swap: %v", err)
	}
	m1, err := st.GetMeshNode("n1")
	if err != nil || m1.MeshIP != "10.66.0.3" || len(m1.PortForwards) != 1 || len(m1.Peers) != 1 {
		t.Fatalf("GetMeshNode mismatch: %+v err=%v", m1, err)
	}
	if list, err := st.ListMeshNodes(); err != nil || len(list) != 2 {
		t.Fatalf("ListMeshNodes: %d %v", len(list), err)
	}
}

func TestHubStoreFirewallPolicyWhitelistBlacklistAndArchive(t *testing.T) {
	st := openBenchStore(t)
	now := time.Now().UTC()

	// Firewall Policy
	defPol, err := st.GetFirewallPolicy("n1")
	if err != nil || defPol.State != "inactive" || !defPol.Sensors.SSH {
		t.Fatalf("default GetFirewallPolicy mismatch: %+v err=%v", defPol, err)
	}
	if err := st.SaveFirewallPolicy(FirewallPolicyRecord{
		NodeID: "n1", TakeoverEnabled: true, StrictWhitelist: true,
		PublicPorts:       []protocol.FirewallPortRule{{Proto: "tcp", Port: 443, Action: "accept"}},
		StrictExemptPorts: []protocol.FirewallPortRule{{Proto: "tcp", Port: 80, Action: "accept"}},
		Sensors:           protocol.FirewallSensorsConfig{SSH: true, PortScan: true, WebProbe: true},
		State:             "active", AppliedRevision: 5,
	}); err != nil {
		t.Fatalf("SaveFirewallPolicy: %v", err)
	}
	if err := st.UpdateFirewallRuntimeState("n1", "rolled_back", 5, true); err != nil {
		t.Fatal(err)
	}
	pols, err := st.ListFirewallPolicies()
	if err != nil || len(pols) != 1 || pols[0].TakeoverEnabled || pols[0].State != "rolled_back" {
		t.Fatalf("ListFirewallPolicies after rollback: %+v err=%v", pols, err)
	}

	// Whitelist: static, ddns, knock preservation, expiry purge, prune
	if err := st.AddFirewallWhitelist("global", "198.51.100.10", "office", true); err != nil {
		t.Fatal(err)
	}
	if preserved, err := st.UpsertKnockWhitelist("198.51.100.10", "knock", ptrTime(now.Add(time.Hour))); err != nil || !preserved {
		t.Fatalf("UpsertKnockWhitelist should preserve existing static entry: preserved=%v err=%v", preserved, err)
	}
	if err := st.AddFirewallWhitelistEx("global", "home.example.com", "ddns", false, "ddns", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertKnockWhitelist("203.0.113.1", "k1", ptrTime(now.Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertKnockWhitelist("203.0.113.2", "k2", ptrTime(now.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertKnockWhitelist("203.0.113.3", "k3", ptrTime(now.Add(2*time.Hour))); err != nil {
		t.Fatal(err)
	}

	wls, err := st.ListFirewallWhitelist("n1")
	if err != nil || len(wls) != 5 {
		t.Fatalf("ListFirewallWhitelist: got %d err=%v", len(wls), err)
	}
	for _, w := range wls {
		if w.EntryType == "ddns" {
			tNow := now
			if err := st.UpdateFirewallWhitelistDDNS(w.ID, []string{"198.51.100.77", "2001:db8::7"}, &tNow, ""); err != nil {
				t.Fatal(err)
			}
			rem := "updated-ddns"
			if _, ok, err := st.UpdateFirewallWhitelistMeta(w.ID, false, nil, &rem); err != nil || !ok {
				t.Fatalf("UpdateFirewallWhitelistMeta: ok=%v err=%v", ok, err)
			}
		}
	}
	wls, _ = st.ListFirewallWhitelist("")
	expanded := ExpandWhitelistCIDRs(wls, now)
	if len(expanded) != 5 { // static + 2 ddns resolved + 2 non-expired knocks
		t.Fatalf("ExpandWhitelistCIDRs expected 5 entries, got %v", expanded)
	}
	if purged, err := st.PurgeExpiredFirewallWhitelist(now); err != nil || len(purged) != 1 || purged[0] != "203.0.113.1" {
		t.Fatalf("PurgeExpiredFirewallWhitelist: %v %v", purged, err)
	}
	if pruned, err := st.PruneKnockWhitelist(1); err != nil || len(pruned) != 1 {
		t.Fatalf("PruneKnockWhitelist: %v %v", pruned, err)
	}
	if err := st.RemoveFirewallWhitelistByCIDR("global", "home.example.com"); err != nil {
		t.Fatal(err)
	}

	// Blacklist + NoDowngrade + CoveredBy + Matching + Archive Triggers
	exp1h := now.Add(time.Hour)
	exp10m := now.Add(10 * time.Minute)
	if _, _, err := st.UpsertFirewallBlacklistNoDowngrade("198.51.100.5", "port_scan", "n1", &exp1h); err != nil {
		t.Fatal(err)
	}
	// Shorter expiry must NOT downgrade existing 1h expiry
	if _, eff, err := st.UpsertFirewallBlacklistNoDowngrade("198.51.100.5", "ssh_brute", "n2", &exp10m); err != nil || eff == nil || !eff.Equal(exp1h) {
		t.Fatalf("NoDowngrade should keep 1h expiry, got eff=%v err=%v", eff, err)
	}
	// Upgrade to permanent, then attempt temporary downgrade -> stays permanent
	if _, eff, err := st.UpsertFirewallBlacklistNoDowngrade("198.51.100.5", "ssh_brute", "n2", nil); err != nil || eff != nil {
		t.Fatalf("upgrade to permanent failed: eff=%v err=%v", eff, err)
	}
	if _, eff, err := st.UpsertFirewallBlacklistNoDowngrade("198.51.100.5", "ssh_brute", "n3", &exp1h); err != nil || eff != nil {
		t.Fatalf("permanent ban must never downgrade to temp: eff=%v err=%v", eff, err)
	}
	if _, err := st.UpsertFirewallBlacklist("198.51.100.0/24", "cblock_auto", "n1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFirewallBlacklist("2001:db8:abcd::1/128", "manual", "master", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFirewallBlacklist("203.0.113.50", "feed:spamhaus", "master", &exp1h); err != nil {
		t.Fatal(err)
	}
	// Lookup exact IPv4, covered IPv4 in /24, and IPv6
	if r, ok := st.LookupFirewallBlacklistForIP("198.51.100.99"); !ok || r.CIDR != "198.51.100.0/24" {
		t.Fatalf("expected /24 match for .99, got %+v %v", r, ok)
	}
	if r, ok := st.LookupFirewallBlacklistForIP("2001:db8:abcd::1"); !ok || r.CIDR != "2001:db8:abcd::1/128" {
		t.Fatalf("expected /128 match for IPv6, got %+v %v", r, ok)
	}
	// Delete covered single IP under /24
	if del, err := st.DeleteFirewallBlacklistCoveredBy("198.51.100.0/24"); err != nil || len(del) != 1 || del[0] != "198.51.100.5" {
		t.Fatalf("DeleteFirewallBlacklistCoveredBy: %v %v", del, err)
	}

	// Grouped stats & queries
	gStats, err := st.FirewallBlacklistGroupedStats(true)
	if err != nil || gStats.Total != 3 || gStats.Manual.Total != 1 || gStats.Auto.Total != 2 {
		t.Fatalf("FirewallBlacklistGroupedStats mismatch: %+v err=%v", gStats, err)
	}
	rows, total, _, err := st.QueryFirewallBlacklistGrouped("", "auto", "feed", 1, 50, true)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].CIDR != "203.0.113.50" {
		t.Fatalf("QueryFirewallBlacklistGrouped(feed): rows=%+v total=%d err=%v", rows, total, err)
	}

	// Batch operations
	if cnt, _, err := st.BatchUpsertFirewallBlacklist([]string{"203.0.113.60", "203.0.113.61"}, "batch_import", "master", &exp1h); err != nil || cnt != 2 {
		t.Fatalf("BatchUpsertFirewallBlacklist: %d %v", cnt, err)
	}
	if upd, _, err := st.BatchUpdateFirewallBlacklistByCIDRs([]string{"203.0.113.60"}, true, nil, "manual"); err != nil || upd != 1 {
		t.Fatalf("BatchUpdateFirewallBlacklistByCIDRs: %d %v", upd, err)
	}
	if upd, _, err := st.BatchSetFirewallBlacklistPermanent([]string{"203.0.113.61"}); err != nil || upd != 1 {
		t.Fatalf("BatchSetFirewallBlacklistPermanent: %d %v", upd, err)
	}
	if upd, _, err := st.BatchSetFirewallBlacklistExpiry([]string{"203.0.113.61", "203.0.113.62"}, &exp1h); err != nil || upd != 2 {
		t.Fatalf("BatchSetFirewallBlacklistExpiry: %d %v", upd, err)
	}
	if cnt, _, err := st.ReplaceFirewallBlacklistByReason("feed:spamhaus", []string{"203.0.113.70"}, "master", &exp1h); err != nil || cnt != 1 {
		t.Fatalf("ReplaceFirewallBlacklistByReason: %d %v", cnt, err)
	}
	if del, _, err := st.RemoveFirewallBlacklistMatching("203.0.113.60"); err != nil || len(del) != 1 {
		t.Fatalf("RemoveFirewallBlacklistMatching: %v %v", del, err)
	}
	if del, _, err := st.BatchDeleteFirewallBlacklist([]string{"203.0.113.61", "203.0.113.62"}); err != nil || del != 2 {
		t.Fatalf("BatchDeleteFirewallBlacklist: %d %v", del, err)
	}
	if del, _, err := st.DeleteFirewallBlacklistByReason("feed:spamhaus"); err != nil || del != 1 {
		t.Fatalf("DeleteFirewallBlacklistByReason: %d %v", del, err)
	}

	// Archive verification (triggers automatically recorded all inserts/deletes!)
	archCnt, err := st.CountFirewallBlacklistArchive()
	if err != nil || archCnt < 6 {
		t.Fatalf("expected >= 6 archive entries from triggers, got %d err=%v", archCnt, err)
	}
	// Regression: IPv6 /128 archive lookup by bare IPv6
	if ar, ok := st.LookupFirewallBlacklistArchive("2001:db8:abcd::1"); !ok || !ar.CurrentlyActive || !ar.WasPermanent {
		t.Fatalf("LookupFirewallBlacklistArchive IPv6 failed: %+v ok=%v", ar, ok)
	}
	// Re-ban a previously deleted IP -> ban_count increments to 2 (repeat offender)
	if _, err := st.UpsertFirewallBlacklist("203.0.113.60", "ssh_brute", "n1", nil); err != nil {
		t.Fatal(err)
	}
	if ar, ok := st.LookupFirewallBlacklistArchive("203.0.113.60"); !ok || ar.BanCount < 2 {
		t.Fatalf("expected repeat offender ban_count>=2 in archive, got %+v ok=%v", ar, ok)
	}
	archStats, err := st.FirewallBlacklistArchiveStats()
	if err != nil || archStats.Total != archCnt || archStats.RepeatOffender < 1 || archStats.Active < 1 {
		t.Fatalf("FirewallBlacklistArchiveStats mismatch: %+v err=%v", archStats, err)
	}
	archList, archTotal, err := st.QueryFirewallBlacklistArchive("", "", "repeat", "", 1, 50)
	if err != nil || archTotal < 1 || len(archList) < 1 {
		t.Fatalf("QueryFirewallBlacklistArchive(repeat): %+v %d %v", archList, archTotal, err)
	}
	var streamed []string
	if err := st.StreamFirewallBlacklistArchiveCIDRs("", "", "", "", func(cidr string) error {
		streamed = append(streamed, cidr)
		return nil
	}); err != nil || len(streamed) != archCnt {
		t.Fatalf("StreamFirewallBlacklistArchiveCIDRs: got %d want %d err=%v", len(streamed), archCnt, err)
	}
	if cidrs, err := st.ListFirewallBlacklistArchiveCIDRsByFilter("", "", "inactive", "", 10); err != nil || len(cidrs) == 0 {
		t.Fatalf("ListFirewallBlacklistArchiveCIDRsByFilter(inactive): %v %v", cidrs, err)
	}
	if del, err := st.DeleteFirewallBlacklistArchiveByCIDRs([]string{"203.0.113.61"}); err != nil || del != 1 {
		t.Fatalf("DeleteFirewallBlacklistArchiveByCIDRs: %d %v", del, err)
	}
	if del, err := st.DeleteFirewallBlacklistArchiveByFilter("203.0.113.62", "", "", ""); err != nil || del != 1 {
		t.Fatalf("DeleteFirewallBlacklistArchiveByFilter: %d %v", del, err)
	}

	// Firewall Events
	for _, ev := range []FirewallEventRecord{
		{NodeID: "n1", SourceIP: "203.0.113.5", Category: "honeypot_hit", Detail: "port 23", ActionTaken: "global_ban_24h", OccurredAt: now},
		{NodeID: "n1", SourceIP: "203.0.113.6", Category: "port_scan", Detail: "4 ports", ActionTaken: "recorded_watching", OccurredAt: now.Add(time.Second)},
	} {
		if err := st.SaveFirewallEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	evs, tot, evStats, err := st.QueryFirewallEvents("n1", "honeypot_hit,port_scan", "203.0.113", 1, 50)
	if err != nil || tot != 2 || len(evs) != 2 || evStats["banned"] != 1 || evStats["watching"] != 1 {
		t.Fatalf("QueryFirewallEvents: evs=%d tot=%d stats=%v err=%v", len(evs), tot, evStats, err)
	}
	uniq, err := st.QueryFirewallEventUniqueIPs("n1", "", "")
	if err != nil || len(uniq) != 2 {
		t.Fatalf("QueryFirewallEventUniqueIPs: %v %v", uniq, err)
	}
	if cnt := st.GetBlacklistOffenseCount("203.0.113.5"); cnt < 1 {
		t.Fatalf("expected offense count >= 1, got %d", cnt)
	}
}

func TestSitesDriveMountsSharesCustomProxySecurityAndWALConcurrency(t *testing.T) {
	st := openBenchStore(t)
	now := time.Now().UTC()

	// 1. Sites & Certs Store
	if err := st.UpsertSiteCert(protocol.SiteCertRecord{ID: "cert-1", Name: "Wild", Domains: "*.example.com", Source: "cf_dns", CertPEM: "CERT", KeyPEM: "KEY"}); err != nil {
		t.Fatal(err)
	}
	if c, err := st.GetSiteCert("cert-1"); err != nil || c.Name != "Wild" {
		t.Fatalf("GetSiteCert: %+v %v", c, err)
	}
	if cs, err := st.ListSiteCerts(); err != nil || len(cs) != 1 {
		t.Fatalf("ListSiteCerts: %d %v", len(cs), err)
	}
	if err := st.UpsertSiteNodeSettings(protocol.SiteNodeSettings{NodeID: "n1", Enabled: true, HTTPPort: 8080, HTTPSPort: 8443, ACMEEmail: "a@b.com", PassRealIP: true}); err != nil {
		t.Fatal(err)
	}
	if ns, err := st.GetSiteNodeSettings("n1"); err != nil || !ns.Enabled || ns.HTTPPort != 8080 {
		t.Fatalf("GetSiteNodeSettings: %+v %v", ns, err)
	}
	if allNS, err := st.ListAllSiteNodeSettings(); err != nil || len(allNS) != 1 {
		t.Fatalf("ListAllSiteNodeSettings: %d %v", len(allNS), err)
	}
	if err := st.UpsertSite(protocol.SiteRecord{
		ID: "site-1", NodeID: "n1", Domain: "app.example.com", Type: "proxy", Upstream: "127.0.0.1:3000",
		Enabled: true, TLSMode: "cert_ref", CertID: "cert-1", EncodeGzip: true, MaxBodyMB: 50,
	}); err != nil {
		t.Fatal(err)
	}
	if used, err := st.ListSitesUsingCert("cert-1"); err != nil || len(used) != 1 {
		t.Fatalf("ListSitesUsingCert: %d %v", len(used), err)
	}
	if got, err := st.GetSite("n1", "site-1"); err != nil || got.MaxBodyMB != 50 || got.TLSMode != "cert_ref" {
		t.Fatalf("GetSite: %+v %v", got, err)
	}
	if err := st.DisableAllSitesByNode("n1"); err != nil {
		t.Fatal(err)
	}
	if list, err := st.ListSites("n1"); err != nil || len(list) != 1 || list[0].Enabled {
		t.Fatalf("ListSites after disable: %+v %v", list, err)
	}
	if err := st.DeleteSite("n1", "site-1"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSitesByNode("n1"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSiteCert("cert-1"); err != nil {
		t.Fatal(err)
	}

	// 2. Drive Mounts, Instances & Shares (with concurrent access log stress test)
	for _, bad := range []string{"", "api", "webdav", ".hidden", "a/b", "a..b", string(make([]rune, 50))} {
		if _, err := SanitizeMountName(bad); err == nil {
			t.Errorf("expected SanitizeMountName(%q) to fail", bad)
		}
	}
	m1, err := st.EnsureNodeDriveMount("node-a", "SharedAlias", "1.2.3.4")
	if err != nil || m1.MountName != "SharedAlias" {
		t.Fatalf("EnsureNodeDriveMount 1: %+v %v", m1, err)
	}
	// Concurrent EnsureNodeDriveMount with same alias must disambiguate cleanly without ErrNoRows!
	var mountWG sync.WaitGroup
	for i := 0; i < 6; i++ {
		mountWG.Add(1)
		go func(idx int) {
			defer mountWG.Done()
			rec, e := st.EnsureNodeDriveMount(fmt.Sprintf("node-dup-%d", idx), "SharedAlias", "1.2.3.5")
			if e != nil || rec == nil {
				t.Errorf("concurrent EnsureNodeDriveMount %d failed: %v", idx, e)
			}
		}(i)
	}
	mountWG.Wait()

	ext, err := st.CreateExternalDriveMount("s3", "R2-Backup", "https://r2.example.com", `{"bucket":"b"}`)
	if err != nil {
		t.Fatalf("CreateExternalDriveMount: %v", err)
	}
	if _, err := st.CreateExternalDriveMount("ftp", "BadKind", "", "{}"); err == nil {
		t.Fatal("expected unsupported kind error")
	}
	if _, err := st.CreateExternalDriveMount("s3", "r2-backup", "", "{}"); err == nil {
		t.Fatal("expected case-insensitive duplicate mount name error")
	}
	if err := st.UpdateDriveMount(ext.ID, "R2-Main", `{"bucket":"b2"}`, true); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateDriveMountWebDAV(ext.ID, true, "custom", "davuser", "$2a$hash"); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetDriveMountByID(ext.ID); err != nil || got.MountName != "R2-Main" || got.WebDAVAuthMode != "custom" || got.OriginName != "R2-Backup" {
		t.Fatalf("GetDriveMountByID mismatch: %+v %v", got, err)
	}
	if allM, err := st.ListDriveMounts(); err != nil || len(allM) < 8 {
		t.Fatalf("ListDriveMounts: %d %v", len(allM), err)
	}
	if err := st.DeleteDriveMount(ext.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteDriveMountByNodeID("node-a"); err != nil {
		t.Fatal(err)
	}

	if err := st.UpsertDriveInstance(DriveInstanceRecord{NodeID: "n1", Enabled: true, RootDir: "/srv/d", WebDAVEnabled: true, Status: "running", FileCount: 5}); err != nil {
		t.Fatal(err)
	}
	if di, err := st.GetDriveInstance("n1"); err != nil || di.FileCount != 5 {
		t.Fatalf("GetDriveInstance: %+v %v", di, err)
	}
	if dis, err := st.ListDriveInstances(); err != nil || len(dis) != 1 {
		t.Fatalf("ListDriveInstances: %d %v", len(dis), err)
	}

	// DriveShare concurrent access logging (regression test for transactional RecordDriveShareAccess)
	if err := st.CreateDriveShare(DriveShareRecord{Token: "tok-share-1", NodeID: "n1", RelPath: "file.zip", ExpiresAt: ptrTime(now.Add(time.Hour))}); err != nil {
		t.Fatal(err)
	}
	var shareWG sync.WaitGroup
	for i := 0; i < 12; i++ {
		shareWG.Add(1)
		go func(idx int) {
			defer shareWG.Done()
			if err := st.RecordDriveShareAccess("tok-share-1", fmt.Sprintf("198.51.100.%d", idx+1), "curl"); err != nil {
				t.Errorf("RecordDriveShareAccess %d: %v", idx, err)
			}
		}(i)
	}
	shareWG.Wait()
	sh, err := st.GetDriveShare("tok-share-1")
	if err != nil || sh.DownloadCount != 12 || len(sh.AccessLogs) != 12 {
		t.Fatalf("expected 12 atomic share accesses with zero lost logs, got count=%d logs=%d err=%v", sh.DownloadCount, len(sh.AccessLogs), err)
	}
	_ = st.SoftDeleteDriveShare("tok-share-1")
	if active, _ := st.ListDriveShares(false); len(active) != 0 {
		t.Fatalf("expected 0 active shares after soft delete, got %d", len(active))
	}
	_ = st.RestoreDriveShare("tok-share-1")
	if active, _ := st.ListDriveShares(false); len(active) != 1 {
		t.Fatalf("expected 1 active share after restore, got %d", len(active))
	}
	_ = st.PurgeDriveShare("tok-share-1")

	// 3. Proxy Inbounds, External Sync Bindings, Custom Proxy Store, KV
	if err := st.UpsertProxyInbound(ProxyInboundRecord{ID: "n1:vless", NodeID: "n1", Protocol: "vless", Tag: "t", ListenPort: 24433, ConfigJSON: json.RawMessage(`{"a":1}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if pi, err := st.GetProxyInbound("n1", "vless"); err != nil || pi.ListenPort != 24433 {
		t.Fatalf("GetProxyInbound: %+v %v", pi, err)
	}
	if pis, err := st.ListProxyInbounds("n1"); err != nil || len(pis) != 1 {
		t.Fatalf("ListProxyInbounds: %d %v", len(pis), err)
	}
	if err := st.UpsertExternalBinding(ExternalSyncBinding{NodeID: "n1", Target: "shellpilot", ExternalID: "h_1", SyncedAddr: "1.2.3.4:22"}); err != nil {
		t.Fatal(err)
	}
	if b, err := st.GetExternalBinding("n1", "shellpilot"); err != nil || b.ExternalID != "h_1" {
		t.Fatalf("GetExternalBinding: %+v %v", b, err)
	}
	if b2, err := st.GetExternalBindingByExternalID("shellpilot", "h_1"); err != nil || b2.NodeID != "n1" {
		t.Fatalf("GetExternalBindingByExternalID: %+v %v", b2, err)
	}
	if bs, err := st.ListExternalBindings("shellpilot"); err != nil || len(bs) != 1 {
		t.Fatalf("ListExternalBindings: %d %v", len(bs), err)
	}
	_ = st.DeleteExternalBinding("n1", "shellpilot")

	if err := st.UpsertCustomProxyNode(CustomProxyNodeRecord{ID: "cp1", Name: "HK", Protocol: "vless", Server: "1.2.3.4", Port: 443, Fingerprint: "fp1", ConfigJSON: `{}`}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.RenameCustomProxyNode("cp1", "HK-New"); err != nil || !ok {
		t.Fatalf("RenameCustomProxyNode: %v %v", ok, err)
	}
	if cp, err := st.GetCustomProxyNode("cp1"); err != nil || cp == nil || cp.Name != "HK-New" {
		t.Fatalf("GetCustomProxyNode: %+v %v", cp, err)
	}
	if cps, err := st.ListCustomProxyNodes(); err != nil || len(cps) != 1 {
		t.Fatalf("ListCustomProxyNodes: %d %v", len(cps), err)
	}
	_ = st.DeleteCustomProxyNode("cp1")

	if err := st.UpsertCustomProxySub(CustomProxySubRecord{ID: "sub1", Token: "tok1", Name: "SubA", ItemsJSON: `["cp1"]`}); err != nil {
		t.Fatal(err)
	}
	if sb, err := st.GetCustomProxySubByToken("tok1"); err != nil || sb == nil || sb.ID != "sub1" {
		t.Fatalf("GetCustomProxySubByToken: %+v %v", sb, err)
	}
	if sb2, err := st.GetCustomProxySub("sub1"); err != nil || sb2 == nil {
		t.Fatalf("GetCustomProxySub: %+v %v", sb2, err)
	}
	if sbs, err := st.ListCustomProxySubs(); err != nil || len(sbs) != 1 {
		t.Fatalf("ListCustomProxySubs: %d %v", len(sbs), err)
	}
	_ = st.DeleteCustomProxySub("sub1")

	// 4. Security Store + IPv6 /128 Orphan Purge + Batch Transactions
	pol := security.DefaultGuardPolicy()
	pol.LoginMaxFails = 7
	if err := st.SaveGuardPolicy(pol); err != nil {
		t.Fatal(err)
	}
	if loaded, ok, err := st.LoadGuardPolicy(); err != nil || !ok || loaded.LoginMaxFails != 7 {
		t.Fatalf("LoadGuardPolicy: %+v %v %v", loaded, ok, err)
	}
	// IPv6 /128 orphan guard ban symmetry
	_, _ = st.UpsertFirewallBlacklist("2001:db8::9/128", "port_scan", "n1", nil)
	bKeep, _ := st.UpsertGuardBan(security.GuardBan{Kind: "ip", Value: "2001:db8::9", Source: "firewall", Category: "firewall", Permanent: false, ExpiresAt: ptrTime(now.Add(time.Hour))})
	_, _ = st.UpsertGuardBan(security.GuardBan{Kind: "ip", Value: "2001:db8::dead/128", Source: "firewall", Category: "firewall", Permanent: true})
	if n, err := st.PurgeOrphanFirewallGuardBans(); err != nil || n != 1 {
		t.Fatalf("expected 1 IPv6 orphan purged and bare 2001:db8::9 kept (matching /128), got %d err=%v", n, err)
	}
	if n, err := st.SyncGuardBansPermanentFromFirewall(); err != nil {
		t.Fatalf("SyncGuardBansPermanentFromFirewall: %d %v", n, err)
	}
	_ = st.IncrementGuardBanHit(bKeep.ID)
	_ = st.SetGuardBanPermanent(bKeep.ID, true)
	ips, upd, err := st.BatchSetGuardBansPermanent([]int64{bKeep.ID}, false)
	if err != nil || upd != 1 || len(ips) != 1 {
		t.Fatalf("BatchSetGuardBansPermanent: %v %d %v", ips, upd, err)
	}
	delIPs, delCnt, err := st.BatchDeleteGuardBans([]int64{bKeep.ID})
	if err != nil || delCnt != 1 || len(delIPs) != 1 {
		t.Fatalf("BatchDeleteGuardBans: %v %d %v", delIPs, delCnt, err)
	}
	if wl, err := st.AddGuardWhitelist("198.51.100.1", "admin"); err != nil {
		t.Fatal(err)
	} else {
		_ = st.DeleteGuardWhitelist(wl.ID)
	}
	_ = st.InsertGuardEvent(security.GuardEvent{IP: "203.0.113.9", Category: "login", Severity: "warn", Action: "failed", Detail: "bad pw", CreatedAt: now})
	if evs, err := st.QueryGuardEvents("auth", "warn", "203.0.113", 20); err != nil || len(evs) != 1 {
		t.Fatalf("QueryGuardEvents: %+v %v", evs, err)
	}
	if _, af, _, tot, err := st.GuardEventStats24h(now.Add(-time.Hour)); err != nil || af != 1 || tot != 1 {
		t.Fatalf("GuardEventStats24h: af=%d tot=%d err=%v", af, tot, err)
	}
	_ = st.ClearGuardEvents()

	// 5. Concurrent WAL Read/Write Stress Test under -race
	var walWG sync.WaitGroup
	for i := 0; i < 8; i++ {
		walWG.Add(1)
		go func(worker int) {
			defer walWG.Done()
			for j := 0; j < 10; j++ {
				key := fmt.Sprintf("k_%d_%d", worker, j)
				if err := st.SetKV(key, "val"); err != nil {
					t.Errorf("SetKV %s: %v", key, err)
				}
				if _, ok, err := st.GetKV(key); err != nil || !ok {
					t.Errorf("GetKV %s: ok=%v err=%v", key, ok, err)
				}
				cidr := fmt.Sprintf("198.51.%d.%d", worker+1, j+1)
				if _, err := st.UpsertFirewallBlacklist(cidr, "port_scan", "n1", nil); err != nil {
					t.Errorf("UpsertFirewallBlacklist %s: %v", cidr, err)
				}
				if _, _, err := st.CountFirewallBlacklist(true); err != nil {
					t.Errorf("CountFirewallBlacklist: %v", err)
				}
			}
		}(i)
	}
	walWG.Wait()
}

func ptrTime(t time.Time) *time.Time { return &t }
