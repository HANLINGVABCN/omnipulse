package master

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

func TestUrgentBlacklistDiffShortensPendingWindow(t *testing.T) {
	srv, _, _ := newTestMaster(t)
	h := srv.hub
	h.blDiffMu.Lock()
	h.blDiffWindow = 5 * time.Second
	h.blDiffUrgentWindow = 60 * time.Millisecond
	var mu sync.Mutex
	var sent []protocol.BlacklistDiffPayload
	h.onBlacklistBroadcast = func(d protocol.BlacklistDiffPayload) {
		mu.Lock()
		sent = append(sent, d)
		mu.Unlock()
	}
	h.blDiffMu.Unlock()

	// Routine scan arms 5s batch timer
	h.EnqueueBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 100,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.1", TTLSec: 3600, Reason: "port_scan"}},
	})
	// Urgent honeypot hit shortens the timer to 60ms and merges both entries
	h.EnqueueUrgentBlacklistDiff(protocol.BlacklistDiffPayload{
		Version: 101,
		Add:     []protocol.BlacklistEntry{{CIDR: "203.0.113.2", TTLSec: 86400, Reason: "honeypot_hit"}},
	})

	time.Sleep(180 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0].Version != 101 || len(sent[0].Add) != 2 {
		t.Fatalf("expected 1 fast merged broadcast with 2 entries, got %+v", sent)
	}
}

func TestPurgeExpiredBlacklistSameDayAndIPCheckAndWhitelistCleanup(t *testing.T) {
	srv, ts, token := newTestMaster(t)

	// 1. Seed 1 expired ban (1 minute ago on the SAME UTC day - previously missed by CURRENT_TIMESTAMP),
	//    1 active temporary ban, and 1 permanent ban.
	now := time.Now().UTC()
	expiredAt := now.Add(-1 * time.Minute)
	activeAt := now.Add(24 * time.Hour)
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.11", "port_scan", "n1", &expiredAt); err != nil {
		t.Fatalf("seed expired: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.12", "ssh_brute", "n1", &activeAt); err != nil {
		t.Fatalf("seed active: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.13", "honeypot_hit", "n1", nil); err != nil {
		t.Fatalf("seed perm: %v", err)
	}

	purged := srv.PurgeExpiredBlacklistNow()
	if purged != 1 {
		t.Fatalf("expected exactly 1 same-day expired entry purged, got %d", purged)
	}
	if _, ok := srv.store.LookupFirewallBlacklistForIP("198.51.100.11"); ok {
		t.Fatalf("expired IP 198.51.100.11 should be gone")
	}
	if _, ok := srv.store.LookupFirewallBlacklistForIP("198.51.100.12"); !ok {
		t.Fatalf("active IP 198.51.100.12 must remain")
	}
	if _, ok := srv.store.LookupFirewallBlacklistForIP("198.51.100.13"); !ok {
		t.Fatalf("permanent IP 198.51.100.13 must remain")
	}

	// 2. GET /api/firewall/ip-check on active banned IP 198.51.100.12
	doReq := func(method, path string, body any) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	resp := doReq(http.MethodGet, "/api/firewall/ip-check?ip=198.51.100.12", nil)
	var chk1 struct {
		OK            bool   `json:"ok"`
		Protected     bool   `json:"protected"`
		Banned        bool   `json:"banned"`
		BanReason     string `json:"ban_reason"`
		OffenseCount  int    `json:"offense_count"`
		NextBanHours  int    `json:"next_ban_hours"`
		NextPermanent bool   `json:"next_ban_permanent"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&chk1)
	_ = resp.Body.Close()
	if !chk1.OK || chk1.Protected || !chk1.Banned || chk1.BanReason != "ssh_brute" || chk1.OffenseCount < 1 || chk1.NextBanHours != 168 {
		t.Fatalf("unexpected ip-check before whitelist: %+v", chk1)
	}

	// 3. Adding 198.51.100.12 to global whitelist MUST automatically purge its conflicting blacklist entry!
	respWL := doReq(http.MethodPost, "/api/firewall/whitelist", map[string]any{
		"scope":        "global",
		"cidr":         "198.51.100.12",
		"remark":       "trusted office",
		"is_protected": true,
	})
	_ = respWL.Body.Close()
	if respWL.StatusCode != http.StatusOK {
		t.Fatalf("whitelist add failed: status=%d", respWL.StatusCode)
	}

	resp2 := doReq(http.MethodGet, "/api/firewall/ip-check?ip=198.51.100.12", nil)
	var chk2 struct {
		OK          bool   `json:"ok"`
		Protected   bool   `json:"protected"`
		Whitelisted bool   `json:"whitelisted"`
		Banned      bool   `json:"banned"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&chk2)
	_ = resp2.Body.Close()
	if !chk2.OK || !chk2.Protected || !chk2.Whitelisted || chk2.Banned {
		t.Fatalf("expected whitelisted IP cleared from blacklist and protected, got %+v", chk2)
	}
}

func TestBlacklistManualAutoGroupsAndBatchModify(t *testing.T) {
	srv, ts, token := newTestMaster(t)
	now := time.Now().UTC()
	temp24h := now.Add(24 * time.Hour)

	// Seed Auto bans: permanent + temporary across multiple automatic detectors
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.1", "honeypot_hit", "node-a", nil); err != nil {
		t.Fatalf("seed auto honeypot: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.2", "port_scan", "node-a", nil); err != nil {
		t.Fatalf("seed auto port_scan: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.3", "jail:nginx-probe", "node-b", &temp24h); err != nil {
		t.Fatalf("seed auto jail: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.4", "feed:spamhaus", "threat-feed", &temp24h); err != nil {
		t.Fatalf("seed auto feed: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.5", "web_security", "master-guard", &temp24h); err != nil {
		t.Fatalf("seed auto web_security: %v", err)
	}

	// Seed Manual bans: single manual, batch_import, and custom manual tag
	if _, err := srv.store.UpsertFirewallBlacklist("203.0.113.10", "manual", "master", nil); err != nil {
		t.Fatalf("seed manual perm: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("203.0.113.11", "batch_import", "master", &temp24h); err != nil {
		t.Fatalf("seed manual batch_import: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("203.0.113.12", "vip_block", "master", nil); err != nil {
		t.Fatalf("seed manual custom tag: %v", err)
	}

	doReq := func(method, path string, body any) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	type blResp struct {
		Total int `json:"total"`
		Items []struct {
			CIDR      string     `json:"cidr"`
			Reason    string     `json:"reason"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"items"`
		Stats struct {
			Total     int `json:"total"`
			Permanent int `json:"permanent"`
			Temp      int `json:"temp"`
			Auto      struct {
				Total     int            `json:"total"`
				Permanent int            `json:"permanent"`
				Temp      int            `json:"temp"`
				ByReason  map[string]int `json:"by_reason"`
			} `json:"auto"`
			Manual struct {
				Total     int            `json:"total"`
				Permanent int            `json:"permanent"`
				Temp      int            `json:"temp"`
				ByReason  map[string]int `json:"by_reason"`
			} `json:"manual"`
		} `json:"stats"`
	}

	// 1. Verify mutually exclusive Auto vs Manual grouping and counts
	respAuto := doReq(http.MethodGet, "/api/firewall/blacklist?group=auto&page_size=50", nil)
	var autoData blResp
	_ = json.NewDecoder(respAuto.Body).Decode(&autoData)
	_ = respAuto.Body.Close()
	if autoData.Total != 5 || len(autoData.Items) != 5 {
		t.Fatalf("expected 5 auto bans, got total=%d items=%d", autoData.Total, len(autoData.Items))
	}
	if autoData.Stats.Total != 8 || autoData.Stats.Auto.Total != 5 || autoData.Stats.Manual.Total != 3 {
		t.Fatalf("grouped stats mismatch: %+v", autoData.Stats)
	}
	if autoData.Stats.Auto.Permanent != 2 || autoData.Stats.Auto.Temp != 3 {
		t.Fatalf("auto perm/temp mismatch: %+v", autoData.Stats.Auto)
	}
	if autoData.Stats.Manual.Permanent != 2 || autoData.Stats.Manual.Temp != 1 {
		t.Fatalf("manual perm/temp mismatch: %+v", autoData.Stats.Manual)
	}
	if autoData.Stats.Auto.ByReason["jail"] != 1 || autoData.Stats.Auto.ByReason["feed"] != 1 || autoData.Stats.Auto.ByReason["web_security"] != 1 {
		t.Fatalf("auto by_reason mismatch: %+v", autoData.Stats.Auto.ByReason)
	}
	if autoData.Stats.Manual.ByReason["vip_block"] != 1 || autoData.Stats.Manual.ByReason["manual"] != 1 || autoData.Stats.Manual.ByReason["batch_import"] != 1 {
		t.Fatalf("manual by_reason mismatch: %+v", autoData.Stats.Manual.ByReason)
	}

	// 2. Verify sub-filters inside Auto (jail) and Manual (custom tag)
	respJail := doReq(http.MethodGet, "/api/firewall/blacklist?group=auto&reason=jail", nil)
	var jailData blResp
	_ = json.NewDecoder(respJail.Body).Decode(&jailData)
	_ = respJail.Body.Close()
	if jailData.Total != 1 || jailData.Items[0].CIDR != "198.51.100.3" {
		t.Fatalf("expected 1 jail ban 198.51.100.3, got %+v", jailData)
	}

	respVip := doReq(http.MethodGet, "/api/firewall/blacklist?group=manual&reason=vip_block", nil)
	var vipData blResp
	_ = json.NewDecoder(respVip.Body).Decode(&vipData)
	_ = respVip.Body.Close()
	if vipData.Total != 1 || vipData.Items[0].CIDR != "203.0.113.12" {
		t.Fatalf("expected 1 custom manual tag vip_block, got %+v", vipData)
	}

	// 3. Batch-modify ONLY Auto+Permanent bans into 168h temporary (Manual permanent bans must stay permanent!)
	respSlim := doReq(http.MethodPost, "/api/firewall/blacklist/batch", map[string]any{
		"mode":          "update_filter",
		"group":         "auto",
		"reason":        "permanent",
		"update_expiry": true,
		"ttl_hours":     168,
	})
	var slimRes struct {
		OK      bool `json:"ok"`
		Updated int  `json:"updated"`
	}
	_ = json.NewDecoder(respSlim.Body).Decode(&slimRes)
	_ = respSlim.Body.Close()
	if respSlim.StatusCode != http.StatusOK || !slimRes.OK || slimRes.Updated != 2 {
		t.Fatalf("expected 2 auto permanent bans converted to 168h temp, got status=%d res=%+v", respSlim.StatusCode, slimRes)
	}

	// Verify Auto now has 0 permanent bans while Manual still has 2 permanent bans
	respAfter := doReq(http.MethodGet, "/api/firewall/blacklist?group=manual", nil)
	var afterData blResp
	_ = json.NewDecoder(respAfter.Body).Decode(&afterData)
	_ = respAfter.Body.Close()
	if afterData.Stats.Auto.Permanent != 0 || afterData.Stats.Auto.Temp != 5 {
		t.Fatalf("expected auto to have 0 perm / 5 temp after slimming, got %+v", afterData.Stats.Auto)
	}
	if afterData.Stats.Manual.Permanent != 2 || afterData.Stats.Manual.Temp != 1 {
		t.Fatalf("manual permanent bans must remain untouched, got %+v", afterData.Stats.Manual)
	}

	// 4. Move an Auto ban (198.51.100.1) into Manual via custom tag + permanent using update_cidrs
	respMove := doReq(http.MethodPost, "/api/firewall/blacklist/batch", map[string]any{
		"mode":          "update_cidrs",
		"cidrs":         []string{"198.51.100.1"},
		"update_expiry": true,
		"ttl_hours":     0,
		"new_reason":    "ops_lock",
	})
	var moveRes struct {
		OK      bool `json:"ok"`
		Updated int  `json:"updated"`
	}
	_ = json.NewDecoder(respMove.Body).Decode(&moveRes)
	_ = respMove.Body.Close()
	if respMove.StatusCode != http.StatusOK || !moveRes.OK || moveRes.Updated != 1 {
		t.Fatalf("expected update_cidrs to update 1 row, got status=%d res=%+v", respMove.StatusCode, moveRes)
	}

	respFinal := doReq(http.MethodGet, "/api/firewall/blacklist?group=manual&reason=ops_lock", nil)
	var finalData blResp
	_ = json.NewDecoder(respFinal.Body).Decode(&finalData)
	_ = respFinal.Body.Close()
	if finalData.Total != 1 || finalData.Items[0].CIDR != "198.51.100.1" || finalData.Items[0].ExpiresAt != nil {
		t.Fatalf("expected 198.51.100.1 moved to manual ops_lock permanent, got %+v", finalData)
	}
	if finalData.Stats.Auto.Total != 4 || finalData.Stats.Manual.Total != 4 {
		t.Fatalf("expected auto=4 manual=4 after move, got auto=%d manual=%d", finalData.Stats.Auto.Total, finalData.Stats.Manual.Total)
	}
}

func TestBlacklistArchiveLifecycleAndReban(t *testing.T) {
	srv, ts, token := newTestMaster(t)
	now := time.Now().UTC()
	expiredAt := now.Add(-2 * time.Minute)
	futureAt := now.Add(24 * time.Hour)

	// 1. Seed 3 bans: 1 already-expired auto ban, 1 active auto perm ban, 1 active manual temp ban
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.201", "port_scan", "node-1", &expiredAt); err != nil {
		t.Fatalf("seed expired auto: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("198.51.100.202", "honeypot_hit", "node-1", nil); err != nil {
		t.Fatalf("seed active auto perm: %v", err)
	}
	if _, err := srv.store.UpsertFirewallBlacklist("203.0.113.203", "manual", "master", &futureAt); err != nil {
		t.Fatalf("seed active manual: %v", err)
	}

	doReq := func(method, path string, body any) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	// 2. Purge expired ban -> removed from active pool, preserved in archive with last_removed_reason="expired"
	if purged := srv.PurgeExpiredBlacklistNow(); purged != 1 {
		t.Fatalf("expected 1 expired purged, got %d", purged)
	}

	// 3. Manually unban 203.0.113.203 -> removed from active pool, preserved in archive with last_removed_reason="unbanned"
	respDel := doReq(http.MethodDelete, "/api/firewall/blacklist?cidr=203.0.113.203", nil)
	_ = respDel.Body.Close()
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("unban failed: %d", respDel.StatusCode)
	}

	// 4. Verify GET /api/firewall/ip-check surfaces archive history even after unban
	respChk := doReq(http.MethodGet, "/api/firewall/ip-check?ip=203.0.113.203", nil)
	var chk struct {
		Banned            bool   `json:"banned"`
		Archived          bool   `json:"archived"`
		ArchiveBanCount   int    `json:"archive_ban_count"`
		ArchiveLastReason string `json:"archive_last_reason"`
	}
	_ = json.NewDecoder(respChk.Body).Decode(&chk)
	_ = respChk.Body.Close()
	if chk.Banned || !chk.Archived || chk.ArchiveBanCount != 1 || chk.ArchiveLastReason != "manual" {
		t.Fatalf("unexpected ip-check archive fields: %+v", chk)
	}

	type archResp struct {
		Total int `json:"total"`
		Items []struct {
			CIDR              string `json:"cidr"`
			LastReason        string `json:"last_reason"`
			BanCount          int    `json:"ban_count"`
			WasPermanent      bool   `json:"was_permanent"`
			CurrentlyActive   bool   `json:"currently_active"`
			LastRemovedReason string `json:"last_removed_reason"`
		} `json:"items"`
		Stats struct {
			Total          int `json:"total"`
			Active         int `json:"active"`
			Inactive       int `json:"inactive"`
			RepeatOffender int `json:"repeat_offender"`
			Auto           struct {
				Total int `json:"total"`
			} `json:"auto"`
			Manual struct {
				Total int `json:"total"`
			} `json:"manual"`
		} `json:"stats"`
	}

	// 5. Query archive (all + inactive)
	respAll := doReq(http.MethodGet, "/api/firewall/blacklist/archive?page_size=50", nil)
	var allData archResp
	_ = json.NewDecoder(respAll.Body).Decode(&allData)
	_ = respAll.Body.Close()
	if allData.Total != 3 || allData.Stats.Total != 3 || allData.Stats.Active != 1 || allData.Stats.Inactive != 2 {
		t.Fatalf("unexpected archive stats: total=%d stats=%+v", allData.Total, allData.Stats)
	}
	if allData.Stats.Auto.Total != 2 || allData.Stats.Manual.Total != 1 {
		t.Fatalf("expected auto=2 manual=1 in archive, got %+v", allData.Stats)
	}
	byCIDR := map[string]struct {
		active   bool
		remRsn   string
		wasPerm  bool
		banCount int
	}{}
	for _, it := range allData.Items {
		byCIDR[it.CIDR] = struct {
			active   bool
			remRsn   string
			wasPerm  bool
			banCount int
		}{it.CurrentlyActive, it.LastRemovedReason, it.WasPermanent, it.BanCount}
	}
	if byCIDR["198.51.100.201"].active || byCIDR["198.51.100.201"].remRsn != "expired" {
		t.Fatalf("expected 198.51.100.201 inactive+expired, got %+v", byCIDR["198.51.100.201"])
	}
	if !byCIDR["198.51.100.202"].active || !byCIDR["198.51.100.202"].wasPerm {
		t.Fatalf("expected 198.51.100.202 active+was_permanent, got %+v", byCIDR["198.51.100.202"])
	}
	if byCIDR["203.0.113.203"].active || byCIDR["203.0.113.203"].remRsn != "unbanned" {
		t.Fatalf("expected 203.0.113.203 inactive+unbanned, got %+v", byCIDR["203.0.113.203"])
	}

	// 6. Whitelist 203.0.113.203, then try re-banning both 198.51.100.201 and 203.0.113.203:
	//    198.51.100.201 must be re-banned (ban_count becomes 2 -> repeat offender!), while whitelisted 203.0.113.203 must be skipped!
	respWL := doReq(http.MethodPost, "/api/firewall/whitelist", map[string]any{
		"scope": "global", "cidr": "203.0.113.203", "remark": "protected", "is_protected": true,
	})
	_ = respWL.Body.Close()

	respReban := doReq(http.MethodPost, "/api/firewall/blacklist/archive/batch", map[string]any{
		"mode":       "reban_cidrs",
		"cidrs":      []string{"198.51.100.201", "203.0.113.203"},
		"ttl_hours":  168,
		"new_reason": "manual",
	})
	var rebanRes struct {
		OK               bool `json:"ok"`
		RebanCount       int  `json:"reban_count"`
		SkippedProtected int  `json:"skipped_protected"`
	}
	_ = json.NewDecoder(respReban.Body).Decode(&rebanRes)
	_ = respReban.Body.Close()
	if respReban.StatusCode != http.StatusOK || !rebanRes.OK || rebanRes.RebanCount != 1 || rebanRes.SkippedProtected != 1 {
		t.Fatalf("expected 1 rebanned + 1 skipped protected, got status=%d res=%+v", respReban.StatusCode, rebanRes)
	}

	// 7. Verify 198.51.100.201 now shows up under status=repeat (ban_count==2) and currently_active==true
	respRep := doReq(http.MethodGet, "/api/firewall/blacklist/archive?status=repeat", nil)
	var repData archResp
	_ = json.NewDecoder(respRep.Body).Decode(&repData)
	_ = respRep.Body.Close()
	if repData.Total != 1 || repData.Items[0].CIDR != "198.51.100.201" || repData.Items[0].BanCount != 2 || !repData.Items[0].CurrentlyActive {
		t.Fatalf("expected 198.51.100.201 as active repeat offender (ban_count=2), got %+v", repData)
	}

	// 8. Verify streaming archive export
	respExp := doReq(http.MethodGet, "/api/firewall/blacklist/archive/export?status=repeat", nil)
	expBuf := new(bytes.Buffer)
	_, _ = expBuf.ReadFrom(respExp.Body)
	_ = respExp.Body.Close()
	if respExp.StatusCode != http.StatusOK || expBuf.String() != "198.51.100.201\n" {
		t.Fatalf("unexpected archive export: status=%d body=%q", respExp.StatusCode, expBuf.String())
	}

	// 9. Deleting from archive does NOT unban active 198.51.100.202
	respArchDel := doReq(http.MethodPost, "/api/firewall/blacklist/archive/batch", map[string]any{
		"mode":  "delete_cidrs",
		"cidrs": []string{"198.51.100.202"},
	})
	_ = respArchDel.Body.Close()
	if _, stillActive := srv.store.LookupFirewallBlacklistForIP("198.51.100.202"); !stillActive {
		t.Fatalf("deleting from archive must not unban active firewall_blacklist entry")
	}
}
