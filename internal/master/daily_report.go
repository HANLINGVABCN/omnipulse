package master

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) reportLocation() *time.Location {
	s.rtMu.RLock()
	tz := s.cfg.DailyReport.Timezone
	s.rtMu.RUnlock()
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.FixedZone("CST", 8*3600)
	}
	return loc
}

// FormatDailyReportHTML formats one DailyReportRecord into a clean, readable Telegram HTML card.
func FormatDailyReportHTML(r storage.DailyReportRecord, loc *time.Location) string {
	if loc == nil {
		loc = time.UTC
	}
	typeIcon := "🟢"
	if r.NodeType == "proxy" {
		typeIcon = "🟡"
	}
	ipTypeTag := ""
	switch r.IPType {
	case "residential":
		ipTypeTag = " 🏠 家宽"
	case "hosting":
		ipTypeTag = " 🏢 机房"
	case "isp":
		ipTypeTag = " 🌐 ISP"
	}
	orgStr := r.Org
	if orgStr == "" {
		orgStr = "-"
	}
	ipStr := r.PublicIP
	if ipStr == "" {
		ipStr = "-"
	}
	ipVerTag := ""
	if strings.Contains(ipStr, ":") {
		ipVerTag = " [IPv6]"
	} else if strings.Contains(ipStr, ".") {
		ipVerTag = " [IPv4]"
	}
	snapTimeStr := "-"
	if r.SnapshotTime != nil && !r.SnapshotTime.IsZero() {
		snapTimeStr = r.SnapshotTime.In(loc).Format("2006-01-02 15:04:05")
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "📊 <b>OmniPulse 每日战绩</b> (<code>%s</code>)\n", tgEscape(r.ReportDate))
	sb.WriteString("────────────────────\n")
	fmt.Fprintf(&sb, "📍 节点: %s <b>%s</b>", typeIcon, tgEscape(r.NodeAlias))
	if r.TargetRegion != "" {
		fmt.Fprintf(&sb, " (<code>%s</code>)", tgEscape(r.TargetRegion))
	}
	sb.WriteString("\n")
	fmt.Fprintf(&sb, "📡 出口 IP: <code>%s</code>%s\n", tgEscape(ipStr), ipVerTag)
	fmt.Fprintf(&sb, "🛡️ IP 属性: <code>%s</code>%s\n", tgEscape(orgStr), ipTypeTag)
	fmt.Fprintf(&sb, "⚡ 当日总行为: <b>%d</b> 次 (自动 %d · 手动 %d)\n\n", r.TotalActions, r.AutoActions, r.ManualActions)

	fmt.Fprintf(&sb, "🎯 <b>Google 区域纠偏</b>\n")
	fmt.Fprintf(&sb, "🚀 执行总数: <b>%d</b> 轮 (自动 %d · 手动 %d | 胜率 <b>%.1f%%</b>)\n", r.GoogleRuns, r.GoogleAutoRuns, r.GoogleManualRuns, r.GoogleWinRate)
	fmt.Fprintf(&sb, "✅ 成功: %d | ❌ 送中: %d | ⚠️ 受阻: %d\n\n", r.GoogleOK, r.GoogleCN, r.GoogleBlocked)

	fmt.Fprintf(&sb, "🌱 <b>IP 信用养护</b>\n")
	fmt.Fprintf(&sb, "🚀 净化总数: <b>%d</b> 轮 (自动 %d · 手动 %d | 成功率 <b>%.1f%%</b>)\n", r.IPMaintRuns, r.IPMaintAutoRuns, r.IPMaintManualRuns, r.IPMaintRate)
	fmt.Fprintf(&sb, "✅ 成功注入: %d | ❌ 受阻: %d\n\n", r.IPMaintOK, r.IPMaintBlocked)

	fmt.Fprintf(&sb, "🔍 <b>体检与监控</b>\n")
	fmt.Fprintf(&sb, "当日体检: <b>%d</b> 次 (自动 %d · 手动 %d) | 均分 <b>%d</b>\n", r.ProbeRuns, r.ProbeAutoRuns, r.ProbeManualRuns, r.AvgRiskScore)
	fmt.Fprintf(&sb, "DNS异常: %d | IP变动: %d | 告警: %d\n\n", r.DNSLeakCount, r.IPChangeCount, r.AlertCount)

	fmt.Fprintf(&sb, "🕒 <b>最近执行快照</b>\n")
	fmt.Fprintf(&sb, "时间: <code>%s</code>\n", snapTimeStr)
	fmt.Fprintf(&sb, "结论: %s", tgEscape(r.LastConclusion))
	return sb.String()
}

// RunDailyReportScheduler continuously archives today's report every 15 minutes
// and pushes yesterday's finalized permanent daily report to Telegram at the configured hour:minute (default 00:00 Asia/Shanghai).
func (s *Server) RunDailyReportScheduler(ctx context.Context) {
	// Initial snapshot archive 30s after startup
	select {
	case <-ctx.Done():
		return
	case <-time.After(30 * time.Second):
	}
	loc := s.reportLocation()
	today := time.Now().In(loc).Format("2006-01-02")
	_, _ = s.store.BuildAndSaveDailyReports(s.cfg.TenantID, today, loc)

	lastPushedDate := ""
	archiveTicker := time.NewTicker(15 * time.Minute)
	clockTicker := time.NewTicker(30 * time.Second)
	defer archiveTicker.Stop()
	defer clockTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-archiveTicker.C:
			loc = s.reportLocation()
			curDay := time.Now().In(loc).Format("2006-01-02")
			_, _ = s.store.BuildAndSaveDailyReports(s.cfg.TenantID, curDay, loc)

		case <-clockTicker.C:
			loc = s.reportLocation()
			now := time.Now().In(loc)
			s.rtMu.RLock()
			enabled := s.cfg.DailyReport.IsEnabled()
			wantHour := s.cfg.DailyReport.Hour
			wantMin := s.cfg.DailyReport.Minute
			tgOn := s.cfg.Telegram.Enabled && s.cfg.Telegram.BotToken != "" && len(s.cfg.Telegram.AdminChatIDs) > 0
			s.rtMu.RUnlock()

			if now.Hour() == wantHour && now.Minute() == wantMin {
				yday := now.AddDate(0, 0, -1).Format("2006-01-02")
				if lastPushedDate == yday {
					continue
				}
				lastPushedDate = yday
				recs, err := s.store.BuildAndSaveDailyReports(s.cfg.TenantID, yday, loc)
				if err != nil {
					s.logger.Warn("daily report archive failed", "date", yday, "error", err)
					continue
				}
				s.logger.Info("daily report archived permanently", "date", yday, "count", len(recs))
				if enabled && tgOn && len(recs) > 0 {
					s.pushDailyReportsToTelegram(ctx, recs, loc)
				}
			}
		}
	}
}

func (s *Server) filterActiveDailyReports(recs []storage.DailyReportRecord) []storage.DailyReportRecord {
	if len(recs) == 0 {
		return recs
	}
	nodeFacets, profFacets, err := s.store.ListDailyReportFacets(s.cfg.TenantID)
	if err != nil {
		return recs
	}
	delNodes := make(map[string]bool, len(nodeFacets))
	for _, nf := range nodeFacets {
		if nf.Deleted {
			delNodes[nf.NodeID] = true
		}
	}
	delProfs := make(map[string]bool, len(profFacets))
	for _, pf := range profFacets {
		if pf.Deleted {
			delProfs[pf.NodeID+"\x00"+pf.ProfileID] = true
		}
	}
	unenrolledNodes := make(map[string]bool)
	if allNodes, nErr := s.store.ListNodes(s.cfg.TenantID, ""); nErr == nil {
		for _, n := range allNodes {
			if !n.IsIPCareEnabled() {
				unenrolledNodes[n.ID] = true
			}
		}
	}
	out := make([]storage.DailyReportRecord, 0, len(recs))
	for _, rec := range recs {
		if delNodes[rec.NodeID] || delProfs[rec.NodeID+"\x00"+rec.ProfileID] || unenrolledNodes[rec.NodeID] {
			continue
		}
		out = append(out, rec)
	}
	return out
}

func (s *Server) pushDailyReportsToTelegram(ctx context.Context, recs []storage.DailyReportRecord, loc *time.Location) {
	recs = s.filterActiveDailyReports(recs)
	if len(recs) == 0 {
		return
	}
	s.rtMu.RLock()
	base := strings.TrimRight(s.cfg.Telegram.APIBaseURL, "/")
	token := s.cfg.Telegram.BotToken
	admins := append([]int64(nil), s.cfg.Telegram.AdminChatIDs...)
	s.rtMu.RUnlock()

	client := &http.Client{Timeout: 15 * time.Second}
	for _, r := range recs {
		htmlMsg := FormatDailyReportHTML(r, loc)
		for _, cid := range admins {
			payload, _ := json.Marshal(map[string]any{
				"chat_id":                  cid,
				"text":                     htmlMsg,
				"parse_mode":               "HTML",
				"disable_web_page_preview": true,
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/bot%s/sendMessage", base, token), bytes.NewReader(payload))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
			}
		}
	}
}

func (s *Server) handleDailyReports(w http.ResponseWriter, r *http.Request) {
	loc := s.reportLocation()
	today := time.Now().In(loc).Format("2006-01-02")
	dateParam := strings.TrimSpace(r.URL.Query().Get("date"))
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	profileID := strings.TrimSpace(r.URL.Query().Get("profile_id"))
	refresh := r.URL.Query().Get("refresh") == "1"

	// Always refresh today's live rows into permanent daily_reports when viewing today, all dates, or explicitly refreshing
	if refresh || dateParam == "" || dateParam == today {
		_, _ = s.store.BuildAndSaveDailyReports(s.cfg.TenantID, today, loc)
	}
	if dateParam != "" && dateParam != today && refresh {
		_, _ = s.store.BuildAndSaveDailyReports(s.cfg.TenantID, dateParam, loc)
	}

	reports, err := s.store.ListDailyReports(s.cfg.TenantID, dateParam, nodeID, profileID, 500)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	dates, _ := s.store.ListDailyReportDates(s.cfg.TenantID, 365)
	nodeFacets, profFacets, _ := s.store.ListDailyReportFacets(s.cfg.TenantID)
	deletedNodes := make(map[string]bool, len(nodeFacets))
	for _, nf := range nodeFacets {
		if nf.Deleted {
			deletedNodes[nf.NodeID] = true
		}
	}
	deletedProfs := make(map[string]bool, len(profFacets))
	for _, pf := range profFacets {
		if pf.Deleted {
			deletedProfs[pf.NodeID+"\x00"+pf.ProfileID] = true
		}
	}
	for i := range reports {
		if deletedNodes[reports[i].NodeID] {
			reports[i].NodeDeleted = true
			reports[i].ProfileDeleted = true
		} else if deletedProfs[reports[i].NodeID+"\x00"+reports[i].ProfileID] {
			reports[i].ProfileDeleted = true
		}
	}
	if reports == nil {
		reports = []storage.DailyReportRecord{}
	}
	if dates == nil {
		dates = []string{}
	}
	if nodeFacets == nil {
		nodeFacets = []storage.DailyReportNodeFacet{}
	}
	if profFacets == nil {
		profFacets = []storage.DailyReportProfileFacet{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"today":    today,
		"dates":    dates,
		"nodes":    nodeFacets,
		"profiles": profFacets,
		"reports":  reports,
	})
}

func (s *Server) handleExportDailyReports(w http.ResponseWriter, r *http.Request) {
	loc := s.reportLocation()
	today := time.Now().In(loc).Format("2006-01-02")
	dateParam := strings.TrimSpace(r.URL.Query().Get("date"))
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	profileID := strings.TrimSpace(r.URL.Query().Get("profile_id"))
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))

	if dateParam == "" || dateParam == today {
		_, _ = s.store.BuildAndSaveDailyReports(s.cfg.TenantID, today, loc)
	}
	reports, err := s.store.ListDailyReports(s.cfg.TenantID, dateParam, nodeID, profileID, 2000)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("include_deleted") == "0" {
		reports = s.filterActiveDailyReports(reports)
	}

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="omnipulse-daily-reports.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{
			"report_date", "node_id", "node_alias", "node_type", "profile_id", "public_ip", "org", "ip_type", "target_region",
			"total_actions", "auto_actions", "manual_actions",
			"google_runs", "google_auto_runs", "google_manual_runs", "google_ok", "google_cn", "google_blocked", "google_win_rate",
			"ip_maint_runs", "ip_maint_auto_runs", "ip_maint_manual_runs", "ip_maint_ok", "ip_maint_blocked", "ip_maint_rate",
			"probe_runs", "probe_auto_runs", "probe_manual_runs", "dns_leak_count", "ip_change_count", "alert_count",
			"avg_risk_score", "last_google_region", "last_yt_premium", "last_yt_music", "last_conclusion",
		})
		for _, rec := range reports {
			_ = cw.Write([]string{
				rec.ReportDate, rec.NodeID, rec.NodeAlias, rec.NodeType, rec.ProfileID, rec.PublicIP, rec.Org, rec.IPType, rec.TargetRegion,
				fmt.Sprintf("%d", rec.TotalActions), fmt.Sprintf("%d", rec.AutoActions), fmt.Sprintf("%d", rec.ManualActions),
				fmt.Sprintf("%d", rec.GoogleRuns), fmt.Sprintf("%d", rec.GoogleAutoRuns), fmt.Sprintf("%d", rec.GoogleManualRuns), fmt.Sprintf("%d", rec.GoogleOK), fmt.Sprintf("%d", rec.GoogleCN), fmt.Sprintf("%d", rec.GoogleBlocked), fmt.Sprintf("%.1f%%", rec.GoogleWinRate),
				fmt.Sprintf("%d", rec.IPMaintRuns), fmt.Sprintf("%d", rec.IPMaintAutoRuns), fmt.Sprintf("%d", rec.IPMaintManualRuns), fmt.Sprintf("%d", rec.IPMaintOK), fmt.Sprintf("%d", rec.IPMaintBlocked), fmt.Sprintf("%.1f%%", rec.IPMaintRate),
				fmt.Sprintf("%d", rec.ProbeRuns), fmt.Sprintf("%d", rec.ProbeAutoRuns), fmt.Sprintf("%d", rec.ProbeManualRuns), fmt.Sprintf("%d", rec.DNSLeakCount), fmt.Sprintf("%d", rec.IPChangeCount), fmt.Sprintf("%d", rec.AlertCount),
				fmt.Sprintf("%d", rec.AvgRiskScore), rec.LastGoogleRegion, rec.LastYTPremium, rec.LastYTMusic, rec.LastConclusion,
			})
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="omnipulse-daily-reports.json"`)
	writeJSON(w, http.StatusOK, reports)
}
