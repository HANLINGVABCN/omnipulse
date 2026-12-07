package diffalert

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	SeverityInfo     = "INFO"
	SeverityWarn     = "WARN"
	SeverityCritical = "CRITICAL"
)

type Alert struct {
	TenantID  string    `json:"tenant_id"`
	NodeID    string    `json:"node_id"`
	ProfileID string    `json:"profile_id"`
	Severity  string    `json:"severity"`
	Kind      string    `json:"kind"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	CreatedAt time.Time `json:"created_at"`
}

// Engine compares consecutive probe snapshots and emits deduplicated Diff Alerts ONLY on meaningful regressions/changes.
type Engine struct {
	rules    config.AlertRulesConfig
	tenantID string
	mu       sync.Mutex
	lastSent map[string]time.Time // dedupKey -> lastSentTime
	nowFn    func() time.Time
}

func NewEngine(tenantID string, rules config.AlertRulesConfig) *Engine {
	if rules.RiskScoreHigh <= 0 {
		rules.RiskScoreHigh = 60
	}
	if rules.RiskScoreDelta <= 0 {
		rules.RiskScoreDelta = 15
	}
	if rules.CooldownMinutes <= 0 {
		rules.CooldownMinutes = 30
	}
	return &Engine{
		rules:    rules,
		tenantID: tenantID,
		lastSent: make(map[string]time.Time),
		nowFn:    time.Now,
	}
}

func (e *Engine) EvaluateProbeDiff(nodeAlias string, prev *protocol.ProbeResultPayload, curr protocol.ProbeResultPayload, targetRegion string) []Alert {
	var alerts []Alert
	now := e.nowFn().UTC()
	if nodeAlias == "" {
		nodeAlias = curr.NodeID
	}

	// 1. Google CN lock (critical) or region drift
	if strings.EqualFold(curr.GoogleRegion, "CN") && (prev == nil || !strings.EqualFold(prev.GoogleRegion, "CN")) {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityCritical,
			Kind:      "google_cn_locked",
			Title:     fmt.Sprintf("[%s/%s] Google 送中告警", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("出口 IP %s 被 Google 判定为中国大陆 (CN)，建议触发纠偏或切换出口。", curr.PublicIP),
			CreatedAt: now,
		})
	} else if prev != nil && prev.GoogleRegion != "" && curr.GoogleRegion != "" &&
		!strings.EqualFold(prev.GoogleRegion, curr.GoogleRegion) && !strings.EqualFold(curr.GoogleRegion, targetRegion) {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityWarn,
			Kind:      "google_region_drift",
			Title:     fmt.Sprintf("[%s/%s] Google 区域漂移", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("出口 IP %s 归属由 %s 漂移为 %s (目标: %s)。", curr.PublicIP, prev.GoogleRegion, curr.GoogleRegion, targetRegion),
			CreatedAt: now,
		})
	}

	// 2. Google Captcha triggered
	if curr.GoogleCaptcha && (prev == nil || !prev.GoogleCaptcha) {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityWarn,
			Kind:      "google_captcha",
			Title:     fmt.Sprintf("[%s/%s] 触发 Google 人机验证", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("出口 IP %s 搜索触发 /sorry/ 验证码，状态机已启动指数退避冷却。", curr.PublicIP),
			CreatedAt: now,
		})
	}

	// 3. Risk Score jump or high threshold breach
	if prev != nil && (curr.RiskScore-prev.RiskScore) >= e.rules.RiskScoreDelta {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityWarn,
			Kind:      "risk_score_spike",
			Title:     fmt.Sprintf("[%s/%s] 风险分飙升", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("IP %s 风险分由 %d 飙升至 %d (+%d)。", curr.PublicIP, prev.RiskScore, curr.RiskScore, curr.RiskScore-prev.RiskScore),
			CreatedAt: now,
		})
	} else if curr.RiskScore >= e.rules.RiskScoreHigh && (prev == nil || prev.RiskScore < e.rules.RiskScoreHigh) {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityCritical,
			Kind:      "risk_score_high",
			Title:     fmt.Sprintf("[%s/%s] 突破高危风控线", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("IP %s 风险分达到 %d/100 (阈值 %d)。", curr.PublicIP, curr.RiskScore, e.rules.RiskScoreHigh),
			CreatedAt: now,
		})
	}

	// 4. AI & Media unlock regression
	if prev != nil {
		for svc, newSt := range curr.AIServices {
			oldSt := prev.AIServices[svc]
			if oldSt == "Unlocked" && newSt == "Blocked" {
				alerts = e.appendWithCooldown(alerts, Alert{
					TenantID:  e.tenantID,
					NodeID:    curr.NodeID,
					ProfileID: curr.ProfileID,
					Severity:  SeverityWarn,
					Kind:      "ai_regression_" + svc,
					Title:     fmt.Sprintf("[%s/%s] AI 解锁降级 (%s)", nodeAlias, curr.ProfileID, svc),
					Message:   fmt.Sprintf("IP %s 的 %s 状态由 %s 变为 %s。", curr.PublicIP, svc, oldSt, newSt),
					CreatedAt: now,
				})
			}
		}
		for svc, newSt := range curr.MediaServices {
			oldSt := prev.MediaServices[svc]
			if (oldSt == "Full" || oldSt == "Unlocked") && (newSt == "Blocked" || newSt == "OriginalsOnly") {
				alerts = e.appendWithCooldown(alerts, Alert{
					TenantID:  e.tenantID,
					NodeID:    curr.NodeID,
					ProfileID: curr.ProfileID,
					Severity:  SeverityWarn,
					Kind:      "media_regression_" + svc,
					Title:     fmt.Sprintf("[%s/%s] 流媒体解锁降级 (%s)", nodeAlias, curr.ProfileID, svc),
					Message:   fmt.Sprintf("IP %s 的 %s 状态由 %s 降级为 %s。", curr.PublicIP, svc, oldSt, newSt),
					CreatedAt: now,
				})
			}
		}
	}

	// 5. DNS Alignment regression
	if !curr.DNSAligned && (prev == nil || prev.DNSAligned) {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityWarn,
			Kind:      "dns_misaligned",
			Title:     fmt.Sprintf("[%s/%s] DNS 出口地域失配", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("出口 IP %s 的 DNS 出口为 %s，与目标区域 %s 不一致，可能引发假性送中。", curr.PublicIP, curr.DNSExitInfo, targetRegion),
			CreatedAt: now,
		})
	}

	// 6. New DNSBL blacklist hits
	if len(curr.DNSBLHits) > 0 && (prev == nil || len(curr.DNSBLHits) > len(prev.DNSBLHits)) {
		alerts = e.appendWithCooldown(alerts, Alert{
			TenantID:  e.tenantID,
			NodeID:    curr.NodeID,
			ProfileID: curr.ProfileID,
			Severity:  SeverityCritical,
			Kind:      "dnsbl_listed",
			Title:     fmt.Sprintf("[%s/%s] 命中 DNSBL 黑名单", nodeAlias, curr.ProfileID),
			Message:   fmt.Sprintf("IP %s 命中黑名单: %s。", curr.PublicIP, strings.Join(curr.DNSBLHits, ", ")),
			CreatedAt: now,
		})
	}

	return alerts
}

func (e *Engine) EvaluateIPChange(nodeAlias string, ev protocol.IPChangedPayload) Alert {
	if nodeAlias == "" {
		nodeAlias = ev.NodeID
	}
	return Alert{
		TenantID:  e.tenantID,
		NodeID:    ev.NodeID,
		ProfileID: ev.ProfileID,
		Severity:  SeverityInfo,
		Kind:      "dynamic_ip_changed",
		Title:     fmt.Sprintf("[%s/%s] 动态出口 IP 变更", nodeAlias, ev.ProfileID),
		Message:   fmt.Sprintf("公网出口已由 %s 变更为 %s，Agent 已自动触发新 IP 快速体检。", ev.OldIP, ev.NewIP),
		CreatedAt: e.nowFn().UTC(),
	}
}

func (e *Engine) EvaluateNodeOffline(nodeID, nodeAlias string, offline bool) Alert {
	if nodeAlias == "" {
		nodeAlias = nodeID
	}
	if offline {
		return Alert{
			TenantID:  e.tenantID,
			NodeID:    nodeID,
			Severity:  SeverityCritical,
			Kind:      "node_offline",
			Title:     fmt.Sprintf("[%s] 节点心跳离线", nodeAlias),
			Message:   fmt.Sprintf("节点 %s (%s) 心跳超时，已标记为离线。", nodeAlias, nodeID),
			CreatedAt: e.nowFn().UTC(),
		}
	}
	return Alert{
		TenantID:  e.tenantID,
		NodeID:    nodeID,
		Severity:  SeverityInfo,
		Kind:      "node_online",
		Title:     fmt.Sprintf("[%s] 节点恢复上线", nodeAlias),
		Message:   fmt.Sprintf("节点 %s (%s) 已重新建立 WSS 加密连接。", nodeAlias, nodeID),
		CreatedAt: e.nowFn().UTC(),
	}
}

func (e *Engine) appendWithCooldown(list []Alert, a Alert) []Alert {
	key := a.NodeID + "|" + a.ProfileID + "|" + a.Kind
	cooldown := time.Duration(e.rules.CooldownMinutes) * time.Minute

	e.mu.Lock()
	defer e.mu.Unlock()
	if last, ok := e.lastSent[key]; ok && a.CreatedAt.Sub(last) < cooldown {
		return list
	}
	e.lastSent[key] = a.CreatedAt
	return append(list, a)
}
