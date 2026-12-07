package metrics

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// Handler serves standard Prometheus text exposition format (version=0.0.4) with zero external bloat.
func Handler(store *storage.Store, tenantID string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes, err := store.ListNodes(tenantID, "")
		if err != nil {
			http.Error(w, "metrics query failed", http.StatusInternalServerError)
			return
		}
		alertsTotal, maintOK, maintBlocked := store.CountStats(tenantID)

		var b strings.Builder
		b.WriteString("# HELP geopulse_node_online Whether an edge node has an active WSS heartbeat (1=online, 0=offline).\n")
		b.WriteString("# TYPE geopulse_node_online gauge\n")
		for _, n := range nodes {
			v := 0
			if n.Status == "online" {
				v = 1
			}
			fmt.Fprintf(&b, "geopulse_node_online{node_id=%q,alias=%q,version=%q} %d\n", n.ID, n.Alias, n.AgentVersion, v)
		}

		b.WriteString("# HELP geopulse_profile_risk_score Latest composite risk score (0-100, lower is cleaner).\n")
		b.WriteString("# TYPE geopulse_profile_risk_score gauge\n")
		b.WriteString("# HELP geopulse_profile_google_cn Whether Google classifies this profile IP as China (1=CN, 0=normal).\n")
		b.WriteString("# TYPE geopulse_profile_google_cn gauge\n")
		b.WriteString("# HELP geopulse_profile_google_captcha Whether Google search triggered captcha (1=yes, 0=no).\n")
		b.WriteString("# TYPE geopulse_profile_google_captcha gauge\n")
		b.WriteString("# HELP geopulse_profile_dns_aligned Whether DNS exit region matches target region (1=aligned, 0=mismatch).\n")
		b.WriteString("# TYPE geopulse_profile_dns_aligned gauge\n")
		b.WriteString("# HELP geopulse_profile_state Adaptive state machine encoding (0=HEALTHY, 1=DRIFTED, 2=CN_LOCKED, 3=BACKOFF, 4=MONITOR_ONLY).\n")
		b.WriteString("# TYPE geopulse_profile_state gauge\n")

		for _, n := range nodes {
			for _, p := range n.Profiles {
				labels := fmt.Sprintf("node_id=%q,profile_id=%q,region=%q,ip=%q,egress=%q", n.ID, p.ID, p.RegionCode, p.CurrentIP, p.EgressMode)
				fmt.Fprintf(&b, "geopulse_profile_risk_score{%s} %d\n", labels, p.LatestRiskScore)
				cn := 0
				if strings.EqualFold(p.LatestGoogleRegion, "CN") {
					cn = 1
				}
				fmt.Fprintf(&b, "geopulse_profile_google_cn{%s} %d\n", labels, cn)
				capVal := 0
				if p.LatestCaptcha {
					capVal = 1
				}
				fmt.Fprintf(&b, "geopulse_profile_google_captcha{%s} %d\n", labels, capVal)
				dnsVal := 0
				if p.LatestDNSAligned {
					dnsVal = 1
				}
				fmt.Fprintf(&b, "geopulse_profile_dns_aligned{%s} %d\n", labels, dnsVal)
				fmt.Fprintf(&b, "geopulse_profile_state{%s} %d\n", labels, stateCode(p.State))
			}
		}

		b.WriteString("# HELP geopulse_alerts_total Total alerts persisted for this tenant.\n")
		b.WriteString("# TYPE geopulse_alerts_total counter\n")
		fmt.Fprintf(&b, "geopulse_alerts_total{tenant=%q} %d\n", tenantID, alertsTotal)

		b.WriteString("# HELP geopulse_maintenance_actions_total Cumulative maintenance actions by outcome.\n")
		b.WriteString("# TYPE geopulse_maintenance_actions_total counter\n")
		fmt.Fprintf(&b, "geopulse_maintenance_actions_total{tenant=%q,result=\"ok\"} %d\n", tenantID, maintOK)
		fmt.Fprintf(&b, "geopulse_maintenance_actions_total{tenant=%q,result=\"blocked\"} %d\n", tenantID, maintBlocked)

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	}
}

func stateCode(st string) int {
	switch st {
	case "HEALTHY":
		return 0
	case "DRIFTED":
		return 1
	case "CN_LOCKED":
		return 2
	case "BACKOFF":
		return 3
	case "MONITOR_ONLY":
		return 4
	default:
		return -1
	}
}
