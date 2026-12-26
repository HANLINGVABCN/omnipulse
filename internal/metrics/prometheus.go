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
		b.WriteString("# HELP omnipulse_node_online Whether an edge node has an active WSS heartbeat (1=online, 0=offline).\n")
		b.WriteString("# TYPE omnipulse_node_online gauge\n")
		for _, n := range nodes {
			v := 0
			if n.Status == "online" {
				v = 1
			}
			fmt.Fprintf(&b, "omnipulse_node_online{node_id=\"%s\",alias=\"%s\",version=\"%s\"} %d\n",
				promEscapeLabel(n.ID), promEscapeLabel(n.Alias), promEscapeLabel(n.AgentVersion), v)
		}

		type profileSample struct {
			labels string
			risk   int
			cn     int
			capVal int
			dnsVal int
			state  int
		}
		var samples []profileSample
		for _, n := range nodes {
			for _, p := range n.Profiles {
				labels := fmt.Sprintf("node_id=\"%s\",profile_id=\"%s\",region=\"%s\",ip=\"%s\",egress=\"%s\"",
					promEscapeLabel(n.ID), promEscapeLabel(p.ID), promEscapeLabel(p.RegionCode), promEscapeLabel(p.CurrentIP), promEscapeLabel(p.EgressMode))
				cn := 0
				if strings.EqualFold(p.LatestGoogleRegion, "CN") {
					cn = 1
				}
				capVal := 0
				if p.LatestCaptcha {
					capVal = 1
				}
				dnsVal := 0
				if p.LatestDNSAligned {
					dnsVal = 1
				}
				samples = append(samples, profileSample{
					labels: labels,
					risk:   p.LatestRiskScore,
					cn:     cn,
					capVal: capVal,
					dnsVal: dnsVal,
					state:  stateCode(p.State),
				})
			}
		}

		b.WriteString("# HELP omnipulse_profile_risk_score Latest composite risk score (0-100, lower is cleaner).\n")
		b.WriteString("# TYPE omnipulse_profile_risk_score gauge\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "omnipulse_profile_risk_score{%s} %d\n", s.labels, s.risk)
		}

		b.WriteString("# HELP omnipulse_profile_google_cn Whether Google classifies this profile IP as China (1=CN, 0=normal).\n")
		b.WriteString("# TYPE omnipulse_profile_google_cn gauge\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "omnipulse_profile_google_cn{%s} %d\n", s.labels, s.cn)
		}

		b.WriteString("# HELP omnipulse_profile_google_captcha Whether Google search triggered captcha (1=yes, 0=no).\n")
		b.WriteString("# TYPE omnipulse_profile_google_captcha gauge\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "omnipulse_profile_google_captcha{%s} %d\n", s.labels, s.capVal)
		}

		b.WriteString("# HELP omnipulse_profile_dns_aligned Whether DNS exit region matches target region (1=aligned, 0=mismatch).\n")
		b.WriteString("# TYPE omnipulse_profile_dns_aligned gauge\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "omnipulse_profile_dns_aligned{%s} %d\n", s.labels, s.dnsVal)
		}

		b.WriteString("# HELP omnipulse_profile_state Adaptive state machine encoding (0=HEALTHY, 1=DRIFTED, 2=CN_LOCKED, 3=BACKOFF, 4=MONITOR_ONLY).\n")
		b.WriteString("# TYPE omnipulse_profile_state gauge\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "omnipulse_profile_state{%s} %d\n", s.labels, s.state)
		}

		escTenant := promEscapeLabel(tenantID)
		b.WriteString("# HELP omnipulse_alerts_total Total alerts persisted for this tenant.\n")
		b.WriteString("# TYPE omnipulse_alerts_total counter\n")
		fmt.Fprintf(&b, "omnipulse_alerts_total{tenant=\"%s\"} %d\n", escTenant, alertsTotal)

		b.WriteString("# HELP omnipulse_maintenance_actions_total Cumulative maintenance actions by outcome.\n")
		b.WriteString("# TYPE omnipulse_maintenance_actions_total counter\n")
		fmt.Fprintf(&b, "omnipulse_maintenance_actions_total{tenant=\"%s\",result=\"ok\"} %d\n", escTenant, maintOK)
		fmt.Fprintf(&b, "omnipulse_maintenance_actions_total{tenant=\"%s\",result=\"blocked\"} %d\n", escTenant, maintBlocked)

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(b.String()))
	}
}

// promEscapeLabel escapes a label value strictly per Prometheus text exposition format 0.0.4:
// only backslash, double-quote, and line feed are escaped (\\, \", \n).
func promEscapeLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			// Strip CR so CRLF never breaks exposition lines or creates invalid escapes.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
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
