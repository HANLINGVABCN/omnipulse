package master

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

// --- One-Click Proxy Protocols Handlers ---

func (s *Server) handleProxyCatalog(w http.ResponseWriter, r *http.Request) {
	base := s.resolvePublicBaseURL(r)
	subBase := fmt.Sprintf("%s/api/proxy/subscription/%s", strings.TrimRight(base, "/"), s.subToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"protocols": proxydeploy.Catalog(),
		"sub_urls": map[string]string{
			"base64":  subBase + "?format=base64",
			"clash":   subBase + "?format=clash",
			"raw":     subBase + "?format=raw",
			"tsubasa": subBase + "?format=tsubasa",
		},
	})
}

func (s *Server) handleProxyNodeRoutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/proxy/nodes/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	nodeID := parts[0]

	if len(parts) == 1 && r.Method == http.MethodGet {
		node, err := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		if err != nil {
			http.Error(w, "node not found", http.StatusNotFound)
			return
		}
		natCfg := s.loadNodeNATConfig(nodeID)
		inbs, _ := s.store.ListProxyInbounds(nodeID)
		byProto := make(map[string]storage.ProxyInboundRecord, len(inbs))
		parsedSpecs := make(map[string]map[string]any, len(inbs))
		effectiveEndpoints := make(map[string]ResolvedProxyEndpoint, len(inbs))
		for _, inb := range inbs {
			ep := s.resolveProxyInboundEndpoint(*node, inb.ListenPort, inb.Protocol)
			effectiveEndpoints[inb.Protocol] = ep
			if spec, pErr := proxydeploy.ParseInboundSpec(inb.ConfigJSON); pErr == nil {
				if inb.Enabled && inb.ListenPort > 0 {
					host := ep.Host
					if host == "" {
						host = "YOUR_SERVER_IP"
					}
					if liveURI := proxydeploy.BuildShareURIWithPort(spec, node.Alias, host, ep.Port); liveURI != "" {
						inb.ShareURI = liveURI
					}
				}
				parsedSpecs[inb.Protocol] = map[string]any{
					"sni":                     spec.SNI,
					"fingerprint":             spec.Fingerprint,
					"method":                  spec.Method,
					"ws_path":                 spec.WSPath,
					"ws_host":                 spec.WSHost,
					"tls_enabled":             spec.TLSEnabled,
					"ignore_client_bandwidth": spec.EffectiveIgnoreClientBandwidth(),
					"up_mbps":                 spec.UpMbps,
					"down_mbps":               spec.DownMbps,
					"masquerade":              spec.Masquerade,
					"obfs_password":           spec.ObfsPassword,
					"congestion_control":      spec.CongestionControl,
					"cert_id":                 spec.CertID,
					"cert_trusted":            spec.CertTrusted,
					"port_end":                spec.PortEnd,
					"tun_addr":                spec.TunAddr,
					"conn_window":             spec.ConnWindow,
					"obfs_prefix":             spec.ObfsPrefix,
					"tsubasa_transport":       spec.TsubasaTransport,
					"look_site":               spec.LookSite,
					"manage_firewall":         spec.EffectiveTsubasaManageFirewall(),
					"max_rate":                spec.MaxRate,
					"extra_args":              spec.ExtraArgs,
				}
			}
			byProto[inb.Protocol] = inb
		}
		type proxyCertSummary struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Domains string `json:"domains"`
		}
		var siteCerts []proxyCertSummary
		if certs, cErr := s.store.ListSiteCerts(); cErr == nil {
			for _, c := range certs {
				if strings.TrimSpace(c.CertPEM) == "" || strings.TrimSpace(c.KeyPEM) == "" {
					continue
				}
				siteCerts = append(siteCerts, proxyCertSummary{
					ID:      c.ID,
					Name:    c.Name,
					Domains: c.Domains,
				})
			}
		}
		defaultEp := s.resolveProxyInboundEndpoint(*node, 0, "")
		fp, _ := s.store.GetFirewallPolicy(nodeID)
		fwTakeover := fp != nil && fp.TakeoverEnabled
		fwStrict := fp != nil && fp.StrictWhitelist
		var pubPorts, strictPorts []protocol.FirewallPortRule
		if fp != nil {
			pubPorts = s.hub.EffectiveFirewallPorts(nodeID, fp.PublicPorts)
			strictPorts = s.hub.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts)
		} else {
			pubPorts = s.hub.EffectiveFirewallPorts(nodeID, nil)
		}
		var warpCfg *proxydeploy.WARPConfig
		if wRaw, ok, _ := s.store.GetKV("node_proxy_warp:" + nodeID); ok && strings.TrimSpace(wRaw) != "" {
			if parsed, wErr := proxydeploy.ParseWARPConfig([]byte(wRaw)); wErr == nil {
				warpCfg = parsed
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"strict_exempt_ports": strictPorts,
			"node_id":             nodeID,
			"alias":               node.Alias,
			"status":              node.Status,
			"node_role":           node.NodeRole,
			"platform_env":        protocol.EffectivePlatformEnv(node.SysMetrics),
			"module_support":      node.ModuleSupport,
			"protected_lock":      node.ProtectedLock,
			"public_ipv4":         node.PublicIPv4,
			"public_ipv6":         node.PublicIPv6,
			"ssh_port":            node.SSHPort,
			"sys_metrics":         node.SysMetrics,
			"nat_port_range":      natCfg.Summary(),
			"nat_config":          natCfg,
			"effective_host":      defaultEp.Host,
			"effective_endpoints": effectiveEndpoints,
			"firewall_takeover":   fwTakeover,
			"firewall_strict":     fwStrict,
			"public_ports":        pubPorts,
			"inbounds":            byProto,
			"parsed_specs":        parsedSpecs,
			"site_certs":          siteCerts,
			"warp":                warpCfg.RedactedForAPI(),
			"ip_health":           buildIPHealthSummary(node.Profiles, s.cfg.AlertRules.RiskScoreHigh),
			"proxy_runtime":       s.hub.NodeRuntime(nodeID).Proxy,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "check-port" && r.Method == http.MethodGet {
		s.handleProxyCheckPort(w, r, nodeID)
		return
	}

	if len(parts) == 3 && parts[1] == "tsubasa" && (parts[2] == "upgrade" || parts[2] == "rollback") && r.Method == http.MethodPost {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		method := "tsubasa_upgrade"
		timeout := 180 * time.Second
		if parts[2] == "rollback" {
			method = "tsubasa_rollback"
			timeout = 35 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "proxy", method, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}

	if len(parts) == 3 && parts[1] == "singbox" && (parts[2] == "upgrade" || parts[2] == "rollback") && r.Method == http.MethodPost {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		method := "singbox_upgrade"
		timeout := 180 * time.Second
		if parts[2] == "rollback" {
			method = "singbox_rollback"
			timeout = 35 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "proxy", method, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}

	if len(parts) == 3 && parts[1] == "tsubasa" && parts[2] == "uninstall" && r.Method == http.MethodPost {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		if inbs, err := s.store.ListProxyInbounds(nodeID); err == nil {
			for _, inb := range inbs {
				if inb.Protocol == "tsubasa" && inb.Enabled {
					inb.Enabled = false
					_ = s.store.UpsertProxyInbound(inb)
				}
			}
		}
		s.syncProxyFirewallPorts(nodeID)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if _, err := s.callNodeJSONRPC(ctx, nodeID, "proxy", "tsubasa_uninstall", nil); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if fp, err := s.store.GetFirewallPolicy(nodeID); err == nil && fp != nil && fp.TakeoverEnabled {
			go func() { _ = s.hub.PushFirewallNode(nodeID, false) }()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	if len(parts) == 2 && parts[1] == "uninstall" && r.Method == http.MethodPost {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		if inbs, err := s.store.ListProxyInbounds(nodeID); err == nil {
			for _, inb := range inbs {
				if inb.Protocol != "tsubasa" && inb.Enabled {
					inb.Enabled = false
					_ = s.store.UpsertProxyInbound(inb)
				}
			}
		}
		s.syncProxyFirewallPorts(nodeID)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if _, err := s.callNodeJSONRPC(ctx, nodeID, "proxy", "uninstall", nil); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if fp, err := s.store.GetFirewallPolicy(nodeID); err == nil && fp != nil && fp.TakeoverEnabled {
			go func() { _ = s.hub.PushFirewallNode(nodeID, false) }()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	if len(parts) == 2 && parts[1] == "warp" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		var req struct {
			Action        string   `json:"action"` // register | save | clear
			Enabled       *bool    `json:"enabled"`
			Mode          string   `json:"mode"`
			Endpoint      string   `json:"endpoint"`
			CustomDomains []string `json:"custom_domains"`
			ImportJSON    string   `json:"import_json"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		kvKey := "node_proxy_warp:" + nodeID
		var cur *proxydeploy.WARPConfig
		if raw, ok, _ := s.store.GetKV(kvKey); ok && strings.TrimSpace(raw) != "" {
			cur, _ = proxydeploy.ParseWARPConfig([]byte(raw))
		}

		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "" {
			action = "save"
		}

		switch action {
		case "clear":
			_ = s.store.SetKV(kvKey, "")
			_ = s.hub.PushProxyNode(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"warp": (*proxydeploy.WARPConfig)(nil).RedactedForAPI(),
			})
			return

		case "register":
			rCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
			fresh, rErr := proxydeploy.RegisterWARPAccount(rCtx)
			cancel()
			if rErr != nil {
				http.Error(w, "申请 Cloudflare WARP 失败: "+rErr.Error(), http.StatusBadGateway)
				return
			}
			if strings.TrimSpace(req.Mode) != "" {
				fresh.Mode = proxydeploy.NormalizeWARPMode(req.Mode)
			} else if cur != nil && cur.Mode != "" && cur.Mode != proxydeploy.WARPModeOff {
				fresh.Mode = cur.Mode
			}
			if req.Enabled != nil {
				fresh.Enabled = *req.Enabled
			}
			if strings.TrimSpace(req.Endpoint) != "" {
				fresh.Endpoint = strings.TrimSpace(req.Endpoint)
			}
			if len(req.CustomDomains) > 0 {
				fresh.CustomDomains = req.CustomDomains
			} else if cur != nil && len(cur.CustomDomains) > 0 {
				fresh.CustomDomains = cur.CustomDomains
			}
			fresh.Normalize()
			rawBytes, _ := json.Marshal(fresh)
			if err := s.store.SetKV(kvKey, string(rawBytes)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = s.hub.PushProxyNode(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"warp": fresh.RedactedForAPI(),
			})
			return

		default: // save (and optional JSON import)
			if cur == nil {
				cur = &proxydeploy.WARPConfig{Mode: proxydeploy.WARPModeAIMedia}
			}
			if strings.TrimSpace(req.ImportJSON) != "" {
				imp, iErr := proxydeploy.ParseWARPImportJSON(req.ImportJSON)
				if iErr != nil {
					http.Error(w, "导入 WARP 凭证失败: "+iErr.Error(), http.StatusBadRequest)
					return
				}
				cur.PrivateKey = imp.PrivateKey
				cur.PeerPublicKey = imp.PeerPublicKey
				cur.AddressV4 = imp.AddressV4
				cur.AddressV6 = imp.AddressV6
				cur.Reserved = imp.Reserved
				if imp.Endpoint != "" {
					cur.Endpoint = imp.Endpoint
				}
				cur.UpdatedAt = imp.UpdatedAt
			}
			if strings.TrimSpace(req.Mode) != "" {
				cur.Mode = proxydeploy.NormalizeWARPMode(req.Mode)
			}
			if req.Enabled != nil {
				cur.Enabled = *req.Enabled
			}
			if strings.TrimSpace(req.Endpoint) != "" {
				cur.Endpoint = strings.TrimSpace(req.Endpoint)
			}
			if req.CustomDomains != nil {
				cur.CustomDomains = req.CustomDomains
			}
			cur.Normalize()
			if cur.Enabled && !cur.IsConfigured() {
				http.Error(w, "尚未配置 WARP 凭证：请先点击「一键申请免费 WARP」或导入已有凭证", http.StatusBadRequest)
				return
			}
			rawBytes, _ := json.Marshal(cur)
			if err := s.store.SetKV(kvKey, string(rawBytes)); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = s.hub.PushProxyNode(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":   true,
				"warp": cur.RedactedForAPI(),
			})
			return
		}
	}

	if len(parts) == 2 && parts[1] == "env" && (r.Method == http.MethodPut || r.Method == http.MethodPost) {
		var req struct {
			NATConfig    *NATConfig `json:"nat_config"`
			NATPortRange *string    `json:"nat_port_range"`
			EntryMode    *string    `json:"entry_mode"`
			EntryHost    *string    `json:"entry_host"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		var targetCfg NATConfig
		if req.NATConfig != nil {
			targetCfg = *req.NATConfig
		} else {
			targetCfg = s.loadNodeNATConfig(nodeID)
			if req.EntryMode != nil {
				targetCfg.EntryMode = *req.EntryMode
			}
			if req.EntryHost != nil {
				targetCfg.EntryHost = *req.EntryHost
			}
			if req.NATPortRange != nil {
				rules, pErr := ParseNATPortExpr(*req.NATPortRange)
				if pErr != nil {
					http.Error(w, pErr.Error(), http.StatusBadRequest)
					return
				}
				targetCfg.Rules = rules
			}
		}
		saved, err := s.saveNodeNATConfig(nodeID, targetCfg)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		refreshed := s.refreshNodeProxyShareURIs(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                 true,
			"nat_port_range":     saved.Summary(),
			"nat_config":         saved,
			"refreshed_inbounds": refreshed,
		})
		return
	}

	if len(parts) == 2 && parts[1] == "toggle" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
		node, ok := s.checkProtectedLock(w, nodeID)
		if !ok {
			return
		}
		var req struct {
			Protocol              string  `json:"protocol"`
			Enabled               bool    `json:"enabled"`
			Port                  int     `json:"port"`
			PortEnd               int     `json:"port_end"`
			SNI                   string  `json:"sni"`
			Fingerprint           string  `json:"fingerprint"`
			Method                string  `json:"method"`
			WSPath                string  `json:"ws_path"`
			WSHost                *string `json:"ws_host"`
			TLSEnabled            *bool   `json:"tls_enabled"`
			IgnoreClientBandwidth *bool   `json:"ignore_client_bandwidth"`
			UpMbps                *int    `json:"up_mbps"`
			DownMbps              *int    `json:"down_mbps"`
			Masquerade            *string `json:"masquerade"`
			ObfsPassword          *string `json:"obfs_password"`
			CongestionControl     string  `json:"congestion_control"`
			CertID                *string `json:"cert_id"`
			TunAddr               string  `json:"tun_addr"`
			ConnWindow            string  `json:"conn_window"`
			ObfsPrefix            *string `json:"obfs_prefix"`
			TsubasaTransport      string  `json:"tsubasa_transport"`
			LookSite              *string `json:"look_site"`
			ManageFirewall        *bool   `json:"manage_firewall"`
			MaxRate               *string `json:"max_rate"`
			ExtraArgs             *string `json:"extra_args"`
			Regenerate            bool    `json:"regenerate"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Protocol) == "" {
			http.Error(w, "protocol required", http.StatusBadRequest)
			return
		}
		if req.Enabled && req.Protocol == "tsubasa" {
			if sup, ok := node.ModuleSupport["tsubasa"]; ok && !sup.Supported {
				http.Error(w, sup.Reason, http.StatusBadRequest)
				return
			}
		}

		epPreview := s.resolveProxyInboundEndpoint(*node, req.Port, req.Protocol)
		host := epPreview.Host
		if host == "" {
			host = "YOUR_SERVER_IP"
		}

		opts := proxydeploy.InboundOptions{
			Port:                  req.Port,
			PortEnd:               req.PortEnd,
			SNI:                   strings.TrimSpace(req.SNI),
			Fingerprint:           strings.TrimSpace(req.Fingerprint),
			Method:                strings.TrimSpace(req.Method),
			WSPath:                strings.TrimSpace(req.WSPath),
			TLSEnabled:            req.TLSEnabled,
			IgnoreClientBandwidth: req.IgnoreClientBandwidth,
			UpMbps:                req.UpMbps,
			DownMbps:              req.DownMbps,
			Masquerade:            req.Masquerade,
			ObfsPassword:          req.ObfsPassword,
			CongestionControl:     strings.TrimSpace(req.CongestionControl),
			TunAddr:               strings.TrimSpace(req.TunAddr),
			ConnWindow:            strings.TrimSpace(req.ConnWindow),
			ObfsPrefix:            req.ObfsPrefix,
			TsubasaTransport:      strings.TrimSpace(req.TsubasaTransport),
			LookSite:              req.LookSite,
			ManageFirewall:        req.ManageFirewall,
			MaxRate:               req.MaxRate,
			ExtraArgs:             req.ExtraArgs,
		}
		if req.WSHost != nil {
			opts.WSHost = strings.TrimSpace(*req.WSHost)
		}

		existing, err := s.store.GetProxyInbound(nodeID, req.Protocol)
		var prevSpec proxydeploy.InboundSpec
		hasPrevSpec := false
		if err == nil && existing != nil {
			if ps, pErr := proxydeploy.ParseInboundSpec(existing.ConfigJSON); pErr == nil {
				prevSpec = ps
				hasPrevSpec = true
			}
		}

		if req.Enabled {
			if hasPrevSpec && req.WSHost == nil {
				opts.WSHost = prevSpec.WSHost
			}
			// Resolve shared certificate selection (nil = keep previous, "" = self-signed, non-empty = load cert from library)
			effectiveCertID := ""
			if req.CertID != nil {
				effectiveCertID = strings.TrimSpace(*req.CertID)
			} else if hasPrevSpec {
				effectiveCertID = prevSpec.CertID
			}
			if effectiveCertID != "" {
				certRec, cErr := s.store.GetSiteCert(effectiveCertID)
				if cErr != nil || strings.TrimSpace(certRec.CertPEM) == "" || strings.TrimSpace(certRec.KeyPEM) == "" {
					http.Error(w, "所选证书不存在或缺少公钥/私钥内容", http.StatusBadRequest)
					return
				}
				opts.CertID = certRec.ID
				opts.CertPEM = certRec.CertPEM
				opts.KeyPEM = certRec.KeyPEM
				opts.CertTrusted = true
				if opts.SNI == "" && (!hasPrevSpec || prevSpec.SNI == "" || prevSpec.SNI == proxydeploy.DefaultTLSFakeSNI) {
					if derived := deriveSNIFromCertDomains(certRec.Domains, req.Protocol); derived != "" {
						opts.SNI = derived
					}
				}
			}
		}

		var rec storage.ProxyInboundRecord
		if req.Enabled {
			var spec proxydeploy.InboundSpec
			var uri string
			var gErr error
			if !hasPrevSpec || req.Regenerate {
				// Preserve port & non-secret settings when regenerating credentials unless overridden
				if hasPrevSpec && req.Regenerate {
					if opts.Port <= 0 {
						opts.Port = prevSpec.ListenPort
					}
					if opts.SNI == "" {
						opts.SNI = prevSpec.SNI
					}
					if opts.Fingerprint == "" {
						opts.Fingerprint = prevSpec.Fingerprint
					}
					if opts.Method == "" {
						opts.Method = prevSpec.Method
					}
					if opts.WSPath == "" {
						opts.WSPath = prevSpec.WSPath
					}
					if opts.TLSEnabled == nil {
						v := prevSpec.TLSEnabled
						opts.TLSEnabled = &v
					}
					if opts.IgnoreClientBandwidth == nil && prevSpec.IgnoreClientBandwidth != nil {
						v := *prevSpec.IgnoreClientBandwidth
						opts.IgnoreClientBandwidth = &v
					}
					if opts.UpMbps == nil && prevSpec.UpMbps > 0 {
						v := prevSpec.UpMbps
						opts.UpMbps = &v
					}
					if opts.DownMbps == nil && prevSpec.DownMbps > 0 {
						v := prevSpec.DownMbps
						opts.DownMbps = &v
					}
					if opts.Masquerade == nil && prevSpec.Masquerade != "" {
						v := prevSpec.Masquerade
						opts.Masquerade = &v
					}
					if opts.ObfsPassword == nil && prevSpec.ObfsPassword != "" {
						v := prevSpec.ObfsPassword
						opts.ObfsPassword = &v
					}
					if opts.CongestionControl == "" {
						opts.CongestionControl = prevSpec.CongestionControl
					}
					if opts.PortEnd <= 0 && prevSpec.PortEnd > 0 {
						opts.PortEnd = prevSpec.PortEnd
					}
					if opts.TunAddr == "" {
						opts.TunAddr = prevSpec.TunAddr
					}
					if opts.ConnWindow == "" {
						opts.ConnWindow = prevSpec.ConnWindow
					}
					if opts.ObfsPrefix == nil && prevSpec.ObfsPrefix != "" {
						v := prevSpec.ObfsPrefix
						opts.ObfsPrefix = &v
					}
					if opts.TsubasaTransport == "" {
						opts.TsubasaTransport = prevSpec.TsubasaTransport
					}
					if opts.LookSite == nil && prevSpec.LookSite != "" {
						v := prevSpec.LookSite
						opts.LookSite = &v
					}
					if opts.ManageFirewall == nil && prevSpec.ManageFirewall != nil {
						v := *prevSpec.ManageFirewall
						opts.ManageFirewall = &v
					}
					if opts.MaxRate == nil && prevSpec.MaxRate != "" {
						v := prevSpec.MaxRate
						opts.MaxRate = &v
					}
					if opts.ExtraArgs == nil && prevSpec.ExtraArgs != "" {
						v := prevSpec.ExtraArgs
						opts.ExtraArgs = &v
					}
				}
				spec, uri, gErr = proxydeploy.GenerateInboundWithOptions(nodeID, node.Alias, host, req.Protocol, opts)
			} else {
				// Preserve existing UUID/Password/Reality keys while applying updated port/protocol options
				spec, uri, gErr = proxydeploy.ApplyInboundOptions(prevSpec, node.Alias, host, opts)
			}
			if gErr != nil {
				http.Error(w, gErr.Error(), http.StatusBadRequest)
				return
			}
			epFinal := s.resolveProxyInboundEndpoint(*node, spec.ListenPort, req.Protocol)
			finalHost := epFinal.Host
			if finalHost == "" {
				finalHost = "YOUR_SERVER_IP"
			}
			uri = proxydeploy.BuildShareURIWithPort(spec, node.Alias, finalHost, epFinal.Port)
			rec = storage.ProxyInboundRecord{
				ID:         fmt.Sprintf("%s:%s", nodeID, req.Protocol),
				NodeID:     nodeID,
				Protocol:   req.Protocol,
				Tag:        spec.Tag,
				ListenPort: spec.ListenPort,
				ConfigJSON: proxydeploy.MarshalSpecJSON(spec),
				ShareURI:   uri,
				Enabled:    true,
			}
		} else {
			if err == nil {
				rec = *existing
			} else {
				rec = storage.ProxyInboundRecord{
					ID:       fmt.Sprintf("%s:%s", nodeID, req.Protocol),
					NodeID:   nodeID,
					Protocol: req.Protocol,
					Tag:      fmt.Sprintf("%s-%s", nodeID, req.Protocol),
				}
			}
			rec.Enabled = false
		}

		if err := s.store.UpsertProxyInbound(rec); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// Sync public_ports on firewall_policies automatically!
		s.syncProxyFirewallPorts(nodeID)
		_ = s.hub.PushProxyNode(nodeID)
		writeJSON(w, http.StatusOK, rec)
		return
	}
	http.NotFound(w, r)
}

func deriveSNIFromCertDomains(domainsRaw, proto string) string {
	parts := strings.FieldsFunc(domainsRaw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r'
	})
	var wildcardBase string
	for _, p := range parts {
		d := strings.TrimSpace(strings.ToLower(p))
		if d == "" {
			continue
		}
		if !strings.HasPrefix(d, "*.") {
			return d
		}
		if wildcardBase == "" {
			wildcardBase = strings.TrimPrefix(d, "*.")
		}
	}
	if wildcardBase != "" {
		sub := "proxy"
		switch proto {
		case "hysteria2":
			sub = "hy2"
		case "tuic":
			sub = "tuic"
		case "trojan":
			sub = "tr"
		case "anytls":
			sub = "anytls"
		case "vmess_ws":
			sub = "ws"
		}
		return sub + "." + wildcardBase
	}
	return ""
}

func (s *Server) syncProxyFirewallPorts(nodeID string) {
	fp, err := s.store.GetFirewallPolicy(nodeID)
	if err != nil {
		return
	}
	var kept []protocol.FirewallPortRule
	for _, p := range fp.PublicPorts {
		if p.Source != "proxy" {
			kept = append(kept, p)
		}
	}
	inbs, _ := s.store.ListProxyInbounds(nodeID)
	for _, inb := range inbs {
		if !inb.Enabled || inb.ListenPort <= 0 {
			continue
		}
		portEnd := 0
		protoTransport := proxydeploy.TransportForProtocol(inb.Protocol)
		if spec, pErr := proxydeploy.ParseInboundSpec(inb.ConfigJSON); pErr == nil {
			if spec.PortEnd > inb.ListenPort {
				portEnd = spec.PortEnd
			}
			if et := spec.EffectiveTransport(); et != "" {
				protoTransport = et
			}
		}
		kept = append(kept, protocol.FirewallPortRule{
			Proto:   protoTransport,
			Port:    inb.ListenPort,
			PortEnd: portEnd,
			Action:  "accept",
			Source:  "proxy",
			Remark:  inb.Protocol,
		})
	}
	fp.PublicPorts = kept
	_ = s.store.SaveFirewallPolicy(*fp)
	if fp.TakeoverEnabled {
		_ = s.hub.PushFirewallNode(nodeID, false)
	}
}

func (s *Server) handleProxySubscription(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.URL.Path, "/api/proxy/subscription/")
	tok = strings.TrimSpace(strings.Split(tok, "/")[0])
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.subToken)) != 1 {
		if s.guard != nil {
			c := s.guard.ExtractClient(r)
			s.guard.RecordFailure(c, "api", r.Method, r.URL.Path, "订阅 Token 探测失败")
		}
		http.Error(w, "401 Invalid Subscription Token", http.StatusUnauthorized)
		return
	}
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeMap := make(map[string]storage.NodeRecord, len(nodes))
	for _, n := range nodes {
		nodeMap[n.ID] = n
	}
	inbs, _ := s.store.ListProxyInbounds("")
	excludeCN := r.URL.Query().Get("exclude_cn_locked") == "1" || strings.EqualFold(r.URL.Query().Get("exclude_cn_locked"), "true")
	maxRisk, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("max_risk")))
	var items []proxydeploy.SubItem
	for _, inb := range inbs {
		if !inb.Enabled {
			continue
		}
		n := nodeMap[inb.NodeID]
		if excludeCN || maxRisk > 0 {
			if ih := buildIPHealthSummary(n.Profiles, s.cfg.AlertRules.RiskScoreHigh); ih != nil {
				if excludeCN && ih.CNLocked {
					continue
				}
				if maxRisk > 0 && ih.RiskScore > maxRisk {
					continue
				}
			}
		}
		ep := s.resolveProxyInboundEndpoint(n, inb.ListenPort, inb.Protocol)
		host := ep.Host
		if host == "" {
			continue
		}
		spec, err := proxydeploy.ParseInboundSpec(inb.ConfigJSON)
		if err != nil {
			continue
		}
		uri := proxydeploy.BuildShareURIWithPort(spec, n.Alias, host, ep.Port)
		items = append(items, proxydeploy.SubItem{
			NodeAlias:  n.Alias,
			ServerHost: host,
			ServerPort: ep.Port,
			Spec:       spec,
			ShareURI:   uri,
		})
	}
	format := r.URL.Query().Get("format")
	out := proxydeploy.RenderSubscription(items, format)
	if strings.EqualFold(format, "clash") || strings.EqualFold(format, "yaml") {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	_, _ = w.Write([]byte(out))
}
