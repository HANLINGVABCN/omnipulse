package master

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
	"github.com/HANLINGVABCN/omnipulse/internal/proxydeploy"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/sites"
)

const (
	kvSitesCFToken     = "sites_cf_api_token"
	kvSitesACMEAcctKey = "sites_acme_account_key"
)

func maskToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return ""
	}
	if len(tok) <= 8 {
		return "****"
	}
	return tok[:4] + "••••••" + tok[len(tok)-4:]
}

func (s *Server) getSitesCFToken() string {
	v, ok, _ := s.store.GetKV(kvSitesCFToken)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s.decryptSecret(v))
}

func (s *Server) issueCertByDomains(ctx context.Context, domainsRaw, email string) (*sites.IssueCFDNSResult, error) {
	tok := s.getSitesCFToken()
	if tok == "" {
		return nil, fmt.Errorf("尚未配置 Cloudflare API Token：请先在「🔐 证书管理」里填入并保存 Token（只需 Zone:DNS:Edit 权限）")
	}
	doms, err := sites.NormalizeACMEDomains(domainsRaw)
	if err != nil {
		return nil, err
	}
	acctKey, _, _ := s.store.GetKV(kvSitesACMEAcctKey)

	ictx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	res, err := sites.IssueCertViaCloudflareDNS(ictx, sites.IssueCFDNSOptions{
		CFToken:       tok,
		Domains:       doms,
		Email:         email,
		AccountKeyPEM: acctKey,
	})
	if err != nil {
		return nil, err
	}
	if res.AccountKeyPEM != "" && res.AccountKeyPEM != acctKey {
		_ = s.store.SetKV(kvSitesACMEAcctKey, res.AccountKeyPEM)
	}
	return res, nil
}

func (s *Server) issueSiteCFDNSCert(ctx context.Context, nodeID string, rec *protocol.SiteRecord) error {
	st, _ := s.store.GetSiteNodeSettings(nodeID)
	res, err := s.issueCertByDomains(ctx, rec.Domain, st.ACMEEmail)
	if err != nil {
		return err
	}
	rec.CustomCertPEM = res.CertPEM
	rec.CustomKeyPEM = res.KeyPEM
	return nil
}

func (s *Server) listRedactedCerts() []protocol.SiteCertRecord {
	certs, err := s.store.ListSiteCerts()
	if err != nil {
		return []protocol.SiteCertRecord{}
	}
	allSites, _ := s.store.ListSites("")
	useCnt := make(map[string]int)
	for _, st := range allSites {
		if st.CertID != "" {
			useCnt[st.CertID]++
		}
	}
	out := make([]protocol.SiteCertRecord, 0, len(certs))
	for _, c := range certs {
		out = append(out, c.RedactedForAPI(useCnt[c.ID]))
	}
	return out
}

func (s *Server) enrichAndRedactSites(list []protocol.SiteRecord, globalAutoFail2ban bool) []protocol.SiteRecord {
	hydrated := s.hub.hydrateSiteCertRefs(list)
	certMap := make(map[string]protocol.SiteCertRecord)
	if certs, err := s.store.ListSiteCerts(); err == nil {
		for _, c := range certs {
			certMap[c.ID] = c
		}
	}
	out := make([]protocol.SiteRecord, 0, len(hydrated))
	for _, item := range hydrated {
		blk := sites.RenderSingleSiteBlock(item, globalAutoFail2ban, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
		var caps protocol.SiteFormCapabilities
		if strings.TrimSpace(blk) != "" {
			if parsed, c, _, err := sites.InspectSingleSiteBlock(blk, item); err == nil {
				caps = c
				if item.CustomBlockMode && strings.TrimSpace(item.CustomBlock) != "" {
					parsed.ID = item.ID
					parsed.NodeID = item.NodeID
					parsed.Enabled = item.Enabled
					parsed.CustomBlockMode = item.CustomBlockMode
					parsed.CustomBlock = item.CustomBlock
					parsed.CreatedAt = item.CreatedAt
					parsed.UpdatedAt = item.UpdatedAt
					if parsed.CertID != "" {
						if cert, ok := certMap[parsed.CertID]; ok {
							parsed.CertName = cert.Name
							parsed.CustomCertPEM = cert.CertPEM
							parsed.CustomKeyPEM = cert.KeyPEM
							_, _, _, parsed.CustomCertInfo = protocol.ParseCertPEMMeta(cert.CertPEM)
						}
					}
					item = parsed
				}
			}
		}
		red := item.RedactedForAPI()
		red.RenderedBlock = blk
		capsCopy := caps
		red.FormMeta = &capsCopy
		out = append(out, red)
	}
	return out
}

// RunSiteCertAutoRenewLoop periodically checks both shared library certs and legacy site-level cf_dns certs,
// renewing automatically when <= 30 days remain and hot-reloading all referencing nodes.
func (s *Server) RunSiteCertAutoRenewLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(90 * time.Second):
	}
	s.checkAndRenewCFDNSSites(ctx)
	tk := time.NewTicker(6 * time.Hour)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			s.checkAndRenewCFDNSSites(ctx)
		}
	}
}

func (s *Server) checkAndRenewCFDNSSites(ctx context.Context) {
	if s.getSitesCFToken() == "" {
		return
	}
	touchedNodes := make(map[string]bool)
	touchedProxyNodes := make(map[string]bool)

	// 1. Renew shared certificate library entries (source == "cf_dns")
	if certs, err := s.store.ListSiteCerts(); err == nil {
		for _, c := range certs {
			if c.Source != "cf_dns" {
				continue
			}
			doms, err := sites.NormalizeACMEDomains(c.Domains)
			if err != nil {
				continue
			}
			if sites.CertMatchesAndValid(c.CertPEM, doms, sites.CertRenewBeforeDays) {
				continue
			}
			s.logger.Info("auto-renewing shared Cloudflare DNS-01 certificate", "cert_id", c.ID, "domains", c.Domains)
			res, err := s.issueCertByDomains(ctx, c.Domains, "")
			if err != nil {
				s.logger.Warn("auto-renew shared cert failed", "cert_id", c.ID, "domains", c.Domains, "error", err)
				continue
			}
			c.CertPEM = res.CertPEM
			c.KeyPEM = res.KeyPEM
			if err := s.store.UpsertSiteCert(c); err == nil {
				if usedSites, uErr := s.store.ListSitesUsingCert(c.ID); uErr == nil {
					for _, us := range usedSites {
						touchedNodes[us.NodeID] = true
					}
				}
				if allInbs, pErr := s.store.ListProxyInbounds(""); pErr == nil {
					for _, inb := range allInbs {
						if !inb.Enabled {
							continue
						}
						if spec, sErr := proxydeploy.ParseInboundSpec(inb.ConfigJSON); sErr == nil && spec.CertID == c.ID {
							touchedProxyNodes[inb.NodeID] = true
						}
					}
				}
			}
		}
	}

	// 2. Renew any legacy per-site cf_dns certs
	if allSites, err := s.store.ListSites(""); err == nil {
		for _, rec := range allSites {
			if !rec.Enabled || rec.EffectiveTLSMode() != "cf_dns" {
				continue
			}
			doms, err := sites.NormalizeACMEDomains(rec.Domain)
			if err != nil {
				continue
			}
			if sites.CertMatchesAndValid(rec.CustomCertPEM, doms, sites.CertRenewBeforeDays) {
				continue
			}
			s.logger.Info("auto-renewing Cloudflare DNS-01 site certificate", "node_id", rec.NodeID, "site_id", rec.ID, "domain", rec.Domain)
			if err := s.issueSiteCFDNSCert(ctx, rec.NodeID, &rec); err != nil {
				s.logger.Warn("auto-renew site cert failed", "node_id", rec.NodeID, "domain", rec.Domain, "error", err)
				continue
			}
			if err := s.store.UpsertSite(rec); err == nil {
				touchedNodes[rec.NodeID] = true
			}
		}
	}

	for nid := range touchedNodes {
		_ = s.hub.SyncSiteAndFirewall(nid)
	}
	for nid := range touchedProxyNodes {
		_ = s.hub.PushProxyNode(nid)
	}
}

func (s *Server) handleSitesCFToken(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tok := s.getSitesCFToken()
		writeJSON(w, http.StatusOK, map[string]any{
			"configured": tok != "",
			"masked":     maskToken(tok),
		})
	case http.MethodPost, http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		var req struct {
			Token string `json:"token"`
			Clear bool   `json:"clear"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if req.Clear {
			_ = s.store.SetKV(kvSitesCFToken, "")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "configured": false, "masked": ""})
			return
		}
		tok := strings.TrimSpace(req.Token)
		if tok == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Cloudflare API Token 不能为空"})
			return
		}
		vCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		zones, st, err := sites.NewCFClient(tok).VerifyToken(vCtx)
		cancel()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Cloudflare Token 校验失败: " + err.Error()})
			return
		}
		if err := s.store.SetKV(kvSitesCFToken, s.encryptSecret(tok)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"configured": true,
			"masked":     maskToken(tok),
			"status":     st,
			"zones":      zones,
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSitesCFTokenReveal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	tok := s.getSitesCFToken()
	if tok == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "尚未保存 Cloudflare API Token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": tok})
}

func (s *Server) handleSitesCFTokenTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		tok = s.getSitesCFToken()
	}
	if tok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "尚未输入或保存 Cloudflare API Token"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	zones, st, err := sites.NewCFClient(tok).VerifyToken(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
		"zones":  zones,
	})
}

// handleSitesCerts manages the shared cluster certificate library (Cloudflare DNS-01 wildcards/domains + manual PEM imports).
func (s *Server) handleSitesCerts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"items": s.listRedactedCerts()})
	case http.MethodPost, http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
		var req struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Domains string `json:"domains"`
			Source  string `json:"source"` // cf_dns | manual
			Email   string `json:"email"`
			CertPEM string `json:"cert_pem"`
			KeyPEM  string `json:"key_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		src := strings.ToLower(strings.TrimSpace(req.Source))
		if src == "" {
			src = "cf_dns"
		}
		if src != "cf_dns" && src != "manual" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "不支持的证书来源: " + req.Source})
			return
		}
		id := strings.TrimSpace(req.ID)
		if id == "" {
			hx, _ := security.GenerateSecretHex(8)
			if len(hx) > 16 {
				hx = hx[:16]
			}
			id = hx
		}
		rec := protocol.SiteCertRecord{
			ID:      id,
			Name:    strings.TrimSpace(req.Name),
			Domains: strings.TrimSpace(req.Domains),
			Source:  src,
		}
		if src == "cf_dns" {
			doms, err := sites.NormalizeACMEDomains(req.Domains)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			rec.Domains = strings.Join(doms, ", ")
			if rec.Name == "" {
				rec.Name = doms[0]
			}
			res, err := s.issueCertByDomains(r.Context(), rec.Domains, strings.TrimSpace(req.Email))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "申请证书失败: " + err.Error()})
				return
			}
			rec.CertPEM = res.CertPEM
			rec.KeyPEM = res.KeyPEM
		} else {
			certPEM := strings.TrimSpace(req.CertPEM)
			keyPEM := strings.TrimSpace(req.KeyPEM)
			if certPEM == "" || keyPEM == "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "手动导入必须同时提供证书公钥 PEM 和私钥 KEY"})
				return
			}
			if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "证书与私钥格式错误或不匹配: " + err.Error()})
				return
			}
			rec.CertPEM = certPEM
			rec.KeyPEM = keyPEM
			if rec.Domains == "" {
				_, _, _, sum := protocol.ParseCertPEMMeta(certPEM)
				rec.Domains = strings.Split(sum, "（")[0]
			}
			if rec.Name == "" {
				rec.Name = rec.Domains
			}
		}
		if err := s.store.UpsertSiteCert(rec); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		// If updating an existing cert, hot-reload all nodes using it
		if usedSites, err := s.store.ListSitesUsingCert(rec.ID); err == nil {
			seen := make(map[string]bool)
			for _, us := range usedSites {
				if !seen[us.NodeID] {
					seen[us.NodeID] = true
					_ = s.hub.SyncSiteAndFirewall(us.NodeID)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": rec.RedactedForAPI(0)})

	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少证书 id"})
			return
		}
		if used, err := s.store.ListSitesUsingCert(id); err == nil && len(used) > 0 {
			names := make([]string, 0, len(used))
			for _, u := range used {
				names = append(names, u.Domain)
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("该证书正被 %d 个网站使用（%s），请先在站点里更换证书后再删除", len(used), strings.Join(names, "、")),
			})
			return
		}
		if err := s.store.DeleteSiteCert(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSitesCertRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少证书 id"})
		return
	}
	c, err := s.store.GetSiteCert(req.ID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未找到该证书"})
		return
	}
	if c.Source != "cf_dns" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "仅 Cloudflare DNS-01 自动证书支持一键续期，手动导入证书请重新导入替换"})
		return
	}
	res, err := s.issueCertByDomains(r.Context(), c.Domains, "")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "续期失败: " + err.Error()})
		return
	}
	c.CertPEM = res.CertPEM
	c.KeyPEM = res.KeyPEM
	if err := s.store.UpsertSiteCert(*c); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	reloaded := 0
	if used, err := s.store.ListSitesUsingCert(c.ID); err == nil {
		seen := make(map[string]bool)
		for _, u := range used {
			if !seen[u.NodeID] {
				seen[u.NodeID] = true
				_ = s.hub.SyncSiteAndFirewall(u.NodeID)
				reloaded++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"cert":           c.RedactedForAPI(0),
		"reloaded_nodes": reloaded,
	})
}

// handleSitesRenderBlock renders a single site's Caddyfile strictly from the submitted form fields.
func (s *Server) handleSitesRenderBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID string              `json:"node_id"`
		Site   protocol.SiteRecord `json:"site"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	st, _ := s.store.GetSiteNodeSettings(req.NodeID)
	rec := req.Site
	if rec.ID != "" && req.NodeID != "" {
		if existing, err := s.store.GetSite(req.NodeID, rec.ID); err == nil {
			if rec.BasicAuthUser != "" && rec.BasicAuthHash == "" {
				rec.BasicAuthHash = existing.BasicAuthHash
			}
			if rec.EffectiveTLSMode() != "cert_ref" {
				if strings.TrimSpace(rec.CustomCertPEM) == "" {
					rec.CustomCertPEM = existing.CustomCertPEM
				}
				if strings.TrimSpace(rec.CustomKeyPEM) == "" {
					rec.CustomKeyPEM = existing.CustomKeyPEM
				}
			}
		}
	}
	if rec.BasicAuthUser != "" && rec.BasicAuthPass != "" {
		if h, err := bcrypt.GenerateFromPassword([]byte(rec.BasicAuthPass), bcrypt.DefaultCost); err == nil {
			rec.BasicAuthHash = string(h)
		}
	}
	if rec.CertID != "" {
		if c, err := s.store.GetSiteCert(rec.CertID); err == nil {
			rec.CustomCertPEM = c.CertPEM
			rec.CustomKeyPEM = c.KeyPEM
		}
	}
	blk := sites.RenderSingleSiteFormBlock(rec, st.AutoFail2ban, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "block": blk})
}

// handleSitesParseBlock parses a manual single-site Caddyfile block back into structured form fields.
func (s *Server) handleSitesParseBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Block string              `json:"block"`
		Base  protocol.SiteRecord `json:"base"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	parsed, caps, warns, err := sites.InspectSingleSiteBlock(req.Block, req.Base)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if parsed.CertID != "" {
		if c, cErr := s.store.GetSiteCert(parsed.CertID); cErr == nil {
			parsed.CertName = c.Name
			parsed.CustomCertPEM = c.CertPEM
			parsed.CustomKeyPEM = c.KeyPEM
			_, _, _, parsed.CustomCertInfo = protocol.ParseCertPEMMeta(c.CertPEM)
		}
	}
	red := parsed.RedactedForAPI()
	red.FormMeta = &caps
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"site":         red,
		"capabilities": caps,
		"warnings":     warns,
	})
}

// handleSitesInspectBlock extracts structured basic fields & non-conflicting capabilities from a site Caddyfile block.
func (s *Server) handleSitesInspectBlock(w http.ResponseWriter, r *http.Request) {
	s.handleSitesParseBlock(w, r)
}

// handleSitesPatchBlock surgically applies structured form fields onto an existing single-site Caddyfile block
// without clobbering unknown directives, reverse_proxy subdirectives, multi-route handle blocks, or comments.
func (s *Server) handleSitesPatchBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		NodeID        string `json:"node_id"`
		ExistingBlock string `json:"existing_block"`
		Site          struct {
			protocol.SiteRecord
			ExtraDirectives *string `json:"extra_directives"`
		} `json:"site"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	st, _ := s.store.GetSiteNodeSettings(req.NodeID)
	rec := req.Site.SiteRecord
	if req.Site.ExtraDirectives != nil {
		rec.ExtraDirectives = *req.Site.ExtraDirectives
	} else if strings.TrimSpace(req.ExistingBlock) != "" {
		if baseParsed, _, _, err := sites.InspectSingleSiteBlock(req.ExistingBlock, rec); err == nil {
			rec.ExtraDirectives = baseParsed.ExtraDirectives
		}
	}
	if rec.ID != "" && req.NodeID != "" {
		if existing, err := s.store.GetSite(req.NodeID, rec.ID); err == nil {
			if rec.BasicAuthUser != "" && rec.BasicAuthHash == "" {
				rec.BasicAuthHash = existing.BasicAuthHash
			}
			if rec.EffectiveTLSMode() != "cert_ref" {
				if strings.TrimSpace(rec.CustomCertPEM) == "" {
					rec.CustomCertPEM = existing.CustomCertPEM
				}
				if strings.TrimSpace(rec.CustomKeyPEM) == "" {
					rec.CustomKeyPEM = existing.CustomKeyPEM
				}
			}
		}
	}
	if rec.BasicAuthUser != "" && rec.BasicAuthPass != "" {
		if h, err := bcrypt.GenerateFromPassword([]byte(rec.BasicAuthPass), bcrypt.DefaultCost); err == nil {
			rec.BasicAuthHash = string(h)
		}
	}
	if rec.CertID != "" {
		if c, err := s.store.GetSiteCert(rec.CertID); err == nil {
			rec.CertName = c.Name
			rec.CustomCertPEM = c.CertPEM
			rec.CustomKeyPEM = c.KeyPEM
		}
	}
	patched, err := sites.PatchSingleSiteBlockFromForm(req.ExistingBlock, rec, st.AutoFail2ban, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	parsed, caps, warns, _ := sites.InspectSingleSiteBlock(patched, rec)
	if parsed.CertID != "" && parsed.CertName == "" {
		if c, cErr := s.store.GetSiteCert(parsed.CertID); cErr == nil {
			parsed.CertName = c.Name
			parsed.CustomCertPEM = c.CertPEM
			parsed.CustomKeyPEM = c.KeyPEM
			_, _, _, parsed.CustomCertInfo = protocol.ParseCertPEMMeta(c.CertPEM)
		}
	}
	red := parsed.RedactedForAPI()
	red.RenderedBlock = patched
	red.FormMeta = &caps
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"block":        patched,
		"site":         red,
		"capabilities": caps,
		"warnings":     warns,
	})
}

func (s *Server) handleSitesOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodes, err := s.store.ListNodes(s.cfg.TenantID, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type siteNodeView struct {
		NodeID             string                            `json:"node_id"`
		Alias              string                            `json:"alias"`
		Online             bool                              `json:"online"`
		ProtectedLock      bool                              `json:"protected_lock"`
		Capabilities       protocol.NodeCapabilities         `json:"capabilities"`
		NodeRole           string                            `json:"node_role,omitempty"`
		PlatformEnv        string                            `json:"platform_env,omitempty"`
		ModuleSupport      map[string]protocol.ModuleSupport `json:"module_support,omitempty"`
		SysMetrics         *protocol.SysMetrics              `json:"sys_metrics,omitempty"`
		PublicIPv4         string                            `json:"public_ipv4"`
		PublicIPv6         string                      `json:"public_ipv6"`
		Settings           protocol.SiteNodeSettings   `json:"settings"`
		Sites              []protocol.SiteRecord       `json:"sites"`
		Runtime            *protocol.SiteRuntimeStatus `json:"runtime,omitempty"`
		FirewallTakeover   bool                        `json:"firewall_takeover"`
		StrictWhitelist    bool                        `json:"strict_whitelist"`
		StrictExemptPorts  []protocol.FirewallPortRule `json:"strict_exempt_ports,omitempty"`
		RenderedCaddyfile  string                      `json:"rendered_caddyfile"`
		GeneratedCaddyfile string                      `json:"generated_caddyfile"`
	}
	out := make([]siteNodeView, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		st, _ := s.store.GetSiteNodeSettings(n.ID)
		list, _ := s.store.ListSites(n.ID)
		snap := s.hub.NodeRuntime(n.ID)
		fp, _ := s.store.GetFirewallPolicy(n.ID)
		fwTake := fp != nil && fp.TakeoverEnabled
		fwStrict := fp != nil && fp.StrictWhitelist
		var strictPorts []protocol.FirewallPortRule
		if fp != nil {
			strictPorts = s.hub.EffectiveStrictExemptPorts(n.ID, fp.StrictExemptPorts)
		}
		cfg := s.hub.buildSiteAgentConfig(n.ID)
		generated := ""
		if cfg != nil {
			genCfg := *cfg
			genCfg.CustomCaddyfileMode = false
			generated = sites.RenderCaddyfile(genCfg, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
		}
		rendered := ""
		if snap.Sites != nil && strings.TrimSpace(snap.Sites.RenderedCaddyfile) != "" {
			rendered = snap.Sites.RenderedCaddyfile
		} else if cfg != nil {
			rendered = sites.RenderCaddyfile(*cfg, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
		}
		out = append(out, siteNodeView{
			NodeID:             n.ID,
			Alias:              n.Alias,
			Online:             s.hub.IsNodeOnline(n.ID),
			ProtectedLock:      n.ProtectedLock,
			Capabilities:       n.Capabilities,
			NodeRole:           n.NodeRole,
			PlatformEnv:        protocol.EffectivePlatformEnv(n.SysMetrics),
			ModuleSupport:      n.ModuleSupport,
			SysMetrics:         n.SysMetrics,
			PublicIPv4:         n.PublicIPv4,
			PublicIPv6:         n.PublicIPv6,
			Settings:           st,
			Sites:              s.enrichAndRedactSites(list, st.AutoFail2ban),
			Runtime:            snap.Sites,
			FirewallTakeover:   fwTake,
			StrictWhitelist:    fwStrict,
			StrictExemptPorts:  strictPorts,
			RenderedCaddyfile:  rendered,
			GeneratedCaddyfile: generated,
		})
	}
	cfTok := s.getSitesCFToken()
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":               out,
		"certs":               s.listRedactedCerts(),
		"cf_token_configured": cfTok != "",
		"cf_token_masked":     maskToken(cfTok),
	})
}

func (s *Server) collectTempCertsForValidation(candList []protocol.SiteRecord) map[string]sites.TempCertPair {
	tempCerts := make(map[string]sites.TempCertPair)
	hydrated := s.hub.hydrateSiteCertRefs(candList)
	for _, cs := range hydrated {
		if cs.Enabled && strings.TrimSpace(cs.CustomCertPEM) != "" && strings.TrimSpace(cs.CustomKeyPEM) != "" {
			key := sites.CertFileBaseForSite(cs)
			tempCerts[key] = sites.TempCertPair{
				CertPEM: cs.CustomCertPEM,
				KeyPEM:  cs.CustomKeyPEM,
			}
		}
	}
	// Also include all shared certs in case a custom Caddyfile references cert_<id>.crt directly!
	if allCerts, err := s.store.ListSiteCerts(); err == nil {
		for _, c := range allCerts {
			if strings.TrimSpace(c.CertPEM) != "" && strings.TrimSpace(c.KeyPEM) != "" {
				key := "cert_" + sites.SafeCertFileBase(c.ID)
				tempCerts[key] = sites.TempCertPair{
					CertPEM: c.CertPEM,
					KeyPEM:  c.KeyPEM,
				}
			}
		}
	}
	return tempCerts
}

func (s *Server) handleSitesNodeAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/sites/nodes/")
	parts := strings.SplitN(rest, "/", 2)
	if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
		http.Error(w, "invalid sites path", http.StatusBadRequest)
		return
	}
	nodeID := strings.TrimSpace(parts[0])
	sub := strings.Trim(parts[1], "/")

	switch sub {
	case "settings":
		switch r.Method {
		case http.MethodGet:
			st, err := s.store.GetSiteNodeSettings(nodeID)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, st)
		case http.MethodPost, http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var req protocol.SiteNodeSettings
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
				return
			}
			req.NodeID = nodeID
			req = req.Normalized()
			if !req.CustomCaddyfileMode {
				if err := sites.CheckGlobalEngineSettings(req.DisableHTTP3, req.GlobalDirectives); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
					return
				}
			}
			if s.hub.IsNodeOnline(nodeID) {
				snap := s.hub.NodeRuntime(nodeID)
				curList, _ := s.store.ListSites(nodeID)
				if req.CustomCaddyfileMode && strings.TrimSpace(req.CustomCaddyfile) != "" {
					vCtx, vCancel := context.WithTimeout(r.Context(), 25*time.Second)
					_, vErr := s.callNodeJSONRPC(vCtx, nodeID, "sites", "validate", map[string]any{
						"caddyfile":  req.CustomCaddyfile,
						"temp_certs": s.collectTempCertsForValidation(curList),
					})
					vCancel()
					if vErr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": vErr.Error()})
						return
					}
				} else if !req.CustomCaddyfileMode && snap.Sites != nil && snap.Sites.CaddyInstalled && (strings.TrimSpace(req.GlobalDirectives) != "" || req.DisableHTTP3 || req.Enabled) {
					candHydrated := s.hub.hydrateSiteCertRefs(curList)
					candCfg := protocol.SiteAgentConfig{
						Enabled:          true,
						HTTPPort:         req.HTTPPort,
						HTTPSPort:        req.HTTPSPort,
						ACMEEmail:        req.ACMEEmail,
						AutoFail2ban:     req.AutoFail2ban,
						DisableHTTP3:     req.DisableHTTP3,
						PassRealIP:       req.PassRealIP,
						GlobalDirectives: req.GlobalDirectives,
						Sites:            candHydrated,
					}
					rendered := sites.RenderCaddyfile(candCfg, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
					vCtx, vCancel := context.WithTimeout(r.Context(), 25*time.Second)
					_, vErr := s.callNodeJSONRPC(vCtx, nodeID, "sites", "validate", map[string]any{
						"caddyfile":  rendered,
						"temp_certs": s.collectTempCertsForValidation(curList),
					})
					vCancel()
					if vErr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": vErr.Error()})
						return
					}
				}
			}
			if err := s.store.UpsertSiteNodeSettings(req); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			pushErr := s.hub.SyncSiteAndFirewall(nodeID)
			resp := map[string]any{"ok": true, "settings": req}
			if pushErr != nil {
				resp["warn"] = pushErr.Error()
			}
			writeJSON(w, http.StatusOK, resp)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}

	case "global-sync":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		var req struct {
			Caddyfile string `json:"caddyfile"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		curSt, _ := s.store.GetSiteNodeSettings(nodeID)
		curSites, _ := s.store.ListSites(nodeID)
		syncRes, err := sites.ParseGlobalCaddyfile(req.Caddyfile, curSt, curSites)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		// Ensure all referenced shared certs exist and assign IDs to brand-new sites
		for i := range syncRes.Sites {
			rec := &syncRes.Sites[i]
			if rec.TLSMode == "cert_ref" && rec.CertID != "" {
				if _, cErr := s.store.GetSiteCert(rec.CertID); cErr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": fmt.Sprintf("站点 %s 引用的证书库记录 %s 不存在，请检查 tls 路径", rec.Domain, rec.CertID)})
					return
				}
			}
			if strings.TrimSpace(rec.ID) == "" {
				hexID, _ := security.GenerateSecretHex(6)
				rec.ID = "site-" + hexID
			}
		}
		if len(syncRes.Sites) > 0 || curSt.Enabled {
			syncRes.Settings.Enabled = true
		}
		syncRes.Settings.CustomCaddyfileMode = false
		syncRes.Settings.CustomCaddyfile = ""

		candSites := make([]protocol.SiteRecord, 0, len(syncRes.Sites)+len(syncRes.KeptDisabled))
		candSites = append(candSites, syncRes.Sites...)
		candSites = append(candSites, syncRes.KeptDisabled...)
		candHydrated := s.hub.hydrateSiteCertRefs(candSites)
		candCfg := protocol.SiteAgentConfig{
			Enabled:          syncRes.Settings.Enabled,
			HTTPPort:         syncRes.Settings.HTTPPort,
			HTTPSPort:        syncRes.Settings.HTTPSPort,
			ACMEEmail:        syncRes.Settings.ACMEEmail,
			AutoFail2ban:     syncRes.Settings.AutoFail2ban,
			DisableHTTP3:     syncRes.Settings.DisableHTTP3,
			PassRealIP:       syncRes.Settings.PassRealIP,
			GlobalDirectives: syncRes.Settings.GlobalDirectives,
			Sites:            candHydrated,
		}
		rendered := sites.RenderCaddyfile(candCfg, "/var/lib/omnipulse", sites.DefaultAccessLogPath)

		if s.hub.IsNodeOnline(nodeID) {
			snap := s.hub.NodeRuntime(nodeID)
			if snap.Sites != nil && snap.Sites.CaddyInstalled {
				vCtx, vCancel := context.WithTimeout(r.Context(), 25*time.Second)
				_, vErr := s.callNodeJSONRPC(vCtx, nodeID, "sites", "validate", map[string]any{
					"caddyfile":  rendered,
					"temp_certs": s.collectTempCertsForValidation(candSites),
				})
				vCancel()
				if vErr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": vErr.Error()})
					return
				}
			}
		}

		if err := s.store.UpsertSiteNodeSettings(syncRes.Settings); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		for _, rec := range syncRes.Sites {
			if err := s.store.UpsertSite(rec); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		for _, delID := range syncRes.DeletedSiteIDs {
			if err := s.store.DeleteSite(nodeID, delID); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		pushErr := s.hub.SyncSiteAndFirewall(nodeID)
		resp := map[string]any{
			"ok":                  true,
			"settings":            syncRes.Settings,
			"sites_count":         len(syncRes.Sites),
			"deleted_count":       len(syncRes.DeletedSiteIDs),
			"kept_disabled_count": len(syncRes.KeptDisabled),
			"rendered_caddyfile":  rendered,
			"warnings":            syncRes.Warnings,
		}
		if pushErr != nil {
			resp["warn"] = pushErr.Error()
		}
		writeJSON(w, http.StatusOK, resp)

	case "sites":
		switch r.Method {
		case http.MethodGet:
			list, err := s.store.ListSites(nodeID)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			st, _ := s.store.GetSiteNodeSettings(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{"items": s.enrichAndRedactSites(list, st.AutoFail2ban)})
		case http.MethodPost, http.MethodPut:
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			var reqBody struct {
				protocol.SiteRecord
				PatchFromForm   bool    `json:"patch_from_form"`
				ExtraDirectives *string `json:"extra_directives"`
			}
			if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
				return
			}
			req := reqBody.SiteRecord
			if reqBody.ExtraDirectives != nil {
				req.ExtraDirectives = *reqBody.ExtraDirectives
			}
			req.NodeID = nodeID
			if strings.TrimSpace(req.Type) == "" {
				req.Type = "proxy"
			}
			var existing *protocol.SiteRecord
			if strings.TrimSpace(req.ID) != "" {
				existing, _ = s.store.GetSite(nodeID, req.ID)
			}

			// Preserve existing block on lightweight list toggles when CustomBlock was omitted
			if existing != nil && existing.CustomBlockMode && strings.TrimSpace(req.CustomBlock) == "" && !reqBody.PatchFromForm {
				req.CustomBlockMode = true
				req.CustomBlock = existing.CustomBlock
			}

			// Preserve existing secrets on edit when left blank.
			req.TLSMode = req.EffectiveTLSMode()
			req.AutoHTTPS = req.TLSMode == "auto"
			if req.TLSMode == "cert_ref" {
				req.CustomCertPEM = ""
				req.CustomKeyPEM = ""
				if _, cErr := s.store.GetSiteCert(req.CertID); cErr != nil && !req.CustomBlockMode {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "所选证书库记录不存在，请重新选择或前往「🔐 证书管理」申请"})
					return
				}
			} else if req.TLSMode == "custom" || req.TLSMode == "cf_dns" {
				req.CertID = ""
				if existing != nil {
					if strings.TrimSpace(req.CustomCertPEM) == "" {
						req.CustomCertPEM = existing.CustomCertPEM
					}
					if strings.TrimSpace(req.CustomKeyPEM) == "" {
						req.CustomKeyPEM = existing.CustomKeyPEM
					}
				}
			} else {
				req.CertID = ""
				req.CustomCertPEM = ""
				req.CustomKeyPEM = ""
			}

			req.BasicAuthUser = strings.TrimSpace(req.BasicAuthUser)
			if req.BasicAuthUser == "" {
				req.BasicAuthHash = ""
				req.BasicAuthPass = ""
			} else if strings.TrimSpace(req.BasicAuthPass) != "" {
				hashed, hErr := bcrypt.GenerateFromPassword([]byte(req.BasicAuthPass), bcrypt.DefaultCost)
				if hErr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "密码加密失败: " + hErr.Error()})
					return
				}
				req.BasicAuthHash = string(hashed)
				req.BasicAuthPass = ""
			} else if existing != nil && existing.BasicAuthHash != "" {
				req.BasicAuthHash = existing.BasicAuthHash
			}

			stCur, _ := s.store.GetSiteNodeSettings(nodeID)
			certIssued := false

			// Auto-issue Let's Encrypt cert via Cloudflare DNS-01 if legacy site-level cf_dns mode is chosen
			if (reqBody.PatchFromForm || !req.CustomBlockMode) && req.TLSMode == "cf_dns" && req.Enabled {
				doms, dErr := sites.NormalizeACMEDomains(req.Domain)
				if dErr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": dErr.Error()})
					return
				}
				if !sites.CertMatchesAndValid(req.CustomCertPEM, doms, sites.CertRenewBeforeDays) || strings.TrimSpace(req.CustomKeyPEM) == "" {
					if err := s.issueSiteCFDNSCert(r.Context(), nodeID, &req); err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "Cloudflare DNS-01 申请证书失败: " + err.Error()})
						return
					}
					certIssued = true
				}
			}

			// Unified single-source-of-truth reconciliation:
			// 1) PatchFromForm: surgically patch existing Caddyfile block with form edits (preserving all complex rules).
			// 2) Direct config block save: parse canonical Caddyfile block to keep SQLite metadata & CertID synced.
			if reqBody.PatchFromForm {
				baseBlk := strings.TrimSpace(req.CustomBlock)
				if baseBlk == "" && existing != nil {
					baseBlk = sites.RenderSingleSiteBlock(*existing, stCur.AutoFail2ban, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
				}
				if baseBlk == "" {
					// Brand-new site built from form: validate full form record before generating block
					req.CustomBlockMode = false
					if err := protocol.ValidateSiteRecord(req); err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
				} else {
					// Existing/edited block: validate only the unlocked form fields so complex routes never conflict
					baseParsed, caps, _, iErr := sites.InspectSingleSiteBlock(baseBlk, req)
					if iErr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "配置文件解析失败: " + iErr.Error()})
						return
					}
					if !caps.BasicAuthLocked && req.BasicAuthUser != "" && req.BasicAuthPass == "" && req.BasicAuthHash == "" && baseParsed.BasicAuthHash != "" {
						req.BasicAuthHash = baseParsed.BasicAuthHash
					}
					if reqBody.ExtraDirectives == nil {
						req.ExtraDirectives = baseParsed.ExtraDirectives
					}
					valRec := req
					valRec.CustomBlockMode = false
					if caps.RoutingLocked {
						valRec.Type = "proxy"
						valRec.Upstream = "127.0.0.1:80"
					}
					if caps.BasicAuthLocked {
						valRec.BasicAuthUser = ""
						valRec.BasicAuthHash = ""
						valRec.BasicAuthPass = ""
					}
					if err := protocol.ValidateSiteRecord(valRec); err != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
				}
				if strings.TrimSpace(req.ID) == "" {
					hexID, _ := security.GenerateSecretHex(6)
					req.ID = "site-" + hexID
				}
				// Hydrate cert PEM temporarily when rendering/patching
				patchRec := req
				if patchRec.CertID != "" {
					if c, cErr := s.store.GetSiteCert(patchRec.CertID); cErr == nil {
						patchRec.CustomCertPEM = c.CertPEM
						patchRec.CustomKeyPEM = c.KeyPEM
					}
				}
				patched, pErr := sites.PatchSingleSiteBlockFromForm(baseBlk, patchRec, stCur.AutoFail2ban, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
				if pErr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "同步表单到配置文件失败: " + pErr.Error()})
					return
				}
				req.CustomBlock = patched
				req.CustomBlockMode = true
			}

			if req.CustomBlockMode && strings.TrimSpace(req.CustomBlock) != "" {
				parsed, _, _, pErr := sites.InspectSingleSiteBlock(req.CustomBlock, req)
				if pErr != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "配置文件解析失败: " + pErr.Error()})
					return
				}
				// Sync extracted structured metadata from canonical config block into DB columns
				req.Domain = parsed.Domain
				if strings.TrimSpace(parsed.Type) != "" {
					req.Type = parsed.Type
				}
				req.Upstream = parsed.Upstream
				req.RootDir = parsed.RootDir
				req.TLSMode = parsed.EffectiveTLSMode()
				req.AutoHTTPS = req.TLSMode == "auto"
				req.CertID = parsed.CertID
				req.EncodeGzip = parsed.EncodeGzip
				req.AutoFail2ban = parsed.AutoFail2ban
				req.UpstreamInsecure = parsed.UpstreamInsecure
				req.MaxBodyMB = parsed.MaxBodyMB
				req.SPAFallback = parsed.SPAFallback
				req.DirBrowse = parsed.DirBrowse
				req.BasicAuthUser = parsed.BasicAuthUser
				req.BasicAuthHash = parsed.BasicAuthHash
				req.ExtraDirectives = parsed.ExtraDirectives
				if strings.TrimSpace(req.Remark) == "" && strings.TrimSpace(parsed.Remark) != "" {
					req.Remark = parsed.Remark
				}
				if (req.TLSMode == "custom" || req.TLSMode == "cf_dns") && existing != nil {
					if strings.TrimSpace(req.CustomCertPEM) == "" {
						req.CustomCertPEM = existing.CustomCertPEM
					}
					if strings.TrimSpace(req.CustomKeyPEM) == "" {
						req.CustomKeyPEM = existing.CustomKeyPEM
					}
				}
				if req.TLSMode == "cert_ref" && req.CertID != "" {
					if _, cErr := s.store.GetSiteCert(req.CertID); cErr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "配置引用的证书库记录不存在，请检查 tls 路径或重新选择证书"})
						return
					}
				}
			}

			if err := protocol.ValidateSiteRecord(req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if strings.TrimSpace(req.ID) == "" {
				hexID, _ := security.GenerateSecretHex(6)
				req.ID = "site-" + hexID
			}

			if req.Enabled && s.hub.IsNodeOnline(nodeID) {
				snap := s.hub.NodeRuntime(nodeID)
				if snap.Sites != nil && !snap.Sites.CaddyInstalled {
					writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "当前节点尚未安装 Caddy，请先点击页面上的「⬇ 安装 Caddy」后再创建网站"})
					return
				}
				st, _ := s.store.GetSiteNodeSettings(nodeID)
				if !st.CustomCaddyfileMode && snap.Sites != nil && snap.Sites.CaddyInstalled {
					curList, _ := s.store.ListSites(nodeID)
					candList := make([]protocol.SiteRecord, 0, len(curList)+1)
					replaced := false
					for _, cur := range curList {
						if cur.ID == req.ID {
							candList = append(candList, req)
							replaced = true
						} else {
							candList = append(candList, cur)
						}
					}
					if !replaced {
						candList = append(candList, req)
					}
					candHydrated := s.hub.hydrateSiteCertRefs(candList)
					candCfg := protocol.SiteAgentConfig{
						Enabled:          true,
						HTTPPort:         st.HTTPPort,
						HTTPSPort:        st.HTTPSPort,
						ACMEEmail:        st.ACMEEmail,
						AutoFail2ban:     st.AutoFail2ban,
						DisableHTTP3:     st.DisableHTTP3,
						PassRealIP:       st.PassRealIP,
						GlobalDirectives: st.GlobalDirectives,
						Sites:            candHydrated,
					}
					rendered := sites.RenderCaddyfile(candCfg, "/var/lib/omnipulse", sites.DefaultAccessLogPath)
					vCtx, vCancel := context.WithTimeout(r.Context(), 20*time.Second)
					_, vErr := s.callNodeJSONRPC(vCtx, nodeID, "sites", "validate", map[string]any{
						"caddyfile":  rendered,
						"temp_certs": s.collectTempCertsForValidation(candList),
					})
					vCancel()
					if vErr != nil {
						writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": vErr.Error()})
						return
					}
				}
			}

			st, _ := s.store.GetSiteNodeSettings(nodeID)
			if req.Enabled && !st.Enabled {
				st.Enabled = true
				_ = s.store.UpsertSiteNodeSettings(st)
			}
			if err := s.store.UpsertSite(req); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			pushErr := s.hub.SyncSiteAndFirewall(nodeID)
			hydratedOne := s.enrichAndRedactSites([]protocol.SiteRecord{req}, st.AutoFail2ban)
			resp := map[string]any{"ok": true, "site": hydratedOne[0], "cert_issued": certIssued}
			if pushErr != nil {
				resp["warn"] = pushErr.Error()
			}
			writeJSON(w, http.StatusOK, resp)
		case http.MethodDelete:
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			if id == "" {
				http.Error(w, "id required", http.StatusBadRequest)
				return
			}
			if err := s.store.DeleteSite(nodeID, id); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			_ = s.hub.SyncSiteAndFirewall(nodeID)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}

	case "sites/issue-cert":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少站点 id"})
			return
		}
		rec, err := s.store.GetSite(nodeID, strings.TrimSpace(req.ID))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未找到该站点"})
			return
		}
		rec.TLSMode = "cf_dns"
		rec.AutoHTTPS = false
		rec.CertID = ""
		if err := s.issueSiteCFDNSCert(r.Context(), nodeID, rec); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := s.store.UpsertSite(*rec); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = s.hub.SyncSiteAndFirewall(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"site":      rec.RedactedForAPI(),
			"cert_info": protocol.SummarizeCertPEM(rec.CustomCertPEM),
		})

	case "diagnose":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		siteID := strings.TrimSpace(r.URL.Query().Get("id"))
		if siteID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少站点 id"})
			return
		}
		rec, err := s.store.GetSite(nodeID, siteID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "未找到该站点"})
			return
		}
		hydrated := s.hub.hydrateSiteCertRefs([]protocol.SiteRecord{*rec})
		st, _ := s.store.GetSiteNodeSettings(nodeID)
		node, _ := s.store.GetNodeByID(s.cfg.TenantID, nodeID)
		fp, _ := s.store.GetFirewallPolicy(nodeID)
		strictWL := fp != nil && fp.StrictWhitelist
		strictOpen := true
		if strictWL {
			exempt := s.hub.EffectiveStrictExemptPorts(nodeID, fp.StrictExemptPorts)
			hasPort := func(p int) bool {
				for _, r := range exempt {
					end := r.PortEnd
					if end < r.Port {
						end = r.Port
					}
					if p >= r.Port && p <= end {
						return true
					}
				}
				return false
			}
			if !hasPort(st.HTTPPort) {
				strictOpen = false
			}
			if hydrated[0].EffectiveTLSMode() != "off" && st.HTTPSPort != st.HTTPPort && !hasPort(st.HTTPSPort) {
				strictOpen = false
			}
		}
		diagReq := sites.DiagnoseRequest{
			Site:            hydrated[0],
			HTTPPort:        st.HTTPPort,
			HTTPSPort:       st.HTTPSPort,
			StrictWhitelist: strictWL,
			StrictPortsOpen: strictOpen,
		}
		if node != nil {
			diagReq.NodeIPv4 = node.PublicIPv4
			diagReq.NodeIPv6 = node.PublicIPv6
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		raw, rpcErr := s.callNodeJSONRPC(ctx, nodeID, "sites", "diagnose", diagReq)
		if rpcErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": rpcErr.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case "validate":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Caddyfile string `json:"caddyfile"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		curList, _ := s.store.ListSites(nodeID)
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "sites", "validate", map[string]any{
			"caddyfile":  req.Caddyfile,
			"temp_certs": s.collectTempCertsForValidation(curList),
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case "install":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 150*time.Second)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "sites", "install_caddy", nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		var instRes struct {
			Version string `json:"version"`
		}
		_ = json.Unmarshal(raw, &instRes)
		s.hub.PatchNodeSiteInstalled(nodeID, true, instRes.Version)
		st, _ := s.store.GetSiteNodeSettings(nodeID)
		st.Enabled = true
		_ = s.store.UpsertSiteNodeSettings(st)
		_ = s.hub.SyncSiteAndFirewall(nodeID)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case "uninstall":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Preserve all site configs in SQLite, but set them to stopped so reinstalling Caddy later
		// displays them cleanly as "停用中" instead of auto-starting unexpectedly.
		_ = s.store.DisableAllSitesByNode(nodeID)
		st, _ := s.store.GetSiteNodeSettings(nodeID)
		st.Enabled = false
		st.CustomCaddyfileMode = false
		_ = s.store.UpsertSiteNodeSettings(st)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "sites", "uninstall_caddy", nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		s.hub.PatchNodeSiteInstalled(nodeID, false, "")
		_ = s.hub.SyncSiteAndFirewall(nodeID)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case "upgrade", "rollback":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, ok := s.checkProtectedLock(w, nodeID); !ok {
			return
		}
		method := "upgrade_caddy"
		timeout := 180 * time.Second
		if sub == "rollback" {
			method = "rollback_caddy"
			timeout = 35 * time.Second
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "sites", method, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		var uRes struct {
			Version string `json:"version"`
		}
		_ = json.Unmarshal(raw, &uRes)
		if uRes.Version != "" {
			s.hub.PatchNodeSiteInstalled(nodeID, true, uRes.Version)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case "logs":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		raw, err := s.callNodeJSONRPC(ctx, nodeID, "sites", "logs", map[string]any{
			"domain": strings.TrimSpace(r.URL.Query().Get("domain")),
			"tail":   tail,
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)

	case "upstreams":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.handleSitesDiscoverUpstreams(w, r, nodeID)

	default:
		http.Error(w, "unknown sites endpoint", http.StatusNotFound)
	}
}

func (s *Server) handleSitesDiscoverUpstreams(w http.ResponseWriter, r *http.Request, nodeID string) {
	type upstreamCand struct {
		Target string `json:"target"`
		Label  string `json:"label"`
		Kind   string `json:"kind"` // docker | local
		Port   int    `json:"port"`
	}
	var cands []upstreamCand
	seen := make(map[string]bool)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// 1. Discover running Docker container published TCP ports
	if raw, err := s.callNodeJSONRPC(ctx, nodeID, "docker", "list_containers", nil); err == nil {
		var res struct {
			Items []struct {
				Name         string `json:"name"`
				State        string `json:"state"`
				Image        string `json:"image"`
				PublishedTCP []int  `json:"published_tcp"`
			} `json:"items"`
		}
		if json.Unmarshal(raw, &res) == nil {
			for _, c := range res.Items {
				if c.State != "running" {
					continue
				}
				for _, p := range c.PublishedTCP {
					if p == 80 || p == 443 || p == 22 {
						continue
					}
					tgt := fmt.Sprintf("127.0.0.1:%d", p)
					if seen[tgt] {
						continue
					}
					seen[tgt] = true
					cands = append(cands, upstreamCand{
						Target: tgt,
						Label:  fmt.Sprintf("🐳 容器 %s (%s) → %s", c.Name, c.Image, tgt),
						Kind:   "docker",
						Port:   p,
					})
				}
			}
		}
	}

	// 2. Discover local listening TCP ports via existing sys/listening_ports RPC
	if resp, err := s.hub.SendRPC(ctx, nodeID, protocol.RPCRequestPayload{
		Service: "sys", Method: "listening_ports",
	}); err == nil && resp.OK && resp.BodyBase64 != "" {
		if dec, err := base64.StdEncoding.DecodeString(resp.BodyBase64); err == nil {
			var lr struct {
				Ports []struct {
					Proto   string `json:"proto"`
					Port    int    `json:"port"`
					Process string `json:"process"`
				} `json:"ports"`
			}
			if json.Unmarshal(dec, &lr) == nil {
				for _, p := range lr.Ports {
					if !strings.EqualFold(p.Proto, "tcp") || p.Port <= 0 {
						continue
					}
					if p.Port == 22 || p.Port == 53 || p.Port == 80 || p.Port == 443 || p.Port == 11010 || p.Port == 11110 || p.Port == 18989 {
						continue
					}
					tgt := fmt.Sprintf("127.0.0.1:%d", p.Port)
					if seen[tgt] {
						continue
					}
					seen[tgt] = true
					proc := p.Process
					if proc == "" {
						proc = "本机服务"
					}
					cands = append(cands, upstreamCand{
						Target: tgt,
						Label:  fmt.Sprintf("⚡ %s → %s", proc, tgt),
						Kind:   "local",
						Port:   p.Port,
					})
				}
			}
		}
	}

	// 3. Discover shared Mesh port forwards from all enabled Mesh nodes (for easy cross-node reverse proxy!)
	if meshNodes, err := s.store.ListMeshNodes(); err == nil {
		aliasMap := make(map[string]string)
		if allNodes, nErr := s.store.ListNodes(s.cfg.TenantID, ""); nErr == nil {
			for _, n := range allNodes {
				aliasMap[n.ID] = n.Alias
			}
		}
		for _, mn := range meshNodes {
			if !mn.Enabled || len(mn.PortForwards) == 0 {
				continue
			}
			mIP := strings.TrimSpace(mn.MeshIP)
			if rt := s.hub.NodeRuntime(mn.NodeID); rt.Mesh != nil && rt.Mesh.Self != nil && strings.TrimSpace(rt.Mesh.Self.MeshIP) != "" {
				mIP = strings.TrimSpace(rt.Mesh.Self.MeshIP)
			}
			if mIP == "" {
				continue
			}
			nLabel := aliasMap[mn.NodeID]
			if nLabel == "" {
				nLabel = mn.NodeID
			}
			for _, fw := range mn.PortForwards {
				if !fw.Enabled || fw.ListenPort <= 0 || fw.Proto == "udp" {
					continue
				}
				tgt := fmt.Sprintf("%s:%d", mIP, fw.ListenPort)
				if seen[tgt] {
					continue
				}
				seen[tgt] = true
				rmk := fw.Remark
				if rmk == "" {
					rmk = fw.TargetAddr
				}
				cands = append(cands, upstreamCand{
					Target: tgt,
					Label:  fmt.Sprintf("🕸️ 跨机 %s (%s) → %s", nLabel, rmk, tgt),
					Kind:   "mesh",
					Port:   fw.ListenPort,
				})
			}
		}
	}

	sort.Slice(cands, func(i, j int) bool {
		rank := func(k string) int {
			switch k {
			case "docker":
				return 0
			case "local":
				return 1
			default:
				return 2
			}
		}
		if rank(cands[i].Kind) != rank(cands[j].Kind) {
			return rank(cands[i].Kind) < rank(cands[j].Kind)
		}
		return cands[i].Port < cands[j].Port
	})
	if cands == nil {
		cands = []upstreamCand{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": cands})
}

type CrossNodeSiteRef struct {
	SiteID        string `json:"site_id"`
	HostNodeID    string `json:"host_node_id"`
	HostNodeAlias string `json:"host_node_alias"`
	Domain        string `json:"domain"`
	Upstream      string `json:"upstream"`
	Enabled       bool   `json:"enabled"`
	MatchedIP     string `json:"matched_ip"`
}

func extractSiteUpstreamHost(raw string) string {
	up := strings.TrimSpace(raw)
	if up == "" || strings.HasPrefix(up, "unix/") || strings.HasPrefix(up, "unix:") {
		return ""
	}
	if strings.HasPrefix(up, "http://") || strings.HasPrefix(up, "https://") || strings.HasPrefix(up, "h2c://") {
		if u, err := url.Parse(up); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.Trim(u.Hostname(), "[]"))
		}
	}
	if idx := strings.IndexByte(up, '/'); idx >= 0 {
		up = up[:idx]
	}
	if h, _, err := net.SplitHostPort(up); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(up, "[]"))
}

func (s *Server) collectNodeOwnIPs(targetNodeID string) map[string]bool {
	ips := make(map[string]bool)
	addIP := func(raw string) {
		cand := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]"))
		if cand == "" {
			return
		}
		if ip := net.ParseIP(cand); ip != nil {
			if ip.IsLoopback() || ip.IsUnspecified() {
				return
			}
			ips[ip.String()] = true
		}
	}
	if node, err := s.store.GetNodeByID(s.cfg.TenantID, targetNodeID); err == nil && node != nil {
		addIP(node.PublicIPv4)
		addIP(node.PublicIPv6)
		for _, entry := range node.DetectedIPs {
			cand := strings.TrimSpace(strings.SplitN(entry, "@", 2)[0])
			if ip := net.ParseIP(cand); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsPrivate() {
				addIP(ip.String())
			}
		}
	}
	if mn, err := s.store.GetMeshNode(targetNodeID); err == nil && mn != nil {
		addIP(mn.MeshIP)
	}
	if rt := s.hub.NodeRuntime(targetNodeID); rt.Mesh != nil && rt.Mesh.Self != nil {
		addIP(rt.Mesh.Self.MeshIP)
	}
	return ips
}

// FindCrossNodeSiteRefs lists proxy sites hosted on OTHER nodes whose upstream points to an IP belonging to targetNodeID.
func (s *Server) FindCrossNodeSiteRefs(targetNodeID string) []CrossNodeSiteRef {
	ipSet := s.collectNodeOwnIPs(targetNodeID)
	if len(ipSet) == 0 {
		return []CrossNodeSiteRef{}
	}
	aliasMap := make(map[string]string)
	if nodes, err := s.store.ListNodes(s.cfg.TenantID, ""); err == nil {
		for _, n := range nodes {
			aliasMap[n.ID] = n.Alias
		}
	}
	allSites, err := s.store.ListSites("")
	if err != nil {
		return []CrossNodeSiteRef{}
	}
	refs := make([]CrossNodeSiteRef, 0)
	for _, st := range allSites {
		if st.NodeID == targetNodeID {
			continue
		}
		eff := st
		if st.CustomBlockMode && strings.TrimSpace(st.CustomBlock) != "" {
			base := protocol.SiteRecord{ID: st.ID, Domain: st.Domain, Enabled: st.Enabled}
			if parsed, _, _, pErr := sites.InspectSingleSiteBlock(st.CustomBlock, base); pErr == nil {
				eff = parsed
			}
		}
		if eff.Type == "static" || eff.Type == "redirect" {
			continue
		}
		host := extractSiteUpstreamHost(eff.Upstream)
		if host == "" || !ipSet[host] {
			continue
		}
		alias := aliasMap[st.NodeID]
		if alias == "" {
			alias = st.NodeID
		}
		refs = append(refs, CrossNodeSiteRef{
			SiteID:        st.ID,
			HostNodeID:    st.NodeID,
			HostNodeAlias: alias,
			Domain:        st.Domain,
			Upstream:      eff.Upstream,
			Enabled:       st.Enabled,
			MatchedIP:     host,
		})
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].HostNodeID != refs[j].HostNodeID {
			return refs[i].HostNodeID < refs[j].HostNodeID
		}
		return refs[i].Domain < refs[j].Domain
	})
	return refs
}

// CleanupCrossNodeSiteRefs deletes cross-node proxy sites pointing to targetNodeID and resyncs affected host nodes.
func (s *Server) CleanupCrossNodeSiteRefs(targetNodeID string) int {
	refs := s.FindCrossNodeSiteRefs(targetNodeID)
	if len(refs) == 0 {
		return 0
	}
	touched := make(map[string]bool)
	deleted := 0
	for _, ref := range refs {
		if err := s.store.DeleteSite(ref.HostNodeID, ref.SiteID); err == nil {
			deleted++
			touched[ref.HostNodeID] = true
		}
	}
	for hostNodeID := range touched {
		_ = s.hub.SyncSiteAndFirewall(hostNodeID)
	}
	return deleted
}
