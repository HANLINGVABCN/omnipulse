package sites

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/HANLINGVABCN/omnipulse/internal/protocol"
)

const (
	DefaultCFAPIBase       = "https://api.cloudflare.com/client/v4"
	DefaultACMEDirectory   = acme.LetsEncryptURL
	DefaultCFDoHURL        = "https://cloudflare-dns.com/dns-query"
	CertRenewBeforeDays    = 30
)

type CFClient struct {
	Token   string
	BaseURL string
	DoHURL  string
	HTTP    *http.Client
}

func NewCFClient(token string) *CFClient {
	return &CFClient{
		Token:   strings.TrimSpace(token),
		BaseURL: DefaultCFAPIBase,
		DoHURL:  DefaultCFDoHURL,
		HTTP:    &http.Client{Timeout: 20 * time.Second},
	}
}

type cfRespBase struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

func (r cfRespBase) errMsg() string {
	if len(r.Errors) == 0 {
		return "unknown Cloudflare API error"
	}
	parts := make([]string, 0, len(r.Errors))
	for _, e := range r.Errors {
		parts = append(parts, fmt.Sprintf("[%d] %s", e.Code, e.Message))
	}
	return strings.Join(parts, "; ")
}

func (c *CFClient) doJSON(ctx context.Context, method, path string, body any, out any) error {
	if c.Token == "" {
		return errors.New("未配置 Cloudflare API Token")
	}
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = DefaultCFAPIBase
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OmniPulse-ACME/1.0")

	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var baseResp cfRespBase
		if json.Unmarshal(raw, &baseResp) == nil && len(baseResp.Errors) > 0 {
			return fmt.Errorf("Cloudflare API HTTP %d: %s", resp.StatusCode, baseResp.errMsg())
		}
		return fmt.Errorf("Cloudflare API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("解析 Cloudflare 响应失败: %w", err)
		}
	}
	return nil
}

// VerifyToken validates the Cloudflare API Token and lists accessible domain zones.
func (c *CFClient) VerifyToken(ctx context.Context) (zones []string, status string, err error) {
	var vResp struct {
		cfRespBase
		Result struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil, &vResp); err != nil {
		return nil, "", err
	}
	if !vResp.Success {
		return nil, "", errors.New(vResp.errMsg())
	}
	status = vResp.Result.Status
	var zResp struct {
		cfRespBase
		Result []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/zones?status=active&per_page=20", nil, &zResp); err != nil {
		return nil, status, fmt.Errorf("Token 状态为 %s，但无法读取域名列表（请确保授予 Zone:Zone:Read 与 Zone:DNS:Edit 权限）: %w", status, err)
	}
	for _, z := range zResp.Result {
		zones = append(zones, z.Name)
	}
	return zones, status, nil
}

// FindZoneID walks up domain labels to locate the owning active Cloudflare Zone ID.
func (c *CFClient) FindZoneID(ctx context.Context, domain string) (zoneID, zoneName string, err error) {
	dom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), "*.")
	dom = strings.TrimSuffix(dom, ".")
	parts := strings.Split(dom, ".")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("域名 %q 不是合法的公网域名", domain)
	}
	for i := 0; i <= len(parts)-2; i++ {
		cand := strings.Join(parts[i:], ".")
		var zResp struct {
			cfRespBase
			Result []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(cand)+"&status=active", nil, &zResp); err != nil {
			return "", "", err
		}
		if zResp.Success && len(zResp.Result) > 0 {
			return zResp.Result[0].ID, zResp.Result[0].Name, nil
		}
	}
	return "", "", fmt.Errorf("在你的 Cloudflare 账号下未找到域名 %q 对应的活跃 Zone（请确认域名已托管在 Cloudflare 且 Token 有权限）", domain)
}

func (c *CFClient) CreateTXTRecord(ctx context.Context, zoneID, name, content string) (string, error) {
	payload := map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": content,
		"ttl":     60,
	}
	var resp struct {
		cfRespBase
		Result struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", payload, &resp); err != nil {
		return "", err
	}
	if !resp.Success || resp.Result.ID == "" {
		return "", fmt.Errorf("创建 DNS TXT 记录失败: %s", resp.errMsg())
	}
	return resp.Result.ID, nil
}

func (c *CFClient) DeleteDNSRecord(ctx context.Context, zoneID, recordID string) error {
	if zoneID == "" || recordID == "" {
		return nil
	}
	return c.doJSON(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(recordID), nil, nil)
}

func (c *CFClient) waitForTXTPropagation(ctx context.Context, fqdn, expected string) {
	dohURL := c.DoHURL
	if dohURL == "" {
		dohURL = DefaultCFDoHURL
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 8 * time.Second}
	}
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if c.checkTXTDoH(ctx, hc, dohURL, fqdn, expected) {
			// Give authoritative edge an extra 2s to settle globally.
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (c *CFClient) checkTXTDoH(ctx context.Context, hc *http.Client, dohURL, fqdn, expected string) bool {
	u := dohURL + "?name=" + url.QueryEscape(fqdn) + "&type=TXT"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	var ans struct {
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&ans) != nil {
		return false
	}
	for _, a := range ans.Answer {
		clean := strings.Trim(strings.TrimSpace(a.Data), `"`)
		if clean == expected {
			return true
		}
	}
	return false
}

// ParseOrCreateACMEAccountKey decodes an ECDSA account key PEM or generates a fresh P-256 key.
func ParseOrCreateACMEAccountKey(existingPEM string) (*ecdsa.PrivateKey, string, error) {
	if strings.TrimSpace(existingPEM) != "" {
		if blk, _ := pem.Decode([]byte(strings.TrimSpace(existingPEM))); blk != nil {
			if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
				return k, strings.TrimSpace(existingPEM), nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, "", err
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	return k, pemStr, nil
}

// NormalizeACMEDomains extracts clean DNS identifiers (supports wildcards like *.example.com).
func NormalizeACMEDomains(raw string) ([]string, error) {
	rawDoms := protocol.SplitSiteDomains(raw)
	if len(rawDoms) == 0 {
		return nil, errors.New("域名不能为空")
	}
	out := make([]string, 0, len(rawDoms))
	seen := make(map[string]bool)
	for _, d := range rawDoms {
		h := strings.ToLower(extractHostOnly(d))
		if h == "" || strings.HasPrefix(d, ":") || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
			return nil, fmt.Errorf("Cloudflare DNS-01 自动证书不支持纯端口或 IP（%q），请填写完整域名", d)
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out, nil
}

// CertMatchesAndValid checks whether certPEM covers all wantedDomains and has > minDaysLeft remaining.
func CertMatchesAndValid(certPEM string, wantedDomains []string, minDaysLeft int) bool {
	blk, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if blk == nil {
		return false
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	if time.Until(cert.NotAfter) < time.Duration(minDaysLeft)*24*time.Hour {
		return false
	}
	for _, d := range wantedDomains {
		probe := strings.TrimPrefix(strings.ToLower(d), "*.")
		if strings.HasPrefix(d, "*.") {
			// Verify wildcard match using a concrete subdomain
			probe = "wildcard-check." + probe
		}
		if cert.VerifyHostname(probe) != nil {
			return false
		}
	}
	return true
}

type IssueCFDNSOptions struct {
	CFToken       string
	Domains       []string
	Email         string
	AccountKeyPEM string
	DirectoryURL  string
}

type IssueCFDNSResult struct {
	CertPEM       string
	KeyPEM        string
	AccountKeyPEM string
	Summary       string
}

// IssueCertViaCloudflareDNS obtains a globally trusted Let's Encrypt certificate via ACME DNS-01
// using the user's Cloudflare API Token (zero port 80/443 inbound requirement, supports wildcards).
func IssueCertViaCloudflareDNS(ctx context.Context, opts IssueCFDNSOptions) (*IssueCFDNSResult, error) {
	if strings.TrimSpace(opts.CFToken) == "" {
		return nil, errors.New("请先在「站点设置」中配置 Cloudflare API Token 后再申请 DNS-01 证书")
	}
	if len(opts.Domains) == 0 {
		return nil, errors.New("未指定需要签发证书的域名")
	}

	acctKey, acctPEM, err := ParseOrCreateACMEAccountKey(opts.AccountKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("准备 ACME 账户密钥失败: %w", err)
	}
	dirURL := strings.TrimSpace(opts.DirectoryURL)
	if dirURL == "" {
		dirURL = DefaultACMEDirectory
	}
	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
	}
	acct := &acme.Account{}
	if email := strings.TrimSpace(opts.Email); email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("注册 Let's Encrypt ACME 账户失败: %w", err)
	}

	cf := NewCFClient(opts.CFToken)
	// Pre-resolve Zone IDs for every domain before creating an ACME order.
	zoneMap := make(map[string]string, len(opts.Domains))
	for _, d := range opts.Domains {
		zID, _, err := cf.FindZoneID(ctx, d)
		if err != nil {
			return nil, err
		}
		zoneMap[d] = zID
	}

	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(opts.Domains...))
	if err != nil {
		return nil, fmt.Errorf("向 Let's Encrypt 发起证书订单失败: %w", err)
	}

	type createdRec struct{ zoneID, recID string }
	var created []createdRec
	cleanup := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		for _, r := range created {
			_ = cf.DeleteDNSRecord(cctx, r.zoneID, r.recID)
		}
	}
	defer cleanup()

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return nil, fmt.Errorf("获取 ACME 授权失败: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var dnsChal *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == "dns-01" {
				dnsChal = ch
				break
			}
		}
		if dnsChal == nil {
			return nil, fmt.Errorf("域名 %s 未提供 dns-01 验证方式", authz.Identifier.Value)
		}
		txtVal, err := client.DNS01ChallengeRecord(dnsChal.Token)
		if err != nil {
			return nil, fmt.Errorf("生成 DNS-01 校验值失败: %w", err)
		}
		baseDom := strings.TrimPrefix(strings.ToLower(authz.Identifier.Value), "*.")
		txtName := "_acme-challenge." + baseDom

		zID := zoneMap[strings.ToLower(authz.Identifier.Value)]
		if zID == "" {
			zID = zoneMap["*."+baseDom]
		}
		if zID == "" {
			var zErr error
			zID, _, zErr = cf.FindZoneID(ctx, baseDom)
			if zErr != nil {
				return nil, zErr
			}
		}
		recID, err := cf.CreateTXTRecord(ctx, zID, txtName, txtVal)
		if err != nil {
			return nil, fmt.Errorf("写入 Cloudflare TXT 记录 (%s) 失败: %w", txtName, err)
		}
		created = append(created, createdRec{zoneID: zID, recID: recID})

		cf.waitForTXTPropagation(ctx, txtName, txtVal)

		if _, err := client.Accept(ctx, dnsChal); err != nil {
			return nil, fmt.Errorf("通知 Let's Encrypt 校验 %s 失败: %w", authz.Identifier.Value, err)
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			return nil, fmt.Errorf("Let's Encrypt DNS-01 校验 %s 未通过: %w", authz.Identifier.Value, err)
		}
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("等待证书订单就绪失败: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: opts.Domains[0]},
		DNSNames: opts.Domains,
	}, leafKey)
	if err != nil {
		return nil, err
	}
	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return nil, fmt.Errorf("下载 Let's Encrypt 签发证书失败: %w", err)
	}

	var certBuf bytes.Buffer
	for _, der := range derChain {
		_ = pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	certPEM := certBuf.String()

	return &IssueCFDNSResult{
		CertPEM:       certPEM,
		KeyPEM:        keyPEM,
		AccountKeyPEM: acctPEM,
		Summary:       protocol.SummarizeCertPEM(certPEM),
	}, nil
}
