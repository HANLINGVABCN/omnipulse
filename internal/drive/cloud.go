package drive

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

// AllowPrivateEndpointsForTest allows loopback/private endpoints exclusively inside unit tests.
var AllowPrivateEndpointsForTest bool

// CloudMountConfig stores connection settings for an external cloud or WebDAV mount.
type CloudMountConfig struct {
	// Common / WebDAV
	URL      string `json:"url,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	RootPath string `json:"root_path,omitempty"`

	// OAuth2 (Google Drive / Microsoft OneDrive)
	ClientID      string `json:"client_id,omitempty"`
	ClientSecret  string `json:"client_secret,omitempty"`
	RefreshToken  string `json:"refresh_token,omitempty"`
	AccessToken   string `json:"access_token,omitempty"`
	Tenant        string `json:"tenant,omitempty"`         // OneDrive tenant, default "common"
	RootFolderID  string `json:"root_folder_id,omitempty"` // Google Drive root folder ID, default "root"

	// S3 / R2 / MinIO / OSS
	Endpoint   string `json:"endpoint,omitempty"`
	Region     string `json:"region,omitempty"`
	Bucket     string `json:"bucket,omitempty"`
	AccessKey  string `json:"access_key,omitempty"`
	SecretKey  string `json:"secret_key,omitempty"`
	PathStyle  bool   `json:"path_style,omitempty"`
	CFApiToken string `json:"cf_api_token,omitempty"` // Optional Cloudflare API Token (Account:Workers R2 Storage:Read) for R2 usage/quota display

	// Node Local Disk / Directory (kind = "node_dir")
	NodeID string `json:"node_id,omitempty"`
}

// ValidateNodeDirPath validates and normalizes an absolute local directory path on an Agent node.
// It rejects relative paths, the bare root "/", and sensitive pseudo/boot system trees.
func ValidateNodeDirPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("节点物理目录不能为空，例如 /data")
	}
	if strings.ContainsRune(s, '\x00') {
		return "", errors.New("目录路径包含非法字符")
	}
	if !strings.HasPrefix(s, "/") {
		return "", errors.New("节点物理目录必须是以 / 开头的绝对路径，例如 /data")
	}
	clean := path.Clean(strings.ReplaceAll(s, "\\", "/"))
	if clean == "/" || clean == "." {
		return "", errors.New("为防止误删系统文件，不支持直接挂载根目录 /，请填写具体挂载点或数据目录（如 /data）")
	}
	blockedPrefixes := []string{"/proc", "/sys", "/dev", "/run", "/boot"}
	for _, bp := range blockedPrefixes {
		if clean == bp || strings.HasPrefix(clean, bp+"/") {
			return "", fmt.Errorf("不允许挂载系统虚拟或引导目录 %s", bp)
		}
	}
	return clean, nil
}

// Redacted returns a UI-safe copy with secret fields cleared and boolean flags indicating whether set.
func (c CloudMountConfig) Redacted() map[string]any {
	return map[string]any{
		"url":               c.URL,
		"username":          c.Username,
		"has_password":      c.Password != "",
		"root_path":         c.RootPath,
		"client_id":         c.ClientID,
		"has_client_secret": c.ClientSecret != "",
		"has_refresh_token": c.RefreshToken != "",
		"has_access_token":  c.AccessToken != "",
		"tenant":            c.Tenant,
		"root_folder_id":    c.RootFolderID,
		"endpoint":          c.Endpoint,
		"region":            c.Region,
		"bucket":            c.Bucket,
		"access_key":        c.AccessKey,
		"has_secret_key":    c.SecretKey != "",
		"has_cf_api_token":  c.CFApiToken != "",
		"path_style":        c.PathStyle,
		"node_id":           c.NodeID,
	}
}

// MergeSecrets keeps existing secrets when incoming update leaves them empty.
func (c CloudMountConfig) MergeSecrets(prev CloudMountConfig) CloudMountConfig {
	if c.Password == "" {
		c.Password = prev.Password
	}
	if c.ClientSecret == "" {
		c.ClientSecret = prev.ClientSecret
	}
	if c.RefreshToken == "" {
		c.RefreshToken = prev.RefreshToken
	}
	if c.AccessToken == "" {
		c.AccessToken = prev.AccessToken
	}
	if c.SecretKey == "" {
		c.SecretKey = prev.SecretKey
	}
	if c.CFApiToken == "" {
		c.CFApiToken = prev.CFApiToken
	}
	return c
}

type CloudEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Mime    string    `json:"mime,omitempty"`
}

type CloudQuota struct {
	Used         uint64 `json:"used"`
	Total        uint64 `json:"total"`
	DriveUsed    uint64 `json:"drive_used,omitempty"`
	HasDriveUsed bool   `json:"has_drive_used,omitempty"`
	IsFreeTier   bool   `json:"is_free_tier,omitempty"`
}

// CloudDownloadResult represents a streamed download response with optional HTTP Range metadata.
type CloudDownloadResult struct {
	Body         io.ReadCloser
	ContentType  string
	Size         int64  // Content-Length of this response, or -1 if unknown
	StatusCode   int    // 200 OK, 206 Partial Content, or 416 Range Not Satisfiable
	ContentRange string // e.g. "bytes 0-1048575/12345678"
	AcceptRanges string // e.g. "bytes"
	ETag         string
	LastModified string
}

// RangeCloudProvider is optionally implemented by CloudProviders supporting RFC 7233 HTTP Range downloads.
type RangeCloudProvider interface {
	DownloadRange(ctx context.Context, relPath string, rangeHeader string) (*CloudDownloadResult, error)
}

// NativeCopyCloudProvider is optionally implemented by CloudProviders supporting server-side file copy.
type NativeCopyCloudProvider interface {
	CopyFile(ctx context.Context, srcRel, dstRel string) error
}

// DownloadCloud downloads a file from a CloudProvider, transparently forwarding HTTP Range headers when supported.
func DownloadCloud(ctx context.Context, p CloudProvider, relPath string, rangeHeader string) (*CloudDownloadResult, error) {
	if rp, ok := p.(RangeCloudProvider); ok {
		return rp.DownloadRange(ctx, relPath, strings.TrimSpace(rangeHeader))
	}
	rc, ct, sz, err := p.Download(ctx, relPath)
	if err != nil {
		return nil, err
	}
	return &CloudDownloadResult{
		Body:         rc,
		ContentType:  ct,
		Size:         sz,
		StatusCode:   http.StatusOK,
		AcceptRanges: "none",
	}, nil
}

func cloudDownloadResultFromResp(resp *http.Response, providerName string) (*CloudDownloadResult, error) {
	if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		_ = resp.Body.Close()
		return &CloudDownloadResult{
			Body:         io.NopCloser(bytes.NewReader(nil)),
			StatusCode:   http.StatusRequestedRangeNotSatisfiable,
			ContentRange: resp.Header.Get("Content-Range"),
			AcceptRanges: "bytes",
		}, nil
	}
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s download failed (%d): %s", providerName, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	acceptRanges := resp.Header.Get("Accept-Ranges")
	if acceptRanges == "" {
		acceptRanges = "bytes"
	}
	return &CloudDownloadResult{
		Body:         resp.Body,
		ContentType:  resp.Header.Get("Content-Type"),
		Size:         resp.ContentLength,
		StatusCode:   resp.StatusCode,
		ContentRange: resp.Header.Get("Content-Range"),
		AcceptRanges: acceptRanges,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}, nil
}

type CloudProvider interface {
	List(ctx context.Context, relPath string) ([]CloudEntry, error)
	Download(ctx context.Context, relPath string) (io.ReadCloser, string, int64, error)
	Upload(ctx context.Context, relPath string, body io.Reader, size int64) error
	Mkdir(ctx context.Context, relPath string) error
	Delete(ctx context.Context, relPath string) error
	Rename(ctx context.Context, oldRel, newRel string) error
	Quota(ctx context.Context) (CloudQuota, error)
}

func NewCloudProvider(kind string, cfg CloudMountConfig) (CloudProvider, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "webdav":
		return newExternalWebDAV(cfg)
	case "gdrive":
		return newGoogleDriveProvider(cfg)
	case "onedrive":
		return newOneDriveProvider(cfg)
	case "s3":
		return newS3Provider(cfg)
	default:
		return nil, fmt.Errorf("unsupported cloud provider: %s", kind)
	}
}

func cleanRelPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	p = path.Clean("/" + p)
	return strings.TrimPrefix(p, "/")
}

func encodePathSegments(rel string) string {
	if rel == "" {
		return ""
	}
	parts := strings.Split(rel, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func sortCloudEntries(entries []CloudEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
}

// ==================== 1. External WebDAV Provider ====================

type externalWebDAVProvider struct {
	baseURL string
	user    string
	pass    string
	client  *http.Client
}

func newExternalWebDAV(cfg CloudMountConfig) (*externalWebDAVProvider, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if base == "" {
		return nil, errors.New("WebDAV 地址不能为空")
	}
	if _, err := security.ValidateExternalURL(base, AllowPrivateEndpointsForTest); err != nil {
		return nil, fmt.Errorf("WebDAV 地址不合法或指向受限内网地址: %w", err)
	}
	if rp := cleanRelPath(cfg.RootPath); rp != "" {
		base = base + "/" + encodePathSegments(rp)
	}
	return &externalWebDAVProvider{
		baseURL: base,
		user:    cfg.Username,
		pass:    cfg.Password,
		client:  security.NewSafeHTTPClient(45*time.Second, AllowPrivateEndpointsForTest),
	}, nil
}

func (p *externalWebDAVProvider) targetURL(rel string, trailingSlash bool) string {
	clean := cleanRelPath(rel)
	u := p.baseURL
	if clean != "" {
		u += "/" + encodePathSegments(clean)
	}
	if trailingSlash && !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u
}

func (p *externalWebDAVProvider) do(ctx context.Context, method, rawURL string, hdr map[string]string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	if p.user != "" || p.pass != "" {
		req.SetBasicAuth(p.user, p.pass)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return p.client.Do(req)
}

type davMultiStatus struct {
	Responses []davResponse `xml:"response"`
}

type davResponse struct {
	Href     string        `xml:"href"`
	PropStat []davPropStat `xml:"propstat"`
}

type davPropStat struct {
	Prop   davProp `xml:"prop"`
	Status string  `xml:"status"`
}

type davProp struct {
	DisplayName   string          `xml:"displayname"`
	ContentLength string          `xml:"getcontentlength"`
	ContentType   string          `xml:"getcontenttype"`
	LastModified  string          `xml:"getlastmodified"`
	ResourceType  davResourceType `xml:"resourcetype"`
	QuotaUsed     string          `xml:"quota-used-bytes"`
	QuotaAvail    string          `xml:"quota-available-bytes"`
}

type davResourceType struct {
	Collection *struct{} `xml:"collection"`
}

func (p *externalWebDAVProvider) List(ctx context.Context, relPath string) ([]CloudEntry, error) {
	cleanDir := cleanRelPath(relPath)
	propBody := `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:displayname/><d:getcontentlength/><d:getcontenttype/><d:getlastmodified/><d:resourcetype/></d:prop></d:propfind>`
	resp, err := p.do(ctx, "PROPFIND", p.targetURL(cleanDir, true), map[string]string{
		"Depth":        "1",
		"Content-Type": "application/xml; charset=utf-8",
	}, strings.NewReader(propBody))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("WebDAV PROPFIND failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var ms davMultiStatus
	if err := xml.NewDecoder(resp.Body).Decode(&ms); err != nil {
		return nil, fmt.Errorf("parse WebDAV XML: %w", err)
	}

	reqParsed, _ := url.Parse(p.targetURL(cleanDir, true))
	reqBasePath := strings.TrimRight(reqParsed.Path, "/")
	out := make([]CloudEntry, 0, len(ms.Responses))
	for _, r := range ms.Responses {
		hp := r.Href
		if u, uErr := url.Parse(hp); uErr == nil {
			hp = u.Path
		}
		if dec, uErr := url.PathUnescape(hp); uErr == nil {
			hp = dec
		}
		norm := strings.TrimRight(hp, "/")
		if norm == reqBasePath || norm == "" {
			continue
		}
		name := path.Base(norm)
		if name == "" || name == "." || name == "/" {
			continue
		}
		var pr davProp
		for _, ps := range r.PropStat {
			if strings.Contains(ps.Status, "200") || pr.LastModified == "" {
				pr = ps.Prop
				if strings.Contains(ps.Status, "200") {
					break
				}
			}
		}
		isDir := pr.ResourceType.Collection != nil || strings.HasSuffix(r.Href, "/")
		sz, _ := strconv.ParseInt(strings.TrimSpace(pr.ContentLength), 10, 64)
		var mod time.Time
		if pr.LastModified != "" {
			if t, tErr := http.ParseTime(pr.LastModified); tErr == nil {
				mod = t
			}
		}
		entryPath := name
		if cleanDir != "" {
			entryPath = cleanDir + "/" + name
		}
		out = append(out, CloudEntry{
			Name: name, Path: entryPath, IsDir: isDir, Size: sz, ModTime: mod, Mime: pr.ContentType,
		})
	}
	sortCloudEntries(out)
	return out, nil
}

func (p *externalWebDAVProvider) Download(ctx context.Context, relPath string) (io.ReadCloser, string, int64, error) {
	res, err := p.DownloadRange(ctx, relPath, "")
	if err != nil {
		return nil, "", 0, err
	}
	return res.Body, res.ContentType, res.Size, nil
}

func (p *externalWebDAVProvider) DownloadRange(ctx context.Context, relPath string, rangeHeader string) (*CloudDownloadResult, error) {
	var hdr map[string]string
	if rangeHeader != "" {
		hdr = map[string]string{"Range": rangeHeader}
	}
	resp, err := p.do(ctx, http.MethodGet, p.targetURL(relPath, false), hdr, nil)
	if err != nil {
		return nil, err
	}
	return cloudDownloadResultFromResp(resp, "WebDAV")
}

func (p *externalWebDAVProvider) Upload(ctx context.Context, relPath string, body io.Reader, size int64) error {
	resp, err := p.do(ctx, http.MethodPut, p.targetURL(relPath, false), nil, body)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("WebDAV PUT failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (p *externalWebDAVProvider) Mkdir(ctx context.Context, relPath string) error {
	resp, err := p.do(ctx, "MKCOL", p.targetURL(relPath, true), nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusMethodNotAllowed {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("WebDAV MKCOL failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (p *externalWebDAVProvider) Delete(ctx context.Context, relPath string) error {
	resp, err := p.do(ctx, http.MethodDelete, p.targetURL(relPath, false), nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("WebDAV DELETE failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (p *externalWebDAVProvider) Rename(ctx context.Context, oldRel, newRel string) error {
	resp, err := p.do(ctx, "MOVE", p.targetURL(oldRel, false), map[string]string{
		"Destination": p.targetURL(newRel, false),
		"Overwrite":   "T",
	}, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("WebDAV MOVE failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (p *externalWebDAVProvider) Quota(ctx context.Context) (CloudQuota, error) {
	propBody := `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:quota-used-bytes/><d:quota-available-bytes/></d:prop></d:propfind>`
	resp, err := p.do(ctx, "PROPFIND", p.targetURL("", true), map[string]string{
		"Depth":        "0",
		"Content-Type": "application/xml; charset=utf-8",
	}, strings.NewReader(propBody))
	if err != nil {
		return CloudQuota{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return CloudQuota{}, fmt.Errorf("WebDAV connect failed (HTTP %d)", resp.StatusCode)
	}
	var ms davMultiStatus
	_ = xml.NewDecoder(resp.Body).Decode(&ms)
	var q CloudQuota
	for _, r := range ms.Responses {
		for _, ps := range r.PropStat {
			u, _ := strconv.ParseUint(strings.TrimSpace(ps.Prop.QuotaUsed), 10, 64)
			a, _ := strconv.ParseUint(strings.TrimSpace(ps.Prop.QuotaAvail), 10, 64)
			if u > 0 || a > 0 {
				q.Used = u
				q.Total = u + a
				return q, nil
			}
		}
	}
	return q, nil
}

// ==================== 2. Google Drive Provider (API v3) ====================

const (
	googleDriveDefaultAPIBase  = "https://www.googleapis.com"
	googleDriveDefaultTokenURL = "https://oauth2.googleapis.com/token"
	googleDriveFolderMIME      = "application/vnd.google-apps.folder"
	googleDrivePathCacheTTL    = 5 * time.Minute
	googleDrivePathCacheMax    = 50000
)

type gdPathCacheEntry struct {
	id      string
	isDir   bool
	expires time.Time
}

type googleDriveProvider struct {
	cfg          CloudMountConfig
	client       *http.Client
	streamClient *http.Client
	apiBase      string
	tokenURL     string
	tokMu        sync.Mutex
	cachedTok    string
	tokExpiry    time.Time
	mkdirMu      sync.Mutex
	pathCacheMu  sync.RWMutex
	pathCache    map[string]gdPathCacheEntry
}

func newGoogleDriveProvider(cfg CloudMountConfig) (*googleDriveProvider, error) {
	if cfg.AccessToken == "" && (cfg.RefreshToken == "" || cfg.ClientID == "" || cfg.ClientSecret == "") {
		return nil, errors.New("Google Drive 需要填写 Access Token，或完整填写 Client ID + Client Secret + Refresh Token")
	}
	if strings.TrimSpace(cfg.RootFolderID) == "" {
		cfg.RootFolderID = "root"
	}
	return &googleDriveProvider{
		cfg:       cfg,
		apiBase:   googleDriveDefaultAPIBase,
		tokenURL:  googleDriveDefaultTokenURL,
		pathCache: make(map[string]gdPathCacheEntry),
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     90 * time.Second,
			},
			Timeout: 45 * time.Second,
		},
		streamClient: &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				MaxIdleConns:          32,
				MaxIdleConnsPerHost:   16,
				IdleConnTimeout:       90 * time.Second,
				ResponseHeaderTimeout: 60 * time.Second,
			},
			Timeout: 0, // controlled by request context so multi-GB downloads/uploads never time out prematurely
		},
	}, nil
}

func (g *googleDriveProvider) cacheGetPath(clean string) (string, bool, bool) {
	if clean == "" {
		return g.cfg.RootFolderID, true, true
	}
	g.pathCacheMu.RLock()
	ent, ok := g.pathCache[clean]
	g.pathCacheMu.RUnlock()
	if !ok || ent.id == "" || time.Now().After(ent.expires) {
		return "", false, false
	}
	return ent.id, ent.isDir, true
}

func (g *googleDriveProvider) cachePutPath(clean, id string, isDir bool) {
	if clean == "" || id == "" {
		return
	}
	now := time.Now()
	g.pathCacheMu.Lock()
	if g.pathCache == nil {
		g.pathCache = make(map[string]gdPathCacheEntry)
	}
	if len(g.pathCache) >= googleDrivePathCacheMax {
		for k, v := range g.pathCache {
			if now.After(v.expires) {
				delete(g.pathCache, k)
			}
		}
		if len(g.pathCache) >= googleDrivePathCacheMax {
			g.pathCache = make(map[string]gdPathCacheEntry)
		}
	}
	g.pathCache[clean] = gdPathCacheEntry{
		id:      id,
		isDir:   isDir,
		expires: now.Add(googleDrivePathCacheTTL),
	}
	g.pathCacheMu.Unlock()
}

func (g *googleDriveProvider) cacheInvalidatePrefix(clean string) {
	clean = cleanRelPath(clean)
	g.pathCacheMu.Lock()
	if g.pathCache != nil {
		if clean == "" {
			clear(g.pathCache)
		} else {
			delete(g.pathCache, clean)
			prefix := clean + "/"
			for k := range g.pathCache {
				if strings.HasPrefix(k, prefix) {
					delete(g.pathCache, k)
				}
			}
		}
	}
	g.pathCacheMu.Unlock()
}

func (g *googleDriveProvider) endpoint(p string) string {
	base := strings.TrimRight(strings.TrimSpace(g.apiBase), "/")
	if base == "" {
		base = googleDriveDefaultAPIBase
	}
	return base + p
}

func (g *googleDriveProvider) oauthTokenEndpoint() string {
	u := strings.TrimSpace(g.tokenURL)
	if u == "" {
		return googleDriveDefaultTokenURL
	}
	return u
}

func escapeGoogleDriveQueryValue(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "'", "\\'")
}

func (g *googleDriveProvider) token(ctx context.Context) (string, error) {
	if g.cfg.RefreshToken != "" && g.cfg.ClientID != "" && g.cfg.ClientSecret != "" {
		g.tokMu.Lock()
		if g.cachedTok != "" && time.Now().Before(g.tokExpiry) {
			tok := g.cachedTok
			g.tokMu.Unlock()
			return tok, nil
		}
		g.tokMu.Unlock()

		form := url.Values{
			"client_id":     {g.cfg.ClientID},
			"client_secret": {g.cfg.ClientSecret},
			"refresh_token": {g.cfg.RefreshToken},
			"grant_type":    {"refresh_token"},
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, g.oauthTokenEndpoint(), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := g.client.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
			Error       string `json:"error_description"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode >= 300 || out.AccessToken == "" {
			return "", fmt.Errorf("Google OAuth2 refresh failed (%d): %s", resp.StatusCode, out.Error)
		}
		ttl := time.Duration(out.ExpiresIn) * time.Second
		if ttl <= 3*time.Minute {
			ttl = 45 * time.Minute
		} else {
			ttl -= 2 * time.Minute
		}
		g.tokMu.Lock()
		g.cachedTok = out.AccessToken
		g.tokExpiry = time.Now().Add(ttl)
		g.tokMu.Unlock()
		return out.AccessToken, nil
	}
	return g.cfg.AccessToken, nil
}

// findChild searches for a direct child of parentID matching name (and optional kind: "folder" | "file" | "").
// It always returns an error on HTTP >= 300 so transient API failures are never mistaken for "not found".
func (g *googleDriveProvider) findChild(ctx context.Context, tok, parentID, name, kind string) (string, bool, bool, error) {
	escapedParent := escapeGoogleDriveQueryValue(parentID)
	escapedName := escapeGoogleDriveQueryValue(name)
	q := fmt.Sprintf("'%s' in parents and name = '%s' and trashed = false", escapedParent, escapedName)
	switch kind {
	case "folder":
		q += " and mimeType = '" + googleDriveFolderMIME + "'"
	case "file":
		q += " and mimeType != '" + googleDriveFolderMIME + "'"
	}
	u := g.endpoint("/drive/v3/files?fields=files(id,name,mimeType)&orderBy=folder,createdTime&pageSize=5&q=") + url.QueryEscape(q)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := g.client.Do(req)
	if err != nil {
		return "", false, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", false, false, fmt.Errorf("Google Drive lookup failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var res struct {
		Files []struct {
			ID       string `json:"id"`
			MimeType string `json:"mimeType"`
		} `json:"files"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", false, false, err
	}
	if len(res.Files) == 0 {
		return "", false, false, nil
	}
	return res.Files[0].ID, res.Files[0].MimeType == googleDriveFolderMIME, true, nil
}

func (g *googleDriveProvider) createFolder(ctx context.Context, tok, parentID, name string) (string, error) {
	payload, _ := json.Marshal(map[string]any{
		"name":     name,
		"mimeType": googleDriveFolderMIME,
		"parents":  []string{parentID},
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint("/drive/v3/files?fields=id"), bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("Google Drive mkdir failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(er)))
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", err
	}
	if created.ID == "" {
		return "", errors.New("Google Drive mkdir returned empty folder id")
	}
	return created.ID, nil
}

func (g *googleDriveProvider) trashByID(ctx context.Context, tok, id string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, g.endpoint("/drive/v3/files/"+url.PathEscape(id)), strings.NewReader(`{"trashed":true}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Google Drive delete failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(er)))
	}
	return nil
}

func (g *googleDriveProvider) resolveDir(ctx context.Context, tok, relPath string) (string, error) {
	clean := cleanRelPath(relPath)
	curID := g.cfg.RootFolderID
	if clean == "" {
		return curID, nil
	}
	if hitID, isDir, ok := g.cacheGetPath(clean); ok && isDir {
		return hitID, nil
	}
	prefix := ""
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" {
			continue
		}
		if prefix == "" {
			prefix = seg
		} else {
			prefix += "/" + seg
		}
		if hitID, isDir, ok := g.cacheGetPath(prefix); ok && isDir {
			curID = hitID
			continue
		}
		id, _, found, err := g.findChild(ctx, tok, curID, seg, "folder")
		if err != nil {
			return "", err
		}
		if !found {
			return "", fmt.Errorf("目录不存在: %s", relPath)
		}
		g.cachePutPath(prefix, id, true)
		curID = id
	}
	return curID, nil
}

func (g *googleDriveProvider) resolveItem(ctx context.Context, tok, relPath string) (string, bool, error) {
	clean := cleanRelPath(relPath)
	curID := g.cfg.RootFolderID
	if clean == "" {
		return curID, true, nil
	}
	if hitID, isDir, ok := g.cacheGetPath(clean); ok {
		return hitID, isDir, nil
	}
	parts := strings.Split(clean, "/")
	prefix := ""
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if prefix == "" {
			prefix = seg
		} else {
			prefix += "/" + seg
		}
		isLast := i == len(parts)-1
		if hitID, hitDir, ok := g.cacheGetPath(prefix); ok && (isLast || hitDir) {
			curID = hitID
			if isLast {
				return curID, hitDir, nil
			}
			continue
		}
		kind := ""
		if !isLast {
			kind = "folder"
		}
		id, isDir, found, err := g.findChild(ctx, tok, curID, seg, kind)
		if err != nil {
			return "", false, err
		}
		if !found {
			return "", false, fmt.Errorf("路径不存在: %s", relPath)
		}
		g.cachePutPath(prefix, id, isDir)
		curID = id
		if isLast {
			return curID, isDir, nil
		}
	}
	return curID, true, nil
}

func (g *googleDriveProvider) List(ctx context.Context, relPath string) ([]CloudEntry, error) {
	tok, err := g.token(ctx)
	if err != nil {
		return nil, err
	}
	cleanDir := cleanRelPath(relPath)
	_, _, cachedDir := g.cacheGetPath(cleanDir)
	dirID, err := g.resolveDir(ctx, tok, relPath)
	if err != nil {
		return nil, err
	}
	out := make([]CloudEntry, 0, 64)
	for attempt := 0; attempt < 2; attempt++ {
		out = out[:0]
		q := fmt.Sprintf("'%s' in parents and trashed = false", escapeGoogleDriveQueryValue(dirID))
		pageToken := ""
		retryFresh := false
		for page := 0; page < 200; page++ {
			u := g.endpoint("/drive/v3/files?fields=nextPageToken,files(id,name,mimeType,size,modifiedTime)&pageSize=200&q=") + url.QueryEscape(q)
			if pageToken != "" {
				u += "&pageToken=" + url.QueryEscape(pageToken)
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := g.client.Do(req)
			if err != nil {
				return nil, err
			}
			if resp.StatusCode == http.StatusNotFound && cachedDir && attempt == 0 && page == 0 {
				_ = resp.Body.Close()
				g.cacheInvalidatePrefix(cleanDir)
				cachedDir = false
				dirID, err = g.resolveDir(ctx, tok, relPath)
				if err != nil {
					return nil, err
				}
				retryFresh = true
				break
			}
			if resp.StatusCode >= 300 {
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				_ = resp.Body.Close()
				return nil, fmt.Errorf("Google Drive list failed (%d): %s", resp.StatusCode, string(raw))
			}
			var res struct {
				NextPageToken string `json:"nextPageToken"`
				Files         []struct {
					ID           string `json:"id"`
					Name         string `json:"name"`
					MimeType     string `json:"mimeType"`
					Size         string `json:"size"`
					ModifiedTime string `json:"modifiedTime"`
				} `json:"files"`
			}
			decErr := json.NewDecoder(resp.Body).Decode(&res)
			_ = resp.Body.Close()
			if decErr != nil {
				return nil, decErr
			}
			for _, f := range res.Files {
				sz, _ := strconv.ParseInt(f.Size, 10, 64)
				mod, _ := time.Parse(time.RFC3339, f.ModifiedTime)
				ep := f.Name
				if cleanDir != "" {
					ep = cleanDir + "/" + f.Name
				}
				isDir := f.MimeType == googleDriveFolderMIME
				g.cachePutPath(ep, f.ID, isDir)
				out = append(out, CloudEntry{
					Name: f.Name, Path: ep, IsDir: isDir, Size: sz, ModTime: mod, Mime: f.MimeType,
				})
			}
			if res.NextPageToken == "" {
				break
			}
			pageToken = res.NextPageToken
		}
		if !retryFresh {
			break
		}
	}
	sortCloudEntries(out)
	return out, nil
}

func (g *googleDriveProvider) Download(ctx context.Context, relPath string) (io.ReadCloser, string, int64, error) {
	res, err := g.DownloadRange(ctx, relPath, "")
	if err != nil {
		return nil, "", 0, err
	}
	return res.Body, res.ContentType, res.Size, nil
}

func (g *googleDriveProvider) DownloadRange(ctx context.Context, relPath string, rangeHeader string) (*CloudDownloadResult, error) {
	tok, err := g.token(ctx)
	if err != nil {
		return nil, err
	}
	clean := cleanRelPath(relPath)
	_, _, wasCached := g.cacheGetPath(clean)
	id, _, err := g.resolveItem(ctx, tok, relPath)
	if err != nil {
		return nil, err
	}
	doGet := func(fileID string) (*http.Response, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.endpoint("/drive/v3/files/"+url.PathEscape(fileID)+"?alt=media"), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		return g.streamClient.Do(req)
	}
	resp, err := doGet(id)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound && wasCached {
		_ = resp.Body.Close()
		g.cacheInvalidatePrefix(clean)
		id, _, err = g.resolveItem(ctx, tok, relPath)
		if err != nil {
			return nil, err
		}
		resp, err = doGet(id)
		if err != nil {
			return nil, err
		}
	}
	return cloudDownloadResultFromResp(resp, "Google Drive")
}

const (
	gdriveSimpleUploadMax  = 4 << 20 // 4 MiB: single-request fast path
	gdriveResumableChunkSz = 8 << 20 // 8 MiB: exact multiple of 256 KiB required by Google Drive API
)

func (g *googleDriveProvider) Upload(ctx context.Context, relPath string, body io.Reader, size int64) error {
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	clean := cleanRelPath(relPath)
	if clean == "" {
		return errors.New("无效的文件路径")
	}
	defer g.cacheInvalidatePrefix(clean)
	parentRel := path.Dir(clean)
	if parentRel == "." {
		parentRel = ""
	}
	name := path.Base(clean)
	parentID, err := g.resolveDir(ctx, tok, parentRel)
	if err != nil {
		return err
	}

	existingID := ""
	if eid, isDir, found, rErr := g.findChild(ctx, tok, parentID, name, ""); rErr != nil {
		return rErr
	} else if found {
		if isDir {
			return fmt.Errorf("目标路径已存在同名文件夹: %s", name)
		}
		existingID = eid
	}

	// Fast single-request path for small files (<= 4 MiB)
	if size >= 0 && size <= gdriveSimpleUploadMax {
		raw, err := io.ReadAll(io.LimitReader(body, gdriveSimpleUploadMax+1))
		if err != nil {
			return err
		}
		if int64(len(raw)) <= gdriveSimpleUploadMax {
			if existingID != "" {
				req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, g.endpoint("/upload/drive/v3/files/"+url.PathEscape(existingID)+"?uploadType=media"), bytes.NewReader(raw))
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Content-Type", "application/octet-stream")
				resp, err := g.streamClient.Do(req)
				if err != nil {
					return err
				}
				defer func() { _ = resp.Body.Close() }()
				if resp.StatusCode >= 300 {
					er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
					return fmt.Errorf("Google Drive update failed (%d): %s", resp.StatusCode, string(er))
				}
				return nil
			}
			var randBuf [12]byte
			_, _ = rand.Read(randBuf[:])
			boundary := "omnipulse_gd_" + hex.EncodeToString(randBuf[:])
			metaBytes, _ := json.Marshal(map[string]any{"name": name, "parents": []string{parentID}})
			var mb bytes.Buffer
			fmt.Fprintf(&mb, "--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n%s\r\n--%s\r\nContent-Type: application/octet-stream\r\n\r\n", boundary, metaBytes, boundary)
			mb.Write(raw)
			fmt.Fprintf(&mb, "\r\n--%s--", boundary)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint("/upload/drive/v3/files?uploadType=multipart"), &mb)
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "multipart/related; boundary="+boundary)
			resp, err := g.streamClient.Do(req)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode >= 300 {
				er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
				return fmt.Errorf("Google Drive upload failed (%d): %s", resp.StatusCode, string(er))
			}
			return nil
		}
		// Exceeded declared small size; prepend already-read bytes and stream via resumable upload
		body = io.MultiReader(bytes.NewReader(raw), body)
		size = -1
	}

	// Resumable chunked streaming upload (supports multi-GB files with fixed 8 MiB RAM buffer)
	var initMethod, initURL string
	var metaBytes []byte
	if existingID != "" {
		initMethod = http.MethodPatch
		initURL = g.endpoint("/upload/drive/v3/files/" + url.PathEscape(existingID) + "?uploadType=resumable")
		metaBytes = []byte("{}")
	} else {
		initMethod = http.MethodPost
		initURL = g.endpoint("/upload/drive/v3/files?uploadType=resumable")
		metaBytes, _ = json.Marshal(map[string]any{"name": name, "parents": []string{parentID}})
	}
	initReq, _ := http.NewRequestWithContext(ctx, initMethod, initURL, bytes.NewReader(metaBytes))
	initReq.Header.Set("Authorization", "Bearer "+tok)
	initReq.Header.Set("Content-Type", "application/json; charset=UTF-8")
	initReq.Header.Set("X-Upload-Content-Type", "application/octet-stream")
	if size >= 0 {
		initReq.Header.Set("X-Upload-Content-Length", strconv.FormatInt(size, 10))
	}
	initResp, err := g.client.Do(initReq)
	if err != nil {
		return err
	}
	uploadURI := strings.TrimSpace(initResp.Header.Get("Location"))
	if initResp.StatusCode >= 300 || uploadURI == "" {
		er, _ := io.ReadAll(io.LimitReader(initResp.Body, 512))
		_ = initResp.Body.Close()
		return fmt.Errorf("Google Drive resumable init failed (%d): %s", initResp.StatusCode, string(er))
	}
	_ = initResp.Body.Close()

	return streamGoogleDriveResumable(ctx, g.streamClient, uploadURI, body, size, gdriveResumableChunkSz)
}

func streamGoogleDriveResumable(ctx context.Context, client *http.Client, uploadURI string, body io.Reader, declaredSize int64, chunkSize int) error {
	if chunkSize <= 0 {
		chunkSize = gdriveResumableChunkSz
	}
	buf := make([]byte, chunkSize)
	var offset int64
	var pendingByte [1]byte
	hasPending := false

	for {
		n := 0
		if hasPending {
			buf[0] = pendingByte[0]
			n = 1
			hasPending = false
		}
		var readErr error
		for n < chunkSize {
			nr, rErr := body.Read(buf[n:])
			n += nr
			if rErr != nil {
				readErr = rErr
				break
			}
		}
		if readErr != nil && readErr != io.EOF {
			return readErr
		}

		isFinal := readErr == io.EOF
		if !isFinal {
			// Peek 1 byte ahead to detect exact EOF on a chunk boundary so final Content-Range includes exact total size
			pn, pErr := body.Read(pendingByte[:])
			if pn > 0 {
				hasPending = true
			} else if pErr == io.EOF {
				isFinal = true
			} else if pErr != nil {
				return pErr
			}
		}

		var contentRange string
		if n == 0 && offset == 0 {
			contentRange = "bytes */0"
			isFinal = true
		} else {
			end := offset + int64(n) - 1
			if isFinal {
				total := offset + int64(n)
				contentRange = fmt.Sprintf("bytes %d-%d/%d", offset, end, total)
			} else if declaredSize > 0 {
				contentRange = fmt.Sprintf("bytes %d-%d/%d", offset, end, declaredSize)
			} else {
				contentRange = fmt.Sprintf("bytes %d-%d/*", offset, end)
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURI, bytes.NewReader(buf[:n]))
		if err != nil {
			return err
		}
		req.ContentLength = int64(n)
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Content-Range", contentRange)

		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		if isFinal {
			if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
				_ = resp.Body.Close()
				return nil
			}
			er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			return fmt.Errorf("Google Drive resumable finish failed (%d): %s", resp.StatusCode, string(er))
		}
		if resp.StatusCode == http.StatusPermanentRedirect || resp.StatusCode == 308 {
			_ = resp.Body.Close()
			offset += int64(n)
			continue
		}
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
			_ = resp.Body.Close()
			return nil
		}
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		return fmt.Errorf("Google Drive resumable chunk failed (%d): %s", resp.StatusCode, string(er))
	}
}

// Mkdir idempotently ensures every folder along relPath exists on Google Drive without creating duplicates.
func (g *googleDriveProvider) Mkdir(ctx context.Context, relPath string) error {
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	clean := cleanRelPath(relPath)
	if clean == "" {
		return nil
	}
	g.mkdirMu.Lock()
	defer g.mkdirMu.Unlock()

	curID := g.cfg.RootFolderID
	prefix := ""
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" {
			continue
		}
		if prefix == "" {
			prefix = seg
		} else {
			prefix += "/" + seg
		}
		if hitID, isDir, ok := g.cacheGetPath(prefix); ok && isDir {
			curID = hitID
			continue
		}
		id, _, found, err := g.findChild(ctx, tok, curID, seg, "folder")
		if err != nil {
			return err
		}
		if found {
			g.cachePutPath(prefix, id, true)
			curID = id
			continue
		}
		createdID, err := g.createFolder(ctx, tok, curID, seg)
		if err != nil {
			return err
		}
		g.cachePutPath(prefix, createdID, true)
		curID = createdID
	}
	return nil
}

// CopyFile performs a server-side copy of a single file within Google Drive (0 VPS traffic).
func (g *googleDriveProvider) CopyFile(ctx context.Context, srcRel, dstRel string) error {
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	cleanSrc := cleanRelPath(srcRel)
	cleanDst := cleanRelPath(dstRel)
	if cleanSrc == "" || cleanDst == "" {
		return errors.New("无效的复制路径")
	}
	srcID, isDir, err := g.resolveItem(ctx, tok, cleanSrc)
	if err != nil {
		return err
	}
	if isDir {
		return fmt.Errorf("不能使用单文件复制接口复制文件夹: %s", srcRel)
	}
	parentRel := path.Dir(cleanDst)
	if parentRel == "." {
		parentRel = ""
	}
	parentID, err := g.resolveDir(ctx, tok, parentRel)
	if err != nil {
		return err
	}
	name := path.Base(cleanDst)
	if existingID, _, found, err := g.findChild(ctx, tok, parentID, name, ""); err != nil {
		return err
	} else if found && existingID != "" {
		return fmt.Errorf("目标路径已存在同名项目: %s", name)
	}
	payload, _ := json.Marshal(map[string]any{
		"name":    name,
		"parents": []string{parentID},
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint("/drive/v3/files/"+url.PathEscape(srcID)+"/copy?fields=id"), bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Google Drive copy failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(er)))
	}
	g.cacheInvalidatePrefix(cleanDst)
	return nil
}

func (g *googleDriveProvider) Delete(ctx context.Context, relPath string) error {
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	id, _, err := g.resolveItem(ctx, tok, relPath)
	if err != nil {
		return err
	}
	if err := g.trashByID(ctx, tok, id); err != nil {
		return err
	}
	g.cacheInvalidatePrefix(cleanRelPath(relPath))
	return nil
}

func (g *googleDriveProvider) Rename(ctx context.Context, oldRel, newRel string) error {
	tok, err := g.token(ctx)
	if err != nil {
		return err
	}
	cleanOld := cleanRelPath(oldRel)
	cleanNew := cleanRelPath(newRel)
	if cleanOld == "" || cleanNew == "" {
		return errors.New("无效的路径")
	}
	if cleanOld == cleanNew {
		return nil
	}
	id, srcIsDir, err := g.resolveItem(ctx, tok, cleanOld)
	if err != nil {
		return err
	}
	oldParent := path.Dir(cleanOld)
	if oldParent == "." {
		oldParent = ""
	}
	newParent := path.Dir(cleanNew)
	if newParent == "." {
		newParent = ""
	}
	newParentID, err := g.resolveDir(ctx, tok, newParent)
	if err != nil {
		return err
	}
	newBase := path.Base(cleanNew)
	if existingID, existingIsDir, found, err := g.findChild(ctx, tok, newParentID, newBase, ""); err != nil {
		return err
	} else if found && existingID != id {
		if srcIsDir || existingIsDir {
			return fmt.Errorf("目标路径已存在同名项目: %s", newBase)
		}
		// File replacing an existing file (e.g. WebDAV MOVE overwrite): trash displaced file to avoid duplicate names.
		if err := g.trashByID(ctx, tok, existingID); err != nil {
			return err
		}
	}
	patchURL := g.endpoint("/drive/v3/files/" + url.PathEscape(id))
	if oldParent != newParent {
		oldParentID, err := g.resolveDir(ctx, tok, oldParent)
		if err != nil {
			return err
		}
		q := url.Values{}
		q.Set("addParents", newParentID)
		q.Set("removeParents", oldParentID)
		patchURL += "?" + q.Encode()
	}
	payload, _ := json.Marshal(map[string]string{"name": newBase})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Google Drive rename failed (%d): %s", resp.StatusCode, string(er))
	}
	g.cacheInvalidatePrefix(cleanOld)
	g.cacheInvalidatePrefix(cleanNew)
	return nil
}

func (g *googleDriveProvider) Quota(ctx context.Context) (CloudQuota, error) {
	tok, err := g.token(ctx)
	if err != nil {
		return CloudQuota{}, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, g.endpoint("/drive/v3/about?fields=storageQuota"), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := g.client.Do(req)
	if err != nil {
		return CloudQuota{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return CloudQuota{}, fmt.Errorf("Google Drive quota failed (%d): %s", resp.StatusCode, string(er))
	}
	var out struct {
		StorageQuota struct {
			Usage        string `json:"usage"`
			UsageInDrive string `json:"usageInDrive"`
			Limit        string `json:"limit"`
		} `json:"storageQuota"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	u, _ := strconv.ParseUint(out.StorageQuota.Usage, 10, 64)
	t, _ := strconv.ParseUint(out.StorageQuota.Limit, 10, 64)
	q := CloudQuota{Used: u, Total: t}
	if strings.TrimSpace(out.StorageQuota.UsageInDrive) != "" {
		if d, err := strconv.ParseUint(strings.TrimSpace(out.StorageQuota.UsageInDrive), 10, 64); err == nil {
			q.DriveUsed = d
			q.HasDriveUsed = true
		}
	}
	return q, nil
}

// ==================== 3. Microsoft OneDrive Provider (Graph v1.0) ====================

type oneDriveProvider struct {
	cfg          CloudMountConfig
	client       *http.Client
	streamClient *http.Client
	tokMu        sync.Mutex
	cachedTok    string
	tokExpiry    time.Time
}

func newOneDriveProvider(cfg CloudMountConfig) (*oneDriveProvider, error) {
	if cfg.AccessToken == "" && (cfg.RefreshToken == "" || cfg.ClientID == "") {
		return nil, errors.New("Microsoft OneDrive 需要填写 Access Token，或填写 Client ID + Refresh Token（机密应用还需 Client Secret）")
	}
	tenant := strings.TrimSpace(cfg.Tenant)
	if tenant == "" {
		tenant = "common"
	}
	if strings.ContainsAny(tenant, "/\\?# \t\r\n") || len(tenant) > 128 {
		return nil, errors.New("OneDrive Tenant 参数不合法")
	}
	cfg.Tenant = tenant
	return &oneDriveProvider{
		cfg:    cfg,
		client: &http.Client{Timeout: 45 * time.Second},
		streamClient: &http.Client{
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				ResponseHeaderTimeout: 60 * time.Second,
				IdleConnTimeout:       90 * time.Second,
			},
		},
	}, nil
}

func (o *oneDriveProvider) token(ctx context.Context) (string, error) {
	if o.cfg.RefreshToken != "" && o.cfg.ClientID != "" {
		o.tokMu.Lock()
		if o.cachedTok != "" && time.Now().Before(o.tokExpiry) {
			tok := o.cachedTok
			o.tokMu.Unlock()
			return tok, nil
		}
		o.tokMu.Unlock()

		form := url.Values{
			"client_id":     {o.cfg.ClientID},
			"refresh_token": {o.cfg.RefreshToken},
			"grant_type":    {"refresh_token"},
			"scope":         {"Files.ReadWrite offline_access"},
		}
		if o.cfg.ClientSecret != "" {
			form.Set("client_secret", o.cfg.ClientSecret)
		}
		u := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(o.cfg.Tenant))
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := o.client.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
			Error       string `json:"error_description"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode >= 300 || out.AccessToken == "" {
			return "", fmt.Errorf("OneDrive OAuth2 refresh failed (%d): %s", resp.StatusCode, out.Error)
		}
		ttl := time.Duration(out.ExpiresIn) * time.Second
		if ttl <= 3*time.Minute {
			ttl = 45 * time.Minute
		} else {
			ttl -= 2 * time.Minute
		}
		o.tokMu.Lock()
		o.cachedTok = out.AccessToken
		o.tokExpiry = time.Now().Add(ttl)
		o.tokMu.Unlock()
		return out.AccessToken, nil
	}
	return o.cfg.AccessToken, nil
}

func (o *oneDriveProvider) fullPath(rel string) string {
	root := cleanRelPath(o.cfg.RootPath)
	c := cleanRelPath(rel)
	if root == "" {
		return c
	}
	if c == "" {
		return root
	}
	return root + "/" + c
}

func (o *oneDriveProvider) itemURL(rel, suffix string) string {
	fp := o.fullPath(rel)
	if fp == "" {
		return "https://graph.microsoft.com/v1.0/me/drive/root" + suffix
	}
	return "https://graph.microsoft.com/v1.0/me/drive/root:/" + encodePathSegments(fp) + ":" + suffix
}

func (o *oneDriveProvider) List(ctx context.Context, relPath string) ([]CloudEntry, error) {
	tok, err := o.token(ctx)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, o.itemURL(relPath, "/children?$top=200"), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("OneDrive list failed (%d): %s", resp.StatusCode, string(er))
	}
	var res struct {
		Value []struct {
			Name                 string    `json:"name"`
			Size                 int64     `json:"size"`
			LastModifiedDateTime time.Time `json:"lastModifiedDateTime"`
			Folder               *struct{} `json:"folder"`
			File                 *struct {
				MimeType string `json:"mimeType"`
			} `json:"file"`
		} `json:"value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	cleanDir := cleanRelPath(relPath)
	out := make([]CloudEntry, 0, len(res.Value))
	for _, it := range res.Value {
		ep := it.Name
		if cleanDir != "" {
			ep = cleanDir + "/" + it.Name
		}
		m := ""
		if it.File != nil {
			m = it.File.MimeType
		}
		out = append(out, CloudEntry{
			Name: it.Name, Path: ep, IsDir: it.Folder != nil, Size: it.Size, ModTime: it.LastModifiedDateTime, Mime: m,
		})
	}
	sortCloudEntries(out)
	return out, nil
}

func (o *oneDriveProvider) Download(ctx context.Context, relPath string) (io.ReadCloser, string, int64, error) {
	res, err := o.DownloadRange(ctx, relPath, "")
	if err != nil {
		return nil, "", 0, err
	}
	return res.Body, res.ContentType, res.Size, nil
}

func (o *oneDriveProvider) DownloadRange(ctx context.Context, relPath string, rangeHeader string) (*CloudDownloadResult, error) {
	tok, err := o.token(ctx)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, o.itemURL(relPath, "/content"), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	resp, err := o.streamClient.Do(req)
	if err != nil {
		return nil, err
	}
	return cloudDownloadResultFromResp(resp, "OneDrive")
}

func (o *oneDriveProvider) Upload(ctx context.Context, relPath string, body io.Reader, size int64) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, o.itemURL(relPath, "/content"), body)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("OneDrive upload failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (o *oneDriveProvider) Mkdir(ctx context.Context, relPath string) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	clean := cleanRelPath(relPath)
	parentRel := path.Dir(clean)
	if parentRel == "." {
		parentRel = ""
	}
	payload, _ := json.Marshal(map[string]any{
		"name":                              path.Base(clean),
		"folder":                            map[string]any{},
		"@microsoft.graph.conflictBehavior": "fail",
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, o.itemURL(parentRel, "/children"), bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusConflict {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("OneDrive mkdir failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (o *oneDriveProvider) Delete(ctx context.Context, relPath string) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, o.itemURL(relPath, ""), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("OneDrive delete failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (o *oneDriveProvider) Rename(ctx context.Context, oldRel, newRel string) error {
	tok, err := o.token(ctx)
	if err != nil {
		return err
	}
	cleanOld := cleanRelPath(oldRel)
	cleanNew := cleanRelPath(newRel)
	body := map[string]any{"name": path.Base(cleanNew)}
	oldParent := path.Dir(cleanOld)
	if oldParent == "." {
		oldParent = ""
	}
	newParent := path.Dir(cleanNew)
	if newParent == "." {
		newParent = ""
	}
	if oldParent != newParent {
		fullDir := o.fullPath(newParent)
		refPath := "/drive/root:"
		if fullDir != "" {
			refPath = "/drive/root:/" + fullDir
		}
		body["parentReference"] = map[string]string{"path": refPath}
	}
	payload, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPatch, o.itemURL(cleanOld, ""), bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("OneDrive rename failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (o *oneDriveProvider) Quota(ctx context.Context) (CloudQuota, error) {
	tok, err := o.token(ctx)
	if err != nil {
		return CloudQuota{}, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://graph.microsoft.com/v1.0/me/drive", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := o.client.Do(req)
	if err != nil {
		return CloudQuota{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return CloudQuota{}, fmt.Errorf("OneDrive quota failed (%d): %s", resp.StatusCode, string(er))
	}
	var out struct {
		Quota struct {
			Used  uint64 `json:"used"`
			Total uint64 `json:"total"`
		} `json:"quota"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return CloudQuota{Used: out.Quota.Used, Total: out.Quota.Total}, nil
}

// ==================== 4. S3 / Cloudflare R2 / MinIO Provider (AWS SigV4) ====================

type s3Provider struct {
	cfg    CloudMountConfig
	client *http.Client
}

func newS3Provider(cfg CloudMountConfig) (*s3Provider, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" || strings.TrimSpace(cfg.Bucket) == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("S3/R2 存储需要填写 Endpoint、Bucket、Access Key 与 Secret Key")
	}
	ep := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		ep = "https://" + ep
	}
	if _, err := security.ValidateExternalURL(ep, AllowPrivateEndpointsForTest); err != nil {
		return nil, fmt.Errorf("S3 Endpoint 地址不合法或指向受限内网地址: %w", err)
	}
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = "auto"
	}
	return &s3Provider{cfg: cfg, client: security.NewSafeHTTPClient(45*time.Second, AllowPrivateEndpointsForTest)}, nil
}

func (s *s3Provider) objectKey(rel string) string {
	root := cleanRelPath(s.cfg.RootPath)
	c := cleanRelPath(rel)
	if root == "" {
		return c
	}
	if c == "" {
		return root
	}
	return root + "/" + c
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func (s *s3Provider) signAndDo(ctx context.Context, method, objKey string, query url.Values, body []byte, extra map[string]string) (*http.Response, error) {
	ep := strings.TrimRight(strings.TrimSpace(s.cfg.Endpoint), "/")
	if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, err
	}
	rawPath := "/" + s.cfg.Bucket
	escapedPath := "/" + url.PathEscape(s.cfg.Bucket)
	if objKey != "" {
		rawPath += "/" + objKey
		escapedPath += "/" + encodePathSegments(objKey)
	}
	if !s.cfg.PathStyle && !strings.Contains(u.Host, s.cfg.Bucket+".") {
		// Path-style is universal for R2/MinIO/custom endpoints; keep path-style default when host has no bucket prefix
	}
	u.Path = rawPath
	u.RawPath = escapedPath
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadSum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Host", u.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	for k, v := range extra {
		req.Header.Set(k, v)
	}

	canonHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", u.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonReq := strings.Join([]string{method, u.EscapedPath(), u.RawQuery, canonHeaders, signedHeaders, payloadHash}, "\n")
	crSum := sha256.Sum256([]byte(canonReq))
	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.cfg.Region)
	strToSign := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, hex.EncodeToString(crSum[:])}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.cfg.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.cfg.Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, strToSign))

	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", s.cfg.AccessKey, scope, signedHeaders, sig))
	return s.client.Do(req)
}

func (s *s3Provider) List(ctx context.Context, relPath string) ([]CloudEntry, error) {
	prefix := s.objectKey(relPath)
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	q := url.Values{"list-type": {"2"}, "delimiter": {"/"}, "max-keys": {"500"}}
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	resp, err := s.signAndDo(ctx, http.MethodGet, "", q, nil, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("S3 list failed (%d): %s", resp.StatusCode, string(er))
	}
	var res struct {
		CommonPrefixes []struct {
			Prefix string `xml:"Prefix"`
		} `xml:"CommonPrefixes"`
		Contents []struct {
			Key          string    `xml:"Key"`
			Size         int64     `xml:"Size"`
			LastModified time.Time `xml:"LastModified"`
		} `xml:"Contents"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	cleanDir := cleanRelPath(relPath)
	out := make([]CloudEntry, 0, len(res.CommonPrefixes)+len(res.Contents))
	for _, cp := range res.CommonPrefixes {
		sub := strings.TrimSuffix(strings.TrimPrefix(cp.Prefix, prefix), "/")
		if sub == "" {
			continue
		}
		ep := sub
		if cleanDir != "" {
			ep = cleanDir + "/" + sub
		}
		out = append(out, CloudEntry{Name: sub, Path: ep, IsDir: true})
	}
	for _, obj := range res.Contents {
		sub := strings.TrimPrefix(obj.Key, prefix)
		if sub == "" || strings.HasSuffix(sub, "/") {
			continue
		}
		ep := sub
		if cleanDir != "" {
			ep = cleanDir + "/" + sub
		}
		out = append(out, CloudEntry{Name: sub, Path: ep, IsDir: false, Size: obj.Size, ModTime: obj.LastModified})
	}
	sortCloudEntries(out)
	return out, nil
}

func (s *s3Provider) Download(ctx context.Context, relPath string) (io.ReadCloser, string, int64, error) {
	res, err := s.DownloadRange(ctx, relPath, "")
	if err != nil {
		return nil, "", 0, err
	}
	return res.Body, res.ContentType, res.Size, nil
}

func (s *s3Provider) DownloadRange(ctx context.Context, relPath string, rangeHeader string) (*CloudDownloadResult, error) {
	var extra map[string]string
	if rangeHeader != "" {
		extra = map[string]string{"Range": rangeHeader}
	}
	resp, err := s.signAndDo(ctx, http.MethodGet, s.objectKey(relPath), nil, nil, extra)
	if err != nil {
		return nil, err
	}
	return cloudDownloadResultFromResp(resp, "S3")
}

func (s *s3Provider) Upload(ctx context.Context, relPath string, body io.Reader, size int64) error {
	const maxS3SinglePut = 40 << 20
	raw, err := io.ReadAll(io.LimitReader(body, maxS3SinglePut+1))
	if err != nil {
		return err
	}
	if len(raw) > maxS3SinglePut {
		return fmt.Errorf("S3 upload exceeds 40 MiB single-PUT limit")
	}
	resp, err := s.signAndDo(ctx, http.MethodPut, s.objectKey(relPath), nil, raw, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("S3 put failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (s *s3Provider) Mkdir(ctx context.Context, relPath string) error {
	key := strings.TrimSuffix(s.objectKey(relPath), "/") + "/"
	resp, err := s.signAndDo(ctx, http.MethodPut, key, nil, nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("S3 mkdir failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (s *s3Provider) Delete(ctx context.Context, relPath string) error {
	resp, err := s.signAndDo(ctx, http.MethodDelete, s.objectKey(relPath), nil, nil, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("S3 delete failed (%d): %s", resp.StatusCode, string(er))
	}
	return nil
}

func (s *s3Provider) Rename(ctx context.Context, oldRel, newRel string) error {
	rc, _, sz, err := s.Download(ctx, oldRel)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	if err := s.Upload(ctx, newRel, rc, sz); err != nil {
		return err
	}
	return s.Delete(ctx, oldRel)
}

const cloudflareR2FreeTierBytes uint64 = 10 << 30 // 10 GB monthly free tier display quota

var cloudflareAPIBaseURL = "https://api.cloudflare.com/client/v4"

func parseCloudflareR2Endpoint(endpoint string) (accountID string, jurisdiction string, ok bool) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", "", false
	}
	if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	const suffix = ".r2.cloudflarestorage.com"
	if !strings.HasSuffix(host, suffix) {
		return "", "", false
	}
	sub := strings.TrimSuffix(host, suffix)
	parts := strings.Split(sub, ".")
	if len(parts) == 1 && parts[0] != "" {
		return parts[0], "", true
	}
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		switch parts[1] {
		case "eu", "us", "fedramp", "fedramp-high", "default":
			return parts[0], parts[1], true
		}
	}
	return "", "", false
}

func parseCFUint64(raw json.RawMessage) uint64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	s = strings.Trim(s, `"`)
	if s == "" {
		return 0
	}
	if v, err := strconv.ParseUint(s, 10, 64); err == nil {
		return v
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 0 {
		return uint64(f)
	}
	return 0
}

func (s *s3Provider) fetchCloudflareR2Quota(ctx context.Context) (CloudQuota, error) {
	tok := strings.TrimSpace(s.cfg.CFApiToken)
	accountID, jurisdiction, ok := parseCloudflareR2Endpoint(s.cfg.Endpoint)
	if !ok {
		return CloudQuota{}, errors.New("无法从 Endpoint 提取 Cloudflare Account ID（标准格式为 https://<account_id>.r2.cloudflarestorage.com）")
	}
	bucket := strings.TrimSpace(s.cfg.Bucket)
	base := strings.TrimRight(cloudflareAPIBaseURL, "/")
	reqURL := fmt.Sprintf("%s/accounts/%s/r2/buckets/%s/usage", base, url.PathEscape(accountID), url.PathEscape(bucket))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return CloudQuota{}, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	if jurisdiction != "" && jurisdiction != "default" {
		req.Header.Set("cf-r2-jurisdiction", jurisdiction)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return CloudQuota{}, fmt.Errorf("请求 Cloudflare R2 额度 API 失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return CloudQuota{}, err
	}
	var payload struct {
		Success bool `json:"success"`
		Errors  []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
		Result struct {
			PayloadSize                 json.RawMessage `json:"payloadSize"`
			MetadataSize                json.RawMessage `json:"metadataSize"`
			InfrequentAccessPayloadSize json.RawMessage `json:"infrequentAccessPayloadSize"`
			InfrequentAccessMetaSize    json.RawMessage `json:"infrequentAccessMetadataSize"`
		} `json:"result"`
	}
	_ = json.Unmarshal(rawBody, &payload)
	if resp.StatusCode >= 300 || !payload.Success {
		if len(payload.Errors) > 0 && strings.TrimSpace(payload.Errors[0].Message) != "" {
			return CloudQuota{}, fmt.Errorf("Cloudflare R2 额度查询失败 (%d): %s", resp.StatusCode, payload.Errors[0].Message)
		}
		return CloudQuota{}, fmt.Errorf("Cloudflare R2 额度查询失败 (%d)", resp.StatusCode)
	}
	used := parseCFUint64(payload.Result.PayloadSize) +
		parseCFUint64(payload.Result.MetadataSize) +
		parseCFUint64(payload.Result.InfrequentAccessPayloadSize) +
		parseCFUint64(payload.Result.InfrequentAccessMetaSize)
	return CloudQuota{
		Used:       used,
		Total:      cloudflareR2FreeTierBytes,
		IsFreeTier: true,
	}, nil
}

func (s *s3Provider) Quota(ctx context.Context) (CloudQuota, error) {
	if strings.TrimSpace(s.cfg.CFApiToken) != "" {
		return s.fetchCloudflareR2Quota(ctx)
	}
	_, err := s.List(ctx, "")
	return CloudQuota{}, err
}

// ==================== 5. Unified Cloud WebDAV Gateway (/webdav/<mount_name>/) ====================

// ServeCloudWebDAV exposes any CloudProvider (Google Drive, OneDrive, S3, External WebDAV)
// over standard RFC 4918 WebDAV under /webdav/<mount_name>/.
type cloudDAVLock struct {
	Token     string
	Path      string
	Depth     string
	Owner     string
	Timeout   int
	ExpiresAt time.Time
}

type cloudDAVLockManager struct {
	mu    sync.Mutex
	locks map[string]cloudDAVLock // token -> lock
}

var globalCloudDAVLocks = &cloudDAVLockManager{
	locks: make(map[string]cloudDAVLock),
}

func (m *cloudDAVLockManager) sweepLocked(now time.Time) {
	for tok, lk := range m.locks {
		if now.After(lk.ExpiresAt) {
			delete(m.locks, tok)
		}
	}
}

func (m *cloudDAVLockManager) createOrRefresh(reqToken, pathKey, depth, owner string, timeoutSec int) cloudDAVLock {
	if timeoutSec <= 0 || timeoutSec > 1800 {
		timeoutSec = 1800
	}
	if depth != "0" && depth != "infinity" {
		depth = "infinity"
	}
	if strings.TrimSpace(owner) == "" {
		owner = "OmniPulse"
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepLocked(now)

	if reqToken != "" {
		if lk, ok := m.locks[reqToken]; ok {
			lk.Timeout = timeoutSec
			lk.ExpiresAt = now.Add(time.Duration(timeoutSec) * time.Second)
			m.locks[reqToken] = lk
			return lk
		}
	}

	var raw [16]byte
	_, _ = rand.Read(raw[:])
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	tok := fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
	lk := cloudDAVLock{
		Token:     tok,
		Path:      pathKey,
		Depth:     depth,
		Owner:     owner,
		Timeout:   timeoutSec,
		ExpiresAt: now.Add(time.Duration(timeoutSec) * time.Second),
	}
	const maxCloudDAVLocks = 4096
	if len(m.locks) >= maxCloudDAVLocks {
		// Evict oldest expiring lock to keep memory strictly bounded.
		var oldestTok string
		var oldestExp time.Time
		for k, v := range m.locks {
			if oldestTok == "" || v.ExpiresAt.Before(oldestExp) {
				oldestTok = k
				oldestExp = v.ExpiresAt
			}
		}
		if oldestTok != "" {
			delete(m.locks, oldestTok)
		}
	}
	m.locks[tok] = lk
	return lk
}

func (m *cloudDAVLockManager) unlock(token string) {
	token = strings.TrimSpace(strings.Trim(token, "<>"))
	if token == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.locks, token)
	m.sweepLocked(time.Now())
}

func parseDAVTimeoutSeconds(hdr string) int {
	for _, part := range strings.Split(hdr, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "second-") {
			if n, err := strconv.Atoi(strings.TrimSpace(part[7:])); err == nil && n > 0 {
				if n > 1800 {
					return 1800
				}
				return n
			}
		}
	}
	return 1800
}

func extractDAVIfToken(ifHdr string) string {
	start := strings.Index(ifHdr, "<")
	if start < 0 {
		return ""
	}
	end := strings.Index(ifHdr[start+1:], ">")
	if end <= 0 {
		return ""
	}
	return strings.TrimSpace(ifHdr[start+1 : start+1+end])
}

func extractDAVDestinationRel(destRaw, prefix string) (string, bool) {
	destRaw = strings.TrimSpace(destRaw)
	if destRaw == "" {
		return "", false
	}
	destPath := destRaw
	if u, uErr := url.Parse(destRaw); uErr == nil {
		destPath = u.Path
	}
	if dec, uErr := url.PathUnescape(destPath); uErr == nil {
		destPath = dec
	}
	normPrefix := strings.TrimRight(prefix, "/")
	if normPrefix != "" && destPath != normPrefix && !strings.HasPrefix(destPath, normPrefix+"/") {
		return "", false
	}
	return cleanRelPath(strings.TrimPrefix(destPath, normPrefix)), true
}

func copyCloudPath(ctx context.Context, p CloudProvider, srcRel, dstRel string, depth string, maxDepth int) error {
	if maxDepth <= 0 {
		return errors.New("copy depth limit exceeded")
	}
	srcRel = cleanRelPath(srcRel)
	dstRel = cleanRelPath(dstRel)
	if srcRel == "" || dstRel == "" || srcRel == dstRel {
		return errors.New("invalid copy source or destination")
	}
	// Resolve source type reliably from parent directory listing (some providers return empty List() on files)
	parent := path.Dir(srcRel)
	if parent == "." {
		parent = ""
	}
	base := path.Base(srcRel)
	parentEntries, err := p.List(ctx, parent)
	if err != nil {
		return err
	}
	var srcEntry *CloudEntry
	for i := range parentEntries {
		if parentEntries[i].Name == base {
			srcEntry = &parentEntries[i]
			break
		}
	}
	if srcEntry == nil {
		return fmt.Errorf("source not found: %s", srcRel)
	}
	if srcEntry.IsDir {
		if err := p.Mkdir(ctx, dstRel); err != nil {
			return err
		}
		if depth == "0" {
			return nil
		}
		entries, err := p.List(ctx, srcRel)
		if err != nil {
			return err
		}
		for _, it := range entries {
			childSrc := cleanRelPath(it.Path)
			childDst := cleanRelPath(dstRel + "/" + it.Name)
			if it.IsDir {
				if err := copyCloudPath(ctx, p, childSrc, childDst, "infinity", maxDepth-1); err != nil {
					return err
				}
			} else {
				rc, _, sz, err := p.Download(ctx, childSrc)
				if err != nil {
					return err
				}
				upErr := p.Upload(ctx, childDst, rc, sz)
				_ = rc.Close()
				if upErr != nil {
					return upErr
				}
			}
		}
		return nil
	}
	// Single file copy
	rc, _, sz, err := p.Download(ctx, srcRel)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	return p.Upload(ctx, dstRel, rc, sz)
}

func cloudWebDAVPath(rel string) string {
	rel = cleanRelPath(rel)
	if rel == "" {
		return WebDAVSubDir
	}
	return WebDAVSubDir + "/" + rel
}

func stripCloudWebDAVPrefix(p string) string {
	p = cleanRelPath(p)
	if p == WebDAVSubDir {
		return ""
	}
	if strings.HasPrefix(p, WebDAVSubDir+"/") {
		return strings.TrimPrefix(p, WebDAVSubDir+"/")
	}
	return p
}

func ensureCloudWebDAVDir(ctx context.Context, p CloudProvider) {
	if _, isS3 := p.(*s3Provider); isS3 {
		if entries, err := p.List(ctx, ""); err == nil {
			for _, it := range entries {
				if it.IsDir && it.Name == WebDAVSubDir {
					return
				}
			}
		}
		_ = p.Mkdir(ctx, WebDAVSubDir)
		return
	}
	if _, err := p.List(ctx, WebDAVSubDir); err == nil {
		return
	}
	_ = p.Mkdir(ctx, WebDAVSubDir)
}

func ServeCloudWebDAV(w http.ResponseWriter, r *http.Request, prefix string, p CloudProvider) {
	prefix = strings.TrimRight(prefix, "/")
	encPrefix := "/" + encodePathSegments(strings.TrimPrefix(prefix, "/"))
	rel := strings.TrimPrefix(r.URL.Path, prefix)
	rel = cleanRelPath(rel)
	davRel := cloudWebDAVPath(rel)

	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("DAV", "1, 2")
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MOVE, COPY, PROPFIND, LOCK, UNLOCK")
		w.Header().Set("MS-Author-Via", "DAV")
		w.WriteHeader(http.StatusOK)
		return

	case "PROPFIND":
		depth := strings.TrimSpace(r.Header.Get("Depth"))
		if depth == "" {
			depth = "1"
		}
		var entries []CloudEntry
		isDir := true
		if rel == "" {
			ensureCloudWebDAVDir(r.Context(), p)
			if depth != "0" {
				var err error
				entries, err = p.List(r.Context(), WebDAVSubDir)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
			}
		} else {
			list, err := p.List(r.Context(), davRel)
			if err == nil {
				if depth != "0" {
					entries = list
				}
			} else {
				// Could be a single file; inspect parent
				parent := path.Dir(davRel)
				if parent == "." {
					parent = WebDAVSubDir
				}
				base := path.Base(davRel)
				pList, pErr := p.List(r.Context(), parent)
				if pErr != nil {
					http.Error(w, pErr.Error(), http.StatusNotFound)
					return
				}
				found := false
				for _, it := range pList {
					if it.Name == base {
						isDir = it.IsDir
						entries = []CloudEntry{it}
						found = true
						break
					}
				}
				if !found {
					http.NotFound(w, r)
					return
				}
			}
		}

		var buf bytes.Buffer
		buf.WriteString(`<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">`)
		writeResp := func(href string, dir bool, size int64, mod time.Time, ct string) {
			if mod.IsZero() {
				mod = time.Now().UTC()
			}
			buf.WriteString(`<D:response><D:href>`)
			_ = xml.EscapeText(&buf, []byte(href))
			buf.WriteString(`</D:href><D:propstat><D:prop>`)
			if dir {
				buf.WriteString(`<D:resourcetype><D:collection/></D:resourcetype>`)
			} else {
				buf.WriteString(`<D:resourcetype/>`)
				fmt.Fprintf(&buf, `<D:getcontentlength>%d</D:getcontentlength>`, size)
				if ct == "" {
					ct = mime.TypeByExtension(path.Ext(href))
				}
				if ct != "" {
					buf.WriteString(`<D:getcontenttype>`)
					_ = xml.EscapeText(&buf, []byte(ct))
					buf.WriteString(`</D:getcontenttype>`)
				}
			}
			fmt.Fprintf(&buf, `<D:getlastmodified>%s</D:getlastmodified>`, mod.UTC().Format(http.TimeFormat))
			buf.WriteString(`<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>`)
			buf.WriteString(`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`)
		}

		baseHref := encPrefix + "/"
		if rel != "" {
			baseHref = encPrefix + "/" + encodePathSegments(rel)
			if isDir {
				baseHref += "/"
			}
		}
		if isDir {
			writeResp(baseHref, true, 0, time.Now().UTC(), "")
			for _, it := range entries {
				clientRel := stripCloudWebDAVPrefix(it.Path)
				if clientRel == "" {
					continue
				}
				eh := encPrefix + "/" + encodePathSegments(clientRel)
				if it.IsDir {
					eh += "/"
				}
				writeResp(eh, it.IsDir, it.Size, it.ModTime, it.Mime)
			}
		} else if len(entries) == 1 {
			writeResp(baseHref, false, entries[0].Size, entries[0].ModTime, entries[0].Mime)
		}
		buf.WriteString(`</D:multistatus>`)
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = w.Write(buf.Bytes())
		return

	case http.MethodGet, http.MethodHead:
		if rel == "" {
			ensureCloudWebDAVDir(r.Context(), p)
			w.WriteHeader(http.StatusOK)
			return
		}
		res, err := DownloadCloud(r.Context(), p, davRel, r.Header.Get("Range"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		defer func() { _ = res.Body.Close() }()
		if res.AcceptRanges != "" {
			w.Header().Set("Accept-Ranges", res.AcceptRanges)
		} else {
			w.Header().Set("Accept-Ranges", "bytes")
		}
		if res.ContentType != "" {
			w.Header().Set("Content-Type", res.ContentType)
		}
		if res.ContentRange != "" {
			w.Header().Set("Content-Range", res.ContentRange)
		}
		if res.ETag != "" {
			w.Header().Set("ETag", res.ETag)
		}
		if res.LastModified != "" {
			w.Header().Set("Last-Modified", res.LastModified)
		}
		if res.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		if res.Size >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(res.Size, 10))
		}
		status := res.StatusCode
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, res.Body)
		}
		return

	case http.MethodPut:
		if rel == "" {
			http.Error(w, "invalid target path", http.StatusBadRequest)
			return
		}
		ensureCloudWebDAVDir(r.Context(), p)
		if err := p.Upload(r.Context(), davRel, r.Body, r.ContentLength); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return

	case "MKCOL":
		if rel == "" {
			http.Error(w, "invalid dir path", http.StatusBadRequest)
			return
		}
		ensureCloudWebDAVDir(r.Context(), p)
		if err := p.Mkdir(r.Context(), davRel); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return

	case http.MethodDelete:
		if rel == "" {
			http.Error(w, "cannot delete WebDAV root", http.StatusForbidden)
			return
		}
		if err := p.Delete(r.Context(), davRel); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return

	case "MOVE":
		if rel == "" {
			http.Error(w, "cannot move WebDAV root", http.StatusForbidden)
			return
		}
		newRel, ok := extractDAVDestinationRel(r.Header.Get("Destination"), prefix)
		if !ok || newRel == "" {
			http.Error(w, "missing Destination", http.StatusBadRequest)
			return
		}
		ensureCloudWebDAVDir(r.Context(), p)
		if err := p.Rename(r.Context(), davRel, cloudWebDAVPath(newRel)); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return

	case "COPY":
		if rel == "" {
			http.Error(w, "cannot copy WebDAV root", http.StatusForbidden)
			return
		}
		newRel, ok := extractDAVDestinationRel(r.Header.Get("Destination"), prefix)
		if !ok || newRel == "" {
			http.Error(w, "missing Destination", http.StatusBadRequest)
			return
		}
		ensureCloudWebDAVDir(r.Context(), p)
		depth := strings.ToLower(strings.TrimSpace(r.Header.Get("Depth")))
		if depth == "" {
			depth = "infinity"
		}
		if err := copyCloudPath(r.Context(), p, davRel, cloudWebDAVPath(newRel), depth, 16); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return

	case "LOCK":
		depth := strings.ToLower(strings.TrimSpace(r.Header.Get("Depth")))
		if depth != "0" {
			depth = "infinity"
		}
		timeoutSec := parseDAVTimeoutSeconds(r.Header.Get("Timeout"))
		owner := ""
		if r.Body != nil {
			var lockReq struct {
				Owner struct {
					Href string `xml:"href"`
					Text string `xml:",chardata"`
				} `xml:"owner"`
			}
			rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
			if len(rawBody) > 0 && xml.Unmarshal(rawBody, &lockReq) == nil {
				owner = strings.TrimSpace(lockReq.Owner.Href)
				if owner == "" {
					owner = strings.TrimSpace(lockReq.Owner.Text)
				}
			}
		}
		reqTok := extractDAVIfToken(r.Header.Get("If"))
		lk := globalCloudDAVLocks.createOrRefresh(reqTok, prefix+"/"+rel, depth, owner, timeoutSec)

		var buf bytes.Buffer
		buf.WriteString(`<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>`)
		buf.WriteString(`<D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>`)
		fmt.Fprintf(&buf, `<D:depth>%s</D:depth>`, lk.Depth)
		buf.WriteString(`<D:owner>`)
		_ = xml.EscapeText(&buf, []byte(lk.Owner))
		buf.WriteString(`</D:owner>`)
		fmt.Fprintf(&buf, `<D:timeout>Second-%d</D:timeout>`, lk.Timeout)
		buf.WriteString(`<D:locktoken><D:href>`)
		_ = xml.EscapeText(&buf, []byte(lk.Token))
		buf.WriteString(`</D:href></D:locktoken>`)
		buf.WriteString(`</D:activelock></D:lockdiscovery></D:prop>`)

		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Lock-Token", "<"+lk.Token+">")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return

	case "UNLOCK":
		globalCloudDAVLocks.unlock(r.Header.Get("Lock-Token"))
		w.WriteHeader(http.StatusNoContent)
		return

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
