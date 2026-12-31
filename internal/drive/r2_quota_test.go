package drive

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseCloudflareR2Endpoint(t *testing.T) {
	cases := []struct {
		ep   string
		acct string
		jur  string
		ok   bool
	}{
		{"https://abc123def456.r2.cloudflarestorage.com", "abc123def456", "", true},
		{"https://ABC123.eu.r2.cloudflarestorage.com/", "abc123", "eu", true},
		{"acc999.fedramp.r2.cloudflarestorage.com", "acc999", "fedramp", true},
		{"https://s3.amazonaws.com", "", "", false},
		{"http://127.0.0.1:9000", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		acct, jur, ok := parseCloudflareR2Endpoint(tc.ep)
		if ok != tc.ok || acct != tc.acct || jur != tc.jur {
			t.Errorf("parseCloudflareR2Endpoint(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.ep, acct, jur, ok, tc.acct, tc.jur, tc.ok)
		}
	}
}

func TestS3ProviderCloudflareR2Quota(t *testing.T) {
	prevAllow := AllowPrivateEndpointsForTest
	prevBase := cloudflareAPIBaseURL
	AllowPrivateEndpointsForTest = true
	defer func() {
		AllowPrivateEndpointsForTest = prevAllow
		cloudflareAPIBaseURL = prevBase
	}()

	var gotPath, gotAuth, gotJur string
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotJur = r.Header.Get("cf-r2-jurisdiction")
		if gotAuth == "Bearer bad-token" {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": false,
				"errors":  []map[string]any{{"code": 9109, "message": "Unauthorized to access requested resource"}},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"success": true,
			"errors": [],
			"result": {
				"payloadSize": "2147483648",
				"metadataSize": 1048576,
				"infrequentAccessPayloadSize": "524288",
				"infrequentAccessMetadataSize": "0"
			}
		}`))
	}))
	defer cfSrv.Close()
	cloudflareAPIBaseURL = cfSrv.URL

	// 1. EU jurisdiction R2 bucket usage query
	prov, err := newS3Provider(CloudMountConfig{
		Endpoint:   "https://acct123456.eu.r2.cloudflarestorage.com",
		Bucket:     "my-r2-bucket",
		AccessKey:  "ak",
		SecretKey:  "sk",
		Region:     "auto",
		CFApiToken: "cf-good-token",
	})
	if err != nil {
		t.Fatalf("newS3Provider failed: %v", err)
	}
	q, err := prov.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota failed: %v", err)
	}
	if gotPath != "/accounts/acct123456/r2/buckets/my-r2-bucket/usage" {
		t.Fatalf("unexpected CF API path: %q", gotPath)
	}
	if gotAuth != "Bearer cf-good-token" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotJur != "eu" {
		t.Fatalf("expected cf-r2-jurisdiction=eu, got %q", gotJur)
	}
	wantUsed := uint64(2147483648 + 1048576 + 524288)
	if q.Used != wantUsed || q.Total != cloudflareR2FreeTierBytes || !q.IsFreeTier {
		t.Fatalf("unexpected quota: got %+v, want used=%d total=%d isFreeTier=true", q, wantUsed, cloudflareR2FreeTierBytes)
	}

	// 2. Unauthorized CF token returns explicit error
	provBad, err := newS3Provider(CloudMountConfig{
		Endpoint:   "https://acct123456.r2.cloudflarestorage.com",
		Bucket:     "my-r2-bucket",
		AccessKey:  "ak",
		SecretKey:  "sk",
		CFApiToken: "bad-token",
	})
	if err != nil {
		t.Fatalf("newS3Provider bad failed: %v", err)
	}
	if _, err := provBad.Quota(context.Background()); err == nil || !strings.Contains(err.Error(), "Unauthorized") {
		t.Fatalf("expected unauthorized CF error, got %v", err)
	}

	// 3. Non-R2 endpoint with cf_api_token returns helpful error
	provNonR2, err := newS3Provider(CloudMountConfig{
		Endpoint:   "http://127.0.0.1:9000",
		Bucket:     "minio-bucket",
		AccessKey:  "ak",
		SecretKey:  "sk",
		CFApiToken: "cf-good-token",
	})
	if err != nil {
		t.Fatalf("newS3Provider non-r2 failed: %v", err)
	}
	if _, err := provNonR2.Quota(context.Background()); err == nil || !strings.Contains(err.Error(), "Account ID") {
		t.Fatalf("expected account id extraction error, got %v", err)
	}
}

func TestGoogleDriveQuotaBreakdown(t *testing.T) {
	var body string
	gdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/drive/v3/about" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer gdSrv.Close()

	prov, err := newGoogleDriveProvider(CloudMountConfig{AccessToken: "gd-tok"})
	if err != nil {
		t.Fatalf("newGoogleDriveProvider failed: %v", err)
	}
	prov.apiBase = gdSrv.URL

	// 1. Mixed Drive + Gmail/Photos usage
	body = `{"storageQuota":{"limit":"16106127360","usage":"7730941132","usageInDrive":"2147483648","usageInDriveTrash":"1024"}}`
	q, err := prov.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota failed: %v", err)
	}
	if q.Total != 16106127360 || q.Used != 7730941132 || !q.HasDriveUsed || q.DriveUsed != 2147483648 || q.IsFreeTier {
		t.Fatalf("unexpected mixed Google Drive quota: %+v", q)
	}

	// 2. Zero Drive files, all quota in Gmail/Photos
	body = `{"storageQuota":{"limit":"16106127360","usage":"7730941132","usageInDrive":"0"}}`
	q, err = prov.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota zero-drive failed: %v", err)
	}
	if !q.HasDriveUsed || q.DriveUsed != 0 || q.Used != 7730941132 {
		t.Fatalf("unexpected zero-drive Google Drive quota: %+v", q)
	}

	// 3. usageInDrive omitted
	body = `{"storageQuota":{"limit":"16106127360","usage":"7730941132"}}`
	q, err = prov.Quota(context.Background())
	if err != nil {
		t.Fatalf("Quota omitted-drive failed: %v", err)
	}
	if q.HasDriveUsed || q.Used != 7730941132 {
		t.Fatalf("unexpected omitted-drive Google Drive quota: %+v", q)
	}
}

func TestGoogleDrivePathCacheAndStaleRecovery(t *testing.T) {
	var lookupCalls atomic.Int64
	var staleMode atomic.Bool

	gdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			q := r.URL.Query().Get("q")
			// Listing children of folder "dir-photos"
			if strings.Contains(q, "'dir-photos' in parents") && !strings.Contains(q, "name = ") {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"files":[
					{"id":"id-f1","name":"f1.jpg","mimeType":"image/jpeg","size":"5","modifiedTime":"2026-01-01T00:00:00Z"},
					{"id":"id-f2","name":"f2.txt","mimeType":"text/plain","size":"5","modifiedTime":"2026-01-01T00:00:00Z"},
					{"id":"id-f3","name":"f3.txt","mimeType":"text/plain","size":"5","modifiedTime":"2026-01-01T00:00:00Z"}
				]}`))
				return
			}
			// Single-item metadata lookup (findChild)
			lookupCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "name = 'photos'") {
				_, _ = w.Write([]byte(`{"files":[{"id":"dir-photos","mimeType":"application/vnd.google-apps.folder"}]}`))
				return
			}
			if strings.Contains(q, "name = 'f1.jpg'") {
				if staleMode.Load() {
					_, _ = w.Write([]byte(`{"files":[{"id":"id-f1-new","mimeType":"image/jpeg"}]}`))
				} else {
					_, _ = w.Write([]byte(`{"files":[{"id":"id-f1","mimeType":"image/jpeg"}]}`))
				}
				return
			}
			_, _ = w.Write([]byte(`{"files":[]}`))

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/") && r.URL.Query().Get("alt") == "media":
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			if id == "id-f1" && staleMode.Load() {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("body:" + id))

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer gdSrv.Close()

	prov, err := newGoogleDriveProvider(CloudMountConfig{AccessToken: "gd-tok"})
	if err != nil {
		t.Fatalf("newGoogleDriveProvider failed: %v", err)
	}
	prov.apiBase = gdSrv.URL

	// 1. List("photos") resolves "photos" once and populates IDs of f1/f2/f3 into cache
	entries, err := prov.List(context.Background(), "photos")
	if err != nil || len(entries) != 3 {
		t.Fatalf("List failed: len=%d err=%v", len(entries), err)
	}
	if got := lookupCalls.Load(); got != 1 {
		t.Fatalf("expected 1 lookup for 'photos', got %d", got)
	}

	// 2. Downloading all 3 files MUST hit cache with 0 extra metadata lookup calls!
	for _, tc := range []struct{ path, want string }{
		{"photos/f1.jpg", "body:id-f1"},
		{"photos/f2.txt", "body:id-f2"},
		{"photos/f3.txt", "body:id-f3"},
	} {
		rc, _, _, err := prov.Download(context.Background(), tc.path)
		if err != nil {
			t.Fatalf("Download %s failed: %v", tc.path, err)
		}
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(raw) != tc.want {
			t.Fatalf("Download %s = %q, want %q", tc.path, string(raw), tc.want)
		}
	}
	if got := lookupCalls.Load(); got != 1 {
		t.Fatalf("expected 0 extra lookup calls after List cache fill, got %d total", got)
	}

	// 3. Stale cache 404 auto-recovery: old id-f1 returns 404 -> transparently refreshes to id-f1-new
	staleMode.Store(true)
	rc, _, _, err := prov.Download(context.Background(), "photos/f1.jpg")
	if err != nil {
		t.Fatalf("Download stale recovery failed: %v", err)
	}
	raw, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(raw) != "body:id-f1-new" {
		t.Fatalf("expected refreshed body:id-f1-new, got %q", string(raw))
	}

	// 4. Delete invalidates cached entry
	if err := prov.Delete(context.Background(), "photos/f2.txt"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if _, _, ok := prov.cacheGetPath("photos/f2.txt"); ok {
		t.Fatalf("expected deleted path photos/f2.txt to be evicted from cache")
	}
}
