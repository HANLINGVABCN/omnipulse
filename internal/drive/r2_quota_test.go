package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	if q.Used != wantUsed || q.Total != cloudflareR2FreeTierBytes {
		t.Fatalf("unexpected quota: got %+v, want used=%d total=%d", q, wantUsed, cloudflareR2FreeTierBytes)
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
