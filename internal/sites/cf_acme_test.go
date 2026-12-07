package sites

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCFClientVerifyZoneAndTXT(t *testing.T) {
	var createdName, createdContent, deletedPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Invalid token"}]}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/user/tokens/verify":
			_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			name := r.URL.Query().Get("name")
			if name == "" || name == "com" || name == "example.com" {
				if name == "example.com" || name == "" {
					_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z123","name":"example.com","status":"active"}]}`))
					return
				}
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z123/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			createdName, _ = body["name"].(string)
			createdContent, _ = body["content"].(string)
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec-999"}}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/z123/dns_records/"):
			deletedPath = r.URL.Path
			_, _ = w.Write([]byte(`{"success":true,"result":{"id":"rec-999"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cf := &CFClient{Token: "test-tok", BaseURL: ts.URL, HTTP: ts.Client()}
	zones, st, err := cf.VerifyToken(context.Background())
	if err != nil || st != "active" || len(zones) != 1 || zones[0] != "example.com" {
		t.Fatalf("VerifyToken unexpected: zones=%v st=%q err=%v", zones, st, err)
	}

	zID, zName, err := cf.FindZoneID(context.Background(), "*.sub.example.com")
	if err != nil || zID != "z123" || zName != "example.com" {
		t.Fatalf("FindZoneID unexpected: id=%q name=%q err=%v", zID, zName, err)
	}

	recID, err := cf.CreateTXTRecord(context.Background(), zID, "_acme-challenge.sub.example.com", "challenge-val")
	if err != nil || recID != "rec-999" || createdName != "_acme-challenge.sub.example.com" || createdContent != "challenge-val" {
		t.Fatalf("CreateTXTRecord unexpected: recID=%q name=%q val=%q err=%v", recID, createdName, createdContent, err)
	}

	if err := cf.DeleteDNSRecord(context.Background(), zID, recID); err != nil || deletedPath != "/zones/z123/dns_records/rec-999" {
		t.Fatalf("DeleteDNSRecord unexpected: path=%q err=%v", deletedPath, err)
	}
}

func TestNormalizeACMEDomainsAndCertMatch(t *testing.T) {
	doms, err := NormalizeACMEDomains("test.example.com, *.example.com")
	if err != nil || len(doms) != 2 || doms[0] != "test.example.com" || doms[1] != "*.example.com" {
		t.Fatalf("NormalizeACMEDomains unexpected: %v err=%v", doms, err)
	}
	if _, err := NormalizeACMEDomains(":8080"); err == nil {
		t.Fatalf("expected port-only address to be rejected for DNS-01")
	}

	certPEM, _ := makeSelfSignedPEM(t, "*.example.com")
	if !CertMatchesAndValid(certPEM, []string{"*.example.com"}, 30) {
		t.Fatalf("expected wildcard cert to match")
	}
	if CertMatchesAndValid(certPEM, []string{"other.example.org"}, 30) {
		t.Fatalf("expected mismatched domain to fail")
	}
}
