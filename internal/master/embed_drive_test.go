package master

import (
	"net/http/httptest"
	"testing"
)

func TestIsSameOriginDriveRequest(t *testing.T) {
	reqSame := httptest.NewRequest("POST", "https://panel.example.com/embed/drive/node-1/api/mkdir", nil)
	reqSame.Host = "panel.example.com"
	reqSame.Header.Set("Origin", "https://panel.example.com")
	if !isSameOriginDriveRequest(reqSame) {
		t.Fatalf("expected same-origin request to pass")
	}

	reqXF := httptest.NewRequest("POST", "http://127.0.0.1:18443/embed/drive/node-1/api/mkdir", nil)
	reqXF.Host = "127.0.0.1:18443"
	reqXF.Header.Set("X-Forwarded-Host", "panel.example.com")
	reqXF.Header.Set("Origin", "https://panel.example.com")
	if !isSameOriginDriveRequest(reqXF) {
		t.Fatalf("expected X-Forwarded-Host matching Origin to pass")
	}

	reqCross := httptest.NewRequest("POST", "https://panel.example.com/embed/drive/node-1/api/mkdir", nil)
	reqCross.Host = "panel.example.com"
	reqCross.Header.Set("Origin", "https://evil.example.org")
	if isSameOriginDriveRequest(reqCross) {
		t.Fatalf("expected cross-origin request to be rejected")
	}

	reqNoOrigin := httptest.NewRequest("POST", "https://panel.example.com/embed/drive/node-1/api/mkdir", nil)
	reqNoOrigin.Host = "panel.example.com"
	if !isSameOriginDriveRequest(reqNoOrigin) {
		t.Fatalf("expected request without Origin/Referer to pass")
	}
}
