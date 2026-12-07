package egress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
)

func TestStrictBindFailClosed(t *testing.T) {
	// 203.0.113.99 is TEST-NET-3 and will not exist on local NICs.
	d := NewDialer(config.EgressConfig{
		Mode:       "direct",
		BindIP:     "203.0.113.99",
		IPVersion:  4,
		StrictBind: true,
	}, 2*time.Second)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	client := d.HTTPClient(2 * time.Second)
	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatalf("expected strict_bind to fail when bind_ip is absent")
	}
	if !errors.Is(err, ErrBindIPNotPresent) {
		t.Fatalf("expected ErrBindIPNotPresent, got %v", err)
	}
}

func TestIPWatcherDetectsDynamicChange(t *testing.T) {
	var seq atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seq.Add(1) == 1 {
			_, _ = w.Write([]byte("1.2.3.4\n"))
		} else {
			_, _ = w.Write([]byte("5.6.7.8\n"))
		}
	}))
	defer srv.Close()

	d := NewDialer(config.EgressConfig{Mode: "direct", IPVersion: 4}, 3*time.Second)
	w := NewIPWatcher(d, srv.URL)

	ip1, old1, changed1, err := w.Check(context.Background())
	if err != nil {
		t.Fatalf("first check failed: %v", err)
	}
	if ip1 != "1.2.3.4" || old1 != "" || changed1 {
		t.Fatalf("unexpected first check result: ip=%s old=%s changed=%v", ip1, old1, changed1)
	}

	ip2, old2, changed2, err := w.Check(context.Background())
	if err != nil {
		t.Fatalf("second check failed: %v", err)
	}
	if ip2 != "5.6.7.8" || old2 != "1.2.3.4" || !changed2 {
		t.Fatalf("expected dynamic IP change 1.2.3.4 -> 5.6.7.8, got ip=%s old=%s changed=%v", ip2, old2, changed2)
	}
}
