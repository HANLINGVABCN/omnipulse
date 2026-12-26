package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

func sampleAlert(sev string) diffalert.Alert {
	return diffalert.Alert{
		TenantID:  "default",
		NodeID:    "node-jp-1",
		ProfileID: "jp-v4",
		Severity:  sev,
		Kind:      "google_cn",
		Title:     "Alert <script>&\"test\"",
		Message:   "IP 1.2.3.4 drifted / CN > US",
		CreatedAt: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
	}
}

func TestNewDispatcherNilAndSSRFSkip(t *testing.T) {
	dNil := NewDispatcher(nil, nil)
	if len(dNil.notifiers) != 0 {
		t.Fatalf("expected 0 notifiers for nil config, got %d", len(dNil.notifiers))
	}
	// Dispatching on empty dispatcher is a safe no-op.
	dNil.Dispatch(context.Background(), []diffalert.Alert{sampleAlert(diffalert.SeverityInfo)})

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	cfg := &config.MasterConfig{
		Notifiers: config.NotifiersConfig{
			Webhook: config.WebhookNotifierConfig{
				Enabled:      true,
				URL:          "http://127.0.0.1:9999/hook",
				AllowPrivate: false,
			},
		},
	}
	d := NewDispatcher(cfg, logger)
	if len(d.notifiers) != 0 {
		t.Fatalf("expected loopback webhook skipped when AllowPrivate=false, got %d", len(d.notifiers))
	}
	if !strings.Contains(logBuf.String(), "SSRF") {
		t.Fatalf("expected SSRF warning in logs, got %s", logBuf.String())
	}
}

func TestAllChannelsDeliveryAndFormatting(t *testing.T) {
	var mu sync.Mutex
	tgChats := make(map[int64]string)
	var webhookSig string
	var webhookBody []byte
	var barkPath string
	var discordContent string
	var feishuText string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/botTOKEN/sendMessage"):
			var p struct {
				ChatID    int64  `json:"chat_id"`
				Text      string `json:"text"`
				ParseMode string `json:"parse_mode"`
			}
			_ = json.Unmarshal(body, &p)
			if p.ParseMode != "HTML" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			tgChats[p.ChatID] = p.Text
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/webhook":
			webhookSig = r.Header.Get("X-OmniPulse-Signature")
			webhookBody = append([]byte(nil), body...)
			w.WriteHeader(http.StatusNoContent)
		case strings.HasPrefix(r.URL.Path, "/bark/"):
			barkPath = r.URL.EscapedPath()
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/discord":
			var p map[string]string
			_ = json.Unmarshal(body, &p)
			discordContent = p["content"]
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/feishu":
			var p struct {
				MsgType string            `json:"msg_type"`
				Content map[string]string `json:"content"`
			}
			_ = json.Unmarshal(body, &p)
			if p.MsgType != "text" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			feishuText = p.Content["text"]
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &config.MasterConfig{
		Telegram: config.TelegramConfig{
			Enabled:      true,
			BotToken:     "TOKEN",
			AdminChatIDs: []int64{1001, 1002},
			APIBaseURL:   srv.URL,
		},
		Notifiers: config.NotifiersConfig{
			Webhook: config.WebhookNotifierConfig{
				Enabled:      true,
				URL:          srv.URL + "/webhook",
				Secret:       "wh-secret-123",
				AllowPrivate: true,
			},
			Bark: config.BarkNotifierConfig{
				Enabled:   true,
				ServerURL: srv.URL + "/bark",
				DeviceKey: "dev-key/1",
			},
			Discord: config.DiscordNotifierConfig{
				Enabled:    true,
				WebhookURL: srv.URL + "/discord",
			},
			Feishu: config.FeishuNotifierConfig{
				Enabled:    true,
				WebhookURL: srv.URL + "/feishu",
			},
		},
	}

	disp := NewDispatcher(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if len(disp.notifiers) != 5 {
		t.Fatalf("expected 5 active notifiers, got %d", len(disp.notifiers))
	}

	al := sampleAlert(diffalert.SeverityCritical)
	disp.Dispatch(context.Background(), []diffalert.Alert{al})

	mu.Lock()
	defer mu.Unlock()
	if len(tgChats) != 2 {
		t.Fatalf("expected Telegram delivery to 2 chats, got %d", len(tgChats))
	}
	tgText := tgChats[1001]
	if !strings.Contains(tgText, "🚨") || !strings.Contains(tgText, "&lt;script&gt;&amp;") || strings.Contains(tgText, "<script>") {
		t.Fatalf("Telegram HTML escaping/icon invalid: %q", tgText)
	}
	if !security.VerifyPayloadHMAC("wh-secret-123", webhookBody, webhookSig) {
		t.Fatalf("webhook HMAC verification failed: sig=%q", webhookSig)
	}
	if !strings.Contains(barkPath, "dev-key%2F1") {
		t.Fatalf("expected Bark path-escaped device key, got %q", barkPath)
	}
	if !strings.Contains(discordContent, "[CRITICAL]") || !strings.Contains(feishuText, "[CRITICAL]") {
		t.Fatalf("unexpected discord=%q feishu=%q", discordContent, feishuText)
	}
}

func TestTelegramChecksStatusCodeAndContinuesAllChats(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			ChatID int64 `json:"chat_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		hits.Add(1)
		if p.ChatID == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tn := &telegramNotifier{
		client:   srv.Client(),
		baseURL:  srv.URL,
		botToken: "tok",
		chatIDs:  []int64{1, 2},
	}
	err := tn.Send(context.Background(), sampleAlert(diffalert.SeverityWarn))
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("expected 429 error from telegramNotifier, got %v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected telegramNotifier to attempt both chat IDs even when first returns 429, got %d hits", hits.Load())
	}
}

func TestChannelErrorPathsAndContextCancellation(t *testing.T) {
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(2 * time.Second)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()

	al := sampleAlert(diffalert.SeverityInfo)
	notifiers := []Notifier{
		&webhookNotifier{client: errSrv.Client(), url: errSrv.URL + "/err"},
		&telegramNotifier{client: errSrv.Client(), baseURL: errSrv.URL, botToken: "t", chatIDs: []int64{9}},
		&barkNotifier{client: errSrv.Client(), serverURL: errSrv.URL, deviceKey: "k"},
		&discordNotifier{client: errSrv.Client(), url: errSrv.URL + "/err"},
		&feishuNotifier{client: errSrv.Client(), url: errSrv.URL + "/err"},
	}
	for _, n := range notifiers {
		if n.Name() == "" {
			t.Fatal("notifier Name() should be non-empty")
		}
		if err := n.Send(context.Background(), al); err == nil {
			t.Errorf("expected HTTP 500 error from %s", n.Name())
		}
	}

	// Context cancellation aborts promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	wSlow := &webhookNotifier{client: errSrv.Client(), url: errSrv.URL + "/slow"}
	if err := wSlow.Send(ctx, al); err == nil {
		t.Fatal("expected deadline exceeded error on slow webhook")
	}
}

func TestDispatchConcurrentRaceSafety(t *testing.T) {
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &config.MasterConfig{
		Notifiers: config.NotifiersConfig{
			Webhook: config.WebhookNotifierConfig{Enabled: true, URL: srv.URL, AllowPrivate: true},
			Discord: config.DiscordNotifierConfig{Enabled: true, WebhookURL: srv.URL},
		},
	}
	disp := NewDispatcher(cfg, nil)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			disp.Dispatch(context.Background(), []diffalert.Alert{
				sampleAlert(diffalert.SeverityInfo),
				sampleAlert(diffalert.SeverityWarn),
			})
		}()
	}
	wg.Wait()
	if got := count.Load(); got != 24 {
		t.Fatalf("expected 6 * 2 alerts * 2 channels = 24 requests, got %d", got)
	}
}
