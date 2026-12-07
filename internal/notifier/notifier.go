package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/config"
	"github.com/HANLINGVABCN/omnipulse/internal/diffalert"
	"github.com/HANLINGVABCN/omnipulse/internal/security"
)

type Notifier interface {
	Name() string
	Send(ctx context.Context, alert diffalert.Alert) error
}

// Dispatcher fans out alerts asynchronously to all configured notification channels.
type Dispatcher struct {
	notifiers []Notifier
	logger    *slog.Logger
}

func NewDispatcher(cfg *config.MasterConfig, logger *slog.Logger) *Dispatcher {
	var list []Notifier
	client := &http.Client{Timeout: 10 * time.Second}

	if cfg.Telegram.Enabled && cfg.Telegram.BotToken != "" && len(cfg.Telegram.AdminChatIDs) > 0 {
		list = append(list, &telegramNotifier{
			client:   client,
			baseURL:  strings.TrimRight(cfg.Telegram.APIBaseURL, "/"),
			botToken: cfg.Telegram.BotToken,
			chatIDs:  cfg.Telegram.AdminChatIDs,
		})
	}
	if cfg.Notifiers.Webhook.Enabled && cfg.Notifiers.Webhook.URL != "" {
		if _, err := security.ValidateExternalURL(cfg.Notifiers.Webhook.URL, cfg.Notifiers.Webhook.AllowPrivate); err == nil {
			list = append(list, &webhookNotifier{
				client: client,
				url:    cfg.Notifiers.Webhook.URL,
				secret: cfg.Notifiers.Webhook.Secret,
			})
		} else if logger != nil {
			logger.Warn("webhook notifier skipped due to SSRF URL validation", "error", err)
		}
	}
	if cfg.Notifiers.Bark.Enabled && cfg.Notifiers.Bark.DeviceKey != "" {
		list = append(list, &barkNotifier{
			client:    client,
			serverURL: strings.TrimRight(cfg.Notifiers.Bark.ServerURL, "/"),
			deviceKey: cfg.Notifiers.Bark.DeviceKey,
		})
	}
	if cfg.Notifiers.Discord.Enabled && cfg.Notifiers.Discord.WebhookURL != "" {
		list = append(list, &discordNotifier{client: client, url: cfg.Notifiers.Discord.WebhookURL})
	}
	if cfg.Notifiers.Feishu.Enabled && cfg.Notifiers.Feishu.WebhookURL != "" {
		list = append(list, &feishuNotifier{client: client, url: cfg.Notifiers.Feishu.WebhookURL})
	}

	return &Dispatcher{notifiers: list, logger: logger}
}

func (d *Dispatcher) Dispatch(ctx context.Context, alerts []diffalert.Alert) {
	if len(alerts) == 0 || len(d.notifiers) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, a := range alerts {
		for _, n := range d.notifiers {
			wg.Add(1)
			go func(nf Notifier, al diffalert.Alert) {
				defer wg.Done()
				c, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				if err := nf.Send(c, al); err != nil && d.logger != nil {
					d.logger.Warn("notifier send failed", "channel", nf.Name(), "kind", al.Kind, "error", err)
				}
			}(n, a)
		}
	}
	wg.Wait()
}

type webhookNotifier struct {
	client *http.Client
	url    string
	secret string
}

func (w *webhookNotifier) Name() string { return "webhook" }

func (w *webhookNotifier) Send(ctx context.Context, alert diffalert.Alert) error {
	body, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if w.secret != "" {
		req.Header.Set("X-GeoPulse-Signature", "sha256="+security.ComputePayloadHMAC(w.secret, body))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

type telegramNotifier struct {
	client   *http.Client
	baseURL  string
	botToken string
	chatIDs  []int64
}

func (t *telegramNotifier) Name() string { return "telegram" }

func (t *telegramNotifier) Send(ctx context.Context, alert diffalert.Alert) error {
	icon := "ℹ️"
	if alert.Severity == diffalert.SeverityCritical {
		icon = "🚨"
	} else if alert.Severity == diffalert.SeverityWarn {
		icon = "⚠️"
	}
	text := fmt.Sprintf("%s <b>%s</b>\n%s\n<code>%s</code>", icon, htmlEscape(alert.Title), htmlEscape(alert.Message), alert.CreatedAt.Format(time.RFC3339))

	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", t.baseURL, t.botToken)
	for _, cid := range t.chatIDs {
		payload := map[string]any{
			"chat_id":                  cid,
			"text":                     text,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}
		raw, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := t.client.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
	}
	return nil
}

type barkNotifier struct {
	client    *http.Client
	serverURL string
	deviceKey string
}

func (b *barkNotifier) Name() string { return "bark" }

func (b *barkNotifier) Send(ctx context.Context, alert diffalert.Alert) error {
	u := fmt.Sprintf("%s/%s/%s/%s", b.serverURL, url.PathEscape(b.deviceKey), url.PathEscape(alert.Title), url.PathEscape(alert.Message))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("bark status %d", resp.StatusCode)
	}
	return nil
}

type discordNotifier struct {
	client *http.Client
	url    string
}

func (d *discordNotifier) Name() string { return "discord" }

func (d *discordNotifier) Send(ctx context.Context, alert diffalert.Alert) error {
	raw, _ := json.Marshal(map[string]string{
		"content": fmt.Sprintf("**[%s] %s**\n%s", alert.Severity, alert.Title, alert.Message),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("discord status %d", resp.StatusCode)
	}
	return nil
}

type feishuNotifier struct {
	client *http.Client
	url    string
}

func (f *feishuNotifier) Name() string { return "feishu" }

func (f *feishuNotifier) Send(ctx context.Context, alert diffalert.Alert) error {
	raw, _ := json.Marshal(map[string]any{
		"msg_type": "text",
		"content": map[string]string{
			"text": fmt.Sprintf("[%s] %s\n%s", alert.Severity, alert.Title, alert.Message),
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("feishu status %d", resp.StatusCode)
	}
	return nil
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
