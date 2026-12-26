package alerts

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const defaultNtfyServerURL = "https://ntfy.sh"

var ntfyTopicRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// NtfyTargetHint builds a safe, secret-free target summary for an ntfy channel.
func NtfyTargetHint(serverURL, topic string) string {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || u.Host == "" {
		return topic
	}
	return u.Host + "/" + topic
}

func validateNtfyConfig(serverURL, topic, authMode, username, secret string, allowInsecureHTTP bool) (ChannelSecretConfig, string, error) {
	rawURL := strings.TrimSpace(serverURL)
	if rawURL == "" {
		rawURL = defaultNtfyServerURL
	}
	normalizedURL, err := ValidateWebhookURL(rawURL, allowInsecureHTTP)
	if err != nil {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid ntfy server_url", ErrInvalidInput)
	}
	normalizedURL = strings.TrimRight(normalizedURL, "/")

	t := strings.TrimSpace(topic)
	if !ntfyTopicRe.MatchString(t) || strings.Contains(t, "..") {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid ntfy topic", ErrInvalidInput)
	}

	mode := strings.ToLower(strings.TrimSpace(authMode))
	if mode == "" {
		mode = NtfyAuthNone
	}
	user := strings.TrimSpace(username)
	if strings.ContainsAny(user, "\r\n") || len(user) > 256 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid ntfy username", ErrInvalidInput)
	}
	if strings.ContainsAny(secret, "\r\n") || len(secret) > 512 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid ntfy secret", ErrInvalidInput)
	}

	switch mode {
	case NtfyAuthNone:
		user = ""
		secret = ""
	case NtfyAuthBearer:
		if secret == "" {
			return ChannelSecretConfig{}, "", fmt.Errorf("%w: ntfy bearer auth requires secret", ErrInvalidInput)
		}
		user = ""
	case NtfyAuthBasic:
		if user == "" || secret == "" {
			return ChannelSecretConfig{}, "", fmt.Errorf("%w: ntfy basic auth requires username and secret", ErrInvalidInput)
		}
	default:
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: ntfy auth_mode must be none, bearer, or basic", ErrInvalidInput)
	}

	return ChannelSecretConfig{
		NtfyServerURL: normalizedURL,
		NtfyTopic:     t,
		NtfyAuthMode:  mode,
		NtfyUsername:  user,
		NtfySecret:    secret,
	}, NtfyTargetHint(normalizedURL, t), nil
}

func ntfyPriorityForSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return "5"
	case SeverityWarning:
		return "4"
	default:
		return "3"
	}
}

func ntfyTagsForSeverity(severity, event string) string {
	if event == EventResolved {
		return "white_check_mark"
	}
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case SeverityCritical:
		return "rotating_light"
	case SeverityWarning:
		return "warning"
	default:
		return "information_source"
	}
}

func sanitizeHeaderValue(raw string) string {
	cleaned := strings.NewReplacer("\r", " ", "\n", " ").Replace(strings.TrimSpace(raw))
	return truncateRunes(cleaned, 200)
}

func (n *Notifier) sendNtfy(ctx context.Context, cfg ChannelSecretConfig, payload NotificationPayload) SendResult {
	title := fmt.Sprintf("[%s] %s — %s", strings.ToUpper(payload.Severity), payload.RuleName, payload.Server)
	if payload.Event == EventTest {
		title = "[Suar] Test Notification"
	}
	body := formatTelegramMessage(payload)
	return n.postNtfyMessage(ctx, cfg, title, body, ntfyPriorityForSeverity(payload.Severity), ntfyTagsForSeverity(payload.Severity, payload.Event))
}

func (n *Notifier) postNtfyMessage(ctx context.Context, cfg ChannelSecretConfig, title, body, priority, tags string) SendResult {
	start := time.Now()
	serverURL := strings.TrimRight(strings.TrimSpace(cfg.NtfyServerURL), "/")
	topic := strings.TrimSpace(cfg.NtfyTopic)
	if serverURL == "" || !ntfyTopicRe.MatchString(topic) {
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "ntfy configuration incomplete"}
	}
	if _, err := ValidateWebhookURL(serverURL, n.allowInsecureHTTP); err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "ntfy server url violates outbound safety policy"}
	}

	endpoint := serverURL + "/" + topic
	reqCtx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader([]byte(body)))
	if err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeMessage(err.Error(), cfg.NtfySecret, endpoint),
		}
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("User-Agent", "Suar-Alerting")
	req.Header.Set("Title", sanitizeHeaderValue(title))
	req.Header.Set("Priority", priority)
	if tags != "" {
		req.Header.Set("Tags", sanitizeHeaderValue(tags))
	}

	switch cfg.NtfyAuthMode {
	case NtfyAuthBearer:
		if cfg.NtfySecret != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.NtfySecret)
		}
	case NtfyAuthBasic:
		if cfg.NtfyUsername != "" && cfg.NtfySecret != "" {
			creds := base64.StdEncoding.EncodeToString([]byte(cfg.NtfyUsername + ":" + cfg.NtfySecret))
			req.Header.Set("Authorization", "Basic "+creds)
		}
	}

	resp, err := n.client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    latency,
			ErrorMessage: sanitizeHTTPError(err, cfg.NtfySecret, endpoint),
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))

	statusCode := resp.StatusCode
	if statusCode >= 200 && statusCode < 300 {
		return SendResult{
			OK:         true,
			Status:     DeliverySent,
			HTTPStatus: &statusCode,
			LatencyMS:  latency,
		}
	}
	return SendResult{
		OK:           false,
		Status:       DeliveryFailed,
		HTTPStatus:   &statusCode,
		LatencyMS:    latency,
		ErrorMessage: fmt.Sprintf("ntfy server returned HTTP %d", statusCode),
	}
}
