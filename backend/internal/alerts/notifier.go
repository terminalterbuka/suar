package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	defaultTelegramAPIBase  = "https://api.telegram.org"
	defaultAlertTimeout     = 10 * time.Second
	maxErrorBodyBytes       = 1024
	maxErrorMessageRunes    = 400
	maxTelegramMessageRunes = 4096
)

var (
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetworkPrefix = netip.MustParsePrefix("0.0.0.0/8")
	botTokenPathRe    = regexp.MustCompile(`/bot[^/\s]+`)
)

var blockedWebhookHeaders = map[string]struct{}{
	"host":                 {},
	"content-length":       {},
	"authorization":        {},
	"cookie":               {},
	"set-cookie":           {},
	"x-suar-signature-256": {},
	"content-type":         {},
	"user-agent":           {},
	"transfer-encoding":    {},
	"connection":           {},
	"proxy-authorization":  {},
	"te":                   {},
	"trailer":              {},
	"upgrade":              {},
}

type ipResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// NotifierOptions configures the outbound alert notifier.
type NotifierOptions struct {
	TelegramAPIBaseURL string
	AllowInsecureHTTP  bool
	HTTPTimeout        time.Duration
	Resolver           ipResolver
	SMTPRootCAs        *x509.CertPool
}

// Notifier sends Telegram, Webhook, ntfy, and SMTP alert notifications with
// strict SSRF validation and secret redaction.
type Notifier struct {
	telegramBaseURL   string
	allowInsecureHTTP bool
	timeout           time.Duration
	resolver          ipResolver
	smtpRootCAs       *x509.CertPool
	client            *http.Client
}

// NewNotifier builds a Notifier with SSRF-protected transport settings.
func NewNotifier(opts NotifierOptions) *Notifier {
	base := strings.TrimSpace(opts.TelegramAPIBaseURL)
	if base == "" {
		base = defaultTelegramAPIBase
	}
	base = strings.TrimRight(base, "/")

	timeout := opts.HTTPTimeout
	if timeout <= 0 {
		timeout = defaultAlertTimeout
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	n := &Notifier{
		telegramBaseURL:   base,
		allowInsecureHTTP: opts.AllowInsecureHTTP,
		timeout:           timeout,
		resolver:          resolver,
		smtpRootCAs:       opts.SMTPRootCAs,
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           n.dialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ExpectContinueTimeout: time.Second,
	}
	n.client = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return n
}

func (n *Notifier) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid address", ErrUnsafeTarget)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("%w: invalid port", ErrUnsafeTarget)
	}

	var ips []net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ips = []net.IP{parsed}
	} else {
		if !n.allowInsecureHTTP && isLocalHostname(host) {
			return nil, fmt.Errorf("%w: local hostname rejected", ErrUnsafeTarget)
		}
		resolved, err := n.resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve host: %w", err)
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("%w: no addresses resolved", ErrUnsafeTarget)
		}
		ips = make([]net.IP, 0, len(resolved))
		for _, ipAddr := range resolved {
			ips = append(ips, ipAddr.IP)
		}
	}

	if !n.allowInsecureHTTP {
		for _, ip := range ips {
			if !isSafeTargetIP(ip) {
				return nil, fmt.Errorf("%w: target IP is not permitted", ErrUnsafeTarget)
			}
		}
	}

	dialer := &net.Dialer{
		Timeout:   n.timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			if n.allowInsecureHTTP {
				return nil
			}
			dialHost, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: invalid dial target", ErrUnsafeTarget)
			}
			ip := net.ParseIP(dialHost)
			if ip == nil || !isSafeTargetIP(ip) {
				return fmt.Errorf("%w: target IP is not permitted", ErrUnsafeTarget)
			}
			return nil
		},
	}

	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("dial failed")
	}
	return nil, lastErr
}

// isSafeTargetIP verifies that ip is a publicly routable global unicast address,
// rejecting loopback, unspecified, link-local, multicast, RFC1918/fc00::/7
// private, and CGNAT 100.64.0.0/10 ranges.
func isSafeTargetIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsPrivate() ||
		!addr.IsGlobalUnicast() {
		return false
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || thisNetworkPrefix.Contains(addr) {
			return false
		}
	}
	return true
}

func isLocalHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// ValidateWebhookURL validates a webhook destination URL against SSRF policy.
func ValidateWebhookURL(raw string, allowInsecureHTTP bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 {
		return "", fmt.Errorf("%w: invalid webhook url", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid webhook url", ErrInvalidInput)
	}
	scheme := strings.ToLower(u.Scheme)
	if allowInsecureHTTP {
		if scheme != "http" && scheme != "https" {
			return "", fmt.Errorf("%w: webhook scheme must be http or https", ErrInvalidInput)
		}
	} else if scheme != "https" {
		return "", fmt.Errorf("%w: webhook scheme must be https", ErrInvalidInput)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: webhook url must not contain credentials", ErrInvalidInput)
	}
	host := u.Hostname()
	if host == "" || u.Host == "" {
		return "", fmt.Errorf("%w: webhook host is required", ErrInvalidInput)
	}
	if u.Fragment != "" {
		return "", fmt.Errorf("%w: webhook url must not contain a fragment", ErrInvalidInput)
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("%w: invalid webhook port", ErrInvalidInput)
		}
	}
	if !allowInsecureHTTP {
		if isLocalHostname(host) {
			return "", fmt.Errorf("%w: local webhook host is not permitted", ErrInvalidInput)
		}
		if ip := net.ParseIP(host); ip != nil && !isSafeTargetIP(ip) {
			return "", fmt.Errorf("%w: private or reserved webhook IP is not permitted", ErrInvalidInput)
		}
	}
	u.Scheme = scheme
	return u.String(), nil
}

// ValidateCustomHeader validates an optional custom webhook header name/value pair.
func ValidateCustomHeader(name, value string) (string, string, error) {
	name = strings.TrimSpace(name)
	if name == "" && value == "" {
		return "", "", nil
	}
	if name == "" || value == "" {
		return "", "", fmt.Errorf("%w: custom header name and value must both be provided", ErrInvalidInput)
	}
	if len(name) > 128 || len(value) > 1024 {
		return "", "", fmt.Errorf("%w: custom header exceeds length limit", ErrInvalidInput)
	}
	if !isValidHeaderName(name) {
		return "", "", fmt.Errorf("%w: invalid custom header name", ErrInvalidInput)
	}
	if _, blocked := blockedWebhookHeaders[strings.ToLower(name)]; blocked {
		return "", "", fmt.Errorf("%w: header name %q is reserved", ErrInvalidInput, name)
	}
	if !isValidHeaderValue(value) {
		return "", "", fmt.Errorf("%w: invalid custom header value", ErrInvalidInput)
	}
	return name, value, nil
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

func isValidHeaderValue(val string) bool {
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c == '\r' || c == '\n' || c == 0 || (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// TelegramTargetHint returns a masked chat ID hint for safe display.
func TelegramTargetHint(chatID string) string {
	chatID = strings.TrimSpace(chatID)
	if len(chatID) <= 4 {
		return "chat:****"
	}
	return "chat:****" + chatID[len(chatID)-4:]
}

// WebhookTargetHint returns the host[:port] portion of rawURL without path or query.
func WebhookTargetHint(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}

// Send dispatches one alert notification over Telegram or Webhook.
// Secrets, bot tokens, and full webhook URLs are stripped from all errors.
func (n *Notifier) Send(ctx context.Context, kind string, cfg ChannelSecretConfig, payload NotificationPayload) SendResult {
	switch kind {
	case KindTelegram:
		return n.sendTelegram(ctx, cfg, payload)
	case KindWebhook:
		return n.sendWebhook(ctx, cfg, payload)
	case KindNtfy:
		return n.sendNtfy(ctx, cfg, payload)
	case KindSMTP:
		return n.sendSMTP(ctx, cfg, payload)
	default:
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			ErrorMessage: "unsupported channel kind",
		}
	}
}

// SendDigest dispatches one combined triage digest over Telegram or Webhook.
// Secrets, bot tokens, and full webhook URLs are stripped from all errors.
func (n *Notifier) SendDigest(ctx context.Context, kind string, cfg ChannelSecretConfig, msg DigestMessage) SendResult {
	switch kind {
	case KindTelegram:
		text := msg.Text
		if strings.TrimSpace(text) == "" {
			text = msg.Title
		}
		return n.postTelegramMessage(ctx, cfg, truncateRunes(text, maxTelegramMessageRunes))
	case KindWebhook:
		ts := msg.Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		return n.postWebhookJSON(ctx, cfg, webhookDigestBody{
			Event:   "triage_digest",
			Title:   msg.Title,
			Summary: msg.Text,
			Schedule: webhookDigestSchedulePayload{
				ID:   msg.ScheduleID,
				Name: msg.ScheduleName,
			},
			Status:    msg.OverallStatus,
			Metadata:  msg.Metadata,
			Timestamp: ts.UTC().Format(time.RFC3339),
		})
	case KindNtfy:
		text := msg.Text
		if strings.TrimSpace(text) == "" {
			text = msg.Title
		}
		return n.postNtfyMessage(ctx, cfg, msg.Title, text, "3", "clipboard")
	case KindSMTP:
		ts := msg.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		prefix := strings.TrimSpace(cfg.SMTPSubjectPrefix)
		if prefix == "" {
			prefix = defaultSMTPSubjectPrefix
		}
		return n.sendSMTPMessage(ctx, cfg, sanitizeHeaderValue(prefix+" "+msg.Title), msg.Text, ts)
	default:
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			ErrorMessage: "unsupported channel kind",
		}
	}
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	return string(runes[:max])
}

type telegramSendRequest struct {
	ChatID                string `json:"chat_id"`
	Text                  string `json:"text"`
	DisableWebPagePreview bool   `json:"disable_web_page_preview"`
}

func formatTelegramMessage(p NotificationPayload) string {
	ts := p.Timestamp.UTC().Format(time.RFC3339)
	if p.Event == EventTest {
		return fmt.Sprintf("[Suar] Test notification\n%s\nTime: %s", p.Summary, ts)
	}
	topBlock := FormatTopProcessesBlock(p.TopProcesses, p.TopProcessesRestricted)
	if topBlock != "" {
		return fmt.Sprintf("[%s] %s: %s\nServer: %s\n%s\n%s\nTime: %s",
			strings.ToUpper(p.Severity), strings.ToUpper(p.Event), p.RuleName, p.Server, p.Summary, topBlock, ts)
	}
	return fmt.Sprintf("[%s] %s: %s\nServer: %s\n%s\nTime: %s",
		strings.ToUpper(p.Severity), strings.ToUpper(p.Event), p.RuleName, p.Server, p.Summary, ts)
}

func (n *Notifier) sendTelegram(ctx context.Context, cfg ChannelSecretConfig, payload NotificationPayload) SendResult {
	return n.postTelegramMessage(ctx, cfg, truncateRunes(formatTelegramMessage(payload), maxTelegramMessageRunes))
}

func (n *Notifier) postTelegramMessage(ctx context.Context, cfg ChannelSecretConfig, text string) SendResult {
	start := time.Now()
	if strings.TrimSpace(cfg.BotToken) == "" || strings.TrimSpace(cfg.ChatID) == "" {
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "telegram configuration incomplete"}
	}
	targetURL := n.telegramBaseURL + "/bot" + url.PathEscape(strings.TrimSpace(cfg.BotToken)) + "/sendMessage"
	if !n.allowInsecureHTTP {
		u, err := url.Parse(n.telegramBaseURL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") {
			return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "telegram api base url must use https"}
		}
	}

	bodyBytes, err := json.Marshal(telegramSendRequest{
		ChatID:                strings.TrimSpace(cfg.ChatID),
		Text:                  text,
		DisableWebPagePreview: true,
	})
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, LatencyMS: time.Since(start).Milliseconds(), ErrorMessage: "marshal telegram payload"}
	}

	reqCtx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, LatencyMS: time.Since(start).Milliseconds(), ErrorMessage: sanitizeMessage(err.Error(), cfg.BotToken, targetURL)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Suar-Alerting")

	resp, err := n.client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    latency,
			ErrorMessage: sanitizeHTTPError(err, cfg.BotToken, targetURL),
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
		ErrorMessage: fmt.Sprintf("telegram API returned HTTP %d", statusCode),
	}
}

type webhookBody struct {
	Event                  string             `json:"event"`
	Severity               string             `json:"severity"`
	Rule                   webhookRulePayload `json:"rule"`
	Server                 webhookServerInfo  `json:"server"`
	Summary                string             `json:"summary"`
	Value                  *float64           `json:"value"`
	Threshold              *float64           `json:"threshold"`
	TopProcesses           []TopProcess       `json:"top_processes,omitempty"`
	TopProcessesRestricted bool               `json:"top_processes_restricted,omitempty"`
	Timestamp              string             `json:"timestamp"`
}

type webhookRulePayload struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Condition string   `json:"condition"`
	Threshold *float64 `json:"threshold"`
}

type webhookServerInfo struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type webhookDigestSchedulePayload struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type webhookDigestBody struct {
	Event     string                       `json:"event"`
	Title     string                       `json:"title"`
	Summary   string                       `json:"summary"`
	Schedule  webhookDigestSchedulePayload `json:"schedule"`
	Status    string                       `json:"status"`
	Metadata  map[string]any               `json:"metadata"`
	Timestamp string                       `json:"timestamp"`
}

func (n *Notifier) sendWebhook(ctx context.Context, cfg ChannelSecretConfig, payload NotificationPayload) SendResult {
	return n.postWebhookJSON(ctx, cfg, webhookBody{
		Event:    payload.Event,
		Severity: payload.Severity,
		Rule: webhookRulePayload{
			ID:        payload.RuleID,
			Name:      payload.RuleName,
			Condition: payload.Condition,
			Threshold: payload.Threshold,
		},
		Server: webhookServerInfo{
			ID:   payload.ServerID,
			Name: payload.Server,
		},
		Summary:                payload.Summary,
		Value:                  payload.Value,
		Threshold:              payload.Threshold,
		TopProcesses:           SanitizeTopProcesses(payload.TopProcesses, payload.Condition),
		TopProcessesRestricted: payload.TopProcessesRestricted,
		Timestamp:              payload.Timestamp.UTC().Format(time.RFC3339),
	})
}

func (n *Notifier) postWebhookJSON(ctx context.Context, cfg ChannelSecretConfig, payload any) SendResult {
	start := time.Now()
	validatedURL, err := ValidateWebhookURL(cfg.URL, n.allowInsecureHTTP)
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "invalid webhook target"}
	}
	headerName, headerValue, err := ValidateCustomHeader(cfg.CustomHeaderName, cfg.CustomHeaderValue)
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "invalid webhook header configuration"}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, LatencyMS: time.Since(start).Milliseconds(), ErrorMessage: "marshal webhook payload"}
	}

	reqCtx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, validatedURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, LatencyMS: time.Since(start).Milliseconds(), ErrorMessage: sanitizeMessage(err.Error(), cfg.URL, cfg.Secret, cfg.CustomHeaderValue)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Suar-Alerting")
	if headerName != "" {
		req.Header.Set(headerName, headerValue)
	}
	if cfg.Secret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.Secret))
		mac.Write(bodyBytes)
		req.Header.Set("X-Suar-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := n.client.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    latency,
			ErrorMessage: sanitizeHTTPError(err, cfg.URL, validatedURL, cfg.Secret, cfg.CustomHeaderValue),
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
		ErrorMessage: fmt.Sprintf("webhook returned HTTP %d", statusCode),
	}
}

func sanitizeHTTPError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return sanitizeMessage(err.Error(), secrets...)
}

func sanitizeMessage(msg string, secrets ...string) string {
	out := botTokenPathRe.ReplaceAllString(msg, "/bot[REDACTED]")
	for _, s := range secrets {
		if s == "" {
			continue
		}
		out = strings.ReplaceAll(out, s, "[REDACTED]")
		if escaped := url.PathEscape(s); escaped != "" && escaped != s {
			out = strings.ReplaceAll(out, escaped, "[REDACTED]")
		}
	}
	out = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, strings.TrimSpace(out))
	runes := []rune(out)
	if len(runes) > maxErrorMessageRunes {
		return string(runes[:maxErrorMessageRunes])
	}
	return out
}
