package alerts

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSMTPSubjectPrefix = "[Suar]"
	maxSMTPRecipients        = 20
)

// SMTPTargetHint builds a safe, secret-free target summary for an SMTP channel.
func SMTPTargetHint(host string, port int, toAddrs []string) string {
	base := net.JoinHostPort(host, strconv.Itoa(port))
	if len(toAddrs) == 0 {
		return base
	}
	if len(toAddrs) == 1 {
		return base + " -> " + toAddrs[0]
	}
	return fmt.Sprintf("%s -> %s (+%d)", base, toAddrs[0], len(toAddrs)-1)
}

func hasCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func validateSMTPConfig(host string, port int, tlsMode, username, password, fromAddr string, toAddrs []string, subjectPrefix string) (ChannelSecretConfig, string, error) {
	h := strings.TrimSpace(host)
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t\r\n") {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp host", ErrInvalidInput)
	}
	if port < 1 || port > 65535 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: smtp port must be between 1 and 65535", ErrInvalidInput)
	}

	mode := strings.ToLower(strings.TrimSpace(tlsMode))
	if mode == "" {
		mode = SMTPTLSStartTLS
	}
	if mode != SMTPTLSStartTLS && mode != SMTPTLSSMTPS && mode != SMTPTLSNone {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: smtp tls_mode must be starttls, smtps, or none", ErrInvalidInput)
	}

	user := strings.TrimSpace(username)
	if hasCRLF(user) || len(user) > 256 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp username", ErrInvalidInput)
	}
	if hasCRLF(password) || len(password) > 512 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp password", ErrInvalidInput)
	}

	rawFrom := strings.TrimSpace(fromAddr)
	if rawFrom == "" || hasCRLF(rawFrom) {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp from_address", ErrInvalidInput)
	}
	parsedFrom, err := mail.ParseAddress(rawFrom)
	if err != nil || parsedFrom.Address == "" || hasCRLF(parsedFrom.Address) {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp from_address", ErrInvalidInput)
	}

	if len(toAddrs) == 0 || len(toAddrs) > maxSMTPRecipients {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: smtp to_addresses must contain 1 to %d recipients", ErrInvalidInput, maxSMTPRecipients)
	}
	seenTo := make(map[string]struct{}, len(toAddrs))
	normalizedTo := make([]string, 0, len(toAddrs))
	for _, rawTo := range toAddrs {
		t := strings.TrimSpace(rawTo)
		if t == "" || hasCRLF(t) {
			return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp to_address", ErrInvalidInput)
		}
		parsedTo, err := mail.ParseAddress(t)
		if err != nil || parsedTo.Address == "" || hasCRLF(parsedTo.Address) {
			return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp to_address", ErrInvalidInput)
		}
		key := strings.ToLower(parsedTo.Address)
		if _, exists := seenTo[key]; exists {
			continue
		}
		seenTo[key] = struct{}{}
		normalizedTo = append(normalizedTo, parsedTo.Address)
	}
	if len(normalizedTo) == 0 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: smtp to_addresses must contain at least one recipient", ErrInvalidInput)
	}

	prefix := strings.TrimSpace(subjectPrefix)
	if prefix == "" {
		prefix = defaultSMTPSubjectPrefix
	}
	if hasCRLF(prefix) || len(prefix) > 64 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid smtp subject_prefix", ErrInvalidInput)
	}

	cfg := ChannelSecretConfig{
		SMTPHost:          h,
		SMTPPort:          port,
		SMTPTLSMode:       mode,
		SMTPUsername:      user,
		SMTPPassword:      password,
		SMTPFromAddress:   parsedFrom.Address,
		SMTPToAddresses:   normalizedTo,
		SMTPSubjectPrefix: prefix,
	}
	return cfg, SMTPTargetHint(h, port, normalizedTo), nil
}

// plainAuthAllowInsecure implements smtp.Auth PLAIN when admin explicitly sets tls_mode="none".
type plainAuthAllowInsecure struct {
	username string
	password string
}

func (a plainAuthAllowInsecure) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a plainAuthAllowInsecure) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected smtp auth challenge")
	}
	return nil, nil
}

func buildRFC5322Message(from string, to []string, subject, body string, now time.Time) (string, error) {
	if hasCRLF(from) || hasCRLF(subject) {
		return "", fmt.Errorf("%w: header injection rejected", ErrInvalidInput)
	}
	for _, addr := range to {
		if hasCRLF(addr) {
			return "", fmt.Errorf("%w: header injection rejected", ErrInvalidInput)
		}
	}
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return b.String(), nil
}

func (n *Notifier) sendSMTP(ctx context.Context, cfg ChannelSecretConfig, payload NotificationPayload) SendResult {
	prefix := strings.TrimSpace(cfg.SMTPSubjectPrefix)
	if prefix == "" {
		prefix = defaultSMTPSubjectPrefix
	}
	var subject string
	if payload.Event == EventTest {
		subject = sanitizeHeaderValue(fmt.Sprintf("%s Test Notification", prefix))
	} else {
		subject = sanitizeHeaderValue(fmt.Sprintf("%s [%s] %s: %s (%s)",
			prefix, strings.ToUpper(payload.Severity), strings.ToUpper(payload.Event), payload.RuleName, payload.Server))
	}
	body := formatTelegramMessage(payload)
	ts := payload.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return n.sendSMTPMessage(ctx, cfg, subject, body, ts)
}

func (n *Notifier) sendSMTPMessage(ctx context.Context, cfg ChannelSecretConfig, subject, body string, now time.Time) SendResult {
	start := time.Now()
	if strings.TrimSpace(cfg.SMTPHost) == "" || cfg.SMTPPort <= 0 || cfg.SMTPFromAddress == "" || len(cfg.SMTPToAddresses) == 0 {
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "smtp configuration incomplete"}
	}

	msg, err := buildRFC5322Message(cfg.SMTPFromAddress, cfg.SMTPToAddresses, subject, body, now)
	if err != nil {
		return SendResult{OK: false, Status: DeliveryFailed, LatencyMS: time.Since(start).Milliseconds(), ErrorMessage: "invalid smtp headers"}
	}

	reqCtx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()

	addr := net.JoinHostPort(cfg.SMTPHost, strconv.Itoa(cfg.SMTPPort))
	conn, err := n.dialContext(reqCtx, "tcp", addr)
	if err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
		}
	}
	if deadline, ok := reqCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	tlsCfg := &tls.Config{
		ServerName: cfg.SMTPHost,
		MinVersion: tls.VersionTLS12,
		RootCAs:    n.smtpRootCAs,
	}

	var client *smtp.Client
	switch cfg.SMTPTLSMode {
	case SMTPTLSSMTPS:
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(reqCtx); err != nil {
			_ = conn.Close()
			return SendResult{
				OK:           false,
				Status:       DeliveryFailed,
				LatencyMS:    time.Since(start).Milliseconds(),
				ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
			}
		}
		client, err = smtp.NewClient(tlsConn, cfg.SMTPHost)
	case SMTPTLSStartTLS, "":
		client, err = smtp.NewClient(conn, cfg.SMTPHost)
		if err == nil {
			ok, _ := client.Extension("STARTTLS")
			if !ok {
				_ = client.Close()
				return SendResult{
					OK:           false,
					Status:       DeliveryFailed,
					LatencyMS:    time.Since(start).Milliseconds(),
					ErrorMessage: "smtp server does not support STARTTLS",
				}
			}
			if err = client.StartTLS(tlsCfg); err != nil {
				_ = client.Close()
				return SendResult{
					OK:           false,
					Status:       DeliveryFailed,
					LatencyMS:    time.Since(start).Milliseconds(),
					ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
				}
			}
		}
	case SMTPTLSNone:
		client, err = smtp.NewClient(conn, cfg.SMTPHost)
	default:
		_ = conn.Close()
		return SendResult{OK: false, Status: DeliveryFailed, ErrorMessage: "unsupported smtp tls_mode"}
	}

	if err != nil {
		_ = conn.Close()
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
		}
	}
	defer func() { _ = client.Close() }()

	if cfg.SMTPUsername != "" {
		var auth smtp.Auth
		if cfg.SMTPTLSMode == SMTPTLSNone {
			auth = plainAuthAllowInsecure{username: cfg.SMTPUsername, password: cfg.SMTPPassword}
		} else {
			auth = smtp.PlainAuth("", cfg.SMTPUsername, cfg.SMTPPassword, cfg.SMTPHost)
		}
		if err := client.Auth(auth); err != nil {
			return SendResult{
				OK:           false,
				Status:       DeliveryFailed,
				LatencyMS:    time.Since(start).Milliseconds(),
				ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
			}
		}
	}

	if err := client.Mail(cfg.SMTPFromAddress); err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
		}
	}
	for _, rcpt := range cfg.SMTPToAddresses {
		if err := client.Rcpt(rcpt); err != nil {
			return SendResult{
				OK:           false,
				Status:       DeliveryFailed,
				LatencyMS:    time.Since(start).Milliseconds(),
				ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
			}
		}
	}
	wc, err := client.Data()
	if err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
		}
	}
	if _, err := wc.Write([]byte(msg)); err != nil {
		_ = wc.Close()
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
		}
	}
	if err := wc.Close(); err != nil {
		return SendResult{
			OK:           false,
			Status:       DeliveryFailed,
			LatencyMS:    time.Since(start).Milliseconds(),
			ErrorMessage: sanitizeSMTPError(err, cfg.SMTPPassword, cfg.SMTPUsername),
		}
	}
	_ = client.Quit()
	return SendResult{
		OK:        true,
		Status:    DeliverySent,
		LatencyMS: time.Since(start).Milliseconds(),
	}
}

func sanitizeSMTPError(err error, password, username string) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrUnsafeTarget) {
		return "smtp host blocked by outbound safety policy"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "smtp delivery timed out"
	}
	return sanitizeMessage(err.Error(), password, username)
}
