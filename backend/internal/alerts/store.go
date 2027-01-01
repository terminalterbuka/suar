package alerts

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/vault"
)

type auditWriter interface {
	Insert(ctx context.Context, e audit.Event) error
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

type dbExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Store persists alert channels, rules, states, and deliveries in PostgreSQL.
type Store struct {
	db    *sql.DB
	vault *vault.Vault
	audit auditWriter
	now   func() time.Time
}

// NewStore constructs an alerting store.
func NewStore(db *sql.DB, v *vault.Vault, a auditWriter) *Store {
	return &Store{
		db:    db,
		vault: v,
		audit: a,
		now:   time.Now,
	}
}

func (s *Store) clock() time.Time {
	return s.now().UTC()
}

func (s *Store) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyDBError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return classifyDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return classifyDBError(err)
	}
	committed = true
	return nil
}

func newCorrelationID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func (s *Store) writeAuditTx(ctx context.Context, tx *sql.Tx, actorID int64, action, resourceType string, resourceID *int64, outcome string, metadata map[string]any) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}
	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: correlation id: %v", ErrAuditUnavailable, err)
	}
	var uid *int64
	if actorID > 0 {
		v := actorID
		uid = &v
	}
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        uid,
		Action:        action,
		ResourceType:  resourceType,
		ResourceID:    resourceID,
		Outcome:       outcome,
		CorrelationID: corr,
		Metadata:      metadata,
		CreatedAt:     s.clock(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

func (s *Store) writeAudit(ctx context.Context, actorID int64, action, resourceType string, resourceID *int64, outcome string, metadata map[string]any) error {
	return s.writeAuditTx(ctx, nil, actorID, action, resourceType, resourceID, outcome, metadata)
}

func channelAAD(kind string) []byte {
	return []byte(channelAADPrefix + kind)
}

func (s *Store) encryptChannelConfig(kind string, cfg ChannelSecretConfig) ([]byte, error) {
	if s.vault == nil || !s.vault.Available() {
		return nil, ErrVaultUnavailable
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal channel config: %w", err)
	}
	ct, err := s.vault.Encrypt(raw, channelAAD(kind))
	if err != nil {
		if errors.Is(err, vault.ErrUnavailable) {
			return nil, ErrVaultUnavailable
		}
		return nil, err
	}
	return []byte(ct), nil
}

func (s *Store) decryptChannelConfig(kind string, ciphertext []byte) (ChannelSecretConfig, error) {
	if s.vault == nil || !s.vault.Available() {
		return ChannelSecretConfig{}, ErrVaultUnavailable
	}
	plain, err := s.vault.Decrypt(string(ciphertext), channelAAD(kind))
	if err != nil {
		if errors.Is(err, vault.ErrUnavailable) {
			return ChannelSecretConfig{}, ErrVaultUnavailable
		}
		return ChannelSecretConfig{}, err
	}
	var cfg ChannelSecretConfig
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return ChannelSecretConfig{}, fmt.Errorf("decode channel config: %w", err)
	}
	return cfg, nil
}

func (s *Store) projectChannelRow(row channelRow) (Channel, error) {
	ch := row.Channel
	if s.vault != nil && s.vault.Available() && len(row.EncryptedConfig) > 0 {
		cfg, err := s.decryptChannelConfig(row.Kind, row.EncryptedConfig)
		if err != nil {
			return Channel{}, err
		}
		switch row.Kind {
		case KindWebhook:
			ch.HasSecret = cfg.Secret != ""
			ch.CustomHeaderName = cfg.CustomHeaderName
		case KindTelegram:
			ch.HasSecret = cfg.BotToken != ""
		case KindNtfy:
			ch.HasSecret = cfg.NtfySecret != ""
			ch.NtfyServerURL = cfg.NtfyServerURL
			ch.NtfyTopic = cfg.NtfyTopic
			ch.NtfyAuthMode = cfg.NtfyAuthMode
			ch.NtfyUsername = cfg.NtfyUsername
		case KindSMTP:
			ch.HasSecret = cfg.SMTPPassword != ""
			ch.SMTPHost = cfg.SMTPHost
			ch.SMTPPort = cfg.SMTPPort
			ch.SMTPTLSMode = cfg.SMTPTLSMode
			ch.SMTPUsername = cfg.SMTPUsername
			ch.SMTPFromAddress = cfg.SMTPFromAddress
			ch.SMTPToAddresses = cfg.SMTPToAddresses
			ch.SMTPSubjectPrefix = cfg.SMTPSubjectPrefix
		}
	}
	return ch, nil
}

func validateName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(name) > MaxNameRunes {
		return "", fmt.Errorf("%w: name exceeds %d characters", ErrInvalidInput, MaxNameRunes)
	}
	return name, nil
}

func validateChannelKind(raw string) (string, error) {
	kind := strings.TrimSpace(raw)
	switch kind {
	case KindTelegram, KindWebhook, KindNtfy, KindSMTP:
		return kind, nil
	default:
		return "", fmt.Errorf("%w: invalid channel kind", ErrInvalidInput)
	}
}

func validateTelegramConfig(botToken, chatID string) (ChannelSecretConfig, string, error) {
	token := strings.TrimSpace(botToken)
	chat := strings.TrimSpace(chatID)
	if token == "" || len(token) > 512 || strings.ContainsAny(token, " \t\r\n") {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid telegram botToken", ErrInvalidInput)
	}
	if chat == "" || len(chat) > 128 || strings.ContainsAny(chat, " \t\r\n") {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: invalid telegram chatId", ErrInvalidInput)
	}
	return ChannelSecretConfig{
		BotToken: token,
		ChatID:   chat,
	}, TelegramTargetHint(chat), nil
}

func validateWebhookConfig(rawURL, secret, headerName, headerValue string, allowInsecureHTTP bool) (ChannelSecretConfig, string, error) {
	u, err := ValidateWebhookURL(rawURL, allowInsecureHTTP)
	if err != nil {
		return ChannelSecretConfig{}, "", err
	}
	if len(secret) > 512 {
		return ChannelSecretConfig{}, "", fmt.Errorf("%w: webhook secret exceeds length limit", ErrInvalidInput)
	}
	hn, hv, err := ValidateCustomHeader(headerName, headerValue)
	if err != nil {
		return ChannelSecretConfig{}, "", err
	}
	return ChannelSecretConfig{
		URL:               u,
		Secret:            secret,
		CustomHeaderName:  hn,
		CustomHeaderValue: hv,
	}, WebhookTargetHint(u), nil
}

func scanChannelRow(row interface{ Scan(...any) error }) (channelRow, error) {
	var r channelRow
	var createdAt, updatedAt time.Time
	if err := row.Scan(
		&r.ID, &r.Name, &r.Kind, &r.Enabled, &r.EncryptedConfig, &r.TargetHint,
		&createdAt, &updatedAt,
	); err != nil {
		return channelRow{}, err
	}
	r.CreatedAt = createdAt.UTC()
	r.UpdatedAt = updatedAt.UTC()
	return r, nil
}

// ListChannels returns all alert channels with safe projections only.
func (s *Store) ListChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, kind, enabled, encrypted_config, target_hint, created_at, updated_at
		FROM alert_channels
		ORDER BY LOWER(name) ASC, id ASC`)
	if err != nil {
		return nil, classifyDBError(err)
	}
	defer rows.Close()

	out := make([]Channel, 0)
	for rows.Next() {
		row, err := scanChannelRow(rows)
		if err != nil {
			return nil, classifyDBError(err)
		}
		ch, err := s.projectChannelRow(row)
		if err != nil {
			return nil, err
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, classifyDBError(err)
	}
	return out, nil
}

// CreateChannel validates, encrypts, persists, and audits a new alert channel.
func (s *Store) CreateChannel(ctx context.Context, actorID int64, in CreateChannelInput, allowInsecureHTTP bool) (Channel, error) {
	name, err := validateName(in.Name)
	if err != nil {
		return Channel{}, err
	}
	kind, err := validateChannelKind(in.Kind)
	if err != nil {
		return Channel{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var cfg ChannelSecretConfig
	var targetHint string
	switch kind {
	case KindTelegram:
		if in.Webhook != nil || in.Ntfy != nil || in.SMTP != nil || in.Telegram == nil {
			return Channel{}, fmt.Errorf("%w: telegram configuration is required", ErrInvalidInput)
		}
		cfg, targetHint, err = validateTelegramConfig(in.Telegram.BotToken, in.Telegram.ChatID)
	case KindWebhook:
		if in.Telegram != nil || in.Ntfy != nil || in.SMTP != nil || in.Webhook == nil {
			return Channel{}, fmt.Errorf("%w: webhook configuration is required", ErrInvalidInput)
		}
		cfg, targetHint, err = validateWebhookConfig(
			in.Webhook.URL, in.Webhook.Secret, in.Webhook.CustomHeaderName, in.Webhook.CustomHeaderValue, allowInsecureHTTP,
		)
	case KindNtfy:
		if in.Telegram != nil || in.Webhook != nil || in.SMTP != nil || in.Ntfy == nil {
			return Channel{}, fmt.Errorf("%w: ntfy configuration is required", ErrInvalidInput)
		}
		cfg, targetHint, err = validateNtfyConfig(
			in.Ntfy.ServerURL, in.Ntfy.Topic, in.Ntfy.AuthMode, in.Ntfy.Username, in.Ntfy.Secret, allowInsecureHTTP,
		)
	case KindSMTP:
		if in.Telegram != nil || in.Webhook != nil || in.Ntfy != nil || in.SMTP == nil {
			return Channel{}, fmt.Errorf("%w: smtp configuration is required", ErrInvalidInput)
		}
		cfg, targetHint, err = validateSMTPConfig(
			in.SMTP.Host, in.SMTP.Port, in.SMTP.TLSMode, in.SMTP.Username, in.SMTP.Password,
			in.SMTP.FromAddress, in.SMTP.ToAddresses, in.SMTP.SubjectPrefix,
		)
	}
	if err != nil {
		return Channel{}, err
	}

	encrypted, err := s.encryptChannelConfig(kind, cfg)
	if err != nil {
		return Channel{}, err
	}

	now := s.clock()
	var created Channel
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		var row channelRow
		var createdAt, updatedAt time.Time
		var createdBy *int64
		if actorID > 0 {
			v := actorID
			createdBy = &v
		}
		err := tx.QueryRowContext(ctx, `
			INSERT INTO alert_channels (name, kind, enabled, encrypted_config, target_hint, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING id, name, kind, enabled, encrypted_config, target_hint, created_at, updated_at`,
			name, kind, enabled, encrypted, targetHint, createdBy, now, now,
		).Scan(&row.ID, &row.Name, &row.Kind, &row.Enabled, &row.EncryptedConfig, &row.TargetHint, &createdAt, &updatedAt)
		if err != nil {
			return err
		}
		row.CreatedAt = createdAt.UTC()
		row.UpdatedAt = updatedAt.UTC()

		rid := row.ID
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertChannelCreated, audit.ResourceTypeAlertChannel, &rid, audit.OutcomeSuccess, map[string]any{
			"name":        row.Name,
			"kind":        row.Kind,
			"enabled":     row.Enabled,
			"target_hint": row.TargetHint,
		}); err != nil {
			return err
		}

		created, err = s.projectChannelRow(row)
		return err
	})
	if err != nil {
		return Channel{}, err
	}
	return created, nil
}

// UpdateChannel validates, updates, re-encrypts, and audits an existing channel.
func (s *Store) UpdateChannel(ctx context.Context, actorID, id int64, in UpdateChannelInput, allowInsecureHTTP bool) (Channel, error) {
	if id <= 0 {
		return Channel{}, ErrNotFound
	}
	if in.Name == nil && in.Kind == nil && in.Enabled == nil && !in.ClearSecret && in.Telegram == nil && in.Webhook == nil && in.Ntfy == nil && in.SMTP == nil {
		return Channel{}, fmt.Errorf("%w: no fields to update", ErrInvalidInput)
	}

	var updated Channel
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		row, err := scanChannelRow(tx.QueryRowContext(ctx, `
			SELECT id, name, kind, enabled, encrypted_config, target_hint, created_at, updated_at
			FROM alert_channels
			WHERE id = $1
			FOR UPDATE`, id))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}

		if in.Kind != nil && strings.TrimSpace(*in.Kind) != row.Kind {
			return ErrKindImmutable
		}

		name := row.Name
		if in.Name != nil {
			name, err = validateName(*in.Name)
			if err != nil {
				return err
			}
		}
		enabled := row.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}

		prevCfg, err := s.decryptChannelConfig(row.Kind, row.EncryptedConfig)
		if err != nil {
			return err
		}

		var nextCfg ChannelSecretConfig
		var targetHint string
		switch row.Kind {
		case KindTelegram:
			if in.Webhook != nil {
				return fmt.Errorf("%w: webhook config supplied for telegram channel", ErrInvalidInput)
			}
			botToken := prevCfg.BotToken
			chatID := prevCfg.ChatID
			if in.Telegram != nil {
				if strings.TrimSpace(in.Telegram.BotToken) != "" {
					botToken = in.Telegram.BotToken
				}
				if strings.TrimSpace(in.Telegram.ChatID) != "" {
					chatID = in.Telegram.ChatID
				}
			}
			nextCfg, targetHint, err = validateTelegramConfig(botToken, chatID)
		case KindWebhook:
			if in.Telegram != nil {
				return fmt.Errorf("%w: telegram config supplied for webhook channel", ErrInvalidInput)
			}
			rawURL := prevCfg.URL
			secret := prevCfg.Secret
			headerName := prevCfg.CustomHeaderName
			headerValue := prevCfg.CustomHeaderValue
			if in.ClearSecret {
				secret = ""
			}
			if in.Webhook != nil {
				if strings.TrimSpace(in.Webhook.URL) != "" {
					rawURL = in.Webhook.URL
				}
				if in.Webhook.ClearSecret {
					secret = ""
				} else if in.Webhook.Secret != "" {
					secret = in.Webhook.Secret
				}
				if in.Webhook.CustomHeaderName != nil {
					trimmedHN := strings.TrimSpace(*in.Webhook.CustomHeaderName)
					if trimmedHN == "" {
						headerName = ""
						headerValue = ""
					} else {
						headerName = trimmedHN
						if in.Webhook.CustomHeaderValue != "" {
							headerValue = in.Webhook.CustomHeaderValue
						}
					}
				} else if in.Webhook.CustomHeaderValue != "" {
					headerValue = in.Webhook.CustomHeaderValue
				}
			}
			nextCfg, targetHint, err = validateWebhookConfig(rawURL, secret, headerName, headerValue, allowInsecureHTTP)
		case KindNtfy:
			if in.Telegram != nil || in.Webhook != nil || in.SMTP != nil {
				return fmt.Errorf("%w: mismatched config supplied for ntfy channel", ErrInvalidInput)
			}
			serverURL := prevCfg.NtfyServerURL
			topic := prevCfg.NtfyTopic
			authMode := prevCfg.NtfyAuthMode
			username := prevCfg.NtfyUsername
			secret := prevCfg.NtfySecret
			if in.ClearSecret {
				secret = ""
			}
			if in.Ntfy != nil {
				if strings.TrimSpace(in.Ntfy.ServerURL) != "" {
					serverURL = in.Ntfy.ServerURL
				}
				if strings.TrimSpace(in.Ntfy.Topic) != "" {
					topic = in.Ntfy.Topic
				}
				if strings.TrimSpace(in.Ntfy.AuthMode) != "" {
					authMode = in.Ntfy.AuthMode
				}
				if strings.TrimSpace(in.Ntfy.Username) != "" {
					username = in.Ntfy.Username
				}
				if in.Ntfy.ClearSecret {
					secret = ""
				} else if in.Ntfy.Secret != "" {
					secret = in.Ntfy.Secret
				}
			}
			nextCfg, targetHint, err = validateNtfyConfig(serverURL, topic, authMode, username, secret, allowInsecureHTTP)
		case KindSMTP:
			if in.Telegram != nil || in.Webhook != nil || in.Ntfy != nil {
				return fmt.Errorf("%w: mismatched config supplied for smtp channel", ErrInvalidInput)
			}
			host := prevCfg.SMTPHost
			port := prevCfg.SMTPPort
			tlsMode := prevCfg.SMTPTLSMode
			username := prevCfg.SMTPUsername
			password := prevCfg.SMTPPassword
			fromAddr := prevCfg.SMTPFromAddress
			toAddrs := prevCfg.SMTPToAddresses
			subjectPrefix := prevCfg.SMTPSubjectPrefix
			if in.ClearSecret {
				password = ""
			}
			if in.SMTP != nil {
				if strings.TrimSpace(in.SMTP.Host) != "" {
					host = in.SMTP.Host
				}
				if in.SMTP.Port > 0 {
					port = in.SMTP.Port
				}
				if strings.TrimSpace(in.SMTP.TLSMode) != "" {
					tlsMode = in.SMTP.TLSMode
				}
				if in.SMTP.Username != "" {
					username = in.SMTP.Username
				}
				if in.SMTP.ClearPassword {
					password = ""
				} else if in.SMTP.Password != "" {
					password = in.SMTP.Password
				}
				if strings.TrimSpace(in.SMTP.FromAddress) != "" {
					fromAddr = in.SMTP.FromAddress
				}
				if len(in.SMTP.ToAddresses) > 0 {
					toAddrs = in.SMTP.ToAddresses
				}
				if strings.TrimSpace(in.SMTP.SubjectPrefix) != "" {
					subjectPrefix = in.SMTP.SubjectPrefix
				}
			}
			nextCfg, targetHint, err = validateSMTPConfig(host, port, tlsMode, username, password, fromAddr, toAddrs, subjectPrefix)
		default:
			return fmt.Errorf("%w: unsupported channel kind", ErrInvalidInput)
		}
		if err != nil {
			return err
		}

		encrypted, err := s.encryptChannelConfig(row.Kind, nextCfg)
		if err != nil {
			return err
		}

		now := s.clock()
		var createdAt, updatedAt time.Time
		err = tx.QueryRowContext(ctx, `
			UPDATE alert_channels
			SET name = $1, enabled = $2, encrypted_config = $3, target_hint = $4, updated_at = $5
			WHERE id = $6
			RETURNING id, name, kind, enabled, encrypted_config, target_hint, created_at, updated_at`,
			name, enabled, encrypted, targetHint, now, id,
		).Scan(&row.ID, &row.Name, &row.Kind, &row.Enabled, &row.EncryptedConfig, &row.TargetHint, &createdAt, &updatedAt)
		if err != nil {
			return err
		}
		row.CreatedAt = createdAt.UTC()
		row.UpdatedAt = updatedAt.UTC()

		rid := row.ID
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertChannelUpdated, audit.ResourceTypeAlertChannel, &rid, audit.OutcomeSuccess, map[string]any{
			"name":        row.Name,
			"kind":        row.Kind,
			"enabled":     row.Enabled,
			"target_hint": row.TargetHint,
		}); err != nil {
			return err
		}

		updated, err = s.projectChannelRow(row)
		return err
	})
	if err != nil {
		return Channel{}, err
	}
	return updated, nil
}

// DeleteChannel deletes an alert channel and records a fail-closed audit event.
func (s *Store) DeleteChannel(ctx context.Context, actorID, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.runTx(ctx, func(tx *sql.Tx) error {
		var name, kind string
		err := tx.QueryRowContext(ctx, `
			SELECT name, kind FROM alert_channels WHERE id = $1 FOR UPDATE`, id,
		).Scan(&name, &kind)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM alert_channels WHERE id = $1`, id); err != nil {
			return err
		}
		rid := id
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertChannelDeleted, audit.ResourceTypeAlertChannel, &rid, audit.OutcomeSuccess, map[string]any{
			"name": name,
			"kind": kind,
		})
	})
}

func (s *Store) loadChannelSecret(ctx context.Context, id int64) (Channel, ChannelSecretConfig, error) {
	if id <= 0 {
		return Channel{}, ChannelSecretConfig{}, ErrNotFound
	}
	row, err := scanChannelRow(s.db.QueryRowContext(ctx, `
		SELECT id, name, kind, enabled, encrypted_config, target_hint, created_at, updated_at
		FROM alert_channels
		WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Channel{}, ChannelSecretConfig{}, ErrNotFound
		}
		return Channel{}, ChannelSecretConfig{}, classifyDBError(err)
	}
	cfg, err := s.decryptChannelConfig(row.Kind, row.EncryptedConfig)
	if err != nil {
		return Channel{}, ChannelSecretConfig{}, err
	}
	ch, err := s.projectChannelRow(row)
	if err != nil {
		return Channel{}, ChannelSecretConfig{}, err
	}
	return ch, cfg, nil
}

func validateRuleFields(
	nameRaw, severityRaw, conditionRaw string,
	threshold *float64,
	consecutiveSamples, cooldownMinutes int,
	scopeTypeRaw string,
	scopeID *int64,
	channelIDs []int64,
) (name, severity, condition, scopeType string, err error) {
	name, err = validateName(nameRaw)
	if err != nil {
		return "", "", "", "", err
	}
	severity = strings.TrimSpace(severityRaw)
	switch severity {
	case SeverityInfo, SeverityWarning, SeverityCritical:
	default:
		return "", "", "", "", fmt.Errorf("%w: invalid severity", ErrInvalidInput)
	}

	condition = strings.TrimSpace(conditionRaw)
	switch condition {
	case ConditionServerOffline, ConditionServerDegraded, ConditionServiceDown, ConditionProbeDown,
		ConditionProbeSecurityDrift, ConditionProbeTLSWeak,
		ConditionZFSDegraded, ConditionRAIDDegraded, ConditionSMARTFailing,
		ConditionPublicPortDrift, ConditionFirewallInactive,
		ConditionServerSecurityPostureLow, ConditionServerSecurityPatchesDue,
		ConditionServerSecurityDrift, ConditionServerPersistenceChanged,
		ConditionServerAuthAnomaly:
		if threshold != nil {
			return "", "", "", "", fmt.Errorf("%w: threshold must be omitted for %s", ErrInvalidInput, condition)
		}
	case ConditionServerAuthFailedSpike:
		if threshold == nil || math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold <= 0 || *threshold > 1000000 {
			return "", "", "", "", fmt.Errorf("%w: threshold must be > 0 and <= 1000000 failed logins/hour for %s", ErrInvalidInput, condition)
		}
	case ConditionTLSExpiring:
		if threshold != nil && (math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold < 0 || *threshold > 365) {
			return "", "", "", "", fmt.Errorf("%w: threshold must be between 0 and 365 days for %s", ErrInvalidInput, condition)
		}
	case ConditionCPUHigh, ConditionMemoryHigh, ConditionDiskHigh, ConditionDiskInode:
		if threshold == nil || math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold < 0 || *threshold > 100 {
			return "", "", "", "", fmt.Errorf("%w: threshold must be between 0 and 100 for %s", ErrInvalidInput, condition)
		}
	case ConditionNetRXHigh, ConditionNetTXHigh:
		if threshold == nil || math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold <= 0 || *threshold > 100000 {
			return "", "", "", "", fmt.Errorf("%w: threshold must be > 0 and <= 100000 MB/s for %s", ErrInvalidInput, condition)
		}
	case ConditionTempHigh:
		if threshold == nil || math.IsNaN(*threshold) || math.IsInf(*threshold, 0) || *threshold <= 0 || *threshold > 150 {
			return "", "", "", "", fmt.Errorf("%w: threshold must be > 0 and <= 150 °C for %s", ErrInvalidInput, condition)
		}
	default:
		return "", "", "", "", fmt.Errorf("%w: invalid condition", ErrInvalidInput)
	}

	if consecutiveSamples < MinConsecutiveSamples || consecutiveSamples > MaxConsecutiveSamples {
		return "", "", "", "", fmt.Errorf("%w: consecutiveSamples must be between %d and %d", ErrInvalidInput, MinConsecutiveSamples, MaxConsecutiveSamples)
	}
	if cooldownMinutes < MinCooldownMinutes || cooldownMinutes > MaxCooldownMinutes {
		return "", "", "", "", fmt.Errorf("%w: cooldownMinutes must be between %d and %d", ErrInvalidInput, MinCooldownMinutes, MaxCooldownMinutes)
	}

	scopeType = strings.TrimSpace(scopeTypeRaw)
	switch scopeType {
	case ScopeAll:
		if scopeID != nil {
			return "", "", "", "", fmt.Errorf("%w: scopeId must be omitted when scopeType is all", ErrInvalidInput)
		}
	case ScopeGroup, ScopeTag, ScopeServer:
		if scopeID == nil || *scopeID <= 0 {
			return "", "", "", "", fmt.Errorf("%w: scopeId must be a positive integer", ErrInvalidInput)
		}
	default:
		return "", "", "", "", fmt.Errorf("%w: invalid scopeType", ErrInvalidInput)
	}

	seen := make(map[int64]struct{}, len(channelIDs))
	for _, cid := range channelIDs {
		if cid <= 0 {
			return "", "", "", "", fmt.Errorf("%w: invalid channelId", ErrInvalidInput)
		}
		if _, dup := seen[cid]; dup {
			return "", "", "", "", fmt.Errorf("%w: duplicate channelId", ErrInvalidInput)
		}
		seen[cid] = struct{}{}
	}
	return name, severity, condition, scopeType, nil
}

func validateScopeTargetTx(ctx context.Context, exec dbExecer, scopeType string, scopeID *int64) error {
	if scopeType == ScopeAll {
		return nil
	}
	var table string
	switch scopeType {
	case ScopeGroup:
		table = "server_groups"
	case ScopeTag:
		table = "server_tags"
	case ScopeServer:
		table = "servers"
	default:
		return fmt.Errorf("%w: invalid scopeType", ErrInvalidInput)
	}
	var exists int
	err := exec.QueryRowContext(ctx, `SELECT 1 FROM `+table+` WHERE id = $1`, *scopeID).Scan(&exists)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: scope target not found", ErrInvalidReference)
		}
		return err
	}
	return nil
}

func validateChannelRefsTx(ctx context.Context, exec dbExecer, channelIDs []int64) error {
	if len(channelIDs) == 0 {
		return nil
	}
	placeholders := make([]string, len(channelIDs))
	args := make([]any, len(channelIDs))
	for i, id := range channelIDs {
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = id
	}
	var count int
	query := fmt.Sprintf(`SELECT COUNT(*) FROM alert_channels WHERE id IN (%s)`, strings.Join(placeholders, ","))
	if err := exec.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return err
	}
	if count != len(channelIDs) {
		return fmt.Errorf("%w: one or more channels do not exist", ErrInvalidReference)
	}
	return nil
}

func replaceRuleChannelsTx(ctx context.Context, exec dbExecer, ruleID int64, channelIDs []int64) error {
	if _, err := exec.ExecContext(ctx, `DELETE FROM alert_rule_channels WHERE rule_id = $1`, ruleID); err != nil {
		return err
	}
	for _, cid := range channelIDs {
		if _, err := exec.ExecContext(ctx, `
			INSERT INTO alert_rule_channels (rule_id, channel_id) VALUES ($1, $2)`,
			ruleID, cid,
		); err != nil {
			return err
		}
	}
	return nil
}

func scanRuleBase(row interface{ Scan(...any) error }) (Rule, error) {
	var r Rule
	var threshold sql.NullFloat64
	var scopeID sql.NullInt64
	var scopeName sql.NullString
	var createdAt, updatedAt time.Time
	err := row.Scan(
		&r.ID, &r.Name, &r.Enabled, &r.Severity, &r.Condition,
		&threshold, &r.ConsecutiveSamples, &r.CooldownMinutes, &r.NotifyOnResolve,
		&r.ScopeType, &scopeID, &scopeName, &createdAt, &updatedAt,
	)
	if err != nil {
		return Rule{}, err
	}
	if threshold.Valid {
		v := threshold.Float64
		r.Threshold = &v
	}
	if scopeID.Valid {
		v := scopeID.Int64
		r.ScopeID = &v
	}
	if scopeName.Valid {
		v := scopeName.String
		r.ScopeName = &v
	}
	r.ChannelIDs = []int64{}
	r.Channels = []RuleChannelSummary{}
	r.CreatedAt = createdAt.UTC()
	r.UpdatedAt = updatedAt.UTC()
	return r, nil
}

const ruleSelectSQL = `
	SELECT r.id, r.name, r.enabled, r.severity, r.condition,
	       r.threshold, r.consecutive_samples, r.cooldown_minutes, r.notify_on_resolve,
	       r.scope_type, r.scope_id, COALESCE(sg.name, st.name, sv.name) AS scope_name,
	       r.created_at, r.updated_at
	FROM alert_rules r
	LEFT JOIN server_groups sg ON r.scope_type = 'group' AND r.scope_id = sg.id
	LEFT JOIN server_tags st ON r.scope_type = 'tag' AND r.scope_id = st.id
	LEFT JOIN servers sv ON r.scope_type = 'server' AND r.scope_id = sv.id`

func hydrateRuleChannels(ctx context.Context, exec dbExecer, rules []Rule) error {
	if len(rules) == 0 {
		return nil
	}
	byRule := make(map[int64]*Rule, len(rules))
	placeholders := make([]string, len(rules))
	args := make([]any, len(rules))
	for i := range rules {
		byRule[rules[i].ID] = &rules[i]
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		args[i] = rules[i].ID
	}

	rows, err := exec.QueryContext(ctx, fmt.Sprintf(`
		SELECT rc.rule_id, c.id, c.name, c.kind, c.enabled
		FROM alert_rule_channels rc
		JOIN alert_channels c ON c.id = rc.channel_id
		WHERE rc.rule_id IN (%s)
		ORDER BY LOWER(c.name) ASC, c.id ASC`, strings.Join(placeholders, ",")), args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var ruleID int64
		var ch RuleChannelSummary
		if err := rows.Scan(&ruleID, &ch.ID, &ch.Name, &ch.Kind, &ch.Enabled); err != nil {
			return err
		}
		if r := byRule[ruleID]; r != nil {
			r.ChannelIDs = append(r.ChannelIDs, ch.ID)
			r.Channels = append(r.Channels, ch)
		}
	}
	return rows.Err()
}

func (s *Store) getRuleTx(ctx context.Context, exec dbExecer, id int64) (Rule, error) {
	r, err := scanRuleBase(exec.QueryRowContext(ctx, ruleSelectSQL+` WHERE r.id = $1`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Rule{}, ErrNotFound
		}
		return Rule{}, err
	}
	rules := []Rule{r}
	if err := hydrateRuleChannels(ctx, exec, rules); err != nil {
		return Rule{}, err
	}
	return rules[0], nil
}

func filterRulesByScope(ctx context.Context, exec dbExecer, filter auth.AccessScopeFilter, rules []Rule) ([]Rule, error) {
	if filter.Unrestricted || len(rules) == 0 {
		return rules, nil
	}
	if filter.IsEmpty() {
		return []Rule{}, nil
	}

	serverIDs := make([]int64, 0)
	seenServers := make(map[int64]struct{})
	for _, r := range rules {
		if r.ScopeType == ScopeServer && r.ScopeID != nil && *r.ScopeID > 0 {
			if _, ok := seenServers[*r.ScopeID]; !ok {
				seenServers[*r.ScopeID] = struct{}{}
				serverIDs = append(serverIDs, *r.ScopeID)
			}
		}
	}

	accessibleServers := make(map[int64]bool, len(serverIDs))
	if len(serverIDs) > 0 {
		clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", filter, 2)
		args := append([]any{serverIDs}, scopeArgs...)
		rows, err := exec.QueryContext(ctx,
			`SELECT srv.id FROM servers srv WHERE srv.id = ANY($1) AND `+clause,
			args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return nil, err
			}
			accessibleServers[id] = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}

	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		switch r.ScopeType {
		case ScopeAll:
			out = append(out, r)
		case ScopeGroup:
			if r.ScopeID != nil && filter.HasGroup(*r.ScopeID) {
				out = append(out, r)
			}
		case ScopeTag:
			if r.ScopeID != nil && filter.HasTag(*r.ScopeID) {
				out = append(out, r)
			}
		case ScopeServer:
			if r.ScopeID != nil && accessibleServers[*r.ScopeID] {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// ListRules returns visible alert rules ordered by name, with hydrated channels.
func (s *Store) ListRules(ctx context.Context) ([]Rule, error) {
	filter := auth.ScopeFilterFrom(ctx)
	if filter.IsEmpty() {
		return []Rule{}, nil
	}

	rows, err := s.db.QueryContext(ctx, ruleSelectSQL+` ORDER BY LOWER(r.name) ASC, r.id ASC`)
	if err != nil {
		return nil, classifyDBError(err)
	}

	out := make([]Rule, 0)
	for rows.Next() {
		r, err := scanRuleBase(rows)
		if err != nil {
			_ = rows.Close()
			return nil, classifyDBError(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, classifyDBError(err)
	}
	_ = rows.Close()

	if !filter.Unrestricted {
		out, err = filterRulesByScope(ctx, s.db, filter, out)
		if err != nil {
			return nil, classifyDBError(err)
		}
	}
	if err := hydrateRuleChannels(ctx, s.db, out); err != nil {
		return nil, classifyDBError(err)
	}
	return out, nil
}

func validateRuleScopeFilterTx(ctx context.Context, tx *sql.Tx, filter auth.AccessScopeFilter, scopeType string, scopeID *int64) error {
	if filter.Unrestricted {
		return nil
	}
	if filter.IsEmpty() {
		return ErrNotFound
	}
	switch scopeType {
	case ScopeAll:
		return ErrNotFound
	case ScopeGroup:
		if scopeID == nil || !filter.HasGroup(*scopeID) {
			return ErrNotFound
		}
		return nil
	case ScopeTag:
		if scopeID == nil || !filter.HasTag(*scopeID) {
			return ErrNotFound
		}
		return nil
	case ScopeServer:
		if scopeID == nil || *scopeID <= 0 {
			return ErrNotFound
		}
		clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", filter, 2)
		args := append([]any{*scopeID}, scopeArgs...)
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM servers srv WHERE srv.id = $1 AND `+clause, args...).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return nil
	default:
		return ErrNotFound
	}
}

func validateServerScopeFilterTx(ctx context.Context, tx *sql.Tx, filter auth.AccessScopeFilter, serverID int64) error {
	return validateRuleScopeFilterTx(ctx, tx, filter, ScopeServer, &serverID)
}

// CreateRule validates, persists, and audits a new alert rule.
func (s *Store) CreateRule(ctx context.Context, actorID int64, in CreateRuleInput) (Rule, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	notifyOnResolve := true
	if in.NotifyOnResolve != nil {
		notifyOnResolve = *in.NotifyOnResolve
	}
	consecutiveSamples := in.ConsecutiveSamples
	if consecutiveSamples == 0 {
		consecutiveSamples = DefaultConsecutiveSamples
	}
	cooldownMinutes := in.CooldownMinutes
	if cooldownMinutes == 0 {
		cooldownMinutes = DefaultCooldownMinutes
	}

	name, severity, condition, scopeType, err := validateRuleFields(
		in.Name, in.Severity, in.Condition, in.Threshold,
		consecutiveSamples, cooldownMinutes, in.ScopeType, in.ScopeID, in.ChannelIDs,
	)
	if err != nil {
		return Rule{}, err
	}

	channelIDs := slices.Clone(in.ChannelIDs)
	now := s.clock()
	var created Rule

	err = s.runTx(ctx, func(tx *sql.Tx) error {
		if err := validateRuleScopeFilterTx(ctx, tx, auth.ScopeFilterFrom(ctx), scopeType, in.ScopeID); err != nil {
			return err
		}
		if err := validateScopeTargetTx(ctx, tx, scopeType, in.ScopeID); err != nil {
			return err
		}
		if err := validateChannelRefsTx(ctx, tx, channelIDs); err != nil {
			return err
		}

		var createdBy *int64
		if actorID > 0 {
			v := actorID
			createdBy = &v
		}
		var ruleID int64
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO alert_rules (
				name, enabled, severity, condition, threshold,
				consecutive_samples, cooldown_minutes, notify_on_resolve,
				scope_type, scope_id, created_by, created_at, updated_at
			)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			RETURNING id`,
			name, enabled, severity, condition, in.Threshold,
			consecutiveSamples, cooldownMinutes, notifyOnResolve,
			scopeType, in.ScopeID, createdBy, now, now,
		).Scan(&ruleID); err != nil {
			return err
		}

		if err := replaceRuleChannelsTx(ctx, tx, ruleID, channelIDs); err != nil {
			return err
		}

		rid := ruleID
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertRuleCreated, audit.ResourceTypeAlertRule, &rid, audit.OutcomeSuccess, map[string]any{
			"name":       name,
			"severity":   severity,
			"condition":  condition,
			"scope_type": scopeType,
			"enabled":    enabled,
		}); err != nil {
			return err
		}

		created, err = s.getRuleTx(ctx, tx, ruleID)
		return err
	})
	if err != nil {
		return Rule{}, err
	}
	return created, nil
}

// UpdateRule validates, updates, and audits an existing alert rule.
func (s *Store) UpdateRule(ctx context.Context, actorID, id int64, in UpdateRuleInput) (Rule, error) {
	if id <= 0 {
		return Rule{}, ErrNotFound
	}
	if in.Name == nil && in.Enabled == nil && in.Severity == nil && in.Condition == nil &&
		!in.ThresholdSet && in.ConsecutiveSamples == nil && in.CooldownMinutes == nil &&
		in.NotifyOnResolve == nil && in.ScopeType == nil && !in.ScopeIDSet && in.ChannelIDs == nil {
		return Rule{}, fmt.Errorf("%w: no fields to update", ErrInvalidInput)
	}

	var updated Rule
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		var dummy int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM alert_rules WHERE id = $1 FOR UPDATE`, id).Scan(&dummy); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		existing, err := s.getRuleTx(ctx, tx, id)
		if err != nil {
			return err
		}
		filter := auth.ScopeFilterFrom(ctx)
		if err := validateRuleScopeFilterTx(ctx, tx, filter, existing.ScopeType, existing.ScopeID); err != nil {
			return err
		}

		name := existing.Name
		if in.Name != nil {
			name = *in.Name
		}
		enabled := existing.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		severity := existing.Severity
		if in.Severity != nil {
			severity = *in.Severity
		}
		condition := existing.Condition
		if in.Condition != nil {
			condition = *in.Condition
		}

		threshold := existing.Threshold
		if in.ThresholdSet {
			threshold = in.Threshold
		} else if in.Condition != nil && (strings.TrimSpace(condition) == ConditionServerOffline ||
			strings.TrimSpace(condition) == ConditionServerDegraded ||
			strings.TrimSpace(condition) == ConditionServiceDown ||
			strings.TrimSpace(condition) == ConditionProbeDown ||
			strings.TrimSpace(condition) == ConditionProbeSecurityDrift ||
			strings.TrimSpace(condition) == ConditionProbeTLSWeak ||
			strings.TrimSpace(condition) == ConditionZFSDegraded ||
			strings.TrimSpace(condition) == ConditionRAIDDegraded ||
			strings.TrimSpace(condition) == ConditionSMARTFailing ||
			strings.TrimSpace(condition) == ConditionPublicPortDrift ||
			strings.TrimSpace(condition) == ConditionFirewallInactive ||
			strings.TrimSpace(condition) == ConditionServerSecurityPostureLow ||
			strings.TrimSpace(condition) == ConditionServerSecurityPatchesDue ||
			strings.TrimSpace(condition) == ConditionServerSecurityDrift ||
			strings.TrimSpace(condition) == ConditionServerPersistenceChanged ||
			strings.TrimSpace(condition) == ConditionServerAuthAnomaly) {
			threshold = nil
		}

		consecutiveSamples := existing.ConsecutiveSamples
		if in.ConsecutiveSamples != nil {
			consecutiveSamples = *in.ConsecutiveSamples
		}
		cooldownMinutes := existing.CooldownMinutes
		if in.CooldownMinutes != nil {
			cooldownMinutes = *in.CooldownMinutes
		}
		notifyOnResolve := existing.NotifyOnResolve
		if in.NotifyOnResolve != nil {
			notifyOnResolve = *in.NotifyOnResolve
		}

		scopeType := existing.ScopeType
		if in.ScopeType != nil {
			scopeType = *in.ScopeType
		}
		scopeID := existing.ScopeID
		if in.ScopeIDSet {
			scopeID = in.ScopeID
		} else if in.ScopeType != nil && strings.TrimSpace(scopeType) == ScopeAll {
			scopeID = nil
		}

		channelIDs := existing.ChannelIDs
		if in.ChannelIDs != nil {
			channelIDs = slices.Clone(*in.ChannelIDs)
		}

		name, severity, condition, scopeType, err = validateRuleFields(
			name, severity, condition, threshold,
			consecutiveSamples, cooldownMinutes, scopeType, scopeID, channelIDs,
		)
		if err != nil {
			return err
		}

		if err := validateRuleScopeFilterTx(ctx, tx, filter, scopeType, scopeID); err != nil {
			return err
		}
		if err := validateScopeTargetTx(ctx, tx, scopeType, scopeID); err != nil {
			return err
		}
		if in.ChannelIDs != nil {
			if err := validateChannelRefsTx(ctx, tx, channelIDs); err != nil {
				return err
			}
		}

		now := s.clock()
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_rules
			SET name = $1, enabled = $2, severity = $3, condition = $4, threshold = $5,
			    consecutive_samples = $6, cooldown_minutes = $7, notify_on_resolve = $8,
			    scope_type = $9, scope_id = $10, updated_at = $11
			WHERE id = $12`,
			name, enabled, severity, condition, threshold,
			consecutiveSamples, cooldownMinutes, notifyOnResolve,
			scopeType, scopeID, now, id,
		); err != nil {
			return err
		}

		if in.ChannelIDs != nil {
			if err := replaceRuleChannelsTx(ctx, tx, id, channelIDs); err != nil {
				return err
			}
		}

		if !enabled {
			if _, err := tx.ExecContext(ctx, `
				UPDATE alert_states
				SET status = $1, breach_count = 0, fired_at = NULL, last_notified_at = NULL,
				    acknowledged_at = NULL, acknowledged_by = NULL, top_processes = NULL,
				    top_processes_restricted = FALSE, updated_at = $2
				WHERE rule_id = $3`,
				StateOK, now, id,
			); err != nil {
				return err
			}
		}

		rid := id
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertRuleUpdated, audit.ResourceTypeAlertRule, &rid, audit.OutcomeSuccess, map[string]any{
			"name":       name,
			"severity":   severity,
			"condition":  condition,
			"scope_type": scopeType,
			"enabled":    enabled,
		}); err != nil {
			return err
		}

		updated, err = s.getRuleTx(ctx, tx, id)
		return err
	})
	if err != nil {
		return Rule{}, err
	}
	return updated, nil
}

// DeleteRule removes an alert rule and records a fail-closed audit event.
func (s *Store) DeleteRule(ctx context.Context, actorID, id int64) error {
	if id <= 0 {
		return ErrNotFound
	}
	return s.runTx(ctx, func(tx *sql.Tx) error {
		var name, scopeType string
		var scopeID sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT name, scope_type, scope_id FROM alert_rules WHERE id = $1 FOR UPDATE`, id).Scan(&name, &scopeType, &scopeID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var sidPtr *int64
		if scopeID.Valid {
			v := scopeID.Int64
			sidPtr = &v
		}
		if err := validateRuleScopeFilterTx(ctx, tx, auth.ScopeFilterFrom(ctx), scopeType, sidPtr); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM alert_rules WHERE id = $1`, id); err != nil {
			return err
		}
		rid := id
		return s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertRuleDeleted, audit.ResourceTypeAlertRule, &rid, audit.OutcomeSuccess, map[string]any{
			"name": name,
		})
	})
}

func scanAlertStateItem(row interface{ Scan(...any) error }) (AlertStateItem, error) {
	var item AlertStateItem
	var threshold, lastValue sql.NullFloat64
	var firedAt, lastNotifiedAt, acknowledgedAt sql.NullTime
	var acknowledgedBy sql.NullInt64
	var acknowledgedByUsername sql.NullString
	var topProcessesRaw []byte
	var updatedAt time.Time

	err := row.Scan(
		&item.RuleID, &item.RuleName, &item.Severity, &item.Condition, &threshold,
		&item.ServerID, &item.ServerName, &item.Status, &item.BreachCount, &lastValue,
		&item.Summary, &firedAt, &lastNotifiedAt, &acknowledgedAt,
		&acknowledgedBy, &acknowledgedByUsername, &topProcessesRaw, &item.TopProcessesRestricted, &updatedAt,
	)
	if err != nil {
		return AlertStateItem{}, err
	}
	if threshold.Valid {
		v := threshold.Float64
		item.Threshold = &v
	}
	if lastValue.Valid {
		v := lastValue.Float64
		item.LastValue = &v
	}
	if firedAt.Valid {
		v := firedAt.Time.UTC()
		item.FiredAt = &v
	}
	if lastNotifiedAt.Valid {
		v := lastNotifiedAt.Time.UTC()
		item.LastNotifiedAt = &v
	}
	if acknowledgedAt.Valid {
		v := acknowledgedAt.Time.UTC()
		item.AcknowledgedAt = &v
	}
	if acknowledgedBy.Valid {
		v := acknowledgedBy.Int64
		item.AcknowledgedBy = &v
	}
	if acknowledgedByUsername.Valid {
		v := acknowledgedByUsername.String
		item.AcknowledgedByUsername = &v
	}
	item.TopProcesses = decodeTopProcessesJSON(topProcessesRaw)
	item.UpdatedAt = updatedAt.UTC()
	return item, nil
}

const alertStateSelectSQL = `
	SELECT s.rule_id, r.name, r.severity, r.condition, r.threshold,
	       s.server_id, srv.name, s.status, s.breach_count, s.last_value,
	       s.summary, s.fired_at, s.last_notified_at, s.acknowledged_at,
	       s.acknowledged_by, u.username, s.top_processes, s.top_processes_restricted, s.updated_at
	FROM alert_states s
	JOIN alert_rules r ON r.id = s.rule_id
	JOIN servers srv ON srv.id = s.server_id
	LEFT JOIN users u ON u.id = s.acknowledged_by`

// Overview returns alerting summary metrics and all active firing incidents
// visible under the caller's access scope.
func (s *Store) Overview(ctx context.Context) (Overview, error) {
	filter := auth.ScopeFilterFrom(ctx)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return Overview{}, classifyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()

	var sum OverviewSummary
	if filter.IsEmpty() {
		if err := tx.Commit(); err != nil {
			return Overview{}, classifyDBError(err)
		}
		return Overview{
			Summary: sum,
			Firing:  []AlertStateItem{},
		}, nil
	}

	if err := tx.QueryRowContext(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE enabled),
			COUNT(*)
		FROM alert_channels`).Scan(&sum.EnabledChannels, &sum.TotalChannels); err != nil {
		return Overview{}, classifyDBError(err)
	}

	cutoff := s.clock().Add(-24 * time.Hour)
	if filter.Unrestricted {
		if err := tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*) FILTER (WHERE s.status = 'firing'),
				COUNT(*) FILTER (WHERE s.status = 'firing' AND s.acknowledged_at IS NOT NULL)
			FROM alert_states s`).Scan(&sum.FiringCount, &sum.AcknowledgedCount); err != nil {
			return Overview{}, classifyDBError(err)
		}

		if err := tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*) FILTER (WHERE enabled),
				COUNT(*)
			FROM alert_rules`).Scan(&sum.EnabledRules, &sum.TotalRules); err != nil {
			return Overview{}, classifyDBError(err)
		}

		if err := tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE delivery_status = 'failed')
			FROM alert_deliveries
			WHERE created_at >= $1`, cutoff).Scan(&sum.Deliveries24h, &sum.Failed24h); err != nil {
			return Overview{}, classifyDBError(err)
		}
	} else {
		scopeClause, scopeArgs, _ := auth.SQLServerScopeClause("srv", filter, 1)
		if err := tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*) FILTER (WHERE s.status = 'firing'),
				COUNT(*) FILTER (WHERE s.status = 'firing' AND s.acknowledged_at IS NOT NULL)
			FROM alert_states s
			JOIN servers srv ON srv.id = s.server_id
			WHERE `+scopeClause, scopeArgs...).Scan(&sum.FiringCount, &sum.AcknowledgedCount); err != nil {
			return Overview{}, classifyDBError(err)
		}

		ruleRows, err := tx.QueryContext(ctx, `SELECT id, enabled, scope_type, scope_id FROM alert_rules`)
		if err != nil {
			return Overview{}, classifyDBError(err)
		}
		var allRules []Rule
		for ruleRows.Next() {
			var r Rule
			var scopeID sql.NullInt64
			if err := ruleRows.Scan(&r.ID, &r.Enabled, &r.ScopeType, &scopeID); err != nil {
				_ = ruleRows.Close()
				return Overview{}, classifyDBError(err)
			}
			if scopeID.Valid {
				v := scopeID.Int64
				r.ScopeID = &v
			}
			allRules = append(allRules, r)
		}
		if err := ruleRows.Err(); err != nil {
			_ = ruleRows.Close()
			return Overview{}, classifyDBError(err)
		}
		_ = ruleRows.Close()

		visibleRules, err := filterRulesByScope(ctx, tx, filter, allRules)
		if err != nil {
			return Overview{}, classifyDBError(err)
		}
		sum.TotalRules = int64(len(visibleRules))
		for _, r := range visibleRules {
			if r.Enabled {
				sum.EnabledRules++
			}
		}

		dClause, dArgs, _ := auth.SQLServerScopeClause("srv", filter, 2)
		delivArgs := append([]any{cutoff}, dArgs...)
		if err := tx.QueryRowContext(ctx, `
			SELECT
				COUNT(*),
				COUNT(*) FILTER (WHERE d.delivery_status = 'failed')
			FROM alert_deliveries d
			JOIN servers srv ON srv.id = d.server_id
			WHERE d.created_at >= $1 AND `+dClause, delivArgs...).Scan(&sum.Deliveries24h, &sum.Failed24h); err != nil {
			return Overview{}, classifyDBError(err)
		}
	}

	firingQuery := alertStateSelectSQL + ` WHERE s.status = 'firing'`
	var firingArgs []any
	if !filter.Unrestricted {
		fClause, fArgs, _ := auth.SQLServerScopeClause("srv", filter, 1)
		firingQuery += ` AND ` + fClause
		firingArgs = fArgs
	}
	firingQuery += `
		ORDER BY CASE r.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,
		         s.fired_at DESC NULLS LAST, s.rule_id ASC, s.server_id ASC`

	rows, err := tx.QueryContext(ctx, firingQuery, firingArgs...)
	if err != nil {
		return Overview{}, classifyDBError(err)
	}
	defer rows.Close()

	firing := make([]AlertStateItem, 0)
	for rows.Next() {
		item, err := scanAlertStateItem(rows)
		if err != nil {
			return Overview{}, classifyDBError(err)
		}
		firing = append(firing, item)
	}
	if err := rows.Err(); err != nil {
		return Overview{}, classifyDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return Overview{}, classifyDBError(err)
	}

	return Overview{
		Summary: sum,
		Firing:  firing,
	}, nil
}

// AcknowledgeState acknowledges an active firing incident and audits the action.
func (s *Store) AcknowledgeState(ctx context.Context, actorID, ruleID, serverID int64) (AlertStateItem, error) {
	if ruleID <= 0 || serverID <= 0 {
		return AlertStateItem{}, ErrNotFound
	}
	var item AlertStateItem
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		if err := validateServerScopeFilterTx(ctx, tx, auth.ScopeFilterFrom(ctx), serverID); err != nil {
			return err
		}
		var status, ruleName, serverName string
		err := tx.QueryRowContext(ctx, `
			SELECT s.status, r.name, srv.name
			FROM alert_states s
			JOIN alert_rules r ON r.id = s.rule_id
			JOIN servers srv ON srv.id = s.server_id
			WHERE s.rule_id = $1 AND s.server_id = $2
			FOR UPDATE OF s`, ruleID, serverID,
		).Scan(&status, &ruleName, &serverName)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if status != StateFiring {
			return ErrNotFound
		}

		now := s.clock()
		if _, err := tx.ExecContext(ctx, `
			UPDATE alert_states
			SET acknowledged_at = COALESCE(acknowledged_at, $1),
			    acknowledged_by = COALESCE(acknowledged_by, $2),
			    updated_at = $1
			WHERE rule_id = $3 AND server_id = $4`,
			now, actorID, ruleID, serverID,
		); err != nil {
			return err
		}

		rid := ruleID
		if err := s.writeAuditTx(ctx, tx, actorID, audit.ActionAlertStateAcknowledged, audit.ResourceTypeAlertRule, &rid, audit.OutcomeSuccess, map[string]any{
			"rule_id":     ruleID,
			"rule_name":   ruleName,
			"server_id":   serverID,
			"server_name": serverName,
		}); err != nil {
			return err
		}

		item, err = scanAlertStateItem(tx.QueryRowContext(ctx, alertStateSelectSQL+`
			WHERE s.rule_id = $1 AND s.server_id = $2`, ruleID, serverID))
		return err
	})
	if err != nil {
		return AlertStateItem{}, err
	}
	return item, nil
}

// NormalizeDeliveryQuery fills default page and pageSize values.
func NormalizeDeliveryQuery(q DeliveryQuery) DeliveryQuery {
	q.Status = strings.TrimSpace(q.Status)
	q.EventType = strings.TrimSpace(q.EventType)
	if q.Page == 0 {
		q.Page = DefaultPage
	}
	if q.PageSize == 0 {
		q.PageSize = DefaultPageSize
	}
	return q
}

// ValidateDeliveryQuery validates filter and pagination bounds.
func ValidateDeliveryQuery(q DeliveryQuery) error {
	if q.Status != "" {
		switch q.Status {
		case DeliverySent, DeliveryFailed, DeliverySuppressedCooldown:
		default:
			return fmt.Errorf("%w: invalid delivery status", ErrInvalidInput)
		}
	}
	if q.EventType != "" {
		switch q.EventType {
		case EventFiring, EventResolved, EventTest:
		default:
			return fmt.Errorf("%w: invalid eventType", ErrInvalidInput)
		}
	}
	if q.RuleID < 0 || q.ServerID < 0 {
		return fmt.Errorf("%w: invalid filter id", ErrInvalidInput)
	}
	if q.Page < 1 || q.Page > MaxPage {
		return fmt.Errorf("%w: invalid page", ErrInvalidInput)
	}
	if q.PageSize < 1 || q.PageSize > MaxPageSize {
		return fmt.Errorf("%w: invalid pageSize", ErrInvalidInput)
	}
	return nil
}

// ListDeliveries queries paginated alert delivery history visible under the caller's scope.
func (s *Store) ListDeliveries(ctx context.Context, q DeliveryQuery) (DeliveryPage, error) {
	q = NormalizeDeliveryQuery(q)
	if err := ValidateDeliveryQuery(q); err != nil {
		return DeliveryPage{}, err
	}

	filter := auth.ScopeFilterFrom(ctx)
	if filter.IsEmpty() {
		return DeliveryPage{
			Items: []DeliveryRecord{},
			Pagination: Pagination{
				Page:       q.Page,
				PageSize:   q.PageSize,
				Total:      0,
				TotalPages: 0,
			},
		}, nil
	}

	clauses := make([]string, 0, 5)
	args := make([]any, 0, 7)
	nextParam := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if q.Status != "" {
		clauses = append(clauses, "d.delivery_status = "+nextParam(q.Status))
	}
	if q.EventType != "" {
		clauses = append(clauses, "d.event_type = "+nextParam(q.EventType))
	}
	if q.RuleID > 0 {
		clauses = append(clauses, "d.rule_id = "+nextParam(q.RuleID))
	}
	if q.ServerID > 0 {
		clauses = append(clauses, "d.server_id = "+nextParam(q.ServerID))
	}

	fromClause := ` FROM alert_deliveries d`
	if !filter.Unrestricted {
		fromClause += ` JOIN servers srv ON srv.id = d.server_id`
		clause, scopeArgs, _ := auth.SQLServerScopeClause("srv", filter, len(args)+1)
		if clause != "" {
			clauses = append(clauses, clause)
			args = append(args, scopeArgs...)
		}
	}

	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return DeliveryPage{}, classifyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()

	var total int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*)`+fromClause+where, args...).Scan(&total); err != nil {
		return DeliveryPage{}, classifyDBError(err)
	}

	totalPages := 0
	if total > 0 {
		totalPages = int((total + int64(q.PageSize) - 1) / int64(q.PageSize))
	}

	listArgs := append([]any(nil), args...)
	limitParam := fmt.Sprintf("$%d", len(listArgs)+1)
	offsetParam := fmt.Sprintf("$%d", len(listArgs)+2)
	listArgs = append(listArgs, q.PageSize, (q.Page-1)*q.PageSize)

	rows, err := tx.QueryContext(ctx, `
		SELECT d.id, d.rule_id, d.rule_name, d.server_id, d.server_name,
		       d.channel_id, d.channel_name, d.channel_kind, d.event_type, d.severity,
		       d.summary, d.delivery_status, d.http_status, d.error_message,
		       d.top_processes, d.top_processes_restricted, d.created_at`+
		fromClause+where+fmt.Sprintf(`
		ORDER BY d.created_at DESC, d.id DESC
		LIMIT %s OFFSET %s`, limitParam, offsetParam), listArgs...)
	if err != nil {
		return DeliveryPage{}, classifyDBError(err)
	}
	defer rows.Close()

	items := make([]DeliveryRecord, 0)
	for rows.Next() {
		var rec DeliveryRecord
		var ruleID, serverID, channelID sql.NullInt64
		var httpStatus sql.NullInt32
		var topProcessesRaw []byte
		var createdAt time.Time
		if err := rows.Scan(
			&rec.ID, &ruleID, &rec.RuleName, &serverID, &rec.ServerName,
			&channelID, &rec.ChannelName, &rec.ChannelKind, &rec.EventType, &rec.Severity,
			&rec.Summary, &rec.DeliveryStatus, &httpStatus, &rec.ErrorMessage,
			&topProcessesRaw, &rec.TopProcessesRestricted, &createdAt,
		); err != nil {
			return DeliveryPage{}, classifyDBError(err)
		}
		if ruleID.Valid {
			v := ruleID.Int64
			rec.RuleID = &v
		}
		if serverID.Valid {
			v := serverID.Int64
			rec.ServerID = &v
		}
		if channelID.Valid {
			v := channelID.Int64
			rec.ChannelID = &v
		}
		if httpStatus.Valid {
			v := int(httpStatus.Int32)
			rec.HTTPStatus = &v
		}
		rec.TopProcesses = decodeTopProcessesJSON(topProcessesRaw)
		rec.CreatedAt = createdAt.UTC()
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		return DeliveryPage{}, classifyDBError(err)
	}
	if err := tx.Commit(); err != nil {
		return DeliveryPage{}, classifyDBError(err)
	}

	return DeliveryPage{
		Items: items,
		Pagination: Pagination{
			Page:       q.Page,
			PageSize:   q.PageSize,
			Total:      total,
			TotalPages: totalPages,
		},
	}, nil
}

type deliveryInsert struct {
	RuleID                 *int64
	RuleName               string
	ServerID               *int64
	ServerName             string
	ChannelID              *int64
	ChannelName            string
	ChannelKind            string
	EventType              string
	Severity               string
	Summary                string
	DeliveryStatus         string
	HTTPStatus             *int
	ErrorMessage           string
	TopProcesses           []TopProcess
	TopProcessesRestricted bool
	CreatedAt              time.Time
}

func (s *Store) insertDelivery(ctx context.Context, d deliveryInsert) error {
	if d.CreatedAt.IsZero() {
		d.CreatedAt = s.clock()
	}
	var topProcsArg any
	if len(d.TopProcesses) > 0 {
		raw, err := encodeTopProcessesJSON(d.TopProcesses)
		if err != nil {
			return err
		}
		topProcsArg = raw
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_deliveries (
			rule_id, rule_name, server_id, server_name,
			channel_id, channel_name, channel_kind, event_type, severity,
			summary, delivery_status, http_status, error_message,
			top_processes, top_processes_restricted, created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		d.RuleID, d.RuleName, d.ServerID, d.ServerName,
		d.ChannelID, d.ChannelName, d.ChannelKind, d.EventType, d.Severity,
		d.Summary, d.DeliveryStatus, d.HTTPStatus, d.ErrorMessage,
		topProcsArg, d.TopProcessesRestricted, d.CreatedAt.UTC(),
	)
	return classifyDBError(err)
}

func (s *Store) setAlertStateTopProcesses(ctx context.Context, ruleID, serverID int64, res TopProcessCaptureResult) error {
	var topProcsArg any
	if len(res.Processes) > 0 {
		raw, err := encodeTopProcessesJSON(res.Processes)
		if err != nil {
			return err
		}
		topProcsArg = raw
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE alert_states
		SET top_processes = $1, top_processes_restricted = $2
		WHERE rule_id = $3 AND server_id = $4`,
		topProcsArg, res.Restricted, ruleID, serverID,
	)
	return classifyDBError(err)
}

func (s *Store) setAlertEventTopProcesses(ctx context.Context, eventID int64, res TopProcessCaptureResult) error {
	if eventID <= 0 || (len(res.Processes) == 0 && !res.Restricted) {
		return nil
	}
	var topProcsArg any
	if len(res.Processes) > 0 {
		raw, err := encodeTopProcessesJSON(res.Processes)
		if err != nil {
			return err
		}
		topProcsArg = raw
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE alert_events
		SET top_processes = $1, top_processes_restricted = $2
		WHERE id = $3`,
		topProcsArg, res.Restricted, eventID,
	)
	return classifyDBError(err)
}
