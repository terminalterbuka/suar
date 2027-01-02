// Package alerts implements Suar's alerting channels, rules, stateful
// evaluator, SSRF-safe notification dispatcher, and delivery history.
package alerts

import "time"

const (
	KindTelegram = "telegram"
	KindWebhook  = "webhook"
	KindNtfy     = "ntfy"
	KindSMTP     = "smtp"

	NtfyAuthNone   = "none"
	NtfyAuthBearer = "bearer"
	NtfyAuthBasic  = "basic"

	SMTPTLSStartTLS = "starttls"
	SMTPTLSSMTPS    = "smtps"
	SMTPTLSNone     = "none"

	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"

	ConditionServerOffline            = "server_offline"
	ConditionServiceDown              = "service_down"
	ConditionServerDegraded           = "server_degraded"
	ConditionCPUHigh                  = "cpu_high"
	ConditionMemoryHigh               = "memory_high"
	ConditionDiskHigh                 = "disk_high"
	ConditionDiskInode                = "disk_inode"
	ConditionNetRXHigh                = "net_rx_high"
	ConditionNetTXHigh                = "net_tx_high"
	ConditionTempHigh                 = "temp_high"
	ConditionProbeDown                = "probe_down"
	ConditionTLSExpiring              = "tls_expiring"
	ConditionProbeSecurityDrift       = "probe_security_drift"
	ConditionProbeTLSWeak             = "probe_tls_weak"
	ConditionZFSDegraded              = "zfs_degraded"
	ConditionRAIDDegraded             = "raid_degraded"
	ConditionSMARTFailing             = "smart_failing"
	ConditionPublicPortDrift          = "public_port_drift"
	ConditionFirewallInactive         = "firewall_inactive"
	ConditionServerSecurityPostureLow = "server_security_posture_low"
	ConditionServerSecurityPatchesDue = "server_security_patches_overdue"
	ConditionServerSecurityDrift      = "server_security_drift"
	ConditionServerPersistenceChanged = "server_persistence_changed"
	ConditionServerAuthAnomaly        = "server_auth_anomaly"
	ConditionServerAuthFailedSpike    = "server_auth_failed_spike"

	DefaultAuthFailedSpikeThreshold = 50.0

	ScopeAll    = "all"
	ScopeGroup  = "group"
	ScopeTag    = "tag"
	ScopeServer = "server"

	StateOK     = "ok"
	StateFiring = "firing"

	EventFiring   = "firing"
	EventResolved = "resolved"
	EventTest     = "test"

	DeliverySent               = "sent"
	DeliveryFailed             = "failed"
	DeliverySuppressedCooldown = "suppressed_cooldown"

	DefaultConsecutiveSamples = 1
	MinConsecutiveSamples     = 1
	MaxConsecutiveSamples     = 10

	DefaultCooldownMinutes = 15
	MinCooldownMinutes     = 1
	MaxCooldownMinutes     = 10080

	DefaultPage     = 1
	DefaultPageSize = 25
	MaxPageSize     = 100
	MaxPage         = 100000

	MaxNameRunes = 120

	channelAADPrefix = "suar:alert_channel:v1:"
)

// IsValidCondition reports whether cond is one of Suar's 25 supported alert
// rule conditions. Callers (such as backup validation) must use this single
// source of truth rather than maintaining separate hardcoded lists.
func IsValidCondition(cond string) bool {
	switch cond {
	case ConditionServerOffline,
		ConditionServiceDown,
		ConditionServerDegraded,
		ConditionCPUHigh,
		ConditionMemoryHigh,
		ConditionDiskHigh,
		ConditionDiskInode,
		ConditionNetRXHigh,
		ConditionNetTXHigh,
		ConditionTempHigh,
		ConditionProbeDown,
		ConditionTLSExpiring,
		ConditionProbeSecurityDrift,
		ConditionProbeTLSWeak,
		ConditionZFSDegraded,
		ConditionRAIDDegraded,
		ConditionSMARTFailing,
		ConditionPublicPortDrift,
		ConditionFirewallInactive,
		ConditionServerSecurityPostureLow,
		ConditionServerSecurityPatchesDue,
		ConditionServerSecurityDrift,
		ConditionServerPersistenceChanged,
		ConditionServerAuthAnomaly,
		ConditionServerAuthFailedSpike:
		return true
	default:
		return false
	}
}

// ChannelSecretConfig holds the encrypted channel configuration stored in
// alert_channels.encrypted_config. It must never be returned in API responses,
// logs, errors, or audit metadata.
type ChannelSecretConfig struct {
	BotToken          string   `json:"botToken,omitempty"`
	ChatID            string   `json:"chatId,omitempty"`
	URL               string   `json:"url,omitempty"`
	Secret            string   `json:"secret,omitempty"`
	CustomHeaderName  string   `json:"customHeaderName,omitempty"`
	CustomHeaderValue string   `json:"customHeaderValue,omitempty"`
	NtfyServerURL     string   `json:"ntfyServerUrl,omitempty"`
	NtfyTopic         string   `json:"ntfyTopic,omitempty"`
	NtfyAuthMode      string   `json:"ntfyAuthMode,omitempty"`
	NtfyUsername      string   `json:"ntfyUsername,omitempty"`
	NtfySecret        string   `json:"ntfySecret,omitempty"`
	SMTPHost          string   `json:"smtpHost,omitempty"`
	SMTPPort          int      `json:"smtpPort,omitempty"`
	SMTPTLSMode       string   `json:"smtpTlsMode,omitempty"`
	SMTPUsername      string   `json:"smtpUsername,omitempty"`
	SMTPPassword      string   `json:"smtpPassword,omitempty"`
	SMTPFromAddress   string   `json:"smtpFromAddress,omitempty"`
	SMTPToAddresses   []string `json:"smtpToAddresses,omitempty"`
	SMTPSubjectPrefix string   `json:"smtpSubjectPrefix,omitempty"`
}

// Channel is the safe public projection of an alert channel.
type Channel struct {
	ID               int64
	Name             string
	Kind             string
	Enabled          bool
	TargetHint       string
	HasSecret        bool
	CustomHeaderName string
	// Safe non-secret metadata projections for ntfy and smtp channels.
	NtfyServerURL     string
	NtfyTopic         string
	NtfyAuthMode      string
	NtfyUsername      string
	SMTPHost          string
	SMTPPort          int
	SMTPTLSMode       string
	SMTPUsername      string
	SMTPFromAddress   string
	SMTPToAddresses   []string
	SMTPSubjectPrefix string
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type channelRow struct {
	Channel
	EncryptedConfig []byte
}

// TelegramChannelInput carries Telegram credentials when creating or updating a channel.
type TelegramChannelInput struct {
	BotToken string
	ChatID   string
}

// WebhookChannelInput carries webhook configuration when creating a channel.
type WebhookChannelInput struct {
	URL               string
	Secret            string
	CustomHeaderName  string
	CustomHeaderValue string
}

// WebhookChannelPatch carries webhook configuration updates; nil pointers mean omitted.
type WebhookChannelPatch struct {
	URL               string
	Secret            string
	ClearSecret       bool
	CustomHeaderName  *string
	CustomHeaderValue string
}

// NtfyChannelInput carries ntfy configuration when creating or updating a channel.
type NtfyChannelInput struct {
	ServerURL   string
	Topic       string
	AuthMode    string
	Username    string
	Secret      string
	ClearSecret bool
}

// SMTPChannelInput carries SMTP configuration when creating or updating a channel.
type SMTPChannelInput struct {
	Host          string
	Port          int
	TLSMode       string
	Username      string
	Password      string
	ClearPassword bool
	FromAddress   string
	ToAddresses   []string
	SubjectPrefix string
}

// CreateChannelInput creates a new alert channel.
type CreateChannelInput struct {
	Name     string
	Kind     string
	Enabled  *bool
	Telegram *TelegramChannelInput
	Webhook  *WebhookChannelInput
	Ntfy     *NtfyChannelInput
	SMTP     *SMTPChannelInput
}

// UpdateChannelInput updates an existing alert channel.
type UpdateChannelInput struct {
	Name        *string
	Kind        *string
	Enabled     *bool
	ClearSecret bool
	Telegram    *TelegramChannelInput
	Webhook     *WebhookChannelPatch
	Ntfy        *NtfyChannelInput
	SMTP        *SMTPChannelInput
}

// TestChannelResult reports the outcome of an immediate test delivery.
type TestChannelResult struct {
	OK         bool
	Status     string
	HTTPStatus *int
	LatencyMS  int64
	Error      string
}

// RuleChannelSummary is the lightweight channel reference attached to a rule.
type RuleChannelSummary struct {
	ID      int64
	Name    string
	Kind    string
	Enabled bool
}

// Rule is a configured alert rule and its linked channels.
type Rule struct {
	ID                 int64
	Name               string
	Enabled            bool
	Severity           string
	Condition          string
	Threshold          *float64
	ConsecutiveSamples int
	CooldownMinutes    int
	NotifyOnResolve    bool
	ScopeType          string
	ScopeID            *int64
	ScopeName          *string
	ChannelIDs         []int64
	Channels           []RuleChannelSummary
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// CreateRuleInput creates a new alert rule.
type CreateRuleInput struct {
	Name               string
	Enabled            *bool
	Severity           string
	Condition          string
	Threshold          *float64
	ConsecutiveSamples int
	CooldownMinutes    int
	NotifyOnResolve    *bool
	ScopeType          string
	ScopeID            *int64
	ChannelIDs         []int64
}

// UpdateRuleInput updates an existing alert rule.
type UpdateRuleInput struct {
	Name               *string
	Enabled            *bool
	Severity           *string
	Condition          *string
	ThresholdSet       bool
	Threshold          *float64
	ConsecutiveSamples *int
	CooldownMinutes    *int
	NotifyOnResolve    *bool
	ScopeType          *string
	ScopeIDSet         bool
	ScopeID            *int64
	ChannelIDs         *[]int64
}

// AlertStateItem describes one active firing alert incident.
type AlertStateItem struct {
	RuleID                 int64
	RuleName               string
	Severity               string
	Condition              string
	Threshold              *float64
	ServerID               int64
	ServerName             string
	Status                 string
	BreachCount            int
	LastValue              *float64
	Summary                string
	FiredAt                *time.Time
	LastNotifiedAt         *time.Time
	AcknowledgedAt         *time.Time
	AcknowledgedBy         *int64
	AcknowledgedByUsername *string
	TopProcesses           []TopProcess
	TopProcessesRestricted bool
	UpdatedAt              time.Time
}

// OverviewSummary aggregates alerting counts for the overview endpoint.
type OverviewSummary struct {
	FiringCount       int64
	AcknowledgedCount int64
	EnabledRules      int64
	TotalRules        int64
	EnabledChannels   int64
	TotalChannels     int64
	Deliveries24h     int64
	Failed24h         int64
}

// Overview holds summary metrics and all active firing incidents.
type Overview struct {
	Summary OverviewSummary
	Firing  []AlertStateItem
}

// DeliveryQuery filters and paginates alert delivery history.
type DeliveryQuery struct {
	Page      int
	PageSize  int
	Status    string
	EventType string
	RuleID    int64
	ServerID  int64
}

// DeliveryRecord is one persisted alert delivery entry.
type DeliveryRecord struct {
	ID                     int64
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

// Pagination holds page metadata for delivery queries.
type Pagination struct {
	Page       int
	PageSize   int
	Total      int64
	TotalPages int
}

// DeliveryPage holds one page of deliveries and pagination metadata.
type DeliveryPage struct {
	Items      []DeliveryRecord
	Pagination Pagination
}

// NotificationPayload is the domain event passed to the notifier.
type NotificationPayload struct {
	Event                  string
	Severity               string
	RuleID                 int64
	RuleName               string
	Condition              string
	Threshold              *float64
	ServerID               int64
	Server                 string
	Summary                string
	Value                  *float64
	TopProcesses           []TopProcess
	TopProcessesRestricted bool
	Timestamp              time.Time
}

// SendResult captures the sanitized result of one outbound delivery attempt.
type SendResult struct {
	OK           bool
	Status       string
	HTTPStatus   *int
	LatencyMS    int64
	ErrorMessage string
}

// DigestMessage is the combined scheduled triage digest dispatched to channels.
type DigestMessage struct {
	Title         string
	Text          string
	ScheduleID    int64
	ScheduleName  string
	OverallStatus string
	Timestamp     time.Time
	Metadata      map[string]any
}

// DigestSendReport summarizes outcomes across all target channels for a digest.
type DigestSendReport struct {
	Sent   int
	Failed int
	Errors []string
}
