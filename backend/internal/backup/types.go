// Package backup defines Suar's portable, encrypted configuration backup
// format (.suarbak), strict payload schema, and validation rules.
package backup

import (
	"errors"
	"time"
)

const (
	// BundleFormat identifies a Suar backup envelope.
	BundleFormat = "suar-backup"
	// CurrentBundleVersion is the supported .suarbak schema/envelope version.
	CurrentBundleVersion = 1
	// MinPassphraseLength is the minimum passphrase length accepted by SealBundle.
	MinPassphraseLength = 12
	// MaxBundleBytes bounds raw encrypted .suarbak input size (10 MiB).
	MaxBundleBytes = 10 << 20
	// MaxDecompressedBytes bounds gzip-decompressed JSON payload size (32 MiB)
	// to protect against gzip bombs.
	MaxDecompressedBytes = 32 << 20

	// MaxJumpHostHops matches Suar's flat multi-hop SSH limit.
	MaxJumpHostHops = 5

	// ConflictMode values control how restore handles matching existing records.
	ConflictModeSkip      ConflictMode = "skip"
	ConflictModeOverwrite ConflictMode = "overwrite"
)

// ConflictMode specifies how restore resolves collisions with existing records.
type ConflictMode string

var (
	// ErrInvalidPassphrase is returned when a passphrase fails policy checks.
	ErrInvalidPassphrase = errors.New("invalid backup passphrase")
	// ErrInvalidPassphraseOrCorrupt is returned when decryption, authentication,
	// or envelope parsing fails (wrong passphrase, tampered AAD/header/ciphertext).
	ErrInvalidPassphraseOrCorrupt = errors.New("invalid passphrase or corrupted backup bundle")
	// ErrBundleTooLarge is returned when raw or decompressed size exceeds limits.
	ErrBundleTooLarge = errors.New("backup bundle exceeds maximum allowed size")
	// ErrUnsupportedVersion is returned when the bundle version is unsupported.
	ErrUnsupportedVersion = errors.New("unsupported backup bundle version")
	// ErrInvalidSelection is returned when ExportSelection is invalid.
	ErrInvalidSelection = errors.New("invalid backup export selection")
	// ErrInvalidPayload is returned when a bundle payload fails validation.
	ErrInvalidPayload = errors.New("invalid backup payload")
	// ErrVaultUnavailable is returned when encrypted secrets must be exported or
	// restored while the credential vault is not configured.
	ErrVaultUnavailable = errors.New("credential encryption vault unavailable")
	// ErrAuditUnavailable is returned when fail-closed audit logging is
	// unavailable or fails during backup export/restore.
	ErrAuditUnavailable = errors.New("audit logging unavailable")
	// ErrSplitConflict is returned when an imported server collides with two
	// distinct existing servers (name matches one, hostname:port matches another).
	ErrSplitConflict = errors.New("split server conflict detected")
)

// Actor identifies who triggered an export or restore for audit logging.
type Actor struct {
	UserID        *int64
	CorrelationID string
	Source        string
}

// ExportRequest configures a configuration backup export.
type ExportRequest struct {
	Selection  ExportSelection `json:"selection"`
	Passphrase string          `json:"passphrase"`
}

// ExportSelection selects which configuration domains are included in a backup.
type ExportSelection struct {
	Servers    bool `json:"servers"`
	Watchlists bool `json:"watchlists"`
	Alerts     bool `json:"alerts"`
	Runbooks   bool `json:"runbooks"`
	Probes     bool `json:"probes"`
}

// EntityCounts summarizes record counts per configuration entity.
type EntityCounts struct {
	ServerGroups      int `json:"serverGroups"`
	ServerTags        int `json:"serverTags"`
	SSHKeys           int `json:"sshKeys"`
	Servers           int `json:"servers"`
	WatchlistItems    int `json:"watchlistItems"`
	AlertChannels     int `json:"alertChannels"`
	AlertRules        int `json:"alertRules"`
	AlertRoutingRules int `json:"alertRoutingRules"`
	Runbooks          int `json:"runbooks"`
	RunbookSchedules  int `json:"runbookSchedules"`
	Probes            int `json:"probes"`
}

// PreviewConflict describes one entity in the bundle that collides with existing state.
type PreviewConflict struct {
	Kind   string `json:"kind"`
	Ref    string `json:"ref"`
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// PreviewResult is returned by restore dry-run inspection.
type PreviewResult struct {
	SuarVersion string            `json:"suarVersion"`
	ExportedAt  time.Time         `json:"exportedAt"`
	Selection   ExportSelection   `json:"selection"`
	Counts      EntityCounts      `json:"counts"`
	Create      EntityCounts      `json:"create"`
	Update      EntityCounts      `json:"update"`
	Skip        EntityCounts      `json:"skip"`
	Conflicts   []PreviewConflict `json:"conflicts"`
	Warnings    []string          `json:"warnings"`
}

// RestoreResult summarizes what a restore operation created, updated, or skipped.
type RestoreResult struct {
	Mode     ConflictMode `json:"mode"`
	Created  EntityCounts `json:"created"`
	Updated  EntityCounts `json:"updated"`
	Skipped  EntityCounts `json:"skipped"`
	Warnings []string     `json:"warnings"`
}

// BundlePayload is the decrypted, portable configuration payload stored inside
// a .suarbak envelope. Cross-entity links use unique logical Ref strings rather
// than database auto-increment IDs.
type BundlePayload struct {
	Format            string                  `json:"format"`
	Version           int                     `json:"version"`
	ExportedAt        time.Time               `json:"exportedAt"`
	SuarVersion       string                  `json:"suarVersion"`
	Selection         ExportSelection         `json:"selection"`
	ServerGroups      []GroupEntry            `json:"serverGroups,omitempty"`
	ServerTags        []TagEntry              `json:"serverTags,omitempty"`
	SSHKeys           []SSHKeyEntry           `json:"sshKeys,omitempty"`
	Servers           []ServerEntry           `json:"servers,omitempty"`
	WatchlistItems    []WatchlistEntry        `json:"watchlistItems,omitempty"`
	AlertChannels     []AlertChannelEntry     `json:"alertChannels,omitempty"`
	AlertRules        []AlertRuleEntry        `json:"alertRules,omitempty"`
	AlertRoutingRules []AlertRoutingRuleEntry `json:"alertRoutingRules,omitempty"`
	Runbooks          []RunbookEntry          `json:"runbooks,omitempty"`
	RunbookSchedules  []RunbookScheduleEntry  `json:"runbookSchedules,omitempty"`
	Probes            []ProbeEntry            `json:"probes,omitempty"`
}

// ProbeEntry represents a portable endpoint_probes configuration row (no results/last_* state).
type ProbeEntry struct {
	Ref               string  `json:"ref"`
	Name              string  `json:"name"`
	ProbeType         string  `json:"probeType"`
	Target            string  `json:"target"`
	ServerRef         *string `json:"serverRef,omitempty"`
	ServerTargetName  *string `json:"serverTargetName,omitempty"`
	GroupRef          *string `json:"groupRef,omitempty"`
	GroupTargetName   *string `json:"groupTargetName,omitempty"`
	IntervalSec       int     `json:"intervalSec"`
	TimeoutMS         int     `json:"timeoutMs"`
	HTTPMethod        string  `json:"httpMethod"`
	ExpectedStatusMin int     `json:"expectedStatusMin"`
	ExpectedStatusMax int     `json:"expectedStatusMax"`
	FollowRedirects   bool    `json:"followRedirects"`
	TLSVerify         bool    `json:"tlsVerify"`
	TLSWarnDays       int     `json:"tlsWarnDays"`
	TLSCritDays       int     `json:"tlsCritDays"`
	SNIServerName     string  `json:"sniServerName,omitempty"`
	Enabled           bool    `json:"enabled"`
}

// GroupEntry represents a portable server_groups row.
type GroupEntry struct {
	Ref         string  `json:"ref"`
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
}

// TagEntry represents a portable server_tags row.
type TagEntry struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
}

// SSHKeyEntry represents a portable ssh_keys row with plaintext key material
// protected by the outer encrypted .suarbak envelope.
type SSHKeyEntry struct {
	Ref               string `json:"ref"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	KeyType           string `json:"keyType"`
	FingerprintSHA256 string `json:"fingerprintSha256"`
	PublicKey         string `json:"publicKey"`
	PrivateKey        string `json:"privateKey"`
	Passphrase        string `json:"passphrase,omitempty"`
	HasPassphrase     bool   `json:"hasPassphrase"`
}

// ServerEntry represents a portable servers row with plaintext credentials
// (protected by the outer encrypted envelope), memberships, and jump-host chain.
type ServerEntry struct {
	Ref                  string   `json:"ref"`
	Name                 string   `json:"name"`
	Hostname             string   `json:"hostname"`
	Port                 int      `json:"port"`
	Username             string   `json:"username"`
	AuthMethod           string   `json:"authMethod"`
	Credential           string   `json:"credential,omitempty"`
	CredentialPassphrase string   `json:"credentialPassphrase,omitempty"`
	SSHKeyRef            string   `json:"sshKeyRef,omitempty"`
	SSHKeyName           string   `json:"sshKeyName,omitempty"`
	HostKey              *string  `json:"hostKey,omitempty"`
	PowerMode            string   `json:"powerMode"`
	IdleWatts            *float64 `json:"idleWatts,omitempty"`
	MaxWatts             *float64 `json:"maxWatts,omitempty"`
	HiddenFromFleet      bool     `json:"hiddenFromFleet"`
	WatchlistMode        string   `json:"watchlistMode"`
	GroupRefs            []string `json:"groupRefs,omitempty"`
	TagRefs              []string `json:"tagRefs,omitempty"`
	JumpHostRefs         []string `json:"jumpHostRefs,omitempty"`
}

// WatchlistEntry represents a portable service_watchlist_items row.
type WatchlistEntry struct {
	ScopeType   string `json:"scopeType"`
	TargetRef   string `json:"targetRef"`
	Runtime     string `json:"runtime"`
	UnitName    string `json:"unitName"`
	DisplayName string `json:"displayName"`
	Enabled     bool   `json:"enabled"`
}

// AlertChannelSecret holds decrypted alert channel credentials inside the bundle.
type AlertChannelSecret struct {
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

// AlertRoutingRuleEntry represents a portable alert_routing_rules row.
type AlertRoutingRuleEntry struct {
	Ref             string   `json:"ref"`
	Name            string   `json:"name"`
	Enabled         bool     `json:"enabled"`
	Priority        int      `json:"priority"`
	ChannelRef      string   `json:"channelRef"`
	Severities      []string `json:"severities,omitempty"`
	GroupRef        *string  `json:"groupRef,omitempty"`
	GroupTargetName *string  `json:"groupTargetName,omitempty"`
	StopOnMatch     bool     `json:"stopOnMatch"`
}

// AlertChannelEntry represents a portable alert_channels row.
type AlertChannelEntry struct {
	Ref     string             `json:"ref"`
	Name    string             `json:"name"`
	Kind    string             `json:"kind"`
	Enabled bool               `json:"enabled"`
	Config  AlertChannelSecret `json:"config"`
}

// AlertRuleEntry represents a portable alert_rules row and its channel links.
type AlertRuleEntry struct {
	Ref                string   `json:"ref"`
	Name               string   `json:"name"`
	Enabled            bool     `json:"enabled"`
	Severity           string   `json:"severity"`
	Condition          string   `json:"condition"`
	Threshold          *float64 `json:"threshold,omitempty"`
	ConsecutiveSamples int      `json:"consecutiveSamples"`
	CooldownMinutes    int      `json:"cooldownMinutes"`
	NotifyOnResolve    bool     `json:"notifyOnResolve"`
	ScopeType          string   `json:"scopeType"`
	ScopeRef           *string  `json:"scopeRef,omitempty"`
	ScopeTargetName    *string  `json:"scopeTargetName,omitempty"`
	ChannelRefs        []string `json:"channelRefs,omitempty"`
}

// RunbookParamEntry represents a parameter definition inside a runbook.
type RunbookParamEntry struct {
	Name         string `json:"name"`
	Label        string `json:"label"`
	DefaultValue string `json:"defaultValue"`
	Required     bool   `json:"required"`
	Secret       bool   `json:"secret"`
}

// RunbookEntry represents a portable runbooks row.
type RunbookEntry struct {
	Ref              string              `json:"ref"`
	Name             string              `json:"name"`
	Description      string              `json:"description"`
	Script           string              `json:"script"`
	Interpreter      string              `json:"interpreter"`
	TimeoutSeconds   int                 `json:"timeoutSeconds"`
	MaxConcurrency   int                 `json:"maxConcurrency"`
	DefaultScopeType string              `json:"defaultScopeType"`
	DefaultScopeRef  *string             `json:"defaultScopeRef,omitempty"`
	ScopeTargetName  *string             `json:"scopeTargetName,omitempty"`
	Parameters       []RunbookParamEntry `json:"parameters,omitempty"`
	MCPAllowed       bool                `json:"mcpAllowed,omitempty"`
}

// RunbookScheduleEntry represents a portable runbook_schedules row.
type RunbookScheduleEntry struct {
	Ref               string            `json:"ref"`
	Name              string            `json:"name"`
	RunbookRef        string            `json:"runbookRef"`
	Enabled           bool              `json:"enabled"`
	ScheduleType      string            `json:"scheduleType"`
	CronExpr          *string           `json:"cronExpr,omitempty"`
	RunAt             *time.Time        `json:"runAt,omitempty"`
	Timezone          string            `json:"timezone"`
	ScopeMode         string            `json:"scopeMode"`
	ScopeType         string            `json:"scopeType"`
	ScopeRef          *string           `json:"scopeRef,omitempty"`
	ScopeTargetName   *string           `json:"scopeTargetName,omitempty"`
	ServerRefs        []string          `json:"serverRefs,omitempty"`
	ServerTargetNames []string          `json:"serverTargetNames,omitempty"`
	ParameterValues   map[string]string `json:"parameterValues,omitempty"`
	OverlapPolicy     string            `json:"overlapPolicy"`
	MisfirePolicy     string            `json:"misfirePolicy"`
	TimeoutSeconds    int               `json:"timeoutSeconds"`
}
