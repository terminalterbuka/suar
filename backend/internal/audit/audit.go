// Package audit persists audit metadata for important actions. v0.4.0
// records terminal session open/close events.
//
// The store carries metadata only: actor, action, target, outcome,
// correlation ID, duration and close reason. Terminal input/output,
// credentials, session tokens and key material never reach this package
// (docs/SECURITY.md).
package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Terminal session actions and the synthetic recovery outcome.
const (
	ActionSessionOpen  = "terminal.session.open"
	ActionSessionClose = "terminal.session.close"

	ActionGroupCreated          = "server_group.created"
	ActionGroupUpdated          = "server_group.updated"
	ActionGroupDeleted          = "server_group.deleted"
	ActionGroupMembersReplaced  = "server_group.members_replaced"
	ActionTagCreated            = "server_tag.created"
	ActionTagUpdated            = "server_tag.updated"
	ActionTagDeleted            = "server_tag.deleted"
	ActionServerGroupsReplaced  = "server.groups_replaced"
	ActionServerTagsReplaced    = "server.tags_replaced"
	ActionServerJumpHostUpdated = "server.jump_host_updated"

	ActionServerBulkVisibilityUpdated = "server.bulk_visibility_updated"
	ActionServerBulkGroupUpdated      = "server.bulk_group_updated"
	ActionServerBulkTagsUpdated       = "server.bulk_tags_updated"
	ActionServerBulkSnoozed           = "server.bulk_snoozed"
	ActionServerBulkDeleted           = "server.bulk_deleted"

	ActionMonitoringRefreshRequested = "monitoring.refresh.requested"
	ActionMonitoringRefreshCompleted = "monitoring.refresh.completed"
	ActionMonitoringRefreshFailed    = "monitoring.refresh.failed"

	ActionLogsSnapshotRead = "logs.snapshot.read"
	ActionLogsArchivesList = "logs.archives.list"
	ActionLogsStreamOpen   = "logs.stream.open"
	ActionLogsStreamClose  = "logs.stream.close"

	ActionFilesList     = "files.list"
	ActionFilesPreview  = "files.preview"
	ActionFilesDownload = "files.download"
	ActionFilesUpload   = "files.upload"
	ActionFilesEdit     = "files.edit"
	ActionFilesMkdir    = "files.mkdir"
	ActionFilesRename   = "files.rename"
	ActionFilesDelete   = "files.delete"

	ActionUserCreated                = "users.created"
	ActionUserDeleted                = "users.deleted"
	ActionUserRoleUpdated            = "users.role_updated"
	ActionUserDisabled               = "users.disabled"
	ActionUserEnabled                = "users.enabled"
	ActionUserPasswordReset          = "users.password_reset"
	ActionUserSessionsRevoked        = "users.sessions_revoked"
	ActionUser2FAReset               = "users.2fa_reset"
	ActionUserScopeUpdated           = "users.scope_updated"
	ActionAuthPasswordChanged        = "auth.password_changed"
	ActionAuth2FAEnabled             = "auth.2fa.enabled"
	ActionAuth2FADisabled            = "auth.2fa.disabled"
	ActionAuth2FARecoveryRegenerated = "auth.2fa.recovery_regenerated"
	ActionAuth2FARecoveryUsed        = "auth.2fa.recovery_used"
	ActionAuthSessionRevoke          = "auth.session.revoke"
	ActionAuthSessionRevokeOthers    = "auth.session.revoke_others"

	ActionAlertChannelCreated     = "alerts.channel.created"
	ActionAlertChannelUpdated     = "alerts.channel.updated"
	ActionAlertChannelDeleted     = "alerts.channel.deleted"
	ActionAlertChannelTested      = "alerts.channel.tested"
	ActionAlertRuleCreated        = "alerts.rule.created"
	ActionAlertRuleUpdated        = "alerts.rule.updated"
	ActionAlertRuleDeleted        = "alerts.rule.deleted"
	ActionAlertStateAcknowledged  = "alerts.state.acknowledged"
	ActionAlertRoutingRuleCreated = "alerts.routing_rule.created"
	ActionAlertRoutingRuleUpdated = "alerts.routing_rule.updated"
	ActionAlertRoutingRuleDeleted = "alerts.routing_rule.deleted"

	ActionRuntimeServiceAction   = "runtime.service.action"
	ActionRuntimeContainerAction = "runtime.container.action"

	ActionRunbookCreated          = "runbooks.created"
	ActionRunbookUpdated          = "runbooks.updated"
	ActionRunbookDeleted          = "runbooks.deleted"
	ActionRunbookExecuted         = "runbooks.executed"
	ActionRunbookRunCanceled      = "runbooks.run.canceled"
	ActionRunbookScheduleCreated  = "runbooks.schedule.created"
	ActionRunbookScheduleUpdated  = "runbooks.schedule.updated"
	ActionRunbookScheduleDeleted  = "runbooks.schedule.deleted"
	ActionRunbookScheduleExecuted = "runbooks.schedule.executed"
	ActionRunbookScheduleSkipped  = "runbooks.schedule.skipped"

	ActionSSHKeyCreated   = "ssh_keys.created"
	ActionSSHKeyGenerated = "ssh_keys.generated"
	ActionSSHKeyUpdated   = "ssh_keys.updated"
	ActionSSHKeyRotated   = "ssh_keys.rotated"
	ActionSSHKeyDeleted   = "ssh_keys.deleted"

	ActionCertCreated = "certificates.created"
	ActionCertUpdated = "certificates.updated"
	ActionCertDeleted = "certificates.deleted"
	ActionCertChecked = "certificates.checked"

	ActionProbeCreated                  = "probe.created"
	ActionProbeUpdated                  = "probe.updated"
	ActionProbeDeleted                  = "probe.deleted"
	ActionProbePaused                   = "probe.paused"
	ActionProbeResumed                  = "probe.resumed"
	ActionProbeSecurityBaselineAccepted = "probe.security_baseline_accepted"

	ActionNetworkBaselineUpdated = "network.baseline.updated"

	ActionServerSecurityAuditTriggered   = "server.security_audit_triggered"
	ActionServerSecurityWaiverSet        = "server.security_waiver_set"
	ActionServerSecurityWaiverRemoved    = "server.security_waiver_removed"
	ActionServerSecurityBaselineAccepted = "server.security_baseline_accepted"
	ActionSecuritySSHKeyClassified       = "security.ssh_key_classified"
	ActionSecuritySSHKeyUnclassified     = "security.ssh_key_unclassified"
	ActionServerAuthWatchScanned         = "server.auth_watch_scanned"
	ActionServerAuthWatchAcknowledged    = "server.auth_watch_acknowledged"
	ActionSecurityTrustedCIDRCreated     = "security.trusted_cidr_created"
	ActionSecurityTrustedCIDRDeleted     = "security.trusted_cidr_deleted"

	ActionTriageRunStarted       = "triage.run.started"
	ActionTriageRunCompleted     = "triage.run.completed"
	ActionTriageScheduleCreated  = "triage.schedule.created"
	ActionTriageScheduleUpdated  = "triage.schedule.updated"
	ActionTriageScheduleDeleted  = "triage.schedule.deleted"
	ActionTriageScheduleExecuted = "triage.schedule.executed"

	ActionMaintenanceWindowCreated = "maintenance.window.created"
	ActionMaintenanceWindowUpdated = "maintenance.window.updated"
	ActionMaintenanceWindowDeleted = "maintenance.window.deleted"

	ActionIncidentPostmortemUpdated = "incident.postmortem.updated"

	ActionOIDCConfigUpdated  = "oidc.config.updated"
	ActionOIDCConfigTested   = "oidc.config.tested"
	ActionOIDCLoginSucceeded = "oidc.login.succeeded"
	ActionOIDCLoginDenied    = "oidc.login.denied"

	ActionMCPTokenCreate       = "mcp.token.create"
	ActionMCPTokenPolicyUpdate = "mcp.token.policy_update"
	ActionMCPTokenRevoke       = "mcp.token.revoke"
	ActionMCPToolCall          = "mcp.tool.call"

	ActionApprovalRequested = "approval.requested"
	ActionApprovalApproved  = "approval.approved"
	ActionApprovalRejected  = "approval.rejected"
	ActionApprovalCancelled = "approval.cancelled"
	ActionApprovalRevoked   = "approval.revoked"
	ActionJITAccessDenied   = "jit.access_denied"

	SourceWeb = "web"
	SourceMCP = "mcp"

	// OutcomeInterrupted marks a synthetic close for a session whose
	// backend died before it could close it normally.
	OutcomeInterrupted = "interrupted"
	OutcomeAttempted   = "attempted"
	OutcomeSuccess     = "success"
	OutcomeFailed      = "failed"
	OutcomeDenied      = "denied"

	ResourceTypeServer             = "server"
	ResourceTypeServerGroup        = "server_group"
	ResourceTypeServerTag          = "server_tag"
	ResourceTypeUser               = "user"
	ResourceTypeSession            = "session"
	ResourceTypeAlertChannel       = "alert_channel"
	ResourceTypeAlertRule          = "alert_rule"
	ResourceTypeAlertRoutingRule   = "alert_routing_rule"
	ResourceTypeRunbook            = "runbook"
	ResourceTypeRunbookRun         = "runbook_run"
	ResourceTypeRunbookSchedule    = "runbook_schedule"
	ResourceTypeSSHKey             = "ssh_key"
	ResourceTypeCertificate        = "ssl_certificate"
	ResourceTypeProbe              = "endpoint_probe"
	ResourceTypeTriageRun          = "triage_run"
	ResourceTypeTriageSchedule     = "triage_schedule"
	ResourceTypeMCPToken           = "mcp_token"
	ResourceTypeMCPTool            = "mcp_tool"
	ResourceTypeMaintenanceWindow  = "maintenance_window"
	ResourceTypeIncidentPostmortem = "incident_postmortem"
	ResourceTypeOIDC               = "oidc"
	ResourceTypeTrustedCIDR        = "auth_trusted_cidr"
	ResourceTypeApprovalRequest    = "approval_request"

	// CloseReasonServerRestart is the close reason written by startup
	// recovery.
	CloseReasonServerRestart = "server_restart"
)

// Event is one audit record. Metadata is optional; only small, safe
// values belong there (duration_ms, close_reason).
type Event struct {
	UserID        *int64
	Action        string
	ResourceType  string
	ResourceID    *int64
	Outcome       string
	CorrelationID string
	Source        string
	Metadata      map[string]any
	CreatedAt     time.Time
}

// Store writes audit events to PostgreSQL.
type Store struct {
	db *sql.DB
}

// NewStore builds the audit store over an open database.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Insert records one event. Callers generate the correlation ID; a close
// event reuses the correlation ID of its open.
func (s *Store) Insert(ctx context.Context, e Event) error {
	return s.InsertTx(ctx, nil, e)
}

// InsertTx records one event using tx when provided. A nil tx uses the
// store's database directly. InsertTx never commits or rolls back a caller
// transaction.
func (s *Store) InsertTx(ctx context.Context, tx *sql.Tx, e Event) error {
	var exec interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	} = s.db
	if tx != nil {
		exec = tx
	}
	var metadata any
	if len(e.Metadata) > 0 {
		data, err := json.Marshal(e.Metadata)
		if err != nil {
			return fmt.Errorf("marshal audit metadata: %w", err)
		}
		metadata = string(data)
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	source := e.Source
	if source == "" {
		source = SourceWeb
	}
	if source != SourceWeb && source != SourceMCP {
		return fmt.Errorf("invalid audit source %q", e.Source)
	}
	_, err := exec.ExecContext(ctx, `INSERT INTO audit_events
		(user_id, action, resource_type, resource_id, outcome, correlation_id, source, metadata, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		e.UserID, e.Action, e.ResourceType, e.ResourceID, e.Outcome,
		e.CorrelationID, source, metadata, e.CreatedAt.UTC())
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}

// CloseInterruptedSessions performs startup recovery: every open event
// without a matching close event (its backend died or restarted
// mid-session) receives exactly one synthetic close event with outcome
// "interrupted" and close reason "server_restart". The open row is left
// untouched. Safe to run at every startup: already-recovered sessions
// have closes and are skipped, so a second run is a no-op.
func (s *Store) CloseInterruptedSessions(ctx context.Context, now time.Time) (int64, error) {
	n, err := s.closeInterruptedPairs(ctx, ActionSessionOpen, ActionSessionClose, now)
	if err != nil {
		return 0, fmt.Errorf("close interrupted sessions: %w", err)
	}
	return n, nil
}

// CloseInterruptedLogStreams performs startup recovery for live log streams:
// every logs.stream.open event without a matching logs.stream.close event
// receives one synthetic close event with outcome "interrupted" and close
// reason "server_restart". Safe to run at every startup (idempotent).
func (s *Store) CloseInterruptedLogStreams(ctx context.Context, now time.Time) (int64, error) {
	n, err := s.closeInterruptedPairs(ctx, ActionLogsStreamOpen, ActionLogsStreamClose, now)
	if err != nil {
		return 0, fmt.Errorf("close interrupted log streams: %w", err)
	}
	return n, nil
}

func (s *Store) closeInterruptedPairs(ctx context.Context, openAction, closeAction string, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO audit_events
		(user_id, action, resource_type, resource_id, outcome, correlation_id, metadata, created_at)
	SELECT o.user_id, $1, o.resource_type, o.resource_id, $2, o.correlation_id,
		jsonb_build_object('close_reason', $3::text), $4
	FROM audit_events o
	WHERE o.action = $5
		AND NOT EXISTS (
			SELECT 1 FROM audit_events c
			WHERE c.action = $6 AND c.correlation_id = o.correlation_id
		)`,
		closeAction, OutcomeInterrupted, CloseReasonServerRestart,
		now.UTC(), openAction, closeAction)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
