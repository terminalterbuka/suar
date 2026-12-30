package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"suar/internal/alerts"
	"suar/internal/auth"
	"suar/internal/authz"
)

// AlertsService is the API-facing contract for alerting channels, rules,
// incident overview/acknowledgement, and delivery history.
type AlertsService interface {
	Overview(ctx context.Context) (alerts.Overview, error)
	ListDeliveries(ctx context.Context, q alerts.DeliveryQuery) (alerts.DeliveryPage, error)
	AcknowledgeState(ctx context.Context, actorID, ruleID, serverID int64) (alerts.AlertStateItem, error)
	ListChannels(ctx context.Context) ([]alerts.Channel, error)
	CreateChannel(ctx context.Context, actorID int64, in alerts.CreateChannelInput) (alerts.Channel, error)
	UpdateChannel(ctx context.Context, actorID, id int64, in alerts.UpdateChannelInput) (alerts.Channel, error)
	DeleteChannel(ctx context.Context, actorID, id int64) error
	TestChannel(ctx context.Context, actorID, id int64) (alerts.TestChannelResult, error)
	ListRules(ctx context.Context) ([]alerts.Rule, error)
	CreateRule(ctx context.Context, actorID int64, in alerts.CreateRuleInput) (alerts.Rule, error)
	UpdateRule(ctx context.Context, actorID, id int64, in alerts.UpdateRuleInput) (alerts.Rule, error)
	DeleteRule(ctx context.Context, actorID, id int64) error
	CreateSnooze(ctx context.Context, in alerts.CreateSnoozeInput) (alerts.AlertSnooze, error)
	GetSnooze(ctx context.Context, id int64) (alerts.AlertSnooze, error)
	ClearSnooze(ctx context.Context, id int64, actorID *int64) (alerts.AlertSnooze, error)
	ListActiveSnoozes(ctx context.Context, filter auth.AccessScopeFilter) ([]alerts.AlertSnooze, error)
}

const maxAlertsBody = 64 << 10

type overviewSummaryDTO struct {
	FiringCount       int64 `json:"firingCount"`
	AcknowledgedCount int64 `json:"acknowledgedCount"`
	EnabledRules      int64 `json:"enabledRules"`
	TotalRules        int64 `json:"totalRules"`
	EnabledChannels   int64 `json:"enabledChannels"`
	TotalChannels     int64 `json:"totalChannels"`
	Deliveries24h     int64 `json:"deliveries24h"`
	Failed24h         int64 `json:"failed24h"`
}

type alertStateDTO struct {
	RuleID                 int64               `json:"ruleId"`
	RuleName               string              `json:"ruleName"`
	Severity               string              `json:"severity"`
	Condition              string              `json:"condition"`
	Threshold              *float64            `json:"threshold"`
	ServerID               int64               `json:"serverId"`
	ServerName             string              `json:"serverName"`
	Status                 string              `json:"status"`
	BreachCount            int                 `json:"breachCount"`
	LastValue              *float64            `json:"lastValue"`
	Summary                string              `json:"summary"`
	FiredAt                *string             `json:"firedAt"`
	LastNotifiedAt         *string             `json:"lastNotifiedAt"`
	AcknowledgedAt         *string             `json:"acknowledgedAt"`
	AcknowledgedBy         *int64              `json:"acknowledgedBy"`
	AcknowledgedByUsername *string             `json:"acknowledgedByUsername"`
	TopProcesses           []alerts.TopProcess `json:"top_processes,omitempty"`
	TopProcessesRestricted bool                `json:"top_processes_restricted,omitempty"`
	UpdatedAt              string              `json:"updatedAt"`
}

type alertsOverviewResponse struct {
	Summary overviewSummaryDTO `json:"summary"`
	Firing  []alertStateDTO    `json:"firing"`
}

type acknowledgeIncidentResponse struct {
	Incident alertStateDTO `json:"incident"`
}

type deliveryDTO struct {
	ID                     int64               `json:"id"`
	RuleID                 *int64              `json:"ruleId"`
	RuleName               string              `json:"ruleName"`
	ServerID               *int64              `json:"serverId"`
	ServerName             string              `json:"serverName"`
	ChannelID              *int64              `json:"channelId"`
	ChannelName            string              `json:"channelName"`
	ChannelKind            string              `json:"channelKind"`
	EventType              string              `json:"eventType"`
	Severity               string              `json:"severity"`
	Summary                string              `json:"summary"`
	DeliveryStatus         string              `json:"deliveryStatus"`
	HTTPStatus             *int                `json:"httpStatus"`
	ErrorMessage           string              `json:"errorMessage"`
	TopProcesses           []alerts.TopProcess `json:"top_processes,omitempty"`
	TopProcessesRestricted bool                `json:"top_processes_restricted,omitempty"`
	CreatedAt              string              `json:"createdAt"`
}

type deliveriesPaginationDTO struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"pageSize"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"totalPages"`
}

type deliveriesResponse struct {
	Items      []deliveryDTO           `json:"items"`
	Pagination deliveriesPaginationDTO `json:"pagination"`
}

type channelNtfyDTO struct {
	ServerURL string `json:"server_url"`
	Topic     string `json:"topic"`
	AuthMode  string `json:"auth_mode"`
	Username  string `json:"username,omitempty"`
	HasSecret bool   `json:"has_secret"`
}

type channelSMTPDTO struct {
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	TLSMode       string   `json:"tls_mode"`
	Username      string   `json:"username,omitempty"`
	HasPassword   bool     `json:"has_password"`
	FromAddress   string   `json:"from_address"`
	ToAddresses   []string `json:"to_addresses"`
	SubjectPrefix string   `json:"subject_prefix"`
}

type channelDTO struct {
	ID               int64           `json:"id"`
	Name             string          `json:"name"`
	Kind             string          `json:"kind"`
	Enabled          bool            `json:"enabled"`
	TargetHint       string          `json:"targetHint"`
	HasSecret        bool            `json:"hasSecret"`
	CustomHeaderName string          `json:"customHeaderName"`
	Ntfy             *channelNtfyDTO `json:"ntfy,omitempty"`
	SMTP             *channelSMTPDTO `json:"smtp,omitempty"`
	CreatedAt        string          `json:"createdAt"`
	UpdatedAt        string          `json:"updatedAt"`
}

type ntfyChannelRequest struct {
	ServerURL   string `json:"server_url"`
	Topic       string `json:"topic"`
	AuthMode    string `json:"auth_mode"`
	Username    string `json:"username"`
	Secret      string `json:"secret"`
	ClearSecret bool   `json:"clear_secret"`
}

type smtpChannelRequest struct {
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	TLSMode       string   `json:"tls_mode"`
	Username      string   `json:"username"`
	Password      string   `json:"password"`
	ClearPassword bool     `json:"clear_password"`
	FromAddress   string   `json:"from_address"`
	ToAddresses   []string `json:"to_addresses"`
	SubjectPrefix string   `json:"subject_prefix"`
}

type telegramChannelRequest struct {
	BotToken string `json:"botToken"`
	ChatID   string `json:"chatId"`
}

type webhookChannelRequest struct {
	URL               string `json:"url"`
	Secret            string `json:"secret"`
	CustomHeaderName  string `json:"customHeaderName"`
	CustomHeaderValue string `json:"customHeaderValue"`
}

type createChannelRequest struct {
	Name     string                  `json:"name"`
	Kind     string                  `json:"kind"`
	Enabled  *bool                   `json:"enabled"`
	Telegram *telegramChannelRequest `json:"telegram"`
	Webhook  *webhookChannelRequest  `json:"webhook"`
	Ntfy     *ntfyChannelRequest     `json:"ntfy"`
	SMTP     *smtpChannelRequest     `json:"smtp"`
}

type updateWebhookChannelRequest struct {
	URL               string  `json:"url"`
	Secret            string  `json:"secret"`
	ClearSecret       bool    `json:"clearSecret"`
	CustomHeaderName  *string `json:"customHeaderName"`
	CustomHeaderValue string  `json:"customHeaderValue"`
}

type updateChannelRequest struct {
	Name        *string                      `json:"name"`
	Kind        *string                      `json:"kind"`
	Enabled     *bool                        `json:"enabled"`
	ClearSecret bool                         `json:"clearSecret"`
	Telegram    *telegramChannelRequest      `json:"telegram"`
	Webhook     *updateWebhookChannelRequest `json:"webhook"`
	Ntfy        *ntfyChannelRequest          `json:"ntfy"`
	SMTP        *smtpChannelRequest          `json:"smtp"`
}

type testChannelResponse struct {
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	HTTPStatus *int   `json:"httpStatus"`
	LatencyMS  int64  `json:"latencyMs"`
	Error      string `json:"error"`
}

type ruleChannelSummaryDTO struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Enabled bool   `json:"enabled"`
}

type ruleDTO struct {
	ID                 int64                   `json:"id"`
	Name               string                  `json:"name"`
	Enabled            bool                    `json:"enabled"`
	Severity           string                  `json:"severity"`
	Condition          string                  `json:"condition"`
	Threshold          *float64                `json:"threshold"`
	ConsecutiveSamples int                     `json:"consecutiveSamples"`
	CooldownMinutes    int                     `json:"cooldownMinutes"`
	NotifyOnResolve    bool                    `json:"notifyOnResolve"`
	ScopeType          string                  `json:"scopeType"`
	ScopeID            *int64                  `json:"scopeId"`
	ScopeName          *string                 `json:"scopeName"`
	ChannelIDs         []int64                 `json:"channelIds"`
	Channels           []ruleChannelSummaryDTO `json:"channels"`
	CreatedAt          string                  `json:"createdAt"`
	UpdatedAt          string                  `json:"updatedAt"`
}

type createRuleRequest struct {
	Name               string   `json:"name"`
	Enabled            *bool    `json:"enabled"`
	Severity           string   `json:"severity"`
	Condition          string   `json:"condition"`
	Threshold          *float64 `json:"threshold"`
	ConsecutiveSamples int      `json:"consecutiveSamples"`
	CooldownMinutes    int      `json:"cooldownMinutes"`
	NotifyOnResolve    *bool    `json:"notifyOnResolve"`
	ScopeType          string   `json:"scopeType"`
	ScopeID            *int64   `json:"scopeId"`
	ChannelIDs         []int64  `json:"channelIds"`
}

type optionalFloat64 struct {
	Set   bool
	Value *float64
}

func (o *optionalFloat64) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Value = nil
		return nil
	}
	var v float64
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	o.Value = &v
	return nil
}

type updateRuleRequest struct {
	Name               *string         `json:"name"`
	Enabled            *bool           `json:"enabled"`
	Severity           *string         `json:"severity"`
	Condition          *string         `json:"condition"`
	Threshold          optionalFloat64 `json:"threshold"`
	ConsecutiveSamples *int            `json:"consecutiveSamples"`
	CooldownMinutes    *int            `json:"cooldownMinutes"`
	NotifyOnResolve    *bool           `json:"notifyOnResolve"`
	ScopeType          *string         `json:"scopeType"`
	ScopeID            optionalInt64   `json:"scopeId"`
	ChannelIDs         *[]int64        `json:"channelIds"`
}

func toAlertStateDTO(item alerts.AlertStateItem) alertStateDTO {
	return alertStateDTO{
		RuleID:                 item.RuleID,
		RuleName:               item.RuleName,
		Severity:               item.Severity,
		Condition:              item.Condition,
		Threshold:              item.Threshold,
		ServerID:               item.ServerID,
		ServerName:             item.ServerName,
		Status:                 item.Status,
		BreachCount:            item.BreachCount,
		LastValue:              item.LastValue,
		Summary:                item.Summary,
		FiredAt:                timeOrNilTime(item.FiredAt),
		LastNotifiedAt:         timeOrNilTime(item.LastNotifiedAt),
		AcknowledgedAt:         timeOrNilTime(item.AcknowledgedAt),
		AcknowledgedBy:         item.AcknowledgedBy,
		AcknowledgedByUsername: item.AcknowledgedByUsername,
		TopProcesses:           item.TopProcesses,
		TopProcessesRestricted: item.TopProcessesRestricted,
		UpdatedAt:              timeString(item.UpdatedAt),
	}
}

func toDeliveryDTO(d alerts.DeliveryRecord) deliveryDTO {
	return deliveryDTO{
		ID:                     d.ID,
		RuleID:                 d.RuleID,
		RuleName:               d.RuleName,
		ServerID:               d.ServerID,
		ServerName:             d.ServerName,
		ChannelID:              d.ChannelID,
		ChannelName:            d.ChannelName,
		ChannelKind:            d.ChannelKind,
		EventType:              d.EventType,
		Severity:               d.Severity,
		Summary:                d.Summary,
		DeliveryStatus:         d.DeliveryStatus,
		HTTPStatus:             d.HTTPStatus,
		ErrorMessage:           d.ErrorMessage,
		TopProcesses:           d.TopProcesses,
		TopProcessesRestricted: d.TopProcessesRestricted,
		CreatedAt:              timeString(d.CreatedAt),
	}
}

func toChannelDTO(c alerts.Channel) channelDTO {
	return channelDTO{
		ID:               c.ID,
		Name:             c.Name,
		Kind:             c.Kind,
		Enabled:          c.Enabled,
		TargetHint:       c.TargetHint,
		HasSecret:        c.HasSecret,
		CustomHeaderName: c.CustomHeaderName,
		Ntfy:             toChannelNtfyDTO(c),
		SMTP:             toChannelSMTPDTO(c),
		CreatedAt:        timeString(c.CreatedAt),
		UpdatedAt:        timeString(c.UpdatedAt),
	}
}

func toChannelNtfyDTO(c alerts.Channel) *channelNtfyDTO {
	if c.Kind != alerts.KindNtfy {
		return nil
	}
	return &channelNtfyDTO{
		ServerURL: c.NtfyServerURL,
		Topic:     c.NtfyTopic,
		AuthMode:  c.NtfyAuthMode,
		Username:  c.NtfyUsername,
		HasSecret: c.HasSecret,
	}
}

func toChannelSMTPDTO(c alerts.Channel) *channelSMTPDTO {
	if c.Kind != alerts.KindSMTP {
		return nil
	}
	to := make([]string, len(c.SMTPToAddresses))
	copy(to, c.SMTPToAddresses)
	return &channelSMTPDTO{
		Host:          c.SMTPHost,
		Port:          c.SMTPPort,
		TLSMode:       c.SMTPTLSMode,
		Username:      c.SMTPUsername,
		HasPassword:   c.HasSecret,
		FromAddress:   c.SMTPFromAddress,
		ToAddresses:   to,
		SubjectPrefix: c.SMTPSubjectPrefix,
	}
}

func toRuleDTO(r alerts.Rule) ruleDTO {
	channelIDs := make([]int64, len(r.ChannelIDs))
	copy(channelIDs, r.ChannelIDs)
	channels := make([]ruleChannelSummaryDTO, 0, len(r.Channels))
	for _, ch := range r.Channels {
		channels = append(channels, ruleChannelSummaryDTO{
			ID:      ch.ID,
			Name:    ch.Name,
			Kind:    ch.Kind,
			Enabled: ch.Enabled,
		})
	}
	return ruleDTO{
		ID:                 r.ID,
		Name:               r.Name,
		Enabled:            r.Enabled,
		Severity:           r.Severity,
		Condition:          r.Condition,
		Threshold:          r.Threshold,
		ConsecutiveSamples: r.ConsecutiveSamples,
		CooldownMinutes:    r.CooldownMinutes,
		NotifyOnResolve:    r.NotifyOnResolve,
		ScopeType:          r.ScopeType,
		ScopeID:            r.ScopeID,
		ScopeName:          r.ScopeName,
		ChannelIDs:         channelIDs,
		Channels:           channels,
		CreatedAt:          timeString(r.CreatedAt),
		UpdatedAt:          timeString(r.UpdatedAt),
	}
}

func writeAlertsError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, alerts.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, alerts.ErrDuplicateName):
		writeError(w, http.StatusConflict, "already_exists", "name already exists")
	case errors.Is(err, alerts.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "key_unavailable", "credential encryption key not available")
	case errors.Is(err, alerts.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	case errors.Is(err, alerts.ErrInvalidInput),
		errors.Is(err, alerts.ErrInvalidReference),
		errors.Is(err, alerts.ErrKindImmutable),
		errors.Is(err, alerts.ErrUnsafeTarget):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request")
	default:
		log.Error("alerts service error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func parsePathInt64(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
		return 0, false
	}
	return id, true
}

func registerAlertRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsManage, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/alerts/overview", read(handleAlertsOverview(d)))
	mux.HandleFunc("GET /api/v1/alerts/deliveries", read(handleListAlertDeliveries(d)))
	mux.HandleFunc("POST /api/v1/alerts/states/{ruleId}/{serverId}/acknowledge", manage(handleAcknowledgeAlertState(d)))

	mux.HandleFunc("GET /api/v1/alerts/snoozes", read(handleListAlertSnoozes(d)))
	mux.HandleFunc("POST /api/v1/alerts/snoozes", manage(handleCreateAlertSnooze(d)))
	mux.HandleFunc("DELETE /api/v1/alerts/snoozes/{id}", manage(handleClearAlertSnooze(d)))

	mux.HandleFunc("GET /api/v1/alerts/channels", read(handleListAlertChannels(d)))
	mux.HandleFunc("POST /api/v1/alerts/channels", manage(handleCreateAlertChannel(d)))
	mux.HandleFunc("PATCH /api/v1/alerts/channels/{id}", manage(handleUpdateAlertChannel(d)))
	mux.HandleFunc("DELETE /api/v1/alerts/channels/{id}", manage(handleDeleteAlertChannel(d)))
	mux.HandleFunc("POST /api/v1/alerts/channels/{id}/test", manage(handleTestAlertChannel(d)))

	mux.HandleFunc("GET /api/v1/alerts/rules", read(handleListAlertRules(d)))
	mux.HandleFunc("POST /api/v1/alerts/rules", manage(handleCreateAlertRule(d)))
	mux.HandleFunc("PATCH /api/v1/alerts/rules/{id}", manage(handleUpdateAlertRule(d)))
	mux.HandleFunc("DELETE /api/v1/alerts/rules/{id}", manage(handleDeleteAlertRule(d)))

	mux.HandleFunc("GET /api/v1/alerts/routing-rules", read(handleListAlertRoutingRules(d)))
	mux.HandleFunc("POST /api/v1/alerts/routing-rules", manage(handleCreateAlertRoutingRule(d)))
	mux.HandleFunc("PUT /api/v1/alerts/routing-rules/{id}", manage(handleUpdateAlertRoutingRule(d)))
	mux.HandleFunc("PATCH /api/v1/alerts/routing-rules/{id}", manage(handleUpdateAlertRoutingRule(d)))
	mux.HandleFunc("DELETE /api/v1/alerts/routing-rules/{id}", manage(handleDeleteAlertRoutingRule(d)))
}

func handleAlertsOverview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ov, err := d.Alerts.Overview(r.Context())
		if writeAlertsError(w, d.Log, err) {
			return
		}
		firing := make([]alertStateDTO, 0, len(ov.Firing))
		for _, item := range ov.Firing {
			firing = append(firing, toAlertStateDTO(item))
		}
		writeJSON(w, http.StatusOK, alertsOverviewResponse{
			Summary: overviewSummaryDTO{
				FiringCount:       ov.Summary.FiringCount,
				AcknowledgedCount: ov.Summary.AcknowledgedCount,
				EnabledRules:      ov.Summary.EnabledRules,
				TotalRules:        ov.Summary.TotalRules,
				EnabledChannels:   ov.Summary.EnabledChannels,
				TotalChannels:     ov.Summary.TotalChannels,
				Deliveries24h:     ov.Summary.Deliveries24h,
				Failed24h:         ov.Summary.Failed24h,
			},
			Firing: firing,
		})
	}
}

var deliveryQueryParams = map[string]struct{}{
	"page": {}, "pageSize": {}, "status": {}, "eventType": {}, "ruleId": {}, "serverId": {},
}

func parseDeliveryQuery(r *http.Request) (alerts.DeliveryQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if _, ok := deliveryQueryParams[name]; ok && len(values[name]) != 1 {
			return alerts.DeliveryQuery{}, alerts.ErrInvalidInput
		}
	}

	q := alerts.DeliveryQuery{
		Status:    values.Get("status"),
		EventType: values.Get("eventType"),
	}
	if raw := values.Get("page"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > alerts.MaxPage {
			return alerts.DeliveryQuery{}, alerts.ErrInvalidInput
		}
		q.Page = v
	}
	if raw := values.Get("pageSize"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > alerts.MaxPageSize {
			return alerts.DeliveryQuery{}, alerts.ErrInvalidInput
		}
		q.PageSize = v
	}
	if raw := values.Get("ruleId"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return alerts.DeliveryQuery{}, alerts.ErrInvalidInput
		}
		q.RuleID = v
	}
	if raw := values.Get("serverId"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return alerts.DeliveryQuery{}, alerts.ErrInvalidInput
		}
		q.ServerID = v
	}

	q = alerts.NormalizeDeliveryQuery(q)
	if err := alerts.ValidateDeliveryQuery(q); err != nil {
		return alerts.DeliveryQuery{}, err
	}
	return q, nil
}

func handleListAlertDeliveries(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q, err := parseDeliveryQuery(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		page, err := d.Alerts.ListDeliveries(r.Context(), q)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		items := make([]deliveryDTO, 0, len(page.Items))
		for _, item := range page.Items {
			items = append(items, toDeliveryDTO(item))
		}
		writeJSON(w, http.StatusOK, deliveriesResponse{
			Items: items,
			Pagination: deliveriesPaginationDTO{
				Page:       page.Pagination.Page,
				PageSize:   page.Pagination.PageSize,
				Total:      page.Pagination.Total,
				TotalPages: page.Pagination.TotalPages,
			},
		})
	}
}

func handleAcknowledgeAlertState(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ruleID, ok := parsePathInt64(w, r, "ruleId")
		if !ok {
			return
		}
		serverID, ok := parsePathInt64(w, r, "serverId")
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, serverID) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		item, err := d.Alerts.AcknowledgeState(r.Context(), actorID, ruleID, serverID)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, acknowledgeIncidentResponse{
			Incident: toAlertStateDTO(item),
		})
	}
}

func handleListAlertChannels(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		channels, err := d.Alerts.ListChannels(r.Context())
		if writeAlertsError(w, d.Log, err) {
			return
		}
		out := make([]channelDTO, 0, len(channels))
		for _, ch := range channels {
			out = append(out, toChannelDTO(ch))
		}
		writeJSON(w, http.StatusOK, map[string]any{"channels": out})
	}
}

func handleCreateAlertChannel(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createChannelRequest
		if !decodeBody(w, r, maxAlertsBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		in := alerts.CreateChannelInput{
			Name:    req.Name,
			Kind:    req.Kind,
			Enabled: req.Enabled,
		}
		if req.Telegram != nil {
			in.Telegram = &alerts.TelegramChannelInput{
				BotToken: req.Telegram.BotToken,
				ChatID:   req.Telegram.ChatID,
			}
		}
		if req.Webhook != nil {
			in.Webhook = &alerts.WebhookChannelInput{
				URL:               req.Webhook.URL,
				Secret:            req.Webhook.Secret,
				CustomHeaderName:  req.Webhook.CustomHeaderName,
				CustomHeaderValue: req.Webhook.CustomHeaderValue,
			}
		}
		if req.Ntfy != nil {
			in.Ntfy = &alerts.NtfyChannelInput{
				ServerURL:   req.Ntfy.ServerURL,
				Topic:       req.Ntfy.Topic,
				AuthMode:    req.Ntfy.AuthMode,
				Username:    req.Ntfy.Username,
				Secret:      req.Ntfy.Secret,
				ClearSecret: req.Ntfy.ClearSecret,
			}
		}
		if req.SMTP != nil {
			in.SMTP = &alerts.SMTPChannelInput{
				Host:          req.SMTP.Host,
				Port:          req.SMTP.Port,
				TLSMode:       req.SMTP.TLSMode,
				Username:      req.SMTP.Username,
				Password:      req.SMTP.Password,
				ClearPassword: req.SMTP.ClearPassword,
				FromAddress:   req.SMTP.FromAddress,
				ToAddresses:   req.SMTP.ToAddresses,
				SubjectPrefix: req.SMTP.SubjectPrefix,
			}
		}
		ch, err := d.Alerts.CreateChannel(r.Context(), actorID, in)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"channel": toChannelDTO(ch)})
	}
}

func handleUpdateAlertChannel(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req updateChannelRequest
		if !decodeBody(w, r, maxAlertsBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		in := alerts.UpdateChannelInput{
			Name:        req.Name,
			Kind:        req.Kind,
			Enabled:     req.Enabled,
			ClearSecret: req.ClearSecret,
		}
		if req.Telegram != nil {
			in.Telegram = &alerts.TelegramChannelInput{
				BotToken: req.Telegram.BotToken,
				ChatID:   req.Telegram.ChatID,
			}
		}
		if req.Webhook != nil {
			in.Webhook = &alerts.WebhookChannelPatch{
				URL:               req.Webhook.URL,
				Secret:            req.Webhook.Secret,
				ClearSecret:       req.Webhook.ClearSecret,
				CustomHeaderName:  req.Webhook.CustomHeaderName,
				CustomHeaderValue: req.Webhook.CustomHeaderValue,
			}
		}
		if req.Ntfy != nil {
			in.Ntfy = &alerts.NtfyChannelInput{
				ServerURL:   req.Ntfy.ServerURL,
				Topic:       req.Ntfy.Topic,
				AuthMode:    req.Ntfy.AuthMode,
				Username:    req.Ntfy.Username,
				Secret:      req.Ntfy.Secret,
				ClearSecret: req.Ntfy.ClearSecret,
			}
		}
		if req.SMTP != nil {
			in.SMTP = &alerts.SMTPChannelInput{
				Host:          req.SMTP.Host,
				Port:          req.SMTP.Port,
				TLSMode:       req.SMTP.TLSMode,
				Username:      req.SMTP.Username,
				Password:      req.SMTP.Password,
				ClearPassword: req.SMTP.ClearPassword,
				FromAddress:   req.SMTP.FromAddress,
				ToAddresses:   req.SMTP.ToAddresses,
				SubjectPrefix: req.SMTP.SubjectPrefix,
			}
		}
		ch, err := d.Alerts.UpdateChannel(r.Context(), actorID, id, in)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"channel": toChannelDTO(ch)})
	}
}

func handleDeleteAlertChannel(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		if err := d.Alerts.DeleteChannel(r.Context(), actorID, id); !writeAlertsError(w, d.Log, err) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}

func handleTestAlertChannel(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		res, err := d.Alerts.TestChannel(r.Context(), actorID, id)
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, testChannelResponse{
			OK:         res.OK,
			Status:     res.Status,
			HTTPStatus: res.HTTPStatus,
			LatencyMS:  res.LatencyMS,
			Error:      res.Error,
		})
	}
}

func handleListAlertRules(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rules, err := d.Alerts.ListRules(r.Context())
		if writeAlertsError(w, d.Log, err) {
			return
		}
		out := make([]ruleDTO, 0, len(rules))
		for _, rule := range rules {
			out = append(out, toRuleDTO(rule))
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": out})
	}
}

func handleCreateAlertRule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createRuleRequest
		if !decodeBody(w, r, maxAlertsBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rule, err := d.Alerts.CreateRule(r.Context(), actorID, alerts.CreateRuleInput{
			Name:               req.Name,
			Enabled:            req.Enabled,
			Severity:           req.Severity,
			Condition:          req.Condition,
			Threshold:          req.Threshold,
			ConsecutiveSamples: req.ConsecutiveSamples,
			CooldownMinutes:    req.CooldownMinutes,
			NotifyOnResolve:    req.NotifyOnResolve,
			ScopeType:          req.ScopeType,
			ScopeID:            req.ScopeID,
			ChannelIDs:         req.ChannelIDs,
		})
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"rule": toRuleDTO(rule)})
	}
}

func handleUpdateAlertRule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req updateRuleRequest
		if !decodeBody(w, r, maxAlertsBody, &req) {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		rule, err := d.Alerts.UpdateRule(r.Context(), actorID, id, alerts.UpdateRuleInput{
			Name:               req.Name,
			Enabled:            req.Enabled,
			Severity:           req.Severity,
			Condition:          req.Condition,
			ThresholdSet:       req.Threshold.Set,
			Threshold:          req.Threshold.Value,
			ConsecutiveSamples: req.ConsecutiveSamples,
			CooldownMinutes:    req.CooldownMinutes,
			NotifyOnResolve:    req.NotifyOnResolve,
			ScopeType:          req.ScopeType,
			ScopeIDSet:         req.ScopeID.Set,
			ScopeID:            req.ScopeID.Value,
			ChannelIDs:         req.ChannelIDs,
		})
		if writeAlertsError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"rule": toRuleDTO(rule)})
	}
}

func handleDeleteAlertRule(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		actorID, ok := organizationActor(w, r)
		if !ok {
			return
		}
		if err := d.Alerts.DeleteRule(r.Context(), actorID, id); !writeAlertsError(w, d.Log, err) {
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
