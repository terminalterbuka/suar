package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
	"suar/internal/probes"
)

const (
	maxProbeBody             = 64 << 10
	defaultProbeHistoryLimit = 20
	maxProbeHistoryLimit     = 50
	defaultProbeDetailLimit  = 50
	maxProbeDetailLimit      = 200
	probeRunCooldown         = 10 * time.Second
	probeRunUserWindow       = time.Minute
	probeRunUserMaxPerWindow = 6
)

// ProbeAuditWriter persists probe audit events inside a caller transaction (fail-closed).
type ProbeAuditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// ProbesDeps wires active endpoint probe HTTP handlers.
type ProbesDeps struct {
	DB       *sql.DB
	Executor *probes.Executor
	Audit    ProbeAuditWriter
	OnResult probes.ResultObserver
	Now      func() time.Time
}

func (p *ProbesDeps) clock() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *ProbesDeps) executor() *probes.Executor {
	if p != nil && p.Executor != nil {
		return p.Executor
	}
	return probes.NewExecutor(nil)
}

type probeRunLimiter struct {
	mu       sync.Mutex
	probeAt  map[int64]time.Time
	userHits map[int64][]time.Time
}

func newProbeRunLimiter() *probeRunLimiter {
	return &probeRunLimiter{
		probeAt:  make(map[int64]time.Time),
		userHits: make(map[int64][]time.Time),
	}
}

// allow checks per-probe cooldown (10s) and per-user burst (6 req/min).
// Returns (true, 0) when allowed, or (false, retryAfterSeconds) when limited.
func (l *probeRunLimiter) allow(userID, probeID int64, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if last, ok := l.probeAt[probeID]; ok {
		elapsed := now.Sub(last)
		if elapsed < probeRunCooldown {
			return false, retryAfterSecs(probeRunCooldown - elapsed)
		}
	}

	cutoff := now.Add(-probeRunUserWindow)
	hits := l.userHits[userID]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= probeRunUserMaxPerWindow {
		l.userHits[userID] = kept
		wait := kept[0].Add(probeRunUserWindow).Sub(now)
		return false, retryAfterSecs(wait)
	}

	l.probeAt[probeID] = now
	l.userHits[userID] = append(kept, now)
	return true, 0
}

func retryAfterSecs(d time.Duration) int {
	if d <= 0 {
		return 1
	}
	secs := int(math.Ceil(d.Seconds()))
	if secs < 1 {
		return 1
	}
	return secs
}

type probeResultDTO struct {
	ID               int64    `json:"id"`
	ProbeID          int64    `json:"probeId"`
	Status           string   `json:"status"`
	LatencyMS        int      `json:"latencyMs"`
	HTTPStatus       *int     `json:"httpStatus"`
	TLSNotBefore     *string  `json:"tlsNotBefore"`
	TLSNotAfter      *string  `json:"tlsNotAfter"`
	TLSIssuer        string   `json:"tlsIssuer"`
	TLSSubject       string   `json:"tlsSubject"`
	TLSSANs          []string `json:"tlsSans"`
	TLSDaysRemaining *int     `json:"tlsDaysRemaining"`
	ErrorCode        string   `json:"errorCode"`
	ErrorMessage     string   `json:"errorMessage"`
	CheckedAt        string   `json:"checkedAt"`
}

type probeDTO struct {
	ID                int64            `json:"id"`
	Name              string           `json:"name"`
	ProbeType         string           `json:"probeType"`
	Target            string           `json:"target"`
	ServerID          *int64           `json:"serverId"`
	GroupID           *int64           `json:"groupId"`
	IntervalSec       int              `json:"intervalSec"`
	TimeoutMS         int              `json:"timeoutMs"`
	HTTPMethod        string           `json:"httpMethod"`
	ExpectedStatusMin int              `json:"expectedStatusMin"`
	ExpectedStatusMax int              `json:"expectedStatusMax"`
	FollowRedirects   bool             `json:"followRedirects"`
	TLSVerify         bool             `json:"tlsVerify"`
	TLSWarnDays       int              `json:"tlsWarnDays"`
	TLSCritDays       int              `json:"tlsCritDays"`
	SNIServerName     string           `json:"sniServerName"`
	Enabled           bool             `json:"enabled"`
	LastStatus        string           `json:"lastStatus"`
	LastCheckedAt     *string          `json:"lastCheckedAt"`
	LastLatencyMS     *int             `json:"lastLatencyMs"`
	LastHTTPStatus    *int             `json:"lastHttpStatus"`
	LastTLSNotAfter   *string          `json:"lastTlsNotAfter"`
	LastErrorCode     string           `json:"lastErrorCode"`
	LastErrorMessage  string           `json:"lastErrorMessage"`
	CreatedAt         string           `json:"createdAt"`
	UpdatedAt         string           `json:"updatedAt"`
	History           []probeResultDTO `json:"history"`
}

type probeListResponse struct {
	Probes []probeDTO `json:"probes"`
}

type probeItemResponse struct {
	Probe probeDTO `json:"probe"`
}

type probeRunResponse struct {
	Probe  probeDTO       `json:"probe"`
	Result probeResultDTO `json:"result"`
}

type probeWriteRequest struct {
	Name              *string       `json:"name"`
	ProbeType         *string       `json:"probeType"`
	Target            *string       `json:"target"`
	ServerID          nullableInt64 `json:"serverId"`
	GroupID           nullableInt64 `json:"groupId"`
	IntervalSec       *int          `json:"intervalSec"`
	TimeoutMS         *int          `json:"timeoutMs"`
	HTTPMethod        *string       `json:"httpMethod"`
	ExpectedStatusMin *int          `json:"expectedStatusMin"`
	ExpectedStatusMax *int          `json:"expectedStatusMax"`
	FollowRedirects   *bool         `json:"followRedirects"`
	TLSVerify         *bool         `json:"tlsVerify"`
	TLSWarnDays       *int          `json:"tlsWarnDays"`
	TLSCritDays       *int          `json:"tlsCritDays"`
	SNIServerName     *string       `json:"sniServerName"`
	Enabled           *bool         `json:"enabled"`
}

func toProbeResultDTO(r database.EndpointProbeResult) probeResultDTO {
	sans := r.TLSSANs
	if sans == nil {
		sans = []string{}
	}
	return probeResultDTO{
		ID:               r.ID,
		ProbeID:          r.ProbeID,
		Status:           r.Status,
		LatencyMS:        r.LatencyMS,
		HTTPStatus:       r.HTTPStatus,
		TLSNotBefore:     timeOrNilTime(r.TLSNotBefore),
		TLSNotAfter:      timeOrNilTime(r.TLSNotAfter),
		TLSIssuer:        r.TLSIssuer,
		TLSSubject:       r.TLSSubject,
		TLSSANs:          sans,
		TLSDaysRemaining: r.TLSDaysRemaining,
		ErrorCode:        r.ErrorCode,
		ErrorMessage:     r.ErrorMessage,
		CheckedAt:        timeString(r.CheckedAt),
	}
}

func toProbeDTO(p database.EndpointProbe, history []database.EndpointProbeResult) probeDTO {
	histDTO := make([]probeResultDTO, 0, len(history))
	for _, r := range history {
		histDTO = append(histDTO, toProbeResultDTO(r))
	}
	return probeDTO{
		ID:                p.ID,
		Name:              p.Name,
		ProbeType:         p.ProbeType,
		Target:            p.Target,
		ServerID:          p.ServerID,
		GroupID:           p.GroupID,
		IntervalSec:       p.IntervalSec,
		TimeoutMS:         p.TimeoutMS,
		HTTPMethod:        p.HTTPMethod,
		ExpectedStatusMin: p.ExpectedStatusMin,
		ExpectedStatusMax: p.ExpectedStatusMax,
		FollowRedirects:   p.FollowRedirects,
		TLSVerify:         p.TLSVerify,
		TLSWarnDays:       p.TLSWarnDays,
		TLSCritDays:       p.TLSCritDays,
		SNIServerName:     p.SNIServerName,
		Enabled:           p.Enabled,
		LastStatus:        p.LastStatus,
		LastCheckedAt:     timeOrNilTime(p.LastCheckedAt),
		LastLatencyMS:     p.LastLatencyMS,
		LastHTTPStatus:    p.LastHTTPStatus,
		LastTLSNotAfter:   timeOrNilTime(p.LastTLSNotAfter),
		LastErrorCode:     p.LastErrorCode,
		LastErrorMessage:  p.LastErrorMessage,
		CreatedAt:         timeString(p.CreatedAt),
		UpdatedAt:         timeString(p.UpdatedAt),
		History:           histDTO,
	}
}

func registerProbeRoutes(mux *http.ServeMux, d Deps) {
	limiter := newProbeRunLimiter()
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersUpdate, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/probes", read(handleListProbes(d)))
	mux.HandleFunc("POST /api/v1/probes", manage(handleCreateProbe(d)))
	mux.HandleFunc("GET /api/v1/probes/{id}", read(handleGetProbe(d)))
	mux.HandleFunc("PUT /api/v1/probes/{id}", manage(handleUpdateProbe(d)))
	mux.HandleFunc("PATCH /api/v1/probes/{id}", manage(handleUpdateProbe(d)))
	mux.HandleFunc("DELETE /api/v1/probes/{id}", manage(handleDeleteProbe(d)))
	mux.HandleFunc("POST /api/v1/probes/{id}/run", manage(handleRunProbe(d, limiter)))
}

func decodeProbeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxProbeBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "invalid_request", "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	return true
}

func isProbeUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func isProbeForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

func parseClampedQueryInt(r *http.Request, key string, defVal, minVal, maxVal int) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return defVal, true
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	if v < minVal {
		v = minVal
	}
	if v > maxVal {
		v = maxVal
	}
	return v, true
}

func parseOptionalPositiveInt64Query(r *http.Request, key string) (*int64, bool) {
	vals := r.URL.Query()[key]
	if len(vals) == 0 || strings.TrimSpace(vals[0]) == "" {
		return nil, true
	}
	if len(vals) > 1 {
		return nil, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64)
	if err != nil || v <= 0 {
		return nil, false
	}
	return &v, true
}

// enforceProbeScope checks whether the caller's AccessScope permits access to
// a probe with the given (serverID, groupID). Global probes (both nil) are
// restricted to unrestricted callers only.
func enforceProbeScope(w http.ResponseWriter, r *http.Request, d Deps, serverID, groupID *int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if serverID == nil && groupID == nil {
		writeError(w, http.StatusForbidden, "forbidden", "global probes require unrestricted access scope")
		return false
	}
	if serverID != nil {
		return enforceServerScope(w, r, d, *serverID)
	}
	if slices.Contains(filter.GroupIDs, *groupID) {
		return true
	}
	writeError(w, http.StatusForbidden, "forbidden", "insufficient group scope")
	return false
}

// ensureProbeAccessOrNotFound enforces AccessScope on per-ID probe endpoints,
// returning 404 Not Found for out-of-scope probes to prevent ID enumeration.
func ensureProbeAccessOrNotFound(w http.ResponseWriter, r *http.Request, d Deps, serverID, groupID *int64) bool {
	filter := auth.ScopeFilterFrom(r.Context())
	if filter.Unrestricted {
		return true
	}
	if serverID == nil && groupID == nil {
		writeError(w, http.StatusNotFound, "not_found", "probe not found")
		return false
	}
	if serverID != nil {
		if d.ScopeChecker == nil {
			writeError(w, http.StatusNotFound, "not_found", "probe not found")
			return false
		}
		inScope, err := d.ScopeChecker.CanAccessServer(r.Context(), filter, *serverID)
		if err != nil {
			writeProbeDBError(w, d, err)
			return false
		}
		if !inScope {
			writeError(w, http.StatusNotFound, "not_found", "probe not found")
			return false
		}
		return true
	}
	if slices.Contains(filter.GroupIDs, *groupID) {
		return true
	}
	writeError(w, http.StatusNotFound, "not_found", "probe not found")
	return false
}

func defaultProbeInput() database.EndpointProbeInput {
	return database.EndpointProbeInput{
		IntervalSec:       300,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
	}
}

func applyAndValidateProbeInput(base database.EndpointProbeInput, req probeWriteRequest) (database.EndpointProbeInput, string) {
	in := base
	if req.Name != nil {
		in.Name = strings.TrimSpace(*req.Name)
	}
	if req.ProbeType != nil {
		in.ProbeType = strings.ToLower(strings.TrimSpace(*req.ProbeType))
	}
	if req.Target != nil {
		in.Target = strings.TrimSpace(*req.Target)
	}
	if req.ServerID.Present {
		in.ServerID = req.ServerID.Value
	}
	if req.GroupID.Present {
		in.GroupID = req.GroupID.Value
	}
	if req.IntervalSec != nil {
		in.IntervalSec = *req.IntervalSec
	}
	if req.TimeoutMS != nil {
		in.TimeoutMS = *req.TimeoutMS
	}
	if req.HTTPMethod != nil {
		in.HTTPMethod = strings.ToUpper(strings.TrimSpace(*req.HTTPMethod))
	}
	if req.ExpectedStatusMin != nil {
		in.ExpectedStatusMin = *req.ExpectedStatusMin
	}
	if req.ExpectedStatusMax != nil {
		in.ExpectedStatusMax = *req.ExpectedStatusMax
	}
	if req.FollowRedirects != nil {
		in.FollowRedirects = *req.FollowRedirects
	}
	if req.TLSVerify != nil {
		in.TLSVerify = *req.TLSVerify
	}
	if req.TLSWarnDays != nil {
		in.TLSWarnDays = *req.TLSWarnDays
	}
	if req.TLSCritDays != nil {
		in.TLSCritDays = *req.TLSCritDays
	}
	if req.SNIServerName != nil {
		in.SNIServerName = strings.TrimSpace(*req.SNIServerName)
	}
	if req.Enabled != nil {
		in.Enabled = *req.Enabled
	}

	if in.Name == "" || len(in.Name) > 200 {
		return in, "name must be 1..200 characters"
	}
	if in.ServerID != nil && *in.ServerID <= 0 {
		return in, "serverId must be a positive integer"
	}
	if in.GroupID != nil && *in.GroupID <= 0 {
		return in, "groupId must be a positive integer"
	}
	if in.ServerID != nil && in.GroupID != nil {
		return in, "serverId and groupId are mutually exclusive"
	}
	switch in.ProbeType {
	case "http", "https":
		u, err := probes.ValidateHTTPTargetURL(in.Target)
		if err != nil {
			return in, "invalid HTTP target URL: " + err.Error()
		}
		if u.Scheme != in.ProbeType {
			return in, "target URL scheme must match probeType"
		}
	case "tls", "tcp":
		if _, _, err := probes.ValidateHostPortTarget(in.Target); err != nil {
			return in, "invalid host:port target: " + err.Error()
		}
	default:
		return in, "probeType must be one of http, https, tls, tcp"
	}
	if in.IntervalSec < 60 || in.IntervalSec > 86400 {
		return in, "intervalSec must be between 60 and 86400"
	}
	if in.TimeoutMS < 1000 || in.TimeoutMS > 30000 {
		return in, "timeoutMs must be between 1000 and 30000"
	}
	if in.HTTPMethod != "GET" && in.HTTPMethod != "HEAD" {
		return in, "httpMethod must be GET or HEAD"
	}
	if in.ExpectedStatusMin < 100 || in.ExpectedStatusMin > 599 {
		return in, "expectedStatusMin must be between 100 and 599"
	}
	if in.ExpectedStatusMax < 100 || in.ExpectedStatusMax > 599 {
		return in, "expectedStatusMax must be between 100 and 599"
	}
	if in.ExpectedStatusMax < in.ExpectedStatusMin {
		return in, "expectedStatusMax must be >= expectedStatusMin"
	}
	if in.TLSWarnDays < 1 || in.TLSWarnDays > 365 {
		return in, "tlsWarnDays must be between 1 and 365"
	}
	if in.TLSCritDays < 0 || in.TLSCritDays > 365 {
		return in, "tlsCritDays must be between 0 and 365"
	}
	if in.TLSCritDays > in.TLSWarnDays {
		return in, "tlsCritDays must be <= tlsWarnDays"
	}
	return in, ""
}

func probeAuditMetadata(p database.EndpointProbe) map[string]any {
	meta := map[string]any{
		"probe_id":   p.ID,
		"name":       p.Name,
		"probe_type": p.ProbeType,
		"target":     p.Target,
		"enabled":    p.Enabled,
	}
	if p.ServerID != nil {
		meta["server_id"] = *p.ServerID
	}
	if p.GroupID != nil {
		meta["group_id"] = *p.GroupID
	}
	return meta
}

func writeProbeDBError(w http.ResponseWriter, d Deps, err error) {
	switch {
	case errors.Is(err, database.ErrEndpointProbeNotFound):
		writeError(w, http.StatusNotFound, "not_found", "probe not found")
	case isProbeUniqueViolation(err):
		writeError(w, http.StatusConflict, "already_exists", "probe name already exists")
	case isProbeForeignKeyViolation(err):
		writeError(w, http.StatusBadRequest, "invalid_request", "referenced server or group does not exist")
	default:
		if d.Log != nil {
			d.Log.Error("endpoint probe database error", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func handleListProbes(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		historyLimit, ok := parseClampedQueryInt(r, "history_limit", defaultProbeHistoryLimit, 0, maxProbeHistoryLimit)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid history_limit query parameter")
			return
		}
		filterServerID, ok := parseOptionalPositiveInt64Query(r, "server_id")
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid server_id query parameter")
			return
		}
		filterGroupID, ok := parseOptionalPositiveInt64Query(r, "group_id")
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid group_id query parameter")
			return
		}

		if filterServerID != nil && !enforceServerScope(w, r, d, *filterServerID) {
			return
		}
		filter := auth.ScopeFilterFrom(r.Context())
		if filterGroupID != nil && !filter.Unrestricted && !slices.Contains(filter.GroupIDs, *filterGroupID) {
			writeError(w, http.StatusForbidden, "forbidden", "insufficient group scope")
			return
		}

		items, err := database.ListEndpointProbesAll(r.Context(), d.Probes.DB)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}

		filtered := make([]database.EndpointProbe, 0, len(items))
		probeIDs := make([]int64, 0, len(items))
		for _, p := range items {
			if !filter.Unrestricted {
				if p.ServerID == nil && p.GroupID == nil {
					continue
				}
				if p.GroupID != nil && !filter.HasGroup(*p.GroupID) {
					continue
				}
				if p.ServerID != nil {
					if filter.IsEmpty() || d.ScopeChecker == nil {
						continue
					}
					allowed, scopeErr := d.ScopeChecker.CanAccessServer(r.Context(), filter, *p.ServerID)
					if scopeErr != nil {
						if d.Log != nil {
							d.Log.Error("server scope check failed", "server_id", *p.ServerID, "error", scopeErr)
						}
						writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
						return
					}
					if !allowed {
						continue
					}
				}
			}
			if filterServerID != nil && (p.ServerID == nil || *p.ServerID != *filterServerID) {
				continue
			}
			if filterGroupID != nil && (p.GroupID == nil || *p.GroupID != *filterGroupID) {
				continue
			}
			filtered = append(filtered, p)
			probeIDs = append(probeIDs, p.ID)
		}

		var historyMap map[int64][]database.EndpointProbeResult
		if historyLimit > 0 && len(probeIDs) > 0 {
			historyMap, err = database.ListRecentEndpointProbeResults(r.Context(), d.Probes.DB, probeIDs, historyLimit)
			if err != nil {
				writeProbeDBError(w, d, err)
				return
			}
		}

		out := make([]probeDTO, 0, len(filtered))
		for _, p := range filtered {
			out = append(out, toProbeDTO(p, historyMap[p.ID]))
		}
		writeJSON(w, http.StatusOK, probeListResponse{Probes: out})
	}
}

func handleGetProbe(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		limit, ok := parseClampedQueryInt(r, "limit", defaultProbeDetailLimit, 1, maxProbeDetailLimit)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid limit query parameter")
			return
		}
		probe, err := database.GetEndpointProbeByID(r.Context(), d.Probes.DB, id)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if !ensureProbeAccessOrNotFound(w, r, d, probe.ServerID, probe.GroupID) {
			return
		}
		historyMap, err := database.ListRecentEndpointProbeResults(r.Context(), d.Probes.DB, []int64{probe.ID}, limit)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		writeJSON(w, http.StatusOK, probeItemResponse{Probe: toProbeDTO(probe, historyMap[probe.ID])})
	}
}

func handleCreateProbe(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		var req probeWriteRequest
		if !decodeProbeJSON(w, r, &req) {
			return
		}
		in, msg := applyAndValidateProbeInput(defaultProbeInput(), req)
		if msg != "" {
			writeError(w, http.StatusBadRequest, "invalid_request", msg)
			return
		}
		if !enforceProbeScope(w, r, d, in.ServerID, in.GroupID) {
			return
		}
		if d.Probes.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		tx, err := d.Probes.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		created, err := database.CreateEndpointProbeTx(r.Context(), tx, in)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if err := d.Probes.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionProbeCreated,
			ResourceType: audit.ResourceTypeProbe,
			ResourceID:   &created.ID,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata:     probeAuditMetadata(created),
			CreatedAt:    d.Probes.clock(),
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("probe create audit failed", "probe_id", created.ID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		writeJSON(w, http.StatusCreated, probeItemResponse{Probe: toProbeDTO(created, nil)})
	}
}

func handleUpdateProbe(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req probeWriteRequest
		if !decodeProbeJSON(w, r, &req) {
			return
		}
		existing, err := database.GetEndpointProbeByID(r.Context(), d.Probes.DB, id)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if !ensureProbeAccessOrNotFound(w, r, d, existing.ServerID, existing.GroupID) {
			return
		}

		base := database.EndpointProbeInput{
			Name:              existing.Name,
			ProbeType:         existing.ProbeType,
			Target:            existing.Target,
			ServerID:          existing.ServerID,
			GroupID:           existing.GroupID,
			IntervalSec:       existing.IntervalSec,
			TimeoutMS:         existing.TimeoutMS,
			HTTPMethod:        existing.HTTPMethod,
			ExpectedStatusMin: existing.ExpectedStatusMin,
			ExpectedStatusMax: existing.ExpectedStatusMax,
			FollowRedirects:   existing.FollowRedirects,
			TLSVerify:         existing.TLSVerify,
			TLSWarnDays:       existing.TLSWarnDays,
			TLSCritDays:       existing.TLSCritDays,
			SNIServerName:     existing.SNIServerName,
			Enabled:           existing.Enabled,
		}
		in, msg := applyAndValidateProbeInput(base, req)
		if msg != "" {
			writeError(w, http.StatusBadRequest, "invalid_request", msg)
			return
		}
		if !enforceProbeScope(w, r, d, in.ServerID, in.GroupID) {
			return
		}
		if d.Probes.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		tx, err := d.Probes.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		updated, err := database.UpdateEndpointProbeTx(r.Context(), tx, id, in)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if err := d.Probes.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionProbeUpdated,
			ResourceType: audit.ResourceTypeProbe,
			ResourceID:   &updated.ID,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata:     probeAuditMetadata(updated),
			CreatedAt:    d.Probes.clock(),
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("probe update audit failed", "probe_id", updated.ID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		writeJSON(w, http.StatusOK, probeItemResponse{Probe: toProbeDTO(updated, nil)})
	}
}

func handleDeleteProbe(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		existing, err := database.GetEndpointProbeByID(r.Context(), d.Probes.DB, id)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if !ensureProbeAccessOrNotFound(w, r, d, existing.ServerID, existing.GroupID) {
			return
		}
		if d.Probes.Audit == nil {
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}

		tx, err := d.Probes.DB.BeginTx(r.Context(), nil)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		defer func() { _ = tx.Rollback() }()

		if err := database.DeleteEndpointProbeTx(r.Context(), tx, id); err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if err := d.Probes.Audit.InsertTx(r.Context(), tx, audit.Event{
			UserID:       &actorID,
			Action:       audit.ActionProbeDeleted,
			ResourceType: audit.ResourceTypeProbe,
			ResourceID:   &existing.ID,
			Outcome:      audit.OutcomeSuccess,
			Source:       audit.SourceWeb,
			Metadata:     probeAuditMetadata(existing),
			CreatedAt:    d.Probes.clock(),
		}); err != nil {
			if d.Log != nil {
				d.Log.Error("probe delete audit failed", "probe_id", existing.ID, "error", err)
			}
			writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
			return
		}
		if err := tx.Commit(); err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func handleRunProbe(d Deps, limiter *probeRunLimiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		probe, err := database.GetEndpointProbeByID(r.Context(), d.Probes.DB, id)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		if !ensureProbeAccessOrNotFound(w, r, d, probe.ServerID, probe.GroupID) {
			return
		}

		if allowed, retryAfter := limiter.allow(actorID, probe.ID, d.Probes.clock()); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeErrorWithRetry(w, http.StatusTooManyRequests, "rate_limited", "probe run rate limit exceeded", retryAfter)
			return
		}

		res := d.Probes.executor().Execute(r.Context(), probe)
		resID, err := database.RecordEndpointProbeResult(r.Context(), d.Probes.DB, res)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		res.ID = resID

		if d.Probes.OnResult != nil {
			d.Probes.OnResult(r.Context(), probe, res)
		}

		refreshed, err := database.GetEndpointProbeByID(r.Context(), d.Probes.DB, probe.ID)
		if err != nil {
			writeProbeDBError(w, d, err)
			return
		}
		writeJSON(w, http.StatusOK, probeRunResponse{
			Probe:  toProbeDTO(refreshed, []database.EndpointProbeResult{res}),
			Result: toProbeResultDTO(res),
		})
	}
}
