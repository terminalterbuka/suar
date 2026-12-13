package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"suar/internal/authz"
	"suar/internal/cert"
)

// CertificatesService is the HTTP-facing contract for SSL/TLS certificate monitoring.
type CertificatesService interface {
	List(ctx context.Context, serverID *int64) (cert.ListResult, error)
	Get(ctx context.Context, id int64) (cert.Certificate, error)
	Create(ctx context.Context, actorID int64, in cert.CreateInput) (cert.Certificate, error)
	Update(ctx context.Context, actorID, id int64, in cert.UpdateInput) (cert.Certificate, error)
	Delete(ctx context.Context, actorID, id int64) error
	Check(ctx context.Context, actorID, id int64) (cert.Certificate, error)
}

const maxCertBody = 64 << 10

type certificateSummaryDTO struct {
	Total    int `json:"total"`
	Valid    int `json:"valid"`
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
	Error    int `json:"error"`
	Pending  int `json:"pending"`
}

type certificateDTO struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	Host              string   `json:"host"`
	Port              int      `json:"port"`
	SNI               *string  `json:"sni"`
	ServerID          *int64   `json:"serverId"`
	ServerName        *string  `json:"serverName"`
	Enabled           bool     `json:"enabled"`
	WarningDays       int      `json:"warningDays"`
	CriticalDays      int      `json:"criticalDays"`
	Status            string   `json:"status"`
	Subject           *string  `json:"subject"`
	Issuer            *string  `json:"issuer"`
	SANs              []string `json:"sans"`
	NotBefore         *string  `json:"notBefore"`
	NotAfter          *string  `json:"notAfter"`
	DaysRemaining     *int     `json:"daysRemaining"`
	ChainValid        *bool    `json:"chainValid"`
	FingerprintSHA256 *string  `json:"fingerprintSha256"`
	LastError         *string  `json:"lastError"`
	LastCheckedAt     *string  `json:"lastCheckedAt"`
	LastAlertState    *string  `json:"lastAlertState"`
	LastAlertedAt     *string  `json:"lastAlertedAt"`
	CreatedAt         string   `json:"createdAt"`
	UpdatedAt         string   `json:"updatedAt"`
}

type certificateListResponse struct {
	Summary      certificateSummaryDTO `json:"summary"`
	Certificates []certificateDTO      `json:"certificates"`
}

type certificateItemResponse struct {
	Certificate certificateDTO `json:"certificate"`
}

type createCertificateRequest struct {
	Name         string  `json:"name"`
	Host         string  `json:"host"`
	Port         int     `json:"port"`
	SNI          *string `json:"sni"`
	ServerID     *int64  `json:"serverId"`
	Enabled      *bool   `json:"enabled"`
	WarningDays  *int    `json:"warningDays"`
	CriticalDays *int    `json:"criticalDays"`
}

type nullableString struct {
	Present bool
	Value   *string
}

func (n *nullableString) UnmarshalJSON(data []byte) error {
	n.Present = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		n.Value = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	n.Value = &s
	return nil
}

type nullableInt64 struct {
	Present bool
	Value   *int64
}

func (n *nullableInt64) UnmarshalJSON(data []byte) error {
	n.Present = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		n.Value = nil
		return nil
	}
	var v int64
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	n.Value = &v
	return nil
}

type updateCertificateRequest struct {
	Name         *string        `json:"name"`
	Host         *string        `json:"host"`
	Port         *int           `json:"port"`
	SNI          nullableString `json:"sni"`
	ServerID     nullableInt64  `json:"serverId"`
	Enabled      *bool          `json:"enabled"`
	WarningDays  *int           `json:"warningDays"`
	CriticalDays *int           `json:"criticalDays"`
}

func toCertificateDTO(c cert.Certificate) certificateDTO {
	sans := c.SANs
	if sans == nil {
		sans = []string{}
	}
	return certificateDTO{
		ID:                c.ID,
		Name:              c.Name,
		Host:              c.Host,
		Port:              c.Port,
		SNI:               c.SNI,
		ServerID:          c.ServerID,
		ServerName:        c.ServerName,
		Enabled:           c.Enabled,
		WarningDays:       c.WarningDays,
		CriticalDays:      c.CriticalDays,
		Status:            c.Status,
		Subject:           c.Subject,
		Issuer:            c.Issuer,
		SANs:              sans,
		NotBefore:         timeOrNilTime(c.NotBefore),
		NotAfter:          timeOrNilTime(c.NotAfter),
		DaysRemaining:     c.DaysRemaining,
		ChainValid:        c.ChainValid,
		FingerprintSHA256: c.FingerprintSHA256,
		LastError:         c.LastError,
		LastCheckedAt:     timeOrNilTime(c.LastCheckedAt),
		LastAlertState:    c.LastAlertState,
		LastAlertedAt:     timeOrNilTime(c.LastAlertedAt),
		CreatedAt:         timeString(c.CreatedAt),
		UpdatedAt:         timeString(c.UpdatedAt),
	}
}

func registerCertificateRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.AlertsRead, d.Auth, h)
	}
	manage := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersUpdate, d.Auth, h)
	}

	mux.HandleFunc("GET /api/v1/certificates", read(handleListCertificates(d)))
	mux.HandleFunc("GET /api/v1/certificates/{id}", read(handleGetCertificate(d)))
	mux.HandleFunc("POST /api/v1/certificates", manage(handleCreateCertificate(d)))
	mux.HandleFunc("PATCH /api/v1/certificates/{id}", manage(handleUpdateCertificate(d)))
	mux.HandleFunc("DELETE /api/v1/certificates/{id}", manage(handleDeleteCertificate(d)))
	mux.HandleFunc("POST /api/v1/certificates/{id}/check", manage(handleCheckCertificate(d)))
}

func decodeCertificateJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxCertBody)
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

func certActorID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	identity, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return 0, false
	}
	return identity.ID, true
}

func writeCertificateError(w http.ResponseWriter, log *slog.Logger, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, cert.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "certificate not found")
	case errors.Is(err, cert.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", "insufficient server scope")
	case errors.Is(err, cert.ErrInvalidInput):
		msg := strings.TrimPrefix(err.Error(), cert.ErrInvalidInput.Error()+": ")
		if msg == "" || msg == cert.ErrInvalidInput.Error() {
			msg = "invalid certificate input"
		}
		writeError(w, http.StatusBadRequest, "invalid_request", msg)
	case errors.Is(err, cert.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "audit logging unavailable")
	default:
		if log != nil {
			log.Error("certificate service error", "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
	return true
}

func handleListCertificates(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var serverIDPtr *int64
		values := r.URL.Query()["serverId"]
		if len(values) > 1 {
			writeError(w, http.StatusBadRequest, "invalid_request", "duplicate serverId query parameter")
			return
		}
		if len(values) == 1 && values[0] != "" {
			id, err := strconv.ParseInt(values[0], 10, 64)
			if err != nil || id <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid serverId")
				return
			}
			if !enforceServerScope(w, r, d, id) {
				return
			}
			serverIDPtr = &id
		}

		res, err := d.Certificates.List(r.Context(), serverIDPtr)
		if writeCertificateError(w, d.Log, err) {
			return
		}
		items := make([]certificateDTO, 0, len(res.Certificates))
		for _, item := range res.Certificates {
			items = append(items, toCertificateDTO(item))
		}
		writeJSON(w, http.StatusOK, certificateListResponse{
			Summary: certificateSummaryDTO{
				Total:    res.Summary.Total,
				Valid:    res.Summary.Valid,
				Expiring: res.Summary.Expiring,
				Expired:  res.Summary.Expired,
				Error:    res.Summary.Error,
				Pending:  res.Summary.Pending,
			},
			Certificates: items,
		})
	}
}

func handleGetCertificate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		item, err := d.Certificates.Get(r.Context(), id)
		if writeCertificateError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, certificateItemResponse{Certificate: toCertificateDTO(item)})
	}
}

func handleCreateCertificate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		var req createCertificateRequest
		if !decodeCertificateJSON(w, r, &req) {
			return
		}
		if req.ServerID != nil {
			if *req.ServerID <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid serverId")
				return
			}
			if !enforceServerScope(w, r, d, *req.ServerID) {
				return
			}
		}

		created, err := d.Certificates.Create(r.Context(), actorID, cert.CreateInput{
			Name:         req.Name,
			Host:         req.Host,
			Port:         req.Port,
			SNI:          req.SNI,
			ServerID:     req.ServerID,
			Enabled:      req.Enabled,
			WarningDays:  req.WarningDays,
			CriticalDays: req.CriticalDays,
		})
		if writeCertificateError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusCreated, certificateItemResponse{Certificate: toCertificateDTO(created)})
	}
}

func handleUpdateCertificate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		var req updateCertificateRequest
		if !decodeCertificateJSON(w, r, &req) {
			return
		}
		if req.ServerID.Present && req.ServerID.Value != nil {
			if *req.ServerID.Value <= 0 {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid serverId")
				return
			}
			if !enforceServerScope(w, r, d, *req.ServerID.Value) {
				return
			}
		}

		updated, err := d.Certificates.Update(r.Context(), actorID, id, cert.UpdateInput{
			Name:         req.Name,
			Host:         req.Host,
			Port:         req.Port,
			SNISet:       req.SNI.Present,
			SNI:          req.SNI.Value,
			ServerIDSet:  req.ServerID.Present,
			ServerID:     req.ServerID.Value,
			Enabled:      req.Enabled,
			WarningDays:  req.WarningDays,
			CriticalDays: req.CriticalDays,
		})
		if writeCertificateError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, certificateItemResponse{Certificate: toCertificateDTO(updated)})
	}
}

func handleDeleteCertificate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if writeCertificateError(w, d.Log, d.Certificates.Delete(r.Context(), actorID, id)) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func handleCheckCertificate(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actorID, ok := certActorID(w, r)
		if !ok {
			return
		}
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		checked, err := d.Certificates.Check(r.Context(), actorID, id)
		if writeCertificateError(w, d.Log, err) {
			return
		}
		writeJSON(w, http.StatusOK, certificateItemResponse{Certificate: toCertificateDTO(checked)})
	}
}
