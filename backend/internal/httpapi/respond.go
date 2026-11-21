package httpapi

import (
	"encoding/json"
	"net/http"
)

// ErrorBody is the stable error envelope for all API errors.
//
//	{"error": {"code": "not_found", "message": "resource not found"}}
type ErrorBody struct {
	Error APIError `json:"error"`
}

// APIError carries a machine-readable code and a human-readable message.
type APIError struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	RetryAfterSeconds *int   `json:"retryAfterSeconds,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, ErrorBody{Error: APIError{Code: code, Message: message}})
}

func writeErrorWithRetry(w http.ResponseWriter, status int, code, message string, retryAfterSeconds int) {
	writeJSON(w, status, ErrorBody{Error: APIError{
		Code:              code,
		Message:           message,
		RetryAfterSeconds: &retryAfterSeconds,
	}})
}
