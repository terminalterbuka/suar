package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"suar/internal/approvals"
	"suar/internal/authz"
	"suar/internal/files"
	"suar/internal/server"
)

// FilesService is the application service consumed by the SFTP file manager endpoints.
type FilesService interface {
	List(ctx context.Context, userID, serverID int64, rawPath string) (files.ListResult, error)
	Preview(ctx context.Context, userID, serverID int64, rawPath string) (files.PreviewResult, error)
	OpenDownload(ctx context.Context, userID, serverID int64, rawPath string) (files.DownloadHandle, error)
	Upload(ctx context.Context, userID, serverID int64, dirPath, filename string, overwrite bool, src io.Reader) (files.UploadResult, error)
	ReadTextFile(ctx context.Context, userID, serverID int64, rawPath string) (files.TextFileContent, error)
	WriteTextFile(ctx context.Context, userID, serverID int64, rawPath, content, expectedSHA256 string, force bool) (files.EditContentResult, error)
	Mkdir(ctx context.Context, userID, serverID int64, rawPath string) (files.MkdirResult, error)
	Rename(ctx context.Context, userID, serverID int64, from, to string, overwrite bool) (files.RenameResult, error)
	Delete(ctx context.Context, userID, serverID int64, rawPath string, recursive bool) (files.DeleteResult, error)
}

const (
	maxFilesJSONBody      = 4 << 20
	maxFilesSmallJSONBody = 32 << 10
	maxUploadHeaderOverhd = 1 << 20
	maxBufferedOutOfOrder = 4 << 20
	maxFormFieldBytes     = 8 << 10
)

func registerFilesRoutes(mux *http.ServeMux, d Deps) {
	mux.HandleFunc("GET /api/v1/servers/{id}/files",
		requirePermission(authz.FilesRead, d.Auth, handleFilesList(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/files/preview",
		requirePermission(authz.FilesRead, d.Auth, handleFilesPreview(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/files/download",
		requirePermission(authz.FilesRead, d.Auth, handleFilesDownload(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/files/upload",
		requirePermission(authz.FilesWrite, d.Auth, handleFilesUpload(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/files/content",
		requirePermission(authz.FilesRead, d.Auth, handleFilesReadContent(d)))
	mux.HandleFunc("PUT /api/v1/servers/{id}/files/content",
		requirePermission(authz.FilesWrite, d.Auth, handleFilesEditContent(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/files/mkdir",
		requirePermission(authz.FilesWrite, d.Auth, handleFilesMkdir(d)))
	mux.HandleFunc("POST /api/v1/servers/{id}/files/rename",
		requirePermission(authz.FilesWrite, d.Auth, handleFilesRename(d)))
	mux.HandleFunc("DELETE /api/v1/servers/{id}/files",
		requirePermission(authz.FilesWrite, d.Auth, handleFilesDelete(d)))
}

func parseFilesServerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid server id")
		return 0, false
	}
	return id, true
}

func requireFilesIdentity(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := IdentityFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return 0, false
	}
	return id.ID, true
}

func decodeFilesJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "request body exceeds maximum size")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return false
	}
	return true
}

func writeFilesError(w http.ResponseWriter, d Deps, serverID int64, err error) {
	var sshErr *server.SSHFailure
	var maxErr *http.MaxBytesError
	switch {
	case errors.Is(err, files.ErrInvalidPath):
		writeError(w, http.StatusBadRequest, "invalid_path", "invalid remote path")
	case errors.Is(err, files.ErrInvalidRequest):
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid file request")
	case errors.Is(err, files.ErrProtectedPath):
		writeError(w, http.StatusBadRequest, "protected_path", "operation blocked on protected path")
	case errors.Is(err, files.ErrIsDirectory):
		writeError(w, http.StatusBadRequest, "is_directory", "path is a directory")
	case errors.Is(err, files.ErrDeleteLimitExceeded):
		writeError(w, http.StatusBadRequest, "delete_limit_exceeded", "recursive delete exceeds safety limits")
	case errors.Is(err, files.ErrPermissionDenied):
		writeError(w, http.StatusForbidden, "permission_denied", "remote permission denied")
	case errors.Is(err, files.ErrNotFound), errors.Is(err, server.ErrNoServer):
		writeError(w, http.StatusNotFound, "not_found", "resource not found")
	case errors.Is(err, files.ErrAlreadyExists):
		writeError(w, http.StatusConflict, "already_exists", "target path already exists")
	case errors.Is(err, files.ErrDirectoryNotEmpty):
		writeError(w, http.StatusConflict, "directory_not_empty", "directory is not empty")
	case errors.Is(err, files.ErrFileTooLarge), errors.As(err, &maxErr):
		writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "file exceeds maximum allowed size")
	case errors.Is(err, files.ErrBinaryFile):
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "binary or non-UTF-8 file cannot be edited as text")
	case errors.Is(err, files.ErrFileConflict):
		writeError(w, http.StatusConflict, "file_conflict", "file was modified on the server since it was loaded")
	case errors.Is(err, server.ErrHostKeyUntrusted):
		writeError(w, http.StatusConflict, "host_key_untrusted",
			"server host key is not trusted; run a scan and approve it first")
	case errors.Is(err, server.ErrCredentialMissing):
		writeError(w, http.StatusConflict, "credential_missing",
			"server credential is not configured")
	case errors.Is(err, server.ErrVaultUnavailable):
		writeError(w, http.StatusServiceUnavailable, "vault_unavailable",
			"credential encryption key not available")
	case errors.Is(err, server.ErrSFTPUnavailable):
		writeError(w, http.StatusServiceUnavailable, "sftp_unavailable",
			"SFTP subsystem is not available on this host")
	case errors.Is(err, files.ErrAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "service_unavailable",
			"file audit service temporarily unavailable")
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SFTP operation timed out")
	case errors.As(err, &sshErr):
		switch sshErr.Reason {
		case server.ReasonHostKeyUntrusted, server.ReasonHostKeyChanged:
			writeError(w, http.StatusConflict, "host_key_untrusted",
				"server host key is not trusted; run a scan and approve it first")
		case server.ReasonCredentialMissing:
			writeError(w, http.StatusConflict, "credential_missing",
				"server credential is not configured")
		case server.ReasonSSHTimeout, server.ReasonConnectionTimeout:
			writeError(w, http.StatusGatewayTimeout, "ssh_timeout", "SFTP operation timed out")
		default:
			writeError(w, http.StatusBadGateway, "ssh_error", "SSH connection failed")
		}
	default:
		if d.Log != nil {
			d.Log.Error("files request failed", "server_id", serverID, "error", err)
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func handleFilesList(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		res, err := d.Files.List(r.Context(), uid, id, r.URL.Query().Get("path"))
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleFilesPreview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		res, err := d.Files.Preview(r.Context(), uid, id, r.URL.Query().Get("path"))
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleFilesDownload(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		dl, err := d.Files.OpenDownload(r.Context(), uid, id, r.URL.Query().Get("path"))
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		defer func() { _ = dl.Reader.Close() }()

		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, dl.Filename))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "sandbox")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, dl.Reader)
	}
}

func handleFilesUpload(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		if _, allowed := checkServerJITAccess(w, r, d, id, approvals.CapabilitySFTPWrite); !allowed {
			return
		}

		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})

		r.Body = http.MaxBytesReader(w, r.Body, files.MaxTransferBytes+maxUploadHeaderOverhd)
		mr, err := r.MultipartReader()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "expected multipart/form-data body")
			return
		}

		var (
			dirPath      string
			pathSeen     bool
			overwrite    bool
			fileSeen     bool
			filename     string
			bufferedFile []byte
			uploaded     bool
			uploadRes    files.UploadResult
		)

		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "file exceeds maximum allowed size")
					return
				}
				writeError(w, http.StatusBadRequest, "invalid_request", "malformed multipart upload")
				return
			}

			name := part.FormName()
			switch name {
			case "path":
				val, rerr := readFormField(part)
				_ = part.Close()
				if rerr != nil {
					writeFilesError(w, d, id, rerr)
					return
				}
				dirPath = val
				pathSeen = true
			case "overwrite":
				val, rerr := readFormField(part)
				_ = part.Close()
				if rerr != nil {
					writeFilesError(w, d, id, rerr)
					return
				}
				switch val {
				case "", "false":
					overwrite = false
				case "true":
					overwrite = true
				default:
					writeError(w, http.StatusBadRequest, "invalid_request", "invalid overwrite value")
					return
				}
			case "file":
				if fileSeen {
					_ = part.Close()
					writeError(w, http.StatusBadRequest, "invalid_request", "only one file per upload is allowed")
					return
				}
				fileSeen = true
				filename = part.FileName()
				if _, verr := files.ValidateFilename(filename); verr != nil {
					_ = part.Close()
					writeFilesError(w, d, id, verr)
					return
				}
				if pathSeen {
					res, uerr := d.Files.Upload(r.Context(), uid, id, dirPath, filename, overwrite, part)
					_ = part.Close()
					if uerr != nil {
						writeFilesError(w, d, id, uerr)
						return
					}
					uploaded = true
					uploadRes = res
				} else {
					data, rerr := io.ReadAll(io.LimitReader(part, maxBufferedOutOfOrder+1))
					_ = part.Close()
					if rerr != nil {
						var maxErr *http.MaxBytesError
						if errors.As(rerr, &maxErr) {
							writeError(w, http.StatusRequestEntityTooLarge, "file_too_large", "file exceeds maximum allowed size")
							return
						}
						writeError(w, http.StatusBadRequest, "invalid_request", "failed reading uploaded file")
						return
					}
					if len(data) > maxBufferedOutOfOrder {
						writeError(w, http.StatusBadRequest, "invalid_request", "path field must precede large file uploads")
						return
					}
					bufferedFile = data
				}
			default:
				_ = part.Close()
			}
		}

		if !pathSeen || dirPath == "" {
			writeError(w, http.StatusBadRequest, "invalid_path", "target directory path is required")
			return
		}
		if !fileSeen {
			writeError(w, http.StatusBadRequest, "invalid_request", "file field is required")
			return
		}
		if !uploaded {
			res, uerr := d.Files.Upload(r.Context(), uid, id, dirPath, filename, overwrite, bytes.NewReader(bufferedFile))
			if uerr != nil {
				writeFilesError(w, d, id, uerr)
				return
			}
			uploadRes = res
		}

		status := http.StatusCreated
		if uploadRes.Overwritten {
			status = http.StatusOK
		}
		writeJSON(w, status, uploadRes)
	}
}

func readFormField(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxFormFieldBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return "", files.ErrFileTooLarge
		}
		return "", files.ErrInvalidRequest
	}
	if len(b) > maxFormFieldBytes {
		return "", files.ErrInvalidRequest
	}
	return string(b), nil
}

type editContentRequest struct {
	Path           string `json:"path"`
	Content        string `json:"content"`
	ExpectedSHA256 string `json:"expectedSha256,omitempty"`
	Force          bool   `json:"force,omitempty"`
}

func handleFilesReadContent(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		res, err := d.Files.ReadTextFile(r.Context(), uid, id, r.URL.Query().Get("path"))
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleFilesEditContent(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		if _, allowed := checkServerJITAccess(w, r, d, id, approvals.CapabilitySFTPWrite); !allowed {
			return
		}
		var req editContentRequest
		if !decodeFilesJSON(w, r, maxFilesJSONBody, &req) {
			return
		}
		res, err := d.Files.WriteTextFile(r.Context(), uid, id, req.Path, req.Content, req.ExpectedSHA256, req.Force)
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

type mkdirRequest struct {
	Path string `json:"path"`
}

func handleFilesMkdir(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		if _, allowed := checkServerJITAccess(w, r, d, id, approvals.CapabilitySFTPWrite); !allowed {
			return
		}
		var req mkdirRequest
		if !decodeFilesJSON(w, r, maxFilesSmallJSONBody, &req) {
			return
		}
		res, err := d.Files.Mkdir(r.Context(), uid, id, req.Path)
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusCreated, res)
	}
}

type renameRequest struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite"`
}

func handleFilesRename(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		if _, allowed := checkServerJITAccess(w, r, d, id, approvals.CapabilitySFTPWrite); !allowed {
			return
		}
		var req renameRequest
		if !decodeFilesJSON(w, r, maxFilesSmallJSONBody, &req) {
			return
		}
		res, err := d.Files.Rename(r.Context(), uid, id, req.From, req.To, req.Overwrite)
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handleFilesDelete(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseFilesServerID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		uid, ok := requireFilesIdentity(w, r)
		if !ok {
			return
		}
		if _, allowed := checkServerJITAccess(w, r, d, id, approvals.CapabilitySFTPWrite); !allowed {
			return
		}
		q := r.URL.Query()
		recursive := false
		switch q.Get("recursive") {
		case "", "false":
			recursive = false
		case "true":
			recursive = true
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid recursive parameter")
			return
		}
		res, err := d.Files.Delete(r.Context(), uid, id, q.Get("path"), recursive)
		if err != nil {
			writeFilesError(w, d, id, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}
