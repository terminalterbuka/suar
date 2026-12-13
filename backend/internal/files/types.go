package files

import (
	"errors"
	"io"
	"time"
)

const (
	// MaxListEntries caps directory listing responses at 2000 entries.
	MaxListEntries = 2000
	// MaxPreviewBytes caps text previews at 512 KiB.
	MaxPreviewBytes = 512 << 10
	// MaxEditBytes caps inline text editor read/write operations at 1 MiB.
	MaxEditBytes = 1 << 20
	// MaxTransferBytes caps file downloads and uploads at 100 MiB.
	MaxTransferBytes = 100 << 20
	// MaxDeleteEntries caps recursive deletion pre-planning at 1000 entries.
	MaxDeleteEntries = 1000
	// MaxDeleteDepth caps recursive deletion traversal depth at 20 levels.
	MaxDeleteDepth = 20

	// DefaultOpTimeout bounds short SFTP metadata and preview/edit operations.
	DefaultOpTimeout = 30 * time.Second
	// DefaultTransferTimeout bounds streaming download/upload operations.
	DefaultTransferTimeout = 5 * time.Minute
)

// Domain errors surfaced by the files service to the HTTP layer.
var (
	ErrInvalidPath         = errors.New("invalid path")
	ErrInvalidRequest      = errors.New("invalid request")
	ErrProtectedPath       = errors.New("protected path")
	ErrIsDirectory         = errors.New("path is a directory")
	ErrDeleteLimitExceeded = errors.New("delete limit exceeded")
	ErrPermissionDenied    = errors.New("remote permission denied")
	ErrNotFound            = errors.New("path not found")
	ErrAlreadyExists       = errors.New("path already exists")
	ErrDirectoryNotEmpty   = errors.New("directory not empty")
	ErrFileTooLarge        = errors.New("file too large")
	ErrBinaryFile          = errors.New("binary or non-UTF-8 file is not supported")
	ErrFileConflict        = errors.New("file modified on server since it was loaded")
	ErrAuditUnavailable    = errors.New("audit service unavailable")
)

// FileEntry is a single entry in a remote directory listing.
type FileEntry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	ModTime    string `json:"modTime"`
	LinkTarget string `json:"linkTarget"`
}

// ListResult is the response payload for directory listing.
type ListResult struct {
	CurrentPath string      `json:"currentPath"`
	ParentPath  string      `json:"parentPath"`
	Entries     []FileEntry `json:"entries"`
	Truncated   bool        `json:"truncated"`
}

// PreviewResult is the response payload for bounded text preview.
type PreviewResult struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	Mode      string `json:"mode"`
	ModTime   string `json:"modTime"`
	IsBinary  bool   `json:"isBinary"`
	Truncated bool   `json:"truncated"`
	Content   string `json:"content"`
}

// DownloadHandle streams a remote file directly to an HTTP response.
// Callers must call Reader.Close() when finished.
type DownloadHandle struct {
	Path     string
	Filename string
	Size     int64
	Reader   io.ReadCloser
}

// UploadResult is the response payload for single-file upload.
type UploadResult struct {
	Path        string `json:"path"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	Overwritten bool   `json:"overwritten"`
}

// TextFileContent is the response payload for loading a UTF-8 text/config file
// into the inline SFTP editor.
type TextFileContent struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode,omitempty"`
	ModTime string `json:"modTime"`
	SHA256  string `json:"sha256"`
}

// EditContentResult is the response payload for inline text file editing.
type EditContentResult struct {
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"modTime"`
	SHA256  string `json:"sha256"`
}

// MkdirResult is the response payload for directory creation.
type MkdirResult struct {
	Path string `json:"path"`
	Name string `json:"name"`
}

// RenameResult is the response payload for rename/move operations.
type RenameResult struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// DeleteResult is the response payload for file/directory deletion.
type DeleteResult struct {
	Path         string `json:"path"`
	DeletedCount int    `json:"deletedCount"`
}
