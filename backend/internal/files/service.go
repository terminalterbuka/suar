package files

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pkg/sftp"

	"suar/internal/audit"
	"suar/internal/server"
)

const auditWriteTimeout = 5 * time.Second

// DialRequestResolver resolves an inventory server into a dialed SSH request
// after checking trust and credential prerequisites.
type DialRequestResolver interface {
	ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, string, error)
}

// SFTPOpener opens an authenticated SFTP client for a server request.
// The returned closer releases both the SFTP client and the underlying SSH client.
type SFTPOpener interface {
	OpenSFTP(ctx context.Context, req server.TestRequest) (*sftp.Client, func() error, error)
}

// AuditStore persists metadata-only file manager audit events.
type AuditStore interface {
	Insert(ctx context.Context, e audit.Event) error
}

// ServiceOptions configures a files Service.
type ServiceOptions struct {
	Resolver        DialRequestResolver
	Opener          SFTPOpener
	Audit           AuditStore
	OpTimeout       time.Duration
	TransferTimeout time.Duration
	Now             func() time.Time
	Pool            *SessionPool
}

// Service implements pure-SFTP remote file management operations.
type Service struct {
	resolver        DialRequestResolver
	opener          SFTPOpener
	audit           AuditStore
	opTimeout       time.Duration
	transferTimeout time.Duration
	now             func() time.Time
	pool            *SessionPool
}

// NewService builds a files Service with sensible default timeouts.
func NewService(opts ServiceOptions) *Service {
	opTimeout := opts.OpTimeout
	if opTimeout <= 0 {
		opTimeout = DefaultOpTimeout
	}
	transferTimeout := opts.TransferTimeout
	if transferTimeout <= 0 {
		transferTimeout = DefaultTransferTimeout
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	pool := opts.Pool
	if pool == nil {
		pool = NewSessionPool(PoolOptions{Now: now})
	}
	return &Service{
		resolver:        opts.Resolver,
		opener:          opts.Opener,
		audit:           opts.Audit,
		opTimeout:       opTimeout,
		transferTimeout: transferTimeout,
		now:             now,
		pool:            pool,
	}
}

// Close shuts down the underlying SFTP session pool.
func (s *Service) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}

// InvalidateServer evicts pooled SFTP sessions for the given server ID.
func (s *Service) InvalidateServer(serverID int64) {
	if s.pool != nil {
		s.pool.InvalidateServer(serverID)
	}
}

// InvalidateUser evicts pooled SFTP sessions for the given user ID.
func (s *Service) InvalidateUser(userID int64) {
	if s.pool != nil {
		s.pool.InvalidateUser(userID)
	}
}

func (s *Service) openPooledSession(ctx context.Context, userID, serverID int64, timeout time.Duration) (context.Context, context.CancelFunc, *sftp.Client, func(discard bool), bool, error) {
	dialReq, _, err := s.resolver.ResolveDialRequest(ctx, serverID)
	if err != nil {
		return nil, nil, nil, nil, false, err
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	key := poolKey{
		userID:      userID,
		serverID:    serverID,
		fingerprint: dialFingerprint(dialReq),
	}
	cli, release, reused, err := s.pool.Acquire(opCtx, key, func(dctx context.Context) (*sftp.Client, func() error, error) {
		return s.opener.OpenSFTP(dctx, dialReq)
	})
	if err != nil {
		cancel()
		return nil, nil, nil, nil, false, err
	}
	return opCtx, cancel, cli, release, reused, nil
}

func (s *Service) withPooledRead(ctx context.Context, userID, serverID int64, timeout time.Duration, fn func(opCtx context.Context, cli *sftp.Client) error) error {
	opCtx, cancel, cli, release, reused, err := s.openPooledSession(ctx, userID, serverID, timeout)
	if err != nil {
		return err
	}
	err = fn(opCtx, cli)
	if err != nil && reused && isStaleConnError(err) {
		release(true)
		cancel()
		opCtx, cancel, cli, release, _, err = s.openPooledSession(ctx, userID, serverID, timeout)
		if err != nil {
			return err
		}
		err = fn(opCtx, cli)
	}
	release(isStaleConnError(err))
	cancel()
	return err
}

func (s *Service) openSession(ctx context.Context, serverID int64, timeout time.Duration) (context.Context, context.CancelFunc, *sftp.Client, func() error, error) {
	dialReq, _, err := s.resolver.ResolveDialRequest(ctx, serverID)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	cli, closer, err := s.opener.OpenSFTP(opCtx, dialReq)
	if err != nil {
		cancel()
		return nil, nil, nil, nil, err
	}
	return opCtx, cancel, cli, closer, nil
}

// List returns the sorted contents of a remote directory (or remote home when
// rawPath is empty), capped at MaxListEntries.
func (s *Service) List(ctx context.Context, userID, serverID int64, rawPath string) (ListResult, error) {
	var cleanPath string
	if rawPath != "" {
		var err error
		cleanPath, err = CleanAbsolutePath(rawPath)
		if err != nil {
			return ListResult{}, err
		}
	}

	opCtx, cancel, cli, release, reused, err := s.openPooledSession(ctx, userID, serverID, s.opTimeout)
	if err != nil {
		return ListResult{}, err
	}

	listWithClient := func(c context.Context, client *sftp.Client, p string) (string, []FileEntry, bool, error) {
		if p == "" {
			wd, werr := client.Getwd()
			if werr != nil {
				return "", nil, false, werr
			}
			var cerr error
			p, cerr = CleanAbsolutePath(wd)
			if cerr != nil {
				return "", nil, false, cerr
			}
		}

		dirInfo, serr := client.Stat(p)
		if serr != nil {
			return "", nil, false, serr
		}
		if !dirInfo.IsDir() {
			return "", nil, false, ErrInvalidPath
		}

		rawEntries, rerr := client.ReadDir(p)
		if rerr != nil {
			return "", nil, false, rerr
		}

		entries := make([]FileEntry, 0, len(rawEntries))
		for _, info := range rawEntries {
			name := info.Name()
			if name == "." || name == ".." {
				continue
			}
			entryPath := path.Join(p, name)
			entryType := classifyFileType(info)
			linkTarget := ""
			if entryType == "symlink" {
				if target, lerr := client.ReadLink(entryPath); lerr == nil {
					linkTarget = target
				}
			}
			entries = append(entries, FileEntry{
				Name:       name,
				Path:       entryPath,
				Type:       entryType,
				Size:       info.Size(),
				Mode:       formatMode(uint32(info.Mode().Perm())),
				ModTime:    info.ModTime().UTC().Format(time.RFC3339),
				LinkTarget: linkTarget,
			})
		}

		slices.SortFunc(entries, func(a, b FileEntry) int {
			aDir := a.Type == "dir"
			bDir := b.Type == "dir"
			if aDir != bDir {
				if aDir {
					return -1
				}
				return 1
			}
			return cmp.Compare(a.Name, b.Name)
		})

		truncated := false
		if len(entries) > MaxListEntries {
			entries = entries[:MaxListEntries]
			truncated = true
		}
		return p, entries, truncated, nil
	}

	resolvedPath, entries, truncated, err := listWithClient(opCtx, cli, cleanPath)
	if err != nil && reused && isStaleConnError(err) {
		release(true)
		cancel()
		opCtx, cancel, cli, release, _, err = s.openPooledSession(ctx, userID, serverID, s.opTimeout)
		if err != nil {
			return ListResult{}, err
		}
		resolvedPath, entries, truncated, err = listWithClient(opCtx, cli, cleanPath)
	}
	if err != nil {
		release(isStaleConnError(err))
		cancel()
		if errors.Is(err, ErrInvalidPath) {
			return ListResult{}, err
		}
		return ListResult{}, mapSFTPError(opCtx, err)
	}
	release(false)
	cancel()
	cleanPath = resolvedPath

	if err := s.writeAudit(userID, serverID, audit.ActionFilesList, map[string]any{
		"path": cleanPath,
	}, false); err != nil {
		return ListResult{}, err
	}

	return ListResult{
		CurrentPath: cleanPath,
		ParentPath:  path.Dir(cleanPath),
		Entries:     entries,
		Truncated:   truncated,
	}, nil
}

// Preview reads up to MaxPreviewBytes (512 KiB) of a remote file, detecting
// binary content without failing.
func (s *Service) Preview(ctx context.Context, userID, serverID int64, rawPath string) (PreviewResult, error) {
	cleanPath, err := CleanAbsolutePath(rawPath)
	if err != nil {
		return PreviewResult{}, err
	}

	var info os.FileInfo
	var data []byte
	err = s.withPooledRead(ctx, userID, serverID, s.opTimeout, func(opCtx context.Context, cli *sftp.Client) error {
		st, serr := cli.Stat(cleanPath)
		if serr != nil {
			return serr
		}
		if st.IsDir() {
			return ErrIsDirectory
		}
		f, oerr := cli.Open(cleanPath)
		if oerr != nil {
			return oerr
		}
		defer func() { _ = f.Close() }()
		buf, rerr := io.ReadAll(io.LimitReader(f, MaxPreviewBytes+1))
		if rerr != nil {
			return rerr
		}
		info = st
		data = buf
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrIsDirectory) {
			return PreviewResult{}, err
		}
		return PreviewResult{}, mapSFTPError(ctx, err)
	}

	truncated := false
	if len(data) > MaxPreviewBytes {
		truncated = true
		data = trimIncompleteUTF8Tail(data[:MaxPreviewBytes])
	}

	isBinary := bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data)
	content := ""
	if isBinary {
		truncated = false
	} else {
		content = string(data)
	}

	if err := s.writeAudit(userID, serverID, audit.ActionFilesPreview, map[string]any{
		"path":       cleanPath,
		"size_bytes": info.Size(),
	}, false); err != nil {
		return PreviewResult{}, err
	}

	return PreviewResult{
		Path:      cleanPath,
		Name:      path.Base(cleanPath),
		Size:      info.Size(),
		Mode:      formatMode(uint32(info.Mode().Perm())),
		ModTime:   info.ModTime().UTC().Format(time.RFC3339),
		IsBinary:  isBinary,
		Truncated: truncated,
		Content:   content,
	}, nil
}

// OpenDownload opens a streaming download handle for a remote file up to
// MaxTransferBytes (100 MiB). Callers must close the returned Reader.
func (s *Service) OpenDownload(ctx context.Context, userID, serverID int64, rawPath string) (DownloadHandle, error) {
	cleanPath, err := CleanAbsolutePath(rawPath)
	if err != nil {
		return DownloadHandle{}, err
	}

	opCtx, cancel, cli, closer, err := s.openSession(ctx, serverID, s.transferTimeout)
	if err != nil {
		return DownloadHandle{}, err
	}
	cleanup := func() {
		_ = closer()
		cancel()
	}

	info, err := cli.Stat(cleanPath)
	if err != nil {
		cleanup()
		return DownloadHandle{}, mapSFTPError(opCtx, err)
	}
	if info.IsDir() {
		cleanup()
		return DownloadHandle{}, ErrIsDirectory
	}
	if info.Size() > MaxTransferBytes {
		cleanup()
		return DownloadHandle{}, ErrFileTooLarge
	}

	f, err := cli.Open(cleanPath)
	if err != nil {
		cleanup()
		return DownloadHandle{}, mapSFTPError(opCtx, err)
	}

	if err := s.writeAudit(userID, serverID, audit.ActionFilesDownload, map[string]any{
		"path":       cleanPath,
		"size_bytes": info.Size(),
	}, false); err != nil {
		_ = f.Close()
		cleanup()
		return DownloadHandle{}, err
	}

	return DownloadHandle{
		Path:     cleanPath,
		Filename: SanitizeDownloadFilename(cleanPath),
		Size:     info.Size(),
		Reader: &downloadStream{
			r:      io.LimitReader(f, MaxTransferBytes),
			file:   f,
			closer: closer,
			cancel: cancel,
		},
	}, nil
}

type downloadStream struct {
	r      io.Reader
	file   io.Closer
	closer func() error
	cancel context.CancelFunc
}

func (d *downloadStream) Read(p []byte) (int, error) {
	return d.r.Read(p)
}

func (d *downloadStream) Close() error {
	var ferr, cerr error
	if d.file != nil {
		ferr = d.file.Close()
	}
	if d.closer != nil {
		cerr = d.closer()
	}
	if d.cancel != nil {
		d.cancel()
	}
	return errors.Join(ferr, cerr)
}

// Upload streams a single file directly into a remote directory over SFTP.
// If streaming fails mid-way on a newly created file, the partial file is removed.
func (s *Service) Upload(ctx context.Context, userID, serverID int64, dirPath, filename string, overwrite bool, src io.Reader) (UploadResult, error) {
	cleanDir, err := CleanAbsolutePath(dirPath)
	if err != nil {
		return UploadResult{}, err
	}
	cleanName, err := ValidateFilename(filename)
	if err != nil {
		return UploadResult{}, err
	}
	if s.audit == nil {
		return UploadResult{}, ErrAuditUnavailable
	}

	opCtx, cancel, cli, closer, err := s.openSession(ctx, serverID, s.transferTimeout)
	if err != nil {
		return UploadResult{}, err
	}
	defer func() {
		_ = closer()
		cancel()
	}()

	dirInfo, err := cli.Stat(cleanDir)
	if err != nil {
		return UploadResult{}, mapSFTPError(opCtx, err)
	}
	if !dirInfo.IsDir() {
		return UploadResult{}, ErrInvalidPath
	}

	targetPath := path.Join(cleanDir, cleanName)
	existed := false
	linfo, err := cli.Lstat(targetPath)
	switch {
	case err == nil:
		existed = true
		if linfo.IsDir() {
			return UploadResult{}, ErrIsDirectory
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			if sinfo, serr := cli.Stat(targetPath); serr == nil && sinfo.IsDir() {
				return UploadResult{}, ErrIsDirectory
			}
		}
		if !overwrite {
			return UploadResult{}, ErrAlreadyExists
		}
	case isSFTPNotExist(err):
		existed = false
	default:
		return UploadResult{}, mapSFTPError(opCtx, err)
	}

	// Phase 1 fail-closed audit BEFORE opening/mutating remote file.
	corrID := newCorrelationID()
	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesUpload, audit.OutcomeAttempted, corrID, map[string]any{
		"path":      targetPath,
		"overwrite": overwrite,
		"phase":     "attempted",
	}, true); err != nil {
		return UploadResult{}, err
	}

	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if existed {
		flags = os.O_WRONLY | os.O_TRUNC
	}
	rf, err := cli.OpenFile(targetPath, flags)
	if err != nil {
		return UploadResult{}, mapSFTPError(opCtx, err)
	}

	cleanupPartial := func() {
		_ = rf.Close()
		if !existed {
			_ = cli.Remove(targetPath)
		}
	}

	written, rerr, werr := copyBounded(rf, src, MaxTransferBytes)
	if rerr != nil {
		cleanupPartial()
		var maxErr *http.MaxBytesError
		if errors.Is(rerr, ErrFileTooLarge) || errors.As(rerr, &maxErr) {
			return UploadResult{}, ErrFileTooLarge
		}
		if mapped := mapSFTPError(opCtx, rerr); mapped != rerr {
			return UploadResult{}, mapped
		}
		return UploadResult{}, fmt.Errorf("%w: %v", ErrInvalidRequest, rerr)
	}
	if werr != nil {
		cleanupPartial()
		return UploadResult{}, mapSFTPError(opCtx, werr)
	}

	if err := rf.Close(); err != nil {
		if !existed {
			_ = cli.Remove(targetPath)
		}
		return UploadResult{}, mapSFTPError(opCtx, err)
	}

	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesUpload, audit.OutcomeSuccess, corrID, map[string]any{
		"path":       targetPath,
		"size_bytes": written,
		"overwrite":  overwrite,
		"phase":      "completed",
	}, true); err != nil {
		return UploadResult{}, err
	}

	return UploadResult{
		Path:        targetPath,
		Name:        cleanName,
		Size:        written,
		Overwritten: existed,
	}, nil
}

// ReadTextFile reads a remote UTF-8 text/config file up to MaxEditBytes (1 MiB),
// rejecting directories, oversized files, NUL bytes, and invalid UTF-8 sequences.
func (s *Service) ReadTextFile(ctx context.Context, userID, serverID int64, rawPath string) (TextFileContent, error) {
	cleanPath, err := CleanAbsolutePath(rawPath)
	if err != nil {
		return TextFileContent{}, err
	}

	var info os.FileInfo
	var data []byte
	err = s.withPooledRead(ctx, userID, serverID, s.opTimeout, func(opCtx context.Context, cli *sftp.Client) error {
		st, serr := cli.Stat(cleanPath)
		if serr != nil {
			return serr
		}
		if st.IsDir() {
			return ErrIsDirectory
		}
		if !st.Mode().IsRegular() {
			return ErrInvalidRequest
		}
		if st.Size() > MaxEditBytes {
			return ErrFileTooLarge
		}
		f, oerr := cli.Open(cleanPath)
		if oerr != nil {
			return oerr
		}
		defer func() { _ = f.Close() }()
		buf, rerr := io.ReadAll(io.LimitReader(f, MaxEditBytes+1))
		if rerr != nil {
			return rerr
		}
		if int64(len(buf)) > MaxEditBytes {
			return ErrFileTooLarge
		}
		if bytes.IndexByte(buf, 0) >= 0 || !utf8.Valid(buf) {
			return ErrBinaryFile
		}
		info = st
		data = buf
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrIsDirectory), errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrFileTooLarge), errors.Is(err, ErrBinaryFile):
			return TextFileContent{}, err
		default:
			return TextFileContent{}, mapSFTPError(ctx, err)
		}
	}

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	if err := s.writeAudit(userID, serverID, audit.ActionFilesPreview, map[string]any{
		"path":       cleanPath,
		"size_bytes": int64(len(data)),
		"mode":       "editor",
	}, false); err != nil {
		return TextFileContent{}, err
	}

	return TextFileContent{
		Path:    cleanPath,
		Content: string(data),
		Size:    int64(len(data)),
		Mode:    formatMode(uint32(info.Mode().Perm())),
		ModTime: info.ModTime().UTC().Format(time.RFC3339),
		SHA256:  shaHex,
	}, nil
}

// EditContent writes UTF-8 text (<= MaxEditBytes, no NUL bytes) to a remote
// file without optimistic concurrency checks.
func (s *Service) EditContent(ctx context.Context, userID, serverID int64, rawPath, content string) (EditContentResult, error) {
	return s.WriteTextFile(ctx, userID, serverID, rawPath, content, "", false)
}

// WriteTextFile writes UTF-8 text (<= MaxEditBytes, no NUL bytes) to a remote
// file, enforcing optimistic concurrency when expectedSHA256 is non-empty and
// !force, preserving existing permissions, and recording a fail-closed audit event.
func (s *Service) WriteTextFile(ctx context.Context, userID, serverID int64, rawPath, content, expectedSHA256 string, force bool) (EditContentResult, error) {
	cleanPath, err := CleanAbsolutePath(rawPath)
	if err != nil {
		return EditContentResult{}, err
	}
	if int64(len(content)) > MaxEditBytes {
		return EditContentResult{}, ErrFileTooLarge
	}
	if strings.IndexByte(content, 0) >= 0 || !utf8.ValidString(content) {
		return EditContentResult{}, ErrBinaryFile
	}
	if s.audit == nil {
		return EditContentResult{}, ErrAuditUnavailable
	}

	opCtx, cancel, cli, closer, err := s.openSession(ctx, serverID, s.opTimeout)
	if err != nil {
		return EditContentResult{}, err
	}
	defer func() {
		_ = closer()
		cancel()
	}()

	if cleanPath == "/" {
		return EditContentResult{}, ErrIsDirectory
	}
	parent := path.Dir(cleanPath)
	pInfo, err := cli.Stat(parent)
	if err != nil {
		return EditContentResult{}, mapSFTPError(opCtx, err)
	}
	if !pInfo.IsDir() {
		return EditContentResult{}, ErrInvalidPath
	}

	existed := false
	isSymlink := false
	var existingMode os.FileMode
	var existingSize int64
	lInfo, err := cli.Lstat(cleanPath)
	switch {
	case err == nil:
		if lInfo.IsDir() {
			return EditContentResult{}, ErrIsDirectory
		}
		if lInfo.Mode()&os.ModeSymlink != 0 {
			isSymlink = true
			sInfo, serr := cli.Stat(cleanPath)
			if serr != nil {
				return EditContentResult{}, mapSFTPError(opCtx, serr)
			}
			if sInfo.IsDir() {
				return EditContentResult{}, ErrIsDirectory
			}
			existingMode = sInfo.Mode().Perm()
			existingSize = sInfo.Size()
		} else {
			existingMode = lInfo.Mode().Perm()
			existingSize = lInfo.Size()
		}
		existed = true
	case isSFTPNotExist(err):
		existed = false
	default:
		return EditContentResult{}, mapSFTPError(opCtx, err)
	}

	if trimmedExpected := strings.TrimSpace(expectedSHA256); trimmedExpected != "" && !force {
		if !existed || existingSize > MaxEditBytes {
			return EditContentResult{}, ErrFileConflict
		}
		curFile, oerr := cli.Open(cleanPath)
		if oerr != nil {
			if isSFTPNotExist(oerr) {
				return EditContentResult{}, ErrFileConflict
			}
			return EditContentResult{}, mapSFTPError(opCtx, oerr)
		}
		curData, rerr := io.ReadAll(io.LimitReader(curFile, MaxEditBytes+1))
		_ = curFile.Close()
		if rerr != nil {
			return EditContentResult{}, mapSFTPError(opCtx, rerr)
		}
		if int64(len(curData)) > MaxEditBytes {
			return EditContentResult{}, ErrFileConflict
		}
		curSum := sha256.Sum256(curData)
		if !strings.EqualFold(hex.EncodeToString(curSum[:]), trimmedExpected) {
			return EditContentResult{}, ErrFileConflict
		}
	}

	payload := []byte(content)
	size := int64(len(payload))
	corrID := newCorrelationID()
	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesEdit, audit.OutcomeAttempted, corrID, map[string]any{
		"path":       cleanPath,
		"size_bytes": size,
		"forced":     force,
		"phase":      "attempted",
	}, true); err != nil {
		return EditContentResult{}, err
	}

	if err := writeTextPayload(cli, parent, cleanPath, payload, existed, isSymlink, existingMode); err != nil {
		return EditContentResult{}, mapSFTPError(opCtx, err)
	}

	afterInfo, err := cli.Stat(cleanPath)
	if err != nil {
		return EditContentResult{}, mapSFTPError(opCtx, err)
	}
	if existed && afterInfo.Mode().Perm() != existingMode {
		if err := cli.Chmod(cleanPath, existingMode); err != nil {
			return EditContentResult{}, mapSFTPError(opCtx, err)
		}
		if refreshed, rerr := cli.Stat(cleanPath); rerr == nil {
			afterInfo = refreshed
		}
	}

	newSum := sha256.Sum256(payload)
	newSHAHex := hex.EncodeToString(newSum[:])

	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesEdit, audit.OutcomeSuccess, corrID, map[string]any{
		"path":          cleanPath,
		"size_bytes":    size,
		"bytes_written": size,
		"forced":        force,
		"phase":         "completed",
	}, true); err != nil {
		return EditContentResult{}, err
	}

	return EditContentResult{
		Path:    cleanPath,
		Size:    size,
		ModTime: afterInfo.ModTime().UTC().Format(time.RFC3339),
		SHA256:  newSHAHex,
	}, nil
}

func writeTextPayload(
	cli *sftp.Client,
	parentDir, cleanPath string,
	payload []byte,
	existed, isSymlink bool,
	existingMode os.FileMode,
) error {
	// Write via a sibling temporary file when safe to avoid partial truncation on crash/disconnect;
	// symlinks fall back to direct open so the symlink itself is not replaced.
	// Restrict temp file to 0600 BEFORE writing any bytes so contents are never world-readable.
	if !isSymlink {
		tmpPath := path.Join(parentDir, ".suar-edit-"+newCorrelationID()[:12]+".tmp")
		if tf, err := cli.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL); err == nil {
			if chmodErr := cli.Chmod(tmpPath, 0o600); chmodErr != nil {
				_ = tf.Close()
				_ = cli.Remove(tmpPath)
				return chmodErr
			}
			werr := writeAll(tf, payload)
			cerr := tf.Close()
			if werr == nil && cerr == nil {
				if existed && existingMode != 0o600 {
					if chmodErr := cli.Chmod(tmpPath, existingMode); chmodErr != nil {
						_ = cli.Remove(tmpPath)
						return chmodErr
					}
				}
				var rerr error
				if existed {
					rerr = cli.PosixRename(tmpPath, cleanPath)
				} else {
					rerr = cli.Rename(tmpPath, cleanPath)
				}
				if rerr == nil {
					return nil
				}
			}
			_ = cli.Remove(tmpPath)
		}
	}

	rf, err := cli.OpenFile(cleanPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	if !existed {
		if chmodErr := cli.Chmod(cleanPath, 0o600); chmodErr != nil {
			_ = rf.Close()
			return chmodErr
		}
	}
	if err := writeAll(rf, payload); err != nil {
		_ = rf.Close()
		return err
	}
	if err := rf.Close(); err != nil {
		return err
	}
	if existed {
		if err := cli.Chmod(cleanPath, existingMode); err != nil {
			return err
		}
	}
	return nil
}

// Mkdir creates a single directory on the remote host.
func (s *Service) Mkdir(ctx context.Context, userID, serverID int64, rawPath string) (MkdirResult, error) {
	cleanPath, err := CleanAbsolutePath(rawPath)
	if err != nil {
		return MkdirResult{}, err
	}
	if s.audit == nil {
		return MkdirResult{}, ErrAuditUnavailable
	}
	if cleanPath == "/" {
		return MkdirResult{}, ErrAlreadyExists
	}

	opCtx, cancel, cli, closer, err := s.openSession(ctx, serverID, s.opTimeout)
	if err != nil {
		return MkdirResult{}, err
	}
	defer func() {
		_ = closer()
		cancel()
	}()

	if _, err := cli.Lstat(cleanPath); err == nil {
		return MkdirResult{}, ErrAlreadyExists
	} else if !isSFTPNotExist(err) {
		return MkdirResult{}, mapSFTPError(opCtx, err)
	}

	pInfo, err := cli.Stat(path.Dir(cleanPath))
	if err != nil {
		return MkdirResult{}, mapSFTPError(opCtx, err)
	}
	if !pInfo.IsDir() {
		return MkdirResult{}, ErrInvalidPath
	}

	corrID := newCorrelationID()
	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesMkdir, audit.OutcomeAttempted, corrID, map[string]any{
		"path":  cleanPath,
		"phase": "attempted",
	}, true); err != nil {
		return MkdirResult{}, err
	}

	if err := cli.Mkdir(cleanPath); err != nil {
		return MkdirResult{}, mapSFTPError(opCtx, err)
	}

	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesMkdir, audit.OutcomeSuccess, corrID, map[string]any{
		"path":  cleanPath,
		"phase": "completed",
	}, true); err != nil {
		return MkdirResult{}, err
	}

	return MkdirResult{
		Path: cleanPath,
		Name: path.Base(cleanPath),
	}, nil
}

// Rename moves or renames a remote file or directory.
func (s *Service) Rename(ctx context.Context, userID, serverID int64, from, to string, overwrite bool) (RenameResult, error) {
	cleanFrom, err := CleanAbsolutePath(from)
	if err != nil {
		return RenameResult{}, err
	}
	cleanTo, err := CleanAbsolutePath(to)
	if err != nil {
		return RenameResult{}, err
	}
	if cleanFrom == "/" || cleanTo == "/" {
		return RenameResult{}, ErrProtectedPath
	}
	if s.audit == nil {
		return RenameResult{}, ErrAuditUnavailable
	}

	opCtx, cancel, cli, closer, err := s.openSession(ctx, serverID, s.opTimeout)
	if err != nil {
		return RenameResult{}, err
	}
	defer func() {
		_ = closer()
		cancel()
	}()

	if _, err := cli.Lstat(cleanFrom); err != nil {
		return RenameResult{}, mapSFTPError(opCtx, err)
	}

	pInfo, err := cli.Stat(path.Dir(cleanTo))
	if err != nil {
		return RenameResult{}, mapSFTPError(opCtx, err)
	}
	if !pInfo.IsDir() {
		return RenameResult{}, ErrInvalidPath
	}

	corrID := newCorrelationID()
	toInfo, err := cli.Lstat(cleanTo)
	switch {
	case err == nil:
		if !overwrite {
			return RenameResult{}, ErrAlreadyExists
		}
		if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesRename, audit.OutcomeAttempted, corrID, map[string]any{
			"path":        cleanFrom,
			"target_path": cleanTo,
			"overwrite":   overwrite,
			"phase":       "attempted",
		}, true); err != nil {
			return RenameResult{}, err
		}
		if cleanFrom != cleanTo {
			if rerr := cli.PosixRename(cleanFrom, cleanTo); rerr != nil {
				if errors.Is(rerr, sftp.ErrSSHFxOpUnsupported) && !toInfo.IsDir() {
					if rmErr := cli.Remove(cleanTo); rmErr != nil {
						return RenameResult{}, mapSFTPError(opCtx, rmErr)
					}
					if rnErr := cli.Rename(cleanFrom, cleanTo); rnErr != nil {
						return RenameResult{}, mapSFTPError(opCtx, rnErr)
					}
				} else {
					return RenameResult{}, mapSFTPError(opCtx, rerr)
				}
			}
		}
	case isSFTPNotExist(err):
		if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesRename, audit.OutcomeAttempted, corrID, map[string]any{
			"path":        cleanFrom,
			"target_path": cleanTo,
			"overwrite":   overwrite,
			"phase":       "attempted",
		}, true); err != nil {
			return RenameResult{}, err
		}
		if rerr := cli.Rename(cleanFrom, cleanTo); rerr != nil {
			return RenameResult{}, mapSFTPError(opCtx, rerr)
		}
	default:
		return RenameResult{}, mapSFTPError(opCtx, err)
	}

	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesRename, audit.OutcomeSuccess, corrID, map[string]any{
		"path":        cleanFrom,
		"target_path": cleanTo,
		"overwrite":   overwrite,
		"phase":       "completed",
	}, true); err != nil {
		return RenameResult{}, err
	}

	return RenameResult{
		From: cleanFrom,
		To:   cleanTo,
	}, nil
}

type deletePlanItem struct {
	path  string
	isDir bool
}

// Delete removes a file, symlink, empty directory, or directory tree (when
// recursive is true). Symlinks are never followed.
func (s *Service) Delete(ctx context.Context, userID, serverID int64, rawPath string, recursive bool) (DeleteResult, error) {
	cleanPath, err := CleanAbsolutePath(rawPath)
	if err != nil {
		return DeleteResult{}, err
	}
	if cleanPath == "/" {
		return DeleteResult{}, ErrProtectedPath
	}
	if recursive && IsSystemRoot(cleanPath) {
		return DeleteResult{}, ErrProtectedPath
	}
	if s.audit == nil {
		return DeleteResult{}, ErrAuditUnavailable
	}

	opCtx, cancel, cli, closer, err := s.openSession(ctx, serverID, s.opTimeout)
	if err != nil {
		return DeleteResult{}, err
	}
	defer func() {
		_ = closer()
		cancel()
	}()

	info, err := cli.Lstat(cleanPath)
	if err != nil {
		return DeleteResult{}, mapSFTPError(opCtx, err)
	}

	corrID := newCorrelationID()
	deletedCount := 0
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesDelete, audit.OutcomeAttempted, corrID, map[string]any{
			"path":      cleanPath,
			"recursive": recursive,
			"phase":     "attempted",
		}, true); err != nil {
			return DeleteResult{}, err
		}
		if err := cli.Remove(cleanPath); err != nil {
			return DeleteResult{}, mapSFTPError(opCtx, err)
		}
		deletedCount = 1
	} else if !recursive {
		entries, err := cli.ReadDir(cleanPath)
		if err != nil {
			return DeleteResult{}, mapSFTPError(opCtx, err)
		}
		for _, e := range entries {
			if e.Name() != "." && e.Name() != ".." {
				return DeleteResult{}, ErrDirectoryNotEmpty
			}
		}
		if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesDelete, audit.OutcomeAttempted, corrID, map[string]any{
			"path":      cleanPath,
			"recursive": recursive,
			"phase":     "attempted",
		}, true); err != nil {
			return DeleteResult{}, err
		}
		if err := cli.RemoveDirectory(cleanPath); err != nil {
			return DeleteResult{}, mapSFTPError(opCtx, err)
		}
		deletedCount = 1
	} else {
		plan, err := planRecursiveDelete(opCtx, cli, cleanPath)
		if err != nil {
			return DeleteResult{}, err
		}
		if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesDelete, audit.OutcomeAttempted, corrID, map[string]any{
			"path":      cleanPath,
			"recursive": recursive,
			"phase":     "attempted",
		}, true); err != nil {
			return DeleteResult{}, err
		}
		for _, item := range plan {
			if item.isDir {
				if err := cli.RemoveDirectory(item.path); err != nil {
					return DeleteResult{}, mapSFTPError(opCtx, err)
				}
			} else {
				if err := cli.Remove(item.path); err != nil {
					return DeleteResult{}, mapSFTPError(opCtx, err)
				}
			}
		}
		deletedCount = len(plan)
	}

	if err := s.writeAuditPhase(userID, serverID, audit.ActionFilesDelete, audit.OutcomeSuccess, corrID, map[string]any{
		"path":      cleanPath,
		"recursive": recursive,
		"phase":     "completed",
	}, true); err != nil {
		return DeleteResult{}, err
	}

	return DeleteResult{
		Path:         cleanPath,
		DeletedCount: deletedCount,
	}, nil
}

func planRecursiveDelete(ctx context.Context, cli *sftp.Client, root string) ([]deletePlanItem, error) {
	var plan []deletePlanItem
	totalEntries := 0

	var walk func(dir string, depth int) error
	walk = func(dir string, depth int) error {
		if depth > MaxDeleteDepth {
			return ErrDeleteLimitExceeded
		}
		totalEntries++
		if totalEntries > MaxDeleteEntries {
			return ErrDeleteLimitExceeded
		}
		entries, err := cli.ReadDir(dir)
		if err != nil {
			return mapSFTPError(ctx, err)
		}
		for _, e := range entries {
			name := e.Name()
			if name == "." || name == ".." {
				continue
			}
			childPath := path.Join(dir, name)
			isRealDir := e.Mode()&os.ModeSymlink == 0 && e.IsDir()
			if isRealDir {
				if err := walk(childPath, depth+1); err != nil {
					return err
				}
			} else {
				if depth+1 > MaxDeleteDepth {
					return ErrDeleteLimitExceeded
				}
				totalEntries++
				if totalEntries > MaxDeleteEntries {
					return ErrDeleteLimitExceeded
				}
				plan = append(plan, deletePlanItem{path: childPath, isDir: false})
			}
		}
		plan = append(plan, deletePlanItem{path: dir, isDir: true})
		return nil
	}

	if err := walk(root, 0); err != nil {
		return nil, err
	}
	return plan, nil
}

func (s *Service) writeAudit(userID, serverID int64, action string, meta map[string]any, required bool) error {
	return s.writeAuditPhase(userID, serverID, action, audit.OutcomeSuccess, newCorrelationID(), meta, required)
}

func (s *Service) writeAuditPhase(userID, serverID int64, action, outcome, correlationID string, meta map[string]any, required bool) error {
	if s.audit == nil {
		if required {
			return ErrAuditUnavailable
		}
		return nil
	}
	auditCtx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
	defer cancel()
	if err := s.audit.Insert(auditCtx, audit.Event{
		UserID:        &userID,
		Action:        action,
		ResourceType:  audit.ResourceTypeServer,
		ResourceID:    &serverID,
		Outcome:       outcome,
		CorrelationID: correlationID,
		Metadata:      meta,
		CreatedAt:     s.now().UTC(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

func newCorrelationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("files: correlation id entropy: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

func classifyFileType(info os.FileInfo) string {
	mode := info.Mode()
	switch {
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case info.IsDir():
		return "dir"
	case mode.IsRegular():
		return "file"
	default:
		return "other"
	}
}

func trimIncompleteUTF8Tail(b []byte) []byte {
	// At most utf8.UTFMax-1 bytes can form a split UTF-8 rune at the cut boundary.
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}

func copyBounded(dst io.Writer, src io.Reader, maxBytes int64) (written int64, readErr error, writeErr error) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if written+int64(n) > maxBytes {
				return written, ErrFileTooLarge, nil
			}
			if werr := writeAll(dst, buf[:n]); werr != nil {
				return written, nil, werr
			}
			written += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return written, nil, nil
			}
			return written, rerr, nil
		}
	}
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func isSFTPNotExist(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, sftp.ErrSSHFxNoSuchFile)
}

func mapSFTPError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return context.Canceled
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
		}
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, sftp.ErrSSHFxNoSuchFile) {
		return ErrNotFound
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, sftp.ErrSSHFxPermissionDenied) {
		return ErrPermissionDenied
	}
	if errors.Is(err, os.ErrExist) {
		return ErrAlreadyExists
	}
	if errors.Is(err, sftp.ErrSSHFxBadMessage) {
		return ErrInvalidRequest
	}
	if errors.Is(err, sftp.ErrSSHFxNoConnection) || errors.Is(err, sftp.ErrSSHFxConnectionLost) {
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
	var st *sftp.StatusError
	if errors.As(err, &st) {
		const sshFxFileAlreadyExists = 11
		if st.Code == sshFxFileAlreadyExists {
			return ErrAlreadyExists
		}
		return &server.SSHFailure{Category: server.ErrSSHSession, Reason: server.ReasonSSHError}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	}
	return err
}
