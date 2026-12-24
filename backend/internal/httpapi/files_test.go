package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/files"
	"suar/internal/server"
	"suar/internal/ssh"
)

type filesAuditFake struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (a *filesAuditFake) Insert(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

func (a *filesAuditFake) all() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]audit.Event, len(a.events))
	copy(out, a.events)
	return out
}

type filesResolverFake struct {
	svc *server.Service
	err error
}

func (r *filesResolverFake) ResolveDialRequest(ctx context.Context, serverID int64) (server.TestRequest, string, error) {
	if r.err != nil {
		return server.TestRequest{}, "", r.err
	}
	return r.svc.TerminalDialRequest(ctx, serverID)
}

type filesSFTPOpener struct {
	mgr *ssh.Manager
	err error
}

func (o *filesSFTPOpener) OpenSFTP(ctx context.Context, req server.TestRequest) (*sftp.Client, func() error, error) {
	if o.err != nil {
		return nil, nil, o.err
	}
	c, err := o.mgr.OpenSFTP(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	return c.Client, c.Close, nil
}

type filesHTTPFixture struct {
	servers  *serversFixture
	handler  http.Handler
	audit    *filesAuditFake
	resolver *filesResolverFake
	opener   *filesSFTPOpener
	workDir  string
	sshHost  string
	sshPort  int
	hostScan server.ScanResult
}

func newFilesHTTPFixture(t *testing.T, role auth.Role) *filesHTTPFixture {
	t.Helper()
	f := newServersFixture(t, role)
	workDir := t.TempDir()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := cryptossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvCfg := &cryptossh.ServerConfig{
		PasswordCallback: func(_ cryptossh.ConnMetadata, password []byte) (*cryptossh.Permissions, error) {
			if string(password) != "s3cret" {
				return nil, fmt.Errorf("bad password")
			}
			return &cryptossh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostKey)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, err := cryptossh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				go cryptossh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(cryptossh.UnknownChannelType, "unsupported")
						continue
					}
					ch, incoming, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(ch cryptossh.Channel, in <-chan *cryptossh.Request) {
						for req := range in {
							if req.Type == "subsystem" && len(req.Payload) >= 4 {
								n := binary.BigEndian.Uint32(req.Payload[:4])
								if int(n) <= len(req.Payload)-4 && string(req.Payload[4:4+n]) == "sftp" {
									_ = req.Reply(true, nil)
									srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(workDir))
									if err != nil {
										_ = ch.Close()
										return
									}
									_ = srv.Serve()
									_ = srv.Close()
									return
								}
							}
							_ = req.Reply(false, nil)
						}
					}(ch, incoming)
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	pub := hostKey.PublicKey()
	sum := sha256.Sum256(pub.Marshal())
	scanRes := server.ScanResult{
		Reason:      server.ScanReasonFound,
		Key:         pub.Type() + " " + base64.StdEncoding.EncodeToString(pub.Marshal()),
		KeyType:     pub.Type(),
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
	}
	f.scanner.res = scanRes

	aud := &filesAuditFake{}
	res := &filesResolverFake{svc: f.svc}
	mgr := ssh.NewManager(5*time.Second, 5*time.Second)
	opener := &filesSFTPOpener{mgr: mgr}
	filesSvc := files.NewService(files.ServiceOptions{
		Resolver: res,
		Opener:   opener,
		Audit:    aud,
	})

	handler := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(&f.log, nil)),
		Auth:         f.auth,
		SessionTTL:   3600,
		CookieSecure: false,
		Servers:      f.svc,
		Files:        filesSvc,
	})

	return &filesHTTPFixture{
		servers:  f,
		handler:  handler,
		audit:    aud,
		resolver: res,
		opener:   opener,
		workDir:  workDir,
		sshHost:  host,
		sshPort:  port,
		hostScan: scanRes,
	}
}

func (fix *filesHTTPFixture) createServer(t *testing.T, name string, withCred, trust bool) int64 {
	t.Helper()
	ctx := context.Background()
	host := name + ".internal"
	if withCred && trust {
		host = fix.sshHost
	}
	in := server.CreateInput{
		Name: name, Hostname: host, Port: fix.sshPort,
		Username: "root", AuthMethod: server.AuthMethodPassword,
	}
	if withCred {
		in.Credential = server.CredentialInput{Password: "s3cret"}
	}
	s, err := fix.servers.svc.Create(ctx, in)
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if trust {
		if _, err := fix.servers.svc.TrustHostKey(ctx, s.ID, fix.hostScan.Fingerprint); err != nil {
			t.Fatalf("trust host key: %v", err)
		}
	}
	return s.ID
}

func doJSONWithCookie(h http.Handler, method, target, body, cookieValue string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookieValue != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieValue})
	}
	h.ServeHTTP(rec, req)
	return rec
}

func TestFilesRBACAndCSRF(t *testing.T) {
	// Unauthenticated -> 401 on all endpoints.
	adminFix := newFilesHTTPFixture(t, auth.RoleAdmin)
	sid := adminFix.createServer(t, "s1", true, true)
	routes := []struct{ method, path, body string }{
		{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", sid), ""},
		{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files/preview?path=/a", sid), ""},
		{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files/download?path=/a", sid), ""},
		{http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files/content?path=/a", sid), ""},
		{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/upload", sid), ""},
		{http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid), `{"path":"/a","content":"x"}`},
		{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/mkdir", sid), `{"path":"/a"}`},
		{http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/rename", sid), `{"from":"/a","to":"/b"}`},
		{http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/files?path=/a", sid), ""},
	}
	for _, rt := range routes {
		rec := doJSONWithCookie(adminFix.handler, rt.method, rt.path, rt.body, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", rt.method, rt.path, rec.Code)
		}
	}

	// Viewer -> 403 forbidden on all 8 endpoints (both read and write).
	viewerFix := newFilesHTTPFixture(t, auth.RoleViewer)
	vSid := viewerFix.createServer(t, "s1", true, true)
	for _, rt := range routes {
		target := strings.ReplaceAll(rt.path, fmt.Sprintf("/servers/%d/", sid), fmt.Sprintf("/servers/%d/", vSid))
		rec := doJSONWithCookie(viewerFix.handler, rt.method, target, rt.body, "valid-token")
		if code, _ := errorBody(t, rec); rec.Code != http.StatusForbidden || code != "forbidden" {
			t.Fatalf("viewer %s %s = %d/%q, want 403/forbidden", rt.method, target, rec.Code, code)
		}
	}

	// CSRF cross-origin POST/PUT/DELETE rejected with 403 forbidden.
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/mkdir", sid), strings.NewReader(`{"path":"/x"}`))
	req.Host = "suar.local"
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	adminFix.handler.ServeHTTP(rec, req)
	if code, _ := errorBody(t, rec); rec.Code != http.StatusForbidden || code != "forbidden" {
		t.Fatalf("csrf origin = %d/%q", rec.Code, code)
	}
}

func TestFilesEndToEndAndOperatorAllowed(t *testing.T) {
	fix := newFilesHTTPFixture(t, auth.RoleOperator)
	sid := fix.createServer(t, "op-node", true, true)

	// Invalid server ID -> 400 invalid_id.
	rec := doWithCookie(fix.handler, http.MethodGet, "/api/v1/servers/abc/files", "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusBadRequest || code != "invalid_id" {
		t.Fatalf("invalid id = %d/%q", rec.Code, code)
	}

	// Seed a file and broken symlink in workDir.
	if err := os.WriteFile(filepath.Join(fix.workDir, "note.txt"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/missing/dest", filepath.Join(fix.workDir, "dangling")); err != nil {
		t.Fatal(err)
	}

	// 1. List (empty path resolves workDir).
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", sid), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d: %s", rec.Code, rec.Body.String())
	}
	var listRes files.ListResult
	if err := json.Unmarshal(rec.Body.Bytes(), &listRes); err != nil {
		t.Fatal(err)
	}
	if listRes.CurrentPath != fix.workDir || len(listRes.Entries) != 2 {
		t.Fatalf("listRes = %+v", listRes)
	}

	// 2. Preview.
	notePath := filepath.Join(fix.workDir, "note.txt")
	rec = doWithCookie(fix.handler, http.MethodGet,
		fmt.Sprintf("/api/v1/servers/%d/files/preview?path=%s", sid, url.QueryEscape(notePath)), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d: %s", rec.Code, rec.Body.String())
	}
	var prev files.PreviewResult
	if err := json.Unmarshal(rec.Body.Bytes(), &prev); err != nil {
		t.Fatal(err)
	}
	if prev.Content != "hello" || prev.IsBinary {
		t.Fatalf("prev = %+v", prev)
	}

	// 3. Download + security headers.
	rec = doWithCookie(fix.handler, http.MethodGet,
		fmt.Sprintf("/api/v1/servers/%d/files/download?path=%s", sid, url.QueryEscape(notePath)), "valid-token")
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("download = %d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="note.txt"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox" {
		t.Fatalf("Content-Security-Policy = %q, want sandbox", got)
	}

	// 4. Mkdir -> 201 Created, duplicate -> 409 already_exists.
	subDir := filepath.Join(fix.workDir, "sub")
	rec = doJSONWithCookie(fix.handler, http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/mkdir", sid),
		fmt.Sprintf(`{"path":%q}`, subDir), "valid-token")
	if rec.Code != http.StatusCreated {
		t.Fatalf("mkdir = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doJSONWithCookie(fix.handler, http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/mkdir", sid),
		fmt.Sprintf(`{"path":%q}`, subDir), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "already_exists" {
		t.Fatalf("mkdir dup = %d/%q", rec.Code, code)
	}

	// 5. Upload (201 new -> 409 conflict -> 200 overwrite).
	uploadMultipart := func(dir, name, content, overwrite string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("path", dir)
		if overwrite != "" {
			_ = mw.WriteField("overwrite", overwrite)
		}
		fw, _ := mw.CreateFormFile("file", name)
		_, _ = fw.Write([]byte(content))
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/upload", sid), &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		r := httptest.NewRecorder()
		fix.handler.ServeHTTP(r, req)
		return r
	}

	rec = uploadMultipart(subDir, "up.txt", "v1", "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload new = %d: %s", rec.Code, rec.Body.String())
	}
	rec = uploadMultipart(subDir, "up.txt", "v2", "false")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "already_exists" {
		t.Fatalf("upload conflict = %d/%q", rec.Code, code)
	}
	rec = uploadMultipart(subDir, "up.txt", "v2", "true")
	if rec.Code != http.StatusOK {
		t.Fatalf("upload overwrite = %d: %s", rec.Code, rec.Body.String())
	}

	// 6. EditContent.
	upPath := filepath.Join(subDir, "up.txt")
	rec = doJSONWithCookie(fix.handler, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid),
		fmt.Sprintf(`{"path":%q,"content":"SECRET_EDITED_PAYLOAD"}`, upPath), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("edit content = %d: %s", rec.Code, rec.Body.String())
	}

	// 7. Rename.
	renamedPath := filepath.Join(subDir, "renamed.txt")
	rec = doJSONWithCookie(fix.handler, http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/rename", sid),
		fmt.Sprintf(`{"from":%q,"to":%q,"overwrite":false}`, upPath, renamedPath), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("rename = %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Delete non-empty dir without recursive -> 409 directory_not_empty, then recursive -> 200.
	rec = doWithCookie(fix.handler, http.MethodDelete,
		fmt.Sprintf("/api/v1/servers/%d/files?path=%s&recursive=false", sid, url.QueryEscape(subDir)), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "directory_not_empty" {
		t.Fatalf("delete non-empty = %d/%q", rec.Code, code)
	}
	rec = doWithCookie(fix.handler, http.MethodDelete,
		fmt.Sprintf("/api/v1/servers/%d/files?path=%s&recursive=true", sid, url.QueryEscape(subDir)), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete recursive = %d: %s", rec.Code, rec.Body.String())
	}
	var delRes files.DeleteResult
	if err := json.Unmarshal(rec.Body.Bytes(), &delRes); err != nil {
		t.Fatal(err)
	}
	if delRes.DeletedCount != 2 {
		t.Fatalf("deletedCount = %d, want 2", delRes.DeletedCount)
	}

	// Verify metadata-only audit events and no content leak.
	events := fix.audit.all()
	if len(events) < 8 {
		t.Fatalf("audit events = %d, want >= 8", len(events))
	}
	rawAudit, _ := json.Marshal(events)
	if strings.Contains(string(rawAudit), "SECRET_EDITED_PAYLOAD") {
		t.Fatalf("audit leaked edited file content: %s", rawAudit)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestFilesErrorsAndFailClosedAudit(t *testing.T) {
	fix := newFilesHTTPFixture(t, auth.RoleAdmin)
	sid := fix.createServer(t, "err-node", true, true)

	// 404 not_found (missing server).
	rec := doWithCookie(fix.handler, http.MethodGet, "/api/v1/servers/99999/files", "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusNotFound || code != "not_found" {
		t.Fatalf("missing server = %d/%q", rec.Code, code)
	}

	// 409 host_key_untrusted.
	untrustedID := fix.createServer(t, "untrusted", true, false)
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", untrustedID), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "host_key_untrusted" {
		t.Fatalf("untrusted = %d/%q", rec.Code, code)
	}

	// 409 credential_missing.
	noCredID := fix.createServer(t, "nocred", false, true)
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", noCredID), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "credential_missing" {
		t.Fatalf("nocred = %d/%q", rec.Code, code)
	}

	// 503 vault_unavailable.
	fix.resolver.err = server.ErrVaultUnavailable
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusServiceUnavailable || code != "vault_unavailable" {
		t.Fatalf("vault unavailable = %d/%q", rec.Code, code)
	}
	fix.resolver.err = nil

	// 503 sftp_unavailable.
	fix.opener.err = server.ErrSFTPUnavailable
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusServiceUnavailable || code != "sftp_unavailable" {
		t.Fatalf("sftp unavailable = %d/%q", rec.Code, code)
	}

	// 504 ssh_timeout & 502 ssh_error.
	fix.opener.err = &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHTimeout}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusGatewayTimeout || code != "ssh_timeout" {
		t.Fatalf("ssh timeout = %d/%q", rec.Code, code)
	}
	fix.opener.err = &server.SSHFailure{Category: server.ErrSSHTransport, Reason: server.ReasonSSHError}
	rec = doWithCookie(fix.handler, http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/files", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusBadGateway || code != "ssh_error" {
		t.Fatalf("ssh error = %d/%q", rec.Code, code)
	}
	fix.opener.err = nil

	// 400 protected_path for / and system roots.
	rec = doWithCookie(fix.handler, http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/files?path=/&recursive=false", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusBadRequest || code != "protected_path" {
		t.Fatalf("delete / = %d/%q", rec.Code, code)
	}
	rec = doWithCookie(fix.handler, http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/files?path=/etc&recursive=true", sid), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusBadRequest || code != "protected_path" {
		t.Fatalf("delete /etc recursive = %d/%q", rec.Code, code)
	}

	// 413 file_too_large on EditContent (> 1 MiB).
	oversizeContent := strings.Repeat("x", files.MaxEditBytes+1)
	rec = doJSONWithCookie(fix.handler, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid),
		fmt.Sprintf(`{"path":%q,"content":%q}`, filepath.Join(fix.workDir, "big.txt"), oversizeContent), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusRequestEntityTooLarge || code != "file_too_large" {
		t.Fatalf("edit oversize = %d/%q", rec.Code, code)
	}

	// 413 file_too_large on Upload (> 100 MiB) streamed via pipe.
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		_ = mw.WriteField("path", fix.workDir)
		fw, err := mw.CreateFormFile("file", "huge.bin")
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_, _ = io.CopyN(fw, zeroReader{}, files.MaxTransferBytes+1)
		_ = mw.Close()
		_ = pw.Close()
	}()
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/upload", sid), pr)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec = httptest.NewRecorder()
	fix.handler.ServeHTTP(rec, req)
	if code, _ := errorBody(t, rec); rec.Code != http.StatusRequestEntityTooLarge || code != "file_too_large" {
		t.Fatalf("upload oversize = %d/%q", rec.Code, code)
	}
	if _, err := os.Stat(filepath.Join(fix.workDir, "huge.bin")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oversized partial upload was not cleaned up: %v", err)
	}

	// 503 service_unavailable on fail-closed write audit failure.
	fix.audit.err = errors.New("audit db down")
	rec = doJSONWithCookie(fix.handler, http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/files/mkdir", sid),
		fmt.Sprintf(`{"path":%q}`, filepath.Join(fix.workDir, "fail-audit")), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusServiceUnavailable || code != "service_unavailable" {
		t.Fatalf("write audit fail = %d/%q", rec.Code, code)
	}
}

func TestFilesInlineEditorHTTP(t *testing.T) {
	fix := newFilesHTTPFixture(t, auth.RoleOperator)
	sid := fix.createServer(t, "editor-node", true, true)

	cfgPath := filepath.Join(fix.workDir, "nginx.conf")
	if err := os.WriteFile(cfgPath, []byte("worker_processes auto;\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(fix.workDir, "image.bin")
	if err := os.WriteFile(binPath, []byte("PNG\x00DATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	bigPath := filepath.Join(fix.workDir, "huge.log")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("a"), files.MaxEditBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}

	// GET content returns UTF-8 content + sha256.
	rec := doWithCookie(fix.handler, http.MethodGet,
		fmt.Sprintf("/api/v1/servers/%d/files/content?path=%s", sid, url.QueryEscape(cfgPath)), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET files/content = %d: %s", rec.Code, rec.Body.String())
	}
	var loaded files.TextFileContent
	if err := json.Unmarshal(rec.Body.Bytes(), &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Content != "worker_processes auto;\n" || len(loaded.SHA256) != 64 {
		t.Fatalf("unexpected loaded content: %+v", loaded)
	}

	// GET > 1 MiB -> 413 file_too_large.
	rec = doWithCookie(fix.handler, http.MethodGet,
		fmt.Sprintf("/api/v1/servers/%d/files/content?path=%s", sid, url.QueryEscape(bigPath)), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusRequestEntityTooLarge || code != "file_too_large" {
		t.Fatalf("GET big file = %d/%q", rec.Code, code)
	}

	// GET binary -> 415 unsupported_media_type.
	rec = doWithCookie(fix.handler, http.MethodGet,
		fmt.Sprintf("/api/v1/servers/%d/files/content?path=%s", sid, url.QueryEscape(binPath)), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusUnsupportedMediaType || code != "unsupported_media_type" {
		t.Fatalf("GET binary file = %d/%q", rec.Code, code)
	}

	// PUT binary (NUL byte) -> 415 unsupported_media_type.
	rec = doJSONWithCookie(fix.handler, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid),
		fmt.Sprintf(`{"path":%q,"content":"bad\u0000payload"}`, cfgPath), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusUnsupportedMediaType || code != "unsupported_media_type" {
		t.Fatalf("PUT NUL content = %d/%q", rec.Code, code)
	}

	// PUT with matching expectedSha256 succeeds and returns updated sha256.
	rec = doJSONWithCookie(fix.handler, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid),
		fmt.Sprintf(`{"path":%q,"content":"worker_processes 2;\n","expectedSha256":%q}`, cfgPath, loaded.SHA256), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT files/content matching sha = %d: %s", rec.Code, rec.Body.String())
	}
	var saved files.EditContentResult
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.SHA256) != 64 || saved.SHA256 == loaded.SHA256 {
		t.Fatalf("unexpected saved result: %+v", saved)
	}

	// Concurrent external write -> stale expectedSha256 with force=false returns 409 file_conflict.
	if err := os.WriteFile(cfgPath, []byte("worker_processes 8;\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	rec = doJSONWithCookie(fix.handler, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid),
		fmt.Sprintf(`{"path":%q,"content":"STALE_OVERWRITE","expectedSha256":%q}`, cfgPath, saved.SHA256), "valid-token")
	if code, _ := errorBody(t, rec); rec.Code != http.StatusConflict || code != "file_conflict" {
		t.Fatalf("PUT conflict = %d/%q", rec.Code, code)
	}
	onDisk, _ := os.ReadFile(cfgPath)
	if string(onDisk) != "worker_processes 8;\n" {
		t.Fatalf("conflict overwrote remote file: %q", onDisk)
	}

	// Force overwrite succeeds and writes audit without file content leak.
	rec = doJSONWithCookie(fix.handler, http.MethodPut, fmt.Sprintf("/api/v1/servers/%d/files/content", sid),
		fmt.Sprintf(`{"path":%q,"content":"FORCED_EDITOR_TOKEN\n","expectedSha256":%q,"force":true}`, cfgPath, saved.SHA256), "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT force=true = %d: %s", rec.Code, rec.Body.String())
	}
	events := fix.audit.all()
	rawAudit, _ := json.Marshal(events)
	if !strings.Contains(string(rawAudit), audit.ActionFilesEdit) {
		t.Fatalf("expected files.edit audit event in %s", rawAudit)
	}
	if strings.Contains(string(rawAudit), "FORCED_EDITOR_TOKEN") {
		t.Fatalf("audit leaked edited content: %s", rawAudit)
	}
}
