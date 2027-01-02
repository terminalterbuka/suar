package files

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/audit"
	"suar/internal/server"
	"suar/internal/ssh"
)

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (a *fakeAudit) Insert(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

func (a *fakeAudit) all() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]audit.Event, len(a.events))
	copy(out, a.events)
	return out
}

type staticResolver struct {
	req server.TestRequest
	err error
}

func (r *staticResolver) ResolveDialRequest(_ context.Context, _ int64) (server.TestRequest, string, error) {
	if r.err != nil {
		return server.TestRequest{}, "", r.err
	}
	return r.req, "SHA256:test", nil
}

type sshMgrOpener struct {
	mgr *ssh.Manager
}

func (o sshMgrOpener) OpenSFTP(ctx context.Context, req server.TestRequest) (*sftp.Client, func() error, error) {
	c, err := o.mgr.OpenSFTP(ctx, req)
	if err != nil {
		return nil, nil, err
	}
	return c.Client, c.Close, nil
}

type sftpTestHarness struct {
	workDir string
	svc     *Service
	audit   *fakeAudit
	req     server.TestRequest
}

func newHarness(t *testing.T) *sftpTestHarness {
	t.Helper()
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
			if string(password) != "secret" {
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
	req := server.TestRequest{
		Host:           host,
		Port:           port,
		Username:       "root",
		TrustedHostKey: pub.Type() + " " + base64.StdEncoding.EncodeToString(pub.Marshal()),
		Credential: server.CredentialPayload{
			Version:  server.PayloadVersion,
			Type:     server.AuthMethodPassword,
			Password: "secret",
		},
	}

	aud := &fakeAudit{}
	mgr := ssh.NewManager(5*time.Second, 5*time.Second)
	svc := NewService(ServiceOptions{
		Resolver: &staticResolver{req: req},
		Opener:   sshMgrOpener{mgr: mgr},
		Audit:    aud,
	})
	return &sftpTestHarness{
		workDir: workDir,
		svc:     svc,
		audit:   aud,
		req:     req,
	}
}

func TestPathAndFilenameValidation(t *testing.T) {
	validPaths := map[string]string{
		"/":            "/",
		"/var/log":     "/var/log",
		"/var//log/":   "/var/log",
		"/home/my dir": "/home/my dir",
	}
	for in, want := range validPaths {
		got, err := CleanAbsolutePath(in)
		if err != nil || got != want {
			t.Fatalf("CleanAbsolutePath(%q) = %q, %v; want %q", in, got, err, want)
		}
	}

	invalidPaths := []string{
		"",
		"relative/path",
		"./here",
		"/etc/../passwd",
		"/etc/./passwd",
		"/etc/..",
		"/etc/.",
		"/a\\b",
		"/a\x00b",
		"/a\nb",
		"/a\rb",
		"/a\x1fb",
		"/\xff",
	}
	for _, in := range invalidPaths {
		if _, err := CleanAbsolutePath(in); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("CleanAbsolutePath(%q) err = %v, want ErrInvalidPath", in, err)
		}
	}

	validNames := []string{"file.txt", ".env", "my file (1).log", strings.Repeat("a", 255)}
	for _, name := range validNames {
		if _, err := ValidateFilename(name); err != nil {
			t.Fatalf("ValidateFilename(%q) err = %v", name, err)
		}
	}
	invalidNames := []string{
		"", ".", "..", "a/b", "a\\b", "a\x00b", "a\nb", "a\rb", "a\x7fb", strings.Repeat("a", 256), "\xff",
	}
	for _, name := range invalidNames {
		if _, err := ValidateFilename(name); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("ValidateFilename(%q) err = %v, want ErrInvalidPath", name, err)
		}
	}
}

func TestListSortsBrokenSymlinkAndTruncates(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	if err := os.Mkdir(filepath.Join(h.workDir, "zdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(h.workDir, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.workDir, "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.workDir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent/target", filepath.Join(h.workDir, "broken-link")); err != nil {
		t.Fatal(err)
	}

	// Empty path resolves Getwd() = workDir.
	res, err := h.svc.List(ctx, 1, 10, "")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if res.CurrentPath != h.workDir || res.ParentPath != filepath.Dir(h.workDir) || res.Truncated {
		t.Fatalf("unexpected header: %+v", res)
	}
	if len(res.Entries) != 5 {
		t.Fatalf("entries len = %d, want 5", len(res.Entries))
	}
	wantOrder := []struct {
		name, typ, link string
	}{
		{"adir", "dir", ""},
		{"zdir", "dir", ""},
		{"a.txt", "file", ""},
		{"b.txt", "file", ""},
		{"broken-link", "symlink", "/nonexistent/target"},
	}
	for i, w := range wantOrder {
		got := res.Entries[i]
		if got.Name != w.name || got.Type != w.typ || got.LinkTarget != w.link {
			t.Fatalf("entry[%d] = %+v, want %+v", i, got, w)
		}
	}

	// Verify > 2000 cap.
	bigDir := filepath.Join(h.workDir, "many")
	if err := os.Mkdir(bigDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2005; i++ {
		if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("f-%04d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err = h.svc.List(ctx, 1, 10, bigDir)
	if err != nil {
		t.Fatalf("List many: %v", err)
	}
	if !res.Truncated || len(res.Entries) != MaxListEntries {
		t.Fatalf("truncated=%v len=%d", res.Truncated, len(res.Entries))
	}
}

func TestPreviewAndDownload(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Text file > 512 KiB with multi-byte UTF-8 straddling the 512 KiB boundary.
	prefix := bytes.Repeat([]byte("a"), MaxPreviewBytes-1)
	over := append(prefix, []byte("érest")...) // 2-byte 'é' starts at MaxPreviewBytes-1
	bigTextPath := filepath.Join(h.workDir, "big.txt")
	if err := os.WriteFile(bigTextPath, over, 0o640); err != nil {
		t.Fatal(err)
	}
	prev, err := h.svc.Preview(ctx, 1, 10, bigTextPath)
	if err != nil {
		t.Fatalf("Preview big: %v", err)
	}
	if prev.IsBinary || !prev.Truncated || len(prev.Content) != MaxPreviewBytes-1 {
		t.Fatalf("Preview big = binary:%v trunc:%v len:%d", prev.IsBinary, prev.Truncated, len(prev.Content))
	}

	// Binary file (NUL byte).
	binPath := filepath.Join(h.workDir, "bin.dat")
	if err := os.WriteFile(binPath, []byte("abc\x00def"), 0o644); err != nil {
		t.Fatal(err)
	}
	prevBin, err := h.svc.Preview(ctx, 1, 10, binPath)
	if err != nil {
		t.Fatalf("Preview bin: %v", err)
	}
	if !prevBin.IsBinary || prevBin.Content != "" {
		t.Fatalf("Preview bin = %+v", prevBin)
	}

	// Directory rejected.
	if _, err := h.svc.Preview(ctx, 1, 10, h.workDir); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("Preview dir = %v", err)
	}
	if _, err := h.svc.OpenDownload(ctx, 1, 10, h.workDir); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("Download dir = %v", err)
	}

	// Download works.
	dl, err := h.svc.OpenDownload(ctx, 1, 10, binPath)
	if err != nil {
		t.Fatalf("OpenDownload: %v", err)
	}
	data, err := io.ReadAll(dl.Reader)
	_ = dl.Reader.Close()
	if err != nil || !bytes.Equal(data, []byte("abc\x00def")) {
		t.Fatalf("download data = %q (%v)", data, err)
	}
}

type failingReader struct{}

func (failingReader) Read(p []byte) (int, error) {
	copy(p, "partial-")
	return 8, errors.New("broken stream")
}

type twoPhaseFailReader struct {
	sent bool
}

func (r *twoPhaseFailReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, "partial-data")
		return n, nil
	}
	return 0, errors.New("stream aborted mid-way")
}

func TestUploadEditMkdirRename(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Upload new file.
	up, err := h.svc.Upload(ctx, 1, 10, h.workDir, "u.txt", false, strings.NewReader("hello-upload"))
	if err != nil {
		t.Fatalf("Upload new: %v", err)
	}
	if up.Overwritten || up.Size != 12 || up.Name != "u.txt" {
		t.Fatalf("up = %+v", up)
	}

	// Upload existing without overwrite -> ErrAlreadyExists.
	if _, err := h.svc.Upload(ctx, 1, 10, h.workDir, "u.txt", false, strings.NewReader("new")); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("Upload conflict = %v", err)
	}

	// Upload existing with overwrite=true.
	up2, err := h.svc.Upload(ctx, 1, 10, h.workDir, "u.txt", true, strings.NewReader("overwritten"))
	if err != nil || !up2.Overwritten {
		t.Fatalf("Upload overwrite = %+v (%v)", up2, err)
	}

	// Mid-stream failure on newly created file removes partial file.
	if _, err := h.svc.Upload(ctx, 1, 10, h.workDir, "partial.txt", false, &twoPhaseFailReader{}); err == nil {
		t.Fatal("expected mid-stream upload error")
	}
	if _, err := os.Stat(filepath.Join(h.workDir, "partial.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial file was not removed: %v", err)
	}

	// EditContent preserves mode on existing file and rejects missing parent / NUL / dir.
	secretFile := filepath.Join(h.workDir, "mode.conf")
	if err := os.WriteFile(secretFile, []byte("old"), 0o750); err != nil {
		t.Fatal(err)
	}
	ed, err := h.svc.EditContent(ctx, 1, 10, secretFile, "SECRET_TEXT_CONTENT")
	if err != nil || ed.Size != int64(len("SECRET_TEXT_CONTENT")) {
		t.Fatalf("EditContent = %+v (%v)", ed, err)
	}
	st, err := os.Stat(secretFile)
	if err != nil || st.Mode().Perm() != 0o750 {
		t.Fatalf("mode changed: %v (%v)", st.Mode().Perm(), err)
	}
	if _, err := h.svc.EditContent(ctx, 1, 10, secretFile, "bad\x00text"); !errors.Is(err, ErrBinaryFile) {
		t.Fatalf("EditContent NUL = %v, want ErrBinaryFile", err)
	}
	if _, err := h.svc.EditContent(ctx, 1, 10, filepath.Join(h.workDir, "no-such-dir", "f.txt"), "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("EditContent missing parent = %v", err)
	}

	// Mkdir.
	subDir := filepath.Join(h.workDir, "sub")
	mk, err := h.svc.Mkdir(ctx, 1, 10, subDir)
	if err != nil || mk.Name != "sub" {
		t.Fatalf("Mkdir = %+v (%v)", mk, err)
	}
	if _, err := h.svc.Mkdir(ctx, 1, 10, subDir); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("Mkdir duplicate = %v", err)
	}

	// Rename.
	dstFile := filepath.Join(subDir, "moved.conf")
	if _, err := h.svc.Rename(ctx, 1, 10, secretFile, dstFile, false); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	// Rename overwrite check.
	if _, err := h.svc.Rename(ctx, 1, 10, filepath.Join(h.workDir, "u.txt"), dstFile, false); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("Rename no-overwrite = %v", err)
	}
	if _, err := h.svc.Rename(ctx, 1, 10, filepath.Join(h.workDir, "u.txt"), dstFile, true); err != nil {
		t.Fatalf("Rename overwrite: %v", err)
	}
	if _, err := h.svc.Rename(ctx, 1, 10, "/", dstFile, false); !errors.Is(err, ErrProtectedPath) {
		t.Fatalf("Rename root = %v", err)
	}

	// Audit must never contain edited text content.
	rawAudit, _ := json.Marshal(h.audit.all())
	if strings.Contains(string(rawAudit), "SECRET_TEXT_CONTENT") {
		t.Fatalf("audit leaked content: %s", rawAudit)
	}
}

func TestDeleteSafetySymlinksAndLimits(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// Root & system roots blocked.
	if _, err := h.svc.Delete(ctx, 1, 10, "/", false); !errors.Is(err, ErrProtectedPath) {
		t.Fatalf("delete / = %v", err)
	}
	for _, sysRoot := range []string{"/", "/etc", "/var", "/usr", "/home", "/tmp"} {
		if _, err := h.svc.Delete(ctx, 1, 10, sysRoot, true); !errors.Is(err, ErrProtectedPath) {
			t.Fatalf("recursive delete %s = %v, want ErrProtectedPath", sysRoot, err)
		}
	}

	// Non-empty directory with recursive=false -> ErrDirectoryNotEmpty.
	nonEmpty := filepath.Join(h.workDir, "nonempty")
	if err := os.Mkdir(nonEmpty, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmpty, "a.txt"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Delete(ctx, 1, 10, nonEmpty, false); !errors.Is(err, ErrDirectoryNotEmpty) {
		t.Fatalf("non-empty delete = %v", err)
	}

	// Symlink inside recursive delete target MUST NOT be followed!
	externalDir := filepath.Join(h.workDir, "external-keep")
	if err := os.Mkdir(externalDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keepFile := filepath.Join(externalDir, "precious.txt")
	if err := os.WriteFile(keepFile, []byte("precious"), 0o644); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(h.workDir, "victim")
	if err := os.Mkdir(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(externalDir, filepath.Join(victimDir, "link-to-external")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victimDir, "gone.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dres, err := h.svc.Delete(ctx, 1, 10, victimDir, true)
	if err != nil {
		t.Fatalf("Delete recursive: %v", err)
	}
	if dres.DeletedCount != 3 {
		t.Fatalf("DeletedCount = %d, want 3", dres.DeletedCount)
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("external symlink target was deleted or damaged: %v", err)
	}

	// Pre-plan > 1000 entries fails before deleting anything.
	overCountDir := filepath.Join(h.workDir, "overcount")
	if err := os.Mkdir(overCountDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1001; i++ {
		if err := os.WriteFile(filepath.Join(overCountDir, fmt.Sprintf("f%04d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.svc.Delete(ctx, 1, 10, overCountDir, true); !errors.Is(err, ErrDeleteLimitExceeded) {
		t.Fatalf("overcount delete = %v, want ErrDeleteLimitExceeded", err)
	}
	entries, err := os.ReadDir(overCountDir)
	if err != nil || len(entries) != 1001 {
		t.Fatalf("pre-plan delete deleted partial files: len=%d err=%v", len(entries), err)
	}

	// Pre-plan > 20 depth fails before deleting anything.
	deepDir := filepath.Join(h.workDir, "deep")
	cur := deepDir
	for i := 0; i <= 21; i++ {
		cur = filepath.Join(cur, fmt.Sprintf("d%d", i))
	}
	if err := os.MkdirAll(cur, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Delete(ctx, 1, 10, deepDir, true); !errors.Is(err, ErrDeleteLimitExceeded) {
		t.Fatalf("overdepth delete = %v, want ErrDeleteLimitExceeded", err)
	}
	if _, err := os.Stat(cur); err != nil {
		t.Fatalf("overdepth deleted partial dirs: %v", err)
	}
}

func TestWriteOperationsFailClosedOnAuditError(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.audit.err = errors.New("database busy")

	if _, err := h.svc.Mkdir(ctx, 1, 10, filepath.Join(h.workDir, "d")); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Mkdir audit fail = %v", err)
	}
	if _, err := h.svc.EditContent(ctx, 1, 10, filepath.Join(h.workDir, "e.txt"), "hi"); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Edit audit fail = %v", err)
	}
	if _, err := h.svc.Upload(ctx, 1, 10, h.workDir, "up.txt", false, strings.NewReader("hi")); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Upload audit fail = %v", err)
	}
}

func TestReadAndWriteTextFileSafetyAndConcurrency(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	confPath := filepath.Join(h.workDir, "app.conf")
	initial := "port = 8080\nenv = production\n"
	if err := os.WriteFile(confPath, []byte(initial), 0o640); err != nil {
		t.Fatal(err)
	}

	// Valid read returns content and 64-char sha256.
	loaded, err := h.svc.ReadTextFile(ctx, 1, 10, confPath)
	if err != nil {
		t.Fatalf("ReadTextFile: %v", err)
	}
	if loaded.Content != initial || loaded.Size != int64(len(initial)) || len(loaded.SHA256) != 64 {
		t.Fatalf("unexpected ReadTextFile result: %+v", loaded)
	}

	// > 1 MiB rejected on read and write.
	tooBigPath := filepath.Join(h.workDir, "oversize.log")
	if err := os.WriteFile(tooBigPath, bytes.Repeat([]byte("a"), MaxEditBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ReadTextFile(ctx, 1, 10, tooBigPath); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("ReadTextFile oversize = %v, want ErrFileTooLarge", err)
	}
	if _, err := h.svc.WriteTextFile(ctx, 1, 10, confPath, strings.Repeat("a", MaxEditBytes+1), loaded.SHA256, false); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("WriteTextFile oversize = %v, want ErrFileTooLarge", err)
	}

	// Binary (NUL) and invalid UTF-8 rejected on read and write.
	nulPath := filepath.Join(h.workDir, "nul.bin")
	if err := os.WriteFile(nulPath, []byte("abc\x00def"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ReadTextFile(ctx, 1, 10, nulPath); !errors.Is(err, ErrBinaryFile) {
		t.Fatalf("ReadTextFile NUL = %v, want ErrBinaryFile", err)
	}
	badUTF8Path := filepath.Join(h.workDir, "badutf8.bin")
	if err := os.WriteFile(badUTF8Path, []byte{0xff, 0xfe, 0x20}, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ReadTextFile(ctx, 1, 10, badUTF8Path); !errors.Is(err, ErrBinaryFile) {
		t.Fatalf("ReadTextFile invalid UTF-8 = %v, want ErrBinaryFile", err)
	}
	if _, err := h.svc.WriteTextFile(ctx, 1, 10, confPath, string([]byte{0xff, 0xfe}), loaded.SHA256, false); !errors.Is(err, ErrBinaryFile) {
		t.Fatalf("WriteTextFile invalid UTF-8 = %v, want ErrBinaryFile", err)
	}

	// Directory rejected.
	if _, err := h.svc.ReadTextFile(ctx, 1, 10, h.workDir); !errors.Is(err, ErrIsDirectory) {
		t.Fatalf("ReadTextFile dir = %v, want ErrIsDirectory", err)
	}

	// Optimistic concurrency: matching sha256 succeeds and preserves mode.
	saved, err := h.svc.WriteTextFile(ctx, 1, 10, confPath, "port = 9090\n", loaded.SHA256, false)
	if err != nil {
		t.Fatalf("WriteTextFile matching sha256: %v", err)
	}
	if saved.SHA256 == "" || saved.SHA256 == loaded.SHA256 {
		t.Fatalf("unexpected saved SHA256: %+v", saved)
	}
	st, err := os.Stat(confPath)
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("mode changed: %v (%v)", st.Mode().Perm(), err)
	}

	// Simulate external modification on disk -> stale sha256 returns ErrFileConflict without overwriting.
	if err := os.WriteFile(confPath, []byte("port = 7070\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.WriteTextFile(ctx, 1, 10, confPath, "MY_STALE_EDIT", saved.SHA256, false); !errors.Is(err, ErrFileConflict) {
		t.Fatalf("WriteTextFile stale sha256 = %v, want ErrFileConflict", err)
	}
	onDisk, err := os.ReadFile(confPath)
	if err != nil || string(onDisk) != "port = 7070\n" {
		t.Fatalf("conflict check overwrote disk file: %q (%v)", onDisk, err)
	}

	// Retry with force=true succeeds and records metadata-only files.edit audit without leaking content.
	forced, err := h.svc.WriteTextFile(ctx, 1, 10, confPath, "FORCED_SECRET_CONFIG=1\n", saved.SHA256, true)
	if err != nil {
		t.Fatalf("WriteTextFile force=true: %v", err)
	}
	if forced.Size != int64(len("FORCED_SECRET_CONFIG=1\n")) {
		t.Fatalf("unexpected forced size: %+v", forced)
	}
	events := h.audit.all()
	var sawEdit bool
	for _, ev := range events {
		if ev.Action == audit.ActionFilesEdit {
			sawEdit = true
		}
	}
	if !sawEdit {
		t.Fatalf("expected files.edit audit event, got %+v", events)
	}
	rawAudit, _ := json.Marshal(events)
	if strings.Contains(string(rawAudit), "FORCED_SECRET_CONFIG") {
		t.Fatalf("audit leaked edited content: %s", rawAudit)
	}
}

func TestWriteTextFileMode0600AndPreMutationFailClosedAudit(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	// New file written via WriteTextFile must be restricted to 0600.
	newSecretPath := filepath.Join(h.workDir, "new-secret.env")
	if _, err := h.svc.WriteTextFile(ctx, 1, 10, newSecretPath, "TOKEN=abc\n", "", false); err != nil {
		t.Fatalf("WriteTextFile new file: %v", err)
	}
	st, err := os.Stat(newSecretPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("new file mode = %o, want 0600", st.Mode().Perm())
	}

	// Failing audit store MUST abort BEFORE mutating remote filesystem (Upload, WriteTextFile, Mkdir, Rename, Delete).
	h.audit.err = errors.New("audit db down")
	defer func() { h.audit.err = nil }()

	if _, err := h.svc.Upload(ctx, 1, 10, h.workDir, "blocked.txt", false, strings.NewReader("nope")); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Upload audit fail = %v, want ErrAuditUnavailable", err)
	}
	if _, err := os.Stat(filepath.Join(h.workDir, "blocked.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Upload mutated disk despite pre-mutation audit failure: %v", err)
	}

	if _, err := h.svc.WriteTextFile(ctx, 1, 10, newSecretPath, "TAMPERED=1\n", "", true); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("WriteTextFile audit fail = %v, want ErrAuditUnavailable", err)
	}
	if raw, _ := os.ReadFile(newSecretPath); string(raw) != "TOKEN=abc\n" {
		t.Fatalf("WriteTextFile mutated disk despite audit failure: %q", string(raw))
	}

	blockedDir := filepath.Join(h.workDir, "blocked-dir")
	if _, err := h.svc.Mkdir(ctx, 1, 10, blockedDir); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Mkdir audit fail = %v, want ErrAuditUnavailable", err)
	}
	if _, err := os.Stat(blockedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Mkdir created directory despite audit failure: %v", err)
	}

	movedPath := filepath.Join(h.workDir, "moved-blocked.env")
	if _, err := h.svc.Rename(ctx, 1, 10, newSecretPath, movedPath, false); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Rename audit fail = %v, want ErrAuditUnavailable", err)
	}
	if _, err := os.Stat(movedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rename moved file despite audit failure: %v", err)
	}

	if _, err := h.svc.Delete(ctx, 1, 10, newSecretPath, false); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Delete audit fail = %v, want ErrAuditUnavailable", err)
	}
	if _, err := os.Stat(newSecretPath); err != nil {
		t.Fatalf("Delete removed file despite audit failure: %v", err)
	}
}
