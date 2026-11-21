package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/vault"
)

func TestBoundedWriterSegmentsAreStableAndAppendBounded(t *testing.T) {
	w := NewBoundedWriter(8)
	first := []byte("abcd")
	if n, err := w.Write(first); n != 4 || err != nil {
		t.Fatalf("write1 = %d, %v", n, err)
	}
	seg1 := w.Segment(0)
	if string(seg1) != "abcd" || cap(seg1) != len(seg1) {
		t.Fatalf("segment1 = %q cap=%d", seg1, cap(seg1))
	}

	mark := w.Mark()
	if mark != 4 {
		t.Fatalf("mark = %d, want 4", mark)
	}
	if n, err := w.Write([]byte("efgh")); n != 4 || err != nil {
		t.Fatalf("write2 = %d, %v", n, err)
	}
	seg2 := w.Segment(mark)
	if string(seg2) != "efgh" || cap(seg2) != len(seg2) {
		t.Fatalf("segment2 = %q cap=%d", seg2, cap(seg2))
	}
	if string(seg1) != "abcd" {
		t.Fatalf("segment1 mutated to %q", seg1)
	}

	appended := append(seg1, 'Z')
	if string(seg1) != "abcd" || string(appended) != "abcdZ" {
		t.Fatalf("append corrupted segment: seg=%q appended=%q", seg1, appended)
	}

	if n, err := w.Write([]byte("more")); n != 4 || err != nil {
		t.Fatalf("write3 = %d, %v", n, err)
	}
	if !w.Truncated() {
		t.Fatal("overflow did not set truncation")
	}
	if string(seg1) != "abcd" || string(seg2) != "efgh" {
		t.Fatalf("truncation mutated segments: %q %q", seg1, seg2)
	}
	if seg := w.Segment(w.Mark()); len(seg) != 0 {
		t.Fatalf("segment after truncation = %q, want empty", seg)
	}
}

func TestBoundedWriterEmptyWriteAtCapacity(t *testing.T) {
	w := NewBoundedWriter(4)
	if _, err := w.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if w.Truncated() {
		t.Fatal("exact fill must not truncate")
	}
	for _, empty := range [][]byte{nil, {}} {
		if n, err := w.Write(empty); n != 0 || err != nil {
			t.Fatalf("empty write = %d, %v", n, err)
		}
	}
	if w.Truncated() || w.Len() != 4 {
		t.Fatalf("empty write changed state: truncated=%v len=%d", w.Truncated(), w.Len())
	}
	if n, err := w.Write([]byte("x")); n != 1 || err != nil || !w.Truncated() {
		t.Fatalf("non-empty overflow = %d, %v, truncated=%v", n, err, w.Truncated())
	}
}

func testValidHostKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := cryptossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(key)))
}

func prerequisiteReason(t *testing.T, err error) SSHReason {
	t.Helper()
	var pf *PrerequisiteFailure
	if !errors.As(err, &pf) {
		t.Fatalf("error = %v (%T), want *PrerequisiteFailure", err, err)
	}
	return pf.Reason
}

func TestMonitorRequestPrerequisites(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _, _ := testVaultService(t)

	if _, err := svc.MonitorRequest(ctx, 999999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("missing server = %v, want ErrNoServer", err)
	}

	noKey, err := svc.Create(ctx, passwordCreate("monitor-no-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MonitorRequest(ctx, noKey.ID); prerequisiteReason(t, err) != ReasonHostKeyUntrusted {
		t.Fatalf("untrusted = %v", err)
	}

	badKey, err := svc.Create(ctx, passwordCreate("monitor-bad-key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetHostKey(ctx, badKey.ID, "not-a-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MonitorRequest(ctx, badKey.ID); prerequisiteReason(t, err) != ReasonHostKeyInvalid {
		t.Fatalf("invalid host key = %v", err)
	}

	noCred, err := svc.Create(ctx, CreateInput{
		Name: "monitor-no-cred", Hostname: "mnc.internal", Username: "root",
		AuthMethod: AuthMethodPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetHostKey(ctx, noCred.ID, testValidHostKey(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MonitorRequest(ctx, noCred.ID); prerequisiteReason(t, err) != ReasonCredentialMissing {
		t.Fatalf("missing credential = %v", err)
	}

	ready, err := svc.Create(ctx, passwordCreate("monitor-ready"))
	if err != nil {
		t.Fatal(err)
	}
	key := testValidHostKey(t)
	if err := store.SetHostKey(ctx, ready.ID, key); err != nil {
		t.Fatal(err)
	}
	req, err := svc.MonitorRequest(ctx, ready.ID)
	if err != nil {
		t.Fatalf("ready MonitorRequest: %v", err)
	}
	if req.Host != ready.Hostname || req.Username != ready.Username ||
		req.TrustedHostKey != key || req.Credential.Type != AuthMethodPassword {
		t.Fatalf("request = %+v", req)
	}
}

func TestMonitorRequestVaultFailures(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("monitor-vault"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetHostKey(ctx, created.ID, testValidHostKey(t)); err != nil {
		t.Fatal(err)
	}

	noVault := NewService(store, vault.New(nil), &fakeScanner{}, &fakeConnector{})
	if _, err := noVault.MonitorRequest(ctx, created.ID); prerequisiteReason(t, err) != ReasonCredentialInvalid {
		t.Fatalf("vault unavailable = %v", err)
	}

	otherVault := NewService(store, vault.New(bytes.Repeat([]byte("x"), 32)), &fakeScanner{}, &fakeConnector{})
	if _, err := otherVault.MonitorRequest(ctx, created.ID); prerequisiteReason(t, err) != ReasonCredentialInvalid {
		t.Fatalf("decrypt failure = %v", err)
	}
}
