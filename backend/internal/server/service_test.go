package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"suar/internal/audit"
	"suar/internal/vault"
)

// fakeScanner / fakeConnector drive every SSH outcome without a server.
type fakeScanner struct {
	result ScanResult
	err    error
	calls  int
}

func (f *fakeScanner) ScanHostKey(context.Context, TestRequest) (ScanResult, error) {
	f.calls++
	return f.result, f.err
}

type fakeConnector struct {
	result TestResult
	err    error
	calls  int
	last   TestRequest
}

func (f *fakeConnector) Test(_ context.Context, req TestRequest) (TestResult, error) {
	f.calls++
	f.last = req
	return f.result, f.err
}

// failingVault simulates a vault that errors mid-operation (neither
// available() nor a clean unavailable state).
type failingVault struct{}

func (failingVault) Available() bool { return true }
func (failingVault) Encrypt([]byte, []byte) (string, error) {
	return "", errors.New("disk failure")
}
func (failingVault) Decrypt(string, []byte) ([]byte, error) {
	return nil, ErrDecryptStub
}

// ErrDecryptStub is a distinct error for the failing vault.
var ErrDecryptStub = errors.New("stub decrypt failure")

func testVaultService(t *testing.T) (*Service, *Store, *fakeScanner, *fakeConnector, *vault.Vault) {
	t.Helper()
	store := testStore(t)
	v := vault.New([]byte(strings.Repeat("k", 32)))
	scanner := &fakeScanner{result: ScanResult{
		Reason:      ScanReasonFound,
		Key:         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample",
		KeyType:     "ssh-ed25519",
		Fingerprint: "SHA256:candidate",
	}}
	connector := &fakeConnector{}
	svc := NewService(store, v, scanner, connector)
	return svc, store, scanner, connector, v
}

func passwordCreate(name string) CreateInput {
	return CreateInput{
		Name: name, Hostname: name + ".internal", Username: "root",
		AuthMethod: AuthMethodPassword, Credential: CredentialInput{Password: "s3cret"},
	}
}

func TestCreateWithoutCredential(t *testing.T) {
	svc, store, _, _, _ := testVaultService(t)
	in := CreateInput{Name: "web-01", Hostname: "Web.internal", Username: "root", AuthMethod: AuthMethodSSHKey}
	created, err := svc.Create(context.Background(), in)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Normalization applied.
	if created.Hostname != "web.internal" {
		t.Fatalf("hostname not normalized: %q", created.Hostname)
	}
	if created.Port != DefaultPort {
		t.Fatalf("port = %d, want default %d", created.Port, DefaultPort)
	}
	if status := svc.CredentialStatus(created); status != CredentialUnset {
		t.Fatalf("credential status = %q, want unset", status)
	}
	got, _ := store.GetByID(context.Background(), created.ID)
	if got.HasCredential() {
		t.Fatal("credential stored without input")
	}
}

func TestCreateWithCredential(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _, v := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if svc.CredentialStatus(created) != CredentialOK {
		t.Fatalf("status = %q, want ok", svc.CredentialStatus(created))
	}
	// The ciphertext stays only in the domain value; the HTTP layer is
	// responsible for not serializing it (asserted in httpapi tests).
	if created.Credential == "" {
		t.Fatal("credential not stored in memory")
	}
	// The stored ciphertext decrypts only under the owning server's AAD.
	got, _ := store.GetByID(ctx, created.ID)
	plain, err := v.Decrypt(got.Credential, credentialAAD(got.ID))
	if err != nil {
		t.Fatalf("decrypt with own AAD: %v", err)
	}
	payload, err := Decode(plain)
	if err != nil || payload.Password != "s3cret" {
		t.Fatalf("payload roundtrip failed: %v", err)
	}
	if _, err := v.Decrypt(got.Credential, credentialAAD(got.ID+1)); !errors.Is(err, vault.ErrDecrypt) {
		t.Fatalf("cross-server AAD accepted: %v", err)
	}
}

func TestCreateCredentialMethodMismatch(t *testing.T) {
	svc, _, _, _, _ := testVaultService(t)
	in := passwordCreate("web-01")
	in.AuthMethod = AuthMethodSSHKey
	if _, err := svc.Create(context.Background(), in); !errors.Is(err, ErrAuthMethodMismatch) {
		t.Fatalf("err = %v, want ErrAuthMethodMismatch", err)
	}
}

func TestCreateBothCredentialFields(t *testing.T) {
	svc, _, _, _, _ := testVaultService(t)
	in := passwordCreate("web-01")
	in.Credential.PrivateKeyPEM = strings.Repeat("k", 120)
	if _, err := svc.Create(context.Background(), in); !errors.Is(err, ErrAuthMethodMismatch) {
		t.Fatalf("err = %v, want ErrAuthMethodMismatch", err)
	}
}

func TestCreateVaultUnavailable(t *testing.T) {
	store := testStore(t)
	unavailable := vault.New(nil)
	svc := NewService(store, unavailable, &fakeScanner{}, &fakeConnector{})
	_, err := svc.Create(context.Background(), passwordCreate("web-01"))
	if !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("err = %v, want ErrVaultUnavailable", err)
	}
	// Nothing persisted.
	servers, _ := store.List(context.Background())
	if len(servers) != 0 {
		t.Fatalf("%d rows persisted after vault failure", len(servers))
	}
	// Inventory management still works without the vault.
	if _, err := svc.Create(context.Background(), CreateInput{
		Name: "web-02", Hostname: "web-02.internal", Username: "root", AuthMethod: AuthMethodSSHKey,
	}); err != nil {
		t.Fatalf("inventory create without credential: %v", err)
	}
	if _, err := svc.Get(context.Background(), 1); err != nil {
		t.Fatalf("inventory read without vault: %v", err)
	}
}

func TestCreateEncryptFailureLeavesNoRow(t *testing.T) {
	store := testStore(t)
	svc := NewService(store, failingVault{}, &fakeScanner{}, &fakeConnector{})
	// A mid-operation vault failure is reported like any other vault
	// problem: credential operations are unavailable.
	_, err := svc.Create(context.Background(), passwordCreate("web-01"))
	if !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("err = %v, want ErrVaultUnavailable", err)
	}
	servers, _ := store.List(context.Background())
	if len(servers) != 0 {
		t.Fatalf("rollback failed: %d rows remain", len(servers))
	}
}

func TestCreateValidation(t *testing.T) {
	svc, _, _, _, _ := testVaultService(t)
	cases := map[string]CreateInput{
		"bad name":     {Name: "", Hostname: "h", Username: "u", AuthMethod: AuthMethodSSHKey},
		"long name":    {Name: strings.Repeat("x", 200), Hostname: "h", Username: "u", AuthMethod: AuthMethodSSHKey},
		"bad hostname": {Name: "n", Hostname: "http://x", Username: "u", AuthMethod: AuthMethodSSHKey},
		"bad port":     {Name: "n", Hostname: "h", Port: 70000, Username: "u", AuthMethod: AuthMethodSSHKey},
		"bad username": {Name: "n", Hostname: "h", Username: "ro ot", AuthMethod: AuthMethodSSHKey},
		"bad method":   {Name: "n", Hostname: "h", Username: "u", AuthMethod: "oauth"},
	}
	for name, in := range cases {
		if _, err := svc.Create(context.Background(), in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestCreateDuplicate(t *testing.T) {
	svc, _, _, _, _ := testVaultService(t)
	ctx := context.Background()
	if _, err := svc.Create(ctx, CreateInput{Name: "web-01", Hostname: "a.internal", Username: "u", AuthMethod: AuthMethodSSHKey}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(ctx, CreateInput{Name: "web-02", Hostname: "A.internal", Username: "u", AuthMethod: AuthMethodSSHKey})
	var dup ErrDuplicate
	if !errors.As(err, &dup) {
		t.Fatalf("err = %v, want ErrDuplicate (host case-insensitive)", err)
	}
}

func TestUpdateAuthMethodWithoutCredential(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	method := AuthMethodSSHKey
	if _, err := svc.Update(ctx, created.ID, UpdateInput{AuthMethod: &method}); !errors.Is(err, ErrAuthMethodMismatch) {
		t.Fatalf("err = %v, want ErrAuthMethodMismatch", err)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.AuthMethod != AuthMethodPassword {
		t.Fatalf("method changed to %q despite rejection", got.AuthMethod)
	}
}

func TestUpdateAuthMethodWithNewCredential(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _, v := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	method := AuthMethodSSHKey
	updated, err := svc.Update(ctx, created.ID, UpdateInput{
		AuthMethod: &method,
		Credential: &CredentialInput{PrivateKeyPEM: strings.Repeat("k", 120)},
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.AuthMethod != AuthMethodSSHKey {
		t.Fatalf("method = %q, want ssh_key", updated.AuthMethod)
	}
	got, _ := store.GetByID(ctx, created.ID)
	plain, err := v.Decrypt(got.Credential, credentialAAD(got.ID))
	if err != nil {
		t.Fatalf("re-encrypted credential undecryptable: %v", err)
	}
	if p, _ := Decode(plain); p.AuthMethod() != AuthMethodSSHKey {
		t.Fatalf("stored payload type = %q", p.AuthMethod())
	}
}

func TestUpdateCredentialWithContradictingMethod(t *testing.T) {
	svc, _, _, _, _ := testVaultService(t)
	created, err := svc.Create(context.Background(), passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	method := AuthMethodSSHKey
	_, err = svc.Update(context.Background(), created.ID, UpdateInput{
		AuthMethod: &method,
		Credential: &CredentialInput{Password: "newpass"},
	})
	if !errors.Is(err, ErrAuthMethodMismatch) {
		t.Fatalf("err = %v, want ErrAuthMethodMismatch", err)
	}
}

func TestUpdateReplaceCredential(t *testing.T) {
	ctx := context.Background()
	svc, store, _, _, v := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := svc.Update(ctx, created.ID, UpdateInput{
		Credential: &CredentialInput{Password: "newpass"},
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if svc.CredentialStatus(updated) != CredentialOK {
		t.Fatalf("status = %q", svc.CredentialStatus(updated))
	}
	got, _ := store.GetByID(ctx, created.ID)
	plain, err := v.Decrypt(got.Credential, credentialAAD(got.ID))
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := Decode(plain); p.Password != "newpass" {
		t.Fatalf("replacement not stored")
	}
}

func TestUpdateVaultUnavailable(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	// Create with a good vault, then swap to a broken one (simulates key
	// loss at runtime).
	good := vault.New([]byte(strings.Repeat("k", 32)))
	scanner := &fakeScanner{}
	connector := &fakeConnector{}
	svc := NewService(store, good, scanner, connector)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	svc.vault = vault.New(nil)

	// Metadata-only update still works.
	name := "renamed"
	if _, err := svc.Update(ctx, created.ID, UpdateInput{Name: &name}); err != nil {
		t.Fatalf("metadata update with vault down: %v", err)
	}
	// Credential replacement fails with 503 semantics.
	_, err = svc.Update(ctx, created.ID, UpdateInput{
		Credential: &CredentialInput{Password: "x"},
	})
	if !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("err = %v, want ErrVaultUnavailable", err)
	}
}

func TestCredentialStatusUnavailable(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)
	good := vault.New([]byte(strings.Repeat("k", 32)))
	svc := NewService(store, good, &fakeScanner{}, &fakeConnector{})
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	// Key change: every decrypt fails → unavailable.
	svc.vault = vault.New([]byte(strings.Repeat("z", 32)))
	if status := svc.CredentialStatus(created); status != CredentialUnavailable {
		t.Fatalf("status = %q, want unavailable", status)
	}
	// Inventory stays readable.
	if _, err := svc.Get(ctx, created.ID); err != nil {
		t.Fatalf("read with changed key: %v", err)
	}
}

func TestCredentialStatusUnsetWhenNoVault(t *testing.T) {
	store := testStore(t)
	svc := NewService(store, vault.New(nil), &fakeScanner{}, &fakeConnector{})
	created, err := svc.Create(context.Background(), CreateInput{
		Name: "web-01", Hostname: "web-01.internal", Username: "u", AuthMethod: AuthMethodSSHKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if status := svc.CredentialStatus(created); status != CredentialUnset {
		t.Fatalf("status = %q, want unset", status)
	}
}

func TestTestFlowOutcomes(t *testing.T) {
	ctx := context.Background()
	svc, store, _, connector, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted host key: outcome, no SSH attempt.
	connector.calls = 0
	_, res, err := svc.Test(ctx, created.ID)
	if err != nil || res.Reason != OutcomeKeyUntrusted || connector.calls != 0 {
		t.Fatalf("untrusted: res=%+v err=%v calls=%d", res, err, connector.calls)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.Status != StatusUnreachable {
		t.Fatalf("status = %q, want unreachable", got.Status)
	}

	// Trust, then missing credential cannot happen (we created one), so
	// force the unset case on a second server.
	svc2, _, _, _, _ := testVaultService(t)
	bare, err := svc2.Create(ctx, CreateInput{
		Name: "bare", Hostname: "bare.internal", Username: "u", AuthMethod: AuthMethodSSHKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.TrustHostKey(ctx, bare.ID, "SHA256:candidate"); err != nil {
		t.Fatal(err)
	}
	_, res, err = svc2.Test(ctx, bare.ID)
	if err != nil || res.Reason != OutcomeCredentialMiss {
		t.Fatalf("credential_missing: res=%+v err=%v", res, err)
	}

	// Vault unavailable with stored credential → error (503 upstream).
	if _, err := svc.TrustHostKey(ctx, created.ID, "SHA256:candidate"); err != nil {
		t.Fatal(err)
	}
	svc.vault = vault.New(nil)
	_, _, err = svc.Test(ctx, created.ID)
	if !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("vault down: err = %v", err)
	}
}

func TestTestConnectedRecordsEverything(t *testing.T) {
	ctx := context.Background()
	svc, store, _, connector, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TrustHostKey(ctx, created.ID, "SHA256:candidate"); err != nil {
		t.Fatal(err)
	}
	connector.result = TestResult{
		Reachable: true, Reason: OutcomeConnected,
		System:       SystemInfo{OS: "fedora", Kernel: "6.12", Arch: "x86_64", Hostname: "srv1"},
		Capabilities: []Capability{{Capability: "systemctl", Available: true}},
	}
	_, res, err := svc.Test(ctx, created.ID)
	if err != nil || !res.Reachable {
		t.Fatalf("connected: res=%+v err=%v", res, err)
	}
	// Request carried decrypted credential and trusted key.
	if connector.last.TrustedHostKey == "" || connector.last.Credential.Password != "s3cret" {
		t.Fatalf("connector request incomplete: %+v", connector.last)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.Status != StatusReachable || got.OS != "fedora" || got.RemoteHostname != "srv1" {
		t.Fatalf("connectivity not recorded: %+v", got)
	}
	caps, _ := svc.Capabilities(ctx, created.ID)
	if len(caps) != 1 || caps[0].Capability != "systemctl" || !caps[0].Available {
		t.Fatalf("capabilities not saved: %+v", caps)
	}
}

func TestTestFailedOutcomeRecorded(t *testing.T) {
	ctx := context.Background()
	svc, store, _, connector, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TrustHostKey(ctx, created.ID, "SHA256:candidate"); err != nil {
		t.Fatal(err)
	}
	connector.result = TestResult{Reachable: false, Reason: OutcomeUnreachable}
	_, res, err := svc.Test(ctx, created.ID)
	if err != nil || res.Reason != OutcomeUnreachable || res.Reachable {
		t.Fatalf("unreachable: res=%+v err=%v", res, err)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.Status != StatusUnreachable {
		t.Fatalf("status = %q", got.Status)
	}
	caps, _ := svc.Capabilities(ctx, created.ID)
	if len(caps) != 0 {
		t.Fatalf("failed attempt overwrote capabilities: %+v", caps)
	}
}

func TestTestConnectorError(t *testing.T) {
	// Connector errors (never SSH outcomes) surface as errors; the
	// transport maps them to 500.
	ctx := context.Background()
	svc, _, _, connector, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.TrustHostKey(ctx, created.ID, "SHA256:candidate"); err != nil {
		t.Fatal(err)
	}
	connector.err = errors.New("internal ssh failure")
	if _, _, err := svc.Test(ctx, created.ID); err == nil {
		t.Fatal("connector error swallowed")
	}
}

func TestTrustFlow(t *testing.T) {
	ctx := context.Background()
	svc, store, scanner, _, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}

	// Scan returns the candidate without touching the DB.
	res, err := svc.ScanHostKey(ctx, created.ID)
	if err != nil || res.Fingerprint != "SHA256:candidate" {
		t.Fatalf("ScanHostKey: %+v %v", res, err)
	}
	if scanner.calls != 1 {
		t.Fatalf("scan calls = %d", scanner.calls)
	}

	// Mismatched operator fingerprint → conflict, nothing stored.
	if _, err := svc.TrustHostKey(ctx, created.ID, "SHA256:wrong"); !errors.Is(err, ErrFingerprintConflict) {
		t.Fatalf("err = %v, want ErrFingerprintConflict", err)
	}
	got, _ := store.GetByID(ctx, created.ID)
	if got.IsTrusted() {
		t.Fatal("trust stored despite conflict")
	}

	// Matching fingerprint stores the wire key.
	if _, err := svc.TrustHostKey(ctx, created.ID, "SHA256:candidate"); err != nil {
		t.Fatalf("TrustHostKey: %v", err)
	}
	got, _ = store.GetByID(ctx, created.ID)
	if got.HostKey != scanner.result.Key || got.HostKeyAdded.IsZero() {
		t.Fatalf("trust not stored correctly: key=%q added=%v", got.HostKey, got.HostKeyAdded)
	}

	// Revocation clears it.
	if _, err := svc.RevokeHostKey(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = store.GetByID(ctx, created.ID)
	if got.IsTrusted() {
		t.Fatal("revocation failed")
	}

	// Empty fingerprint rejected.
	if _, err := svc.TrustHostKey(ctx, created.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty fingerprint: err = %v", err)
	}
}

func TestTrustScanError(t *testing.T) {
	svc, _, scanner, _, _ := testVaultService(t)
	created, err := svc.Create(context.Background(), passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	scanner.err = errors.New("network down")
	if _, err := svc.ScanHostKey(context.Background(), created.ID); err == nil {
		t.Fatal("scan error swallowed")
	}
	if _, err := svc.TrustHostKey(context.Background(), created.ID, "SHA256:candidate"); err == nil {
		t.Fatal("trust with failing scan accepted")
	}
}

func TestGetListDeleteAndMissing(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	list, err := svc.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "web-01" {
		t.Fatalf("List: %+v %v", list, err)
	}
	if _, err := svc.Get(ctx, 999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("err = %v, want ErrNoServer", err)
	}
	if _, _, err := svc.Test(ctx, 999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("test missing: err = %v", err)
	}
	if _, err := svc.ScanHostKey(ctx, 999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("scan missing: err = %v", err)
	}
	if _, err := svc.TrustHostKey(ctx, 999, "SHA256:candidate"); !errors.Is(err, ErrNoServer) {
		t.Fatalf("trust missing: err = %v", err)
	}
	if _, err := svc.Capabilities(ctx, 999); !errors.Is(err, ErrNoServer) {
		t.Fatalf("capabilities missing: err = %v", err)
	}
	if err := svc.Delete(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(ctx, created.ID); !errors.Is(err, ErrNoServer) {
		t.Fatalf("double delete: err = %v", err)
	}
}

func TestUpdateValidationErrors(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _ := testVaultService(t)
	created, err := svc.Create(ctx, passwordCreate("web-01"))
	if err != nil {
		t.Fatal(err)
	}
	bad := "http://evil"
	if _, err := svc.Update(ctx, created.ID, UpdateInput{Hostname: &bad}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad hostname: err = %v", err)
	}
	badPort := 0 // sentinel: zero means "default", so use an out-of-range value
	badPort = 70001
	if _, err := svc.Update(ctx, created.ID, UpdateInput{Port: &badPort}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad port: err = %v", err)
	}
	empty := ""
	if _, err := svc.Update(ctx, created.ID, UpdateInput{Name: &empty}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty name: err = %v", err)
	}
}

type fakeServerAudit struct {
	events []audit.Event
}

func (f *fakeServerAudit) Insert(_ context.Context, e audit.Event) error {
	f.events = append(f.events, e)
	return nil
}

func TestServerServiceJumpHostValidationAndAudit(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, _ := testVaultService(t)
	aud := &fakeServerAudit{}
	svc.SetAuditWriter(aud)

	bastion, err := svc.Create(ctx, CreateInput{
		Name: "bastion-1", Hostname: "bastion.internal", Port: 22, Username: "ops",
		AuthMethod: AuthMethodPassword, Credential: CredentialInput{Password: "pw-bastion"},
	})
	if err != nil {
		t.Fatalf("Create bastion: %v", err)
	}
	extra, err := svc.Create(ctx, CreateInput{
		Name: "bastion-2", Hostname: "bastion2.internal", Port: 22, Username: "ops",
		AuthMethod: AuthMethodPassword, Credential: CredentialInput{Password: "pw-bastion2"},
	})
	if err != nil {
		t.Fatalf("Create extra: %v", err)
	}

	if _, err := svc.Update(ctx, bastion.ID, UpdateInput{
		JumpHostIDSet: true,
		JumpHostID:    &bastion.ID,
	}); !errors.Is(err, ErrJumpHostSelf) {
		t.Fatalf("self jump host err = %v, want ErrJumpHostSelf", err)
	}

	missingID := int64(999999)
	if _, err := svc.Create(ctx, CreateInput{
		Name: "bad-ref", Hostname: "bad.internal", Port: 22, Username: "ops",
		AuthMethod: AuthMethodPassword, JumpHostID: &missingID,
	}); !errors.Is(err, ErrJumpHostNotFound) {
		t.Fatalf("missing jump host err = %v, want ErrJumpHostNotFound", err)
	}

	target, err := svc.Create(ctx, CreateInput{
		Name: "priv-1", Hostname: "10.0.1.50", Port: 22, Username: "ubuntu",
		AuthMethod: AuthMethodPassword, JumpHostID: &bastion.ID,
		Credential: CredentialInput{Password: "pw-priv"},
	})
	if err != nil {
		t.Fatalf("Create target: %v", err)
	}
	if target.JumpHostID == nil || *target.JumpHostID != bastion.ID || target.JumpHostName != "bastion-1" {
		t.Fatalf("target jump host = (%v, %q), want (%d, bastion-1)", target.JumpHostID, target.JumpHostName, bastion.ID)
	}
	if len(aud.events) != 1 || aud.events[0].Action != audit.ActionServerJumpHostUpdated {
		t.Fatalf("audit events = %+v, want 1 ActionServerJumpHostUpdated", aud.events)
	}

	// v1.7.0: multi-hop chains are supported as an explicit flat chain.
	hop2, err := svc.Create(ctx, CreateInput{
		Name: "hop-2", Hostname: "10.0.2.50", Port: 22, Username: "ubuntu",
		AuthMethod:  AuthMethodPassword,
		JumpHostIDs: []int64{bastion.ID, target.ID},
	})
	if err != nil {
		t.Fatalf("2-hop create: %v", err)
	}
	if len(hop2.JumpHostIDs) != 2 || hop2.JumpHostIDs[0] != bastion.ID || hop2.JumpHostIDs[1] != target.ID {
		t.Fatalf("hop-2 chain = %v, want [%d %d]", hop2.JumpHostIDs, bastion.ID, target.ID)
	}
	if hop2.JumpHostID == nil || *hop2.JumpHostID != bastion.ID {
		t.Fatalf("hop-2 legacy jump host = %v, want %d", hop2.JumpHostID, bastion.ID)
	}

	// A flat chain is not expanded recursively: target may itself use a jump
	// host while still serving as hop 2 for another server.
	if _, err := svc.Update(ctx, bastion.ID, UpdateInput{
		JumpHostIDSet: true,
		JumpHostID:    &extra.ID,
	}); err != nil {
		t.Fatalf("bastion chain update err = %v, want nil (flat chain)", err)
	}
	reloaded, err := svc.Get(ctx, hop2.ID)
	if err != nil {
		t.Fatalf("Get hop-2: %v", err)
	}
	if len(reloaded.JumpHostIDs) != 2 || reloaded.JumpHostIDs[0] != bastion.ID || reloaded.JumpHostIDs[1] != target.ID {
		t.Fatalf("hop-2 chain after bastion update = %v, want [%d %d]", reloaded.JumpHostIDs, bastion.ID, target.ID)
	}

	err = svc.Delete(ctx, bastion.ID)
	var inUse *JumpHostInUseError
	// Both priv-1 (legacy column) and hop-2 (chain hop 1) reference bastion.
	if !errors.As(err, &inUse) || len(inUse.Dependents) != 2 {
		t.Fatalf("Delete bastion err = %v, want *JumpHostInUseError with 2 dependents", err)
	}

	if _, err := svc.MonitorRequest(ctx, target.ID); err == nil {
		t.Fatal("MonitorRequest succeeded with untrusted target/bastion")
	}

	cleared, err := svc.Update(ctx, target.ID, UpdateInput{
		JumpHostIDSet: true,
		JumpHostID:    nil,
	})
	if err != nil {
		t.Fatalf("clear jump host: %v", err)
	}
	if cleared.JumpHostID != nil || cleared.JumpHostName != "" {
		t.Fatalf("cleared jump host = (%v, %q), want nil", cleared.JumpHostID, cleared.JumpHostName)
	}
	if err := svc.Delete(ctx, hop2.ID); err != nil {
		t.Fatalf("Delete hop-2: %v", err)
	}
	if err := svc.Delete(ctx, target.ID); err != nil {
		t.Fatalf("Delete target: %v", err)
	}
	if err := svc.Delete(ctx, bastion.ID); err != nil {
		t.Fatalf("Delete bastion after clearing: %v", err)
	}
}
