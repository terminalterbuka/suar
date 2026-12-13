package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"suar/internal/audit"
	"suar/internal/vault"
)

func insertSSHKeyTestUser(t *testing.T, db *sql.DB, username string) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(
		`INSERT INTO users (username, password_hash, role) VALUES ($1, 'hash', 'admin') RETURNING id`,
		username,
	).Scan(&id); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id
}

func testRSAPrivateKeyPEM(t *testing.T, passphrase string) (string, NormalizedSSHKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = cryptossh.MarshalPrivateKeyWithPassphrase(priv, "rsa-test", []byte(passphrase))
	} else {
		block, err = cryptossh.MarshalPrivateKey(priv, "rsa-test")
	}
	if err != nil {
		t.Fatalf("marshal rsa key: %v", err)
	}
	pub, err := cryptossh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("rsa public key: %v", err)
	}
	return string(pem.EncodeToMemory(block)), NormalizedSSHKey{
		KeyType:           pub.Type(),
		PublicKey:         strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(pub))),
		FingerprintSHA256: cryptossh.FingerprintSHA256(pub),
	}
}

func testEd25519PrivateKeyPEM(t *testing.T, passphrase string) (string, NormalizedSSHKey) {
	t.Helper()
	privPEM, norm, err := GenerateEd25519Key("ed-test", passphrase)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return privPEM, norm
}

type failingSSHKeyAuditWriter struct {
	err error
}

func (f failingSSHKeyAuditWriter) InsertTx(context.Context, *sql.Tx, audit.Event) error {
	return f.err
}

func TestSSHKeyParseAndGenerate(t *testing.T) {
	edPEM, edWant := testEd25519PrivateKeyPEM(t, "")
	gotEd, err := ParseAndNormalizePrivateKey(edPEM, "")
	if err != nil {
		t.Fatalf("ParseAndNormalizePrivateKey(ed25519): %v", err)
	}
	if gotEd != edWant || gotEd.KeyType != "ssh-ed25519" || !strings.HasPrefix(gotEd.FingerprintSHA256, "SHA256:") {
		t.Fatalf("normalized ed25519 = %+v, want %+v", gotEd, edWant)
	}

	rsaPEM, rsaWant := testRSAPrivateKeyPEM(t, "")
	gotRSA, err := ParseAndNormalizePrivateKey(rsaPEM, "")
	if err != nil {
		t.Fatalf("ParseAndNormalizePrivateKey(rsa): %v", err)
	}
	if gotRSA != rsaWant || gotRSA.KeyType != "ssh-rsa" {
		t.Fatalf("normalized rsa = %+v, want %+v", gotRSA, rsaWant)
	}

	encPEM, encWant := testEd25519PrivateKeyPEM(t, "correct-passphrase")
	gotEnc, err := ParseAndNormalizePrivateKey(encPEM, "correct-passphrase")
	if err != nil {
		t.Fatalf("ParseAndNormalizePrivateKey(encrypted): %v", err)
	}
	if gotEnc != encWant {
		t.Fatalf("normalized encrypted = %+v, want %+v", gotEnc, encWant)
	}

	if _, err := ParseAndNormalizePrivateKey(encPEM, ""); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("missing passphrase err = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := ParseAndNormalizePrivateKey(encPEM, "wrong-passphrase"); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("wrong passphrase err = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := ParseAndNormalizePrivateKey("not-a-pem-key", ""); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("invalid pem err = %v, want ErrInvalidPrivateKey", err)
	}
	if _, err := ParseAndNormalizePrivateKey("   ", ""); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("empty pem err = %v, want ErrInvalidPrivateKey", err)
	}
}

func TestSSHKeyServiceLifecycleAndAudit(t *testing.T) {
	ctx := context.Background()
	db, store := testDB(t)
	v := vault.New([]byte(strings.Repeat("v", 32)))
	auditStore := audit.NewStore(db)
	svc := NewSSHKeyService(store, v, auditStore)
	srvSvc := NewService(store, v, &fakeScanner{}, &fakeConnector{})
	actorID := insertSSHKeyTestUser(t, db, "key-admin")

	rsaPEM, rsaNorm := testRSAPrivateKeyPEM(t, "")
	passphrase := "top-secret-passphrase-123"
	edEncPEM, edEncNorm := testEd25519PrivateKeyPEM(t, passphrase)

	// Import plain RSA key.
	importedPlain, err := svc.Create(ctx, actorID, CreateSSHKeyInput{
		Name:        "  Prod Bastion Key  ",
		Description: "  Primary deploy key  ",
		PrivateKey:  rsaPEM,
	})
	if err != nil {
		t.Fatalf("Create plain: %v", err)
	}
	if importedPlain.Name != "Prod Bastion Key" || importedPlain.Description != "Primary deploy key" ||
		importedPlain.KeyType != rsaNorm.KeyType || importedPlain.FingerprintSHA256 != rsaNorm.FingerprintSHA256 ||
		importedPlain.PublicKey != rsaNorm.PublicKey || importedPlain.HasPassphrase {
		t.Fatalf("importedPlain = %+v", importedPlain)
	}

	// Import passphrase-protected Ed25519 key.
	importedEnc, err := svc.Create(ctx, actorID, CreateSSHKeyInput{
		Name:       "Alpha Encrypted Key",
		PrivateKey: edEncPEM,
		Passphrase: passphrase,
	})
	if err != nil {
		t.Fatalf("Create encrypted: %v", err)
	}
	if !importedEnc.HasPassphrase || importedEnc.FingerprintSHA256 != edEncNorm.FingerprintSHA256 {
		t.Fatalf("importedEnc = %+v", importedEnc)
	}

	// Generate Ed25519 key.
	genKey, err := svc.Generate(ctx, actorID, GenerateSSHKeyInput{
		Name:        "Generated Ops Key",
		Description: "Rotated monthly",
		Passphrase:  "gen-passphrase",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if genKey.KeyType != "ssh-ed25519" || !genKey.HasPassphrase || !strings.HasPrefix(genKey.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("genKey = %+v", genKey)
	}

	// Duplicate name (case-insensitive) -> ErrDuplicate.
	_, err = svc.Create(ctx, actorID, CreateSSHKeyInput{
		Name:       "prod bastion key",
		PrivateKey: rsaPEM,
	})
	var dup ErrDuplicate
	if !errors.As(err, &dup) {
		t.Fatalf("duplicate create err = %v, want ErrDuplicate", err)
	}

	// List ordered by LOWER(name).
	list, err := svc.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 3 || list[0].Name != "Alpha Encrypted Key" || list[1].Name != "Generated Ops Key" || list[2].Name != "Prod Bastion Key" {
		t.Fatalf("unexpected list order: %+v", list)
	}

	// Update name and description; duplicate name rejected.
	newName := "Beta Key"
	newDesc := "Updated description"
	updated, err := svc.Update(ctx, actorID, importedEnc.ID, UpdateSSHKeyInput{
		Name:        &newName,
		Description: &newDesc,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Name != newName || updated.Description != newDesc {
		t.Fatalf("updated = %+v", updated)
	}
	dupName := "GENERATED OPS KEY"
	if _, err := svc.Update(ctx, actorID, importedEnc.ID, UpdateSSHKeyInput{Name: &dupName}); !errors.As(err, &dup) {
		t.Fatalf("duplicate update err = %v, want ErrDuplicate", err)
	}

	// Attach two servers to importedPlain and verify Get detail + Delete ErrSSHKeyInUse.
	s1, err := srvSvc.Create(ctx, CreateInput{
		Name:       "app-01",
		Hostname:   "app-01.internal",
		Username:   "deploy",
		AuthMethod: AuthMethodVaultKey,
		Credential: CredentialInput{SSHKeyID: &importedPlain.ID},
	})
	if err != nil {
		t.Fatalf("Create server s1: %v", err)
	}
	s2, err := srvSvc.Create(ctx, CreateInput{
		Name:       "app-02",
		Hostname:   "app-02.internal",
		Username:   "deploy",
		AuthMethod: AuthMethodVaultKey,
		Credential: CredentialInput{SSHKeyID: &importedPlain.ID},
	})
	if err != nil {
		t.Fatalf("Create server s2: %v", err)
	}

	detail, err := svc.Get(ctx, importedPlain.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if detail.AttachedServerCount != 2 || len(detail.AttachedServers) != 2 ||
		detail.AttachedServers[0].ID != s1.ID || detail.AttachedServers[0].Host != "app-01.internal" ||
		detail.AttachedServers[1].ID != s2.ID {
		t.Fatalf("detail = %+v", detail)
	}

	// Delete while attached -> ErrSSHKeyInUse.
	if err := svc.Delete(ctx, actorID, importedPlain.ID); !errors.Is(err, ErrSSHKeyInUse) {
		t.Fatalf("Delete in-use err = %v, want ErrSSHKeyInUse", err)
	}

	// Rotate (generate) while attached -> preserves ID, updates fingerprint & public key.
	rotatedGen, err := svc.Rotate(ctx, actorID, importedPlain.ID, RotateSSHKeyInput{
		Mode:       RotateSSHKeyModeGenerate,
		Passphrase: "rotated-gen-passphrase",
	})
	if err != nil {
		t.Fatalf("Rotate(generate): %v", err)
	}
	if rotatedGen.ID != importedPlain.ID || rotatedGen.FingerprintSHA256 == importedPlain.FingerprintSHA256 ||
		rotatedGen.KeyType != "ssh-ed25519" || !rotatedGen.HasPassphrase || rotatedGen.AttachedServerCount != 2 {
		t.Fatalf("rotatedGen = %+v", rotatedGen)
	}

	// Rotate (import) with new plain key.
	newEdPEM, newEdNorm := testEd25519PrivateKeyPEM(t, "")
	rotatedImp, err := svc.Rotate(ctx, actorID, importedPlain.ID, RotateSSHKeyInput{
		Mode:       RotateSSHKeyModeImport,
		PrivateKey: newEdPEM,
	})
	if err != nil {
		t.Fatalf("Rotate(import): %v", err)
	}
	if rotatedImp.FingerprintSHA256 != newEdNorm.FingerprintSHA256 || rotatedImp.HasPassphrase || rotatedImp.AttachedServerCount != 2 {
		t.Fatalf("rotatedImp = %+v", rotatedImp)
	}

	// Detach both servers, then Delete succeeds.
	pwMethod := AuthMethodPassword
	for _, srvID := range []int64{s1.ID, s2.ID} {
		if _, err := srvSvc.Update(ctx, srvID, UpdateInput{
			AuthMethod: &pwMethod,
			Credential: &CredentialInput{Password: "fallback-pw"},
		}); err != nil {
			t.Fatalf("detach server %d: %v", srvID, err)
		}
	}
	if err := svc.Delete(ctx, actorID, importedPlain.ID); err != nil {
		t.Fatalf("Delete after detach: %v", err)
	}
	if _, err := svc.Get(ctx, importedPlain.ID); !errors.Is(err, ErrSSHKeyNotFound) {
		t.Fatalf("Get deleted err = %v, want ErrSSHKeyNotFound", err)
	}

	// Verify audit_events rows exist and never contain secrets.
	rows, err := db.QueryContext(ctx, `SELECT action, COALESCE(metadata::text, '') FROM audit_events ORDER BY id ASC`)
	if err != nil {
		t.Fatalf("query audit_events: %v", err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var action, meta string
		if err := rows.Scan(&action, &meta); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, action)
		for _, secret := range []string{"BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY", passphrase, "gen-passphrase", "rotated-gen-passphrase"} {
			if strings.Contains(meta, secret) {
				t.Fatalf("audit metadata for %s leaked secret %q: %s", action, secret, meta)
			}
		}
	}
	wantActions := []string{
		audit.ActionSSHKeyCreated,
		audit.ActionSSHKeyCreated,
		audit.ActionSSHKeyGenerated,
		audit.ActionSSHKeyUpdated,
		audit.ActionSSHKeyRotated,
		audit.ActionSSHKeyRotated,
		audit.ActionSSHKeyDeleted,
	}
	if len(actions) != len(wantActions) {
		t.Fatalf("audit actions = %v, want %v", actions, wantActions)
	}
	for i := range wantActions {
		if actions[i] != wantActions[i] {
			t.Fatalf("audit actions = %v, want %v", actions, wantActions)
		}
	}
}

func TestSSHKeyServiceFailClosedAuditAndVault(t *testing.T) {
	ctx := context.Background()
	db, store := testDB(t)
	v := vault.New([]byte(strings.Repeat("v", 32)))
	actorID := insertSSHKeyTestUser(t, db, "fail-admin")
	pemStr, _ := testEd25519PrivateKeyPEM(t, "")

	// Failing audit writer rolls back Create and Generate.
	badAuditSvc := NewSSHKeyService(store, v, failingSSHKeyAuditWriter{err: errors.New("audit down")})
	if _, err := badAuditSvc.Create(ctx, actorID, CreateSSHKeyInput{Name: "k1", PrivateKey: pemStr}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Create with failing audit err = %v, want ErrAuditUnavailable", err)
	}
	if _, err := badAuditSvc.Generate(ctx, actorID, GenerateSSHKeyInput{Name: "k2"}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Generate with failing audit err = %v, want ErrAuditUnavailable", err)
	}
	keys, _ := badAuditSvc.List(ctx)
	if len(keys) != 0 {
		t.Fatalf("failed audit left %d keys persisted", len(keys))
	}

	// Create one valid key, then test fail-closed Update/Rotate/Delete on failing audit.
	goodSvc := NewSSHKeyService(store, v, audit.NewStore(db))
	k, err := goodSvc.Generate(ctx, actorID, GenerateSSHKeyInput{Name: "persistent-key"})
	if err != nil {
		t.Fatal(err)
	}

	newName := "should-not-stick"
	if _, err := badAuditSvc.Update(ctx, actorID, k.ID, UpdateSSHKeyInput{Name: &newName}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Update failing audit err = %v, want ErrAuditUnavailable", err)
	}
	if _, err := badAuditSvc.Rotate(ctx, actorID, k.ID, RotateSSHKeyInput{Mode: RotateSSHKeyModeGenerate}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Rotate failing audit err = %v, want ErrAuditUnavailable", err)
	}
	if err := badAuditSvc.Delete(ctx, actorID, k.ID); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("Delete failing audit err = %v, want ErrAuditUnavailable", err)
	}
	detail, err := goodSvc.Get(ctx, k.ID)
	if err != nil || detail.Name != "persistent-key" || detail.FingerprintSHA256 != k.FingerprintSHA256 {
		t.Fatalf("key mutated despite audit failure: %+v %v", detail, err)
	}

	// Vault unavailable rejects Create, Generate, Rotate without DB mutation.
	noVaultSvc := NewSSHKeyService(store, vault.New(nil), audit.NewStore(db))
	if _, err := noVaultSvc.Create(ctx, actorID, CreateSSHKeyInput{Name: "k3", PrivateKey: pemStr}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("Create no vault err = %v, want ErrVaultUnavailable", err)
	}
	if _, err := noVaultSvc.Generate(ctx, actorID, GenerateSSHKeyInput{Name: "k4"}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("Generate no vault err = %v, want ErrVaultUnavailable", err)
	}
	if _, err := noVaultSvc.Rotate(ctx, actorID, k.ID, RotateSSHKeyInput{Mode: RotateSSHKeyModeGenerate}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("Rotate no vault err = %v, want ErrVaultUnavailable", err)
	}
}

func TestVaultKeyCredentialResolutionAndRotation(t *testing.T) {
	ctx := context.Background()
	db, store := testDB(t)
	v := vault.New([]byte(strings.Repeat("z", 32)))
	scanner := &fakeScanner{result: ScanResult{
		Reason:      ScanReasonFound,
		Key:         mustAuthorizedKey(t),
		KeyType:     "ssh-ed25519",
		Fingerprint: "SHA256:host",
	}}
	connector := &fakeConnector{result: TestResult{Reachable: true, Reason: OutcomeConnected}}
	srvSvc := NewService(store, v, scanner, connector)
	fleetSvc := NewFleetService(store, srvSvc, 2*time.Minute)
	keySvc := NewSSHKeyService(store, v, audit.NewStore(db))
	actorID := insertSSHKeyTestUser(t, db, "ops-admin")

	pass1 := "initial-passphrase"
	pem1, _ := testEd25519PrivateKeyPEM(t, pass1)
	key, err := keySvc.Create(ctx, actorID, CreateSSHKeyInput{
		Name:       "shared-fleet-key",
		PrivateKey: pem1,
		Passphrase: pass1,
	})
	if err != nil {
		t.Fatalf("Create key: %v", err)
	}

	// Bare vault_key server without sshKeyId -> unset credential status.
	bare, err := srvSvc.Create(ctx, CreateInput{
		Name:       "bare-vault",
		Hostname:   "bare-vault.internal",
		Username:   "root",
		AuthMethod: AuthMethodVaultKey,
	})
	if err != nil {
		t.Fatalf("Create bare vault_key server: %v", err)
	}
	if bare.HasCredential() || srvSvc.CredentialStatus(bare) != CredentialUnset {
		t.Fatalf("bare server hasCredential=%v status=%q", bare.HasCredential(), srvSvc.CredentialStatus(bare))
	}

	// Two servers attached to the same vault key.
	s1, err := srvSvc.Create(ctx, CreateInput{
		Name:       "node-1",
		Hostname:   "node-1.internal",
		Username:   "root",
		AuthMethod: AuthMethodVaultKey,
		Credential: CredentialInput{SSHKeyID: &key.ID},
	})
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	s2, err := srvSvc.Create(ctx, CreateInput{
		Name:       "node-2",
		Hostname:   "node-2.internal",
		Username:   "ubuntu",
		AuthMethod: AuthMethodVaultKey,
		Credential: CredentialInput{SSHKeyID: &key.ID},
	})
	if err != nil {
		t.Fatalf("Create s2: %v", err)
	}

	for _, s := range []Server{s1, s2} {
		if !s.HasCredential() || srvSvc.CredentialStatus(s) != CredentialOK {
			t.Fatalf("server %s credential not ok: has=%v status=%q", s.Name, s.HasCredential(), srvSvc.CredentialStatus(s))
		}
		if s.SSHKeyName != "shared-fleet-key" || s.SSHKeyFingerprint != key.FingerprintSHA256 {
			t.Fatalf("server %s missing joined key metadata: %+v", s.Name, s)
		}
		if _, err := srvSvc.TrustHostKey(ctx, s.ID, "SHA256:host"); err != nil {
			t.Fatalf("TrustHostKey %s: %v", s.Name, err)
		}
		ov, err := fleetSvc.ServerOverview(ctx, s.ID)
		if err != nil || ov.CredentialStatus != CredentialOK {
			t.Fatalf("Fleet ServerOverview(%s) status=%q err=%v", s.Name, ov.CredentialStatus, err)
		}
	}

	// Test, MonitorRequest, TerminalPrereqs, TerminalDialRequest all resolve pem1 + pass1.
	for _, s := range []Server{s1, s2} {
		if _, res, err := srvSvc.Test(ctx, s.ID); err != nil || !res.Reachable {
			t.Fatalf("Test(%s): res=%+v err=%v", s.Name, res, err)
		}
		if connector.last.Credential.Type != AuthMethodSSHKey ||
			connector.last.Credential.PrivateKeyPEM != pem1 ||
			connector.last.Credential.Passphrase != pass1 {
			t.Fatalf("Test(%s) resolved credential mismatch", s.Name)
		}

		monReq, err := srvSvc.MonitorRequest(ctx, s.ID)
		if err != nil || monReq.Credential.Type != AuthMethodSSHKey ||
			monReq.Credential.PrivateKeyPEM != pem1 || monReq.Credential.Passphrase != pass1 {
			t.Fatalf("MonitorRequest(%s): err=%v", s.Name, err)
		}

		if _, err := srvSvc.TerminalPrereqs(ctx, s.ID); err != nil {
			t.Fatalf("TerminalPrereqs(%s): %v", s.Name, err)
		}
		dialReq, fp, err := srvSvc.TerminalDialRequest(ctx, s.ID)
		if err != nil || fp == "" || dialReq.Credential.Type != AuthMethodSSHKey ||
			dialReq.Credential.PrivateKeyPEM != pem1 || dialReq.Credential.Passphrase != pass1 {
			t.Fatalf("TerminalDialRequest(%s): fp=%q err=%v", s.Name, fp, err)
		}
	}

	// Rotate the vault key: both servers immediately resolve the new material.
	pass2 := "rotated-passphrase"
	pem2, _ := testEd25519PrivateKeyPEM(t, pass2)
	rotated, err := keySvc.Rotate(ctx, actorID, key.ID, RotateSSHKeyInput{
		Mode:       RotateSSHKeyModeImport,
		PrivateKey: pem2,
		Passphrase: pass2,
	})
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	for _, s := range []Server{s1, s2} {
		monReq, err := srvSvc.MonitorRequest(ctx, s.ID)
		if err != nil || monReq.Credential.PrivateKeyPEM != pem2 || monReq.Credential.Passphrase != pass2 {
			t.Fatalf("post-rotate MonitorRequest(%s) mismatch: err=%v", s.Name, err)
		}
		gotSrv, err := srvSvc.Get(ctx, s.ID)
		if err != nil || gotSrv.SSHKeyFingerprint != rotated.FingerprintSHA256 {
			t.Fatalf("post-rotate Get(%s) fingerprint mismatch: %+v %v", s.Name, gotSrv, err)
		}
	}

	// Switch s1: vault_key -> password -> ssh_key -> vault_key.
	pwMethod := AuthMethodPassword
	s1, err = srvSvc.Update(ctx, s1.ID, UpdateInput{
		AuthMethod: &pwMethod,
		Credential: &CredentialInput{Password: "pw-secret"},
	})
	if err != nil {
		t.Fatalf("switch to password: %v", err)
	}
	if s1.AuthMethod != AuthMethodPassword || s1.SSHKeyID != nil || s1.Credential == "" || srvSvc.CredentialStatus(s1) != CredentialOK {
		t.Fatalf("after switch to password: %+v", s1)
	}
	if dialReq, _, err := srvSvc.TerminalDialRequest(ctx, s1.ID); err != nil || dialReq.Credential.Password != "pw-secret" {
		t.Fatalf("password dial mismatch: %+v %v", dialReq, err)
	}

	s1, err = srvSvc.Update(ctx, s1.ID, UpdateInput{
		Credential: &CredentialInput{PrivateKeyPEM: pem1, Passphrase: pass1},
	})
	if err != nil {
		t.Fatalf("switch to ssh_key: %v", err)
	}
	if s1.AuthMethod != AuthMethodSSHKey || s1.SSHKeyID != nil || s1.Credential == "" {
		t.Fatalf("after switch to ssh_key: %+v", s1)
	}

	s1, err = srvSvc.Update(ctx, s1.ID, UpdateInput{
		Credential: &CredentialInput{SSHKeyID: &key.ID},
	})
	if err != nil {
		t.Fatalf("switch back to vault_key: %v", err)
	}
	if s1.AuthMethod != AuthMethodVaultKey || s1.SSHKeyID == nil || *s1.SSHKeyID != key.ID || s1.Credential != "" {
		t.Fatalf("after switch back to vault_key: %+v", s1)
	}
	if monReq, err := srvSvc.MonitorRequest(ctx, s1.ID); err != nil || monReq.Credential.PrivateKeyPEM != pem2 {
		t.Fatalf("MonitorRequest after switch back: err=%v", err)
	}

	// Missing SSHKeyID -> ErrSSHKeyNotFound; mismatched auth_method -> ErrAuthMethodMismatch.
	missingID := int64(999999)
	if _, err := srvSvc.Create(ctx, CreateInput{
		Name: "bad-ref", Hostname: "bad-ref.internal", Username: "root",
		AuthMethod: AuthMethodVaultKey, Credential: CredentialInput{SSHKeyID: &missingID},
	}); !errors.Is(err, ErrSSHKeyNotFound) {
		t.Fatalf("missing sshKeyId err = %v, want ErrSSHKeyNotFound", err)
	}
	if _, err := srvSvc.Update(ctx, s1.ID, UpdateInput{
		AuthMethod: &pwMethod,
		Credential: &CredentialInput{SSHKeyID: &key.ID},
	}); !errors.Is(err, ErrAuthMethodMismatch) {
		t.Fatalf("mismatched method+sshKeyId err = %v, want ErrAuthMethodMismatch", err)
	}
}

func mustAuthorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := cryptossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(sshPub)))
}
