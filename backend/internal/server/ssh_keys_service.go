package server

import (
	"context"
	"database/sql"
	"fmt"

	"suar/internal/audit"
)

type sshKeyAuditWriter interface {
	InsertTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// SSHKeyService orchestrates central SSH key vault operations, AAD-bound
// encryption, and fail-closed audit logging.
type SSHKeyService struct {
	store *Store
	vault VaultAPI
	audit sshKeyAuditWriter
}

// NewSSHKeyService constructs an SSH key vault service.
func NewSSHKeyService(store *Store, vault VaultAPI, auditStore sshKeyAuditWriter) *SSHKeyService {
	return &SSHKeyService{
		store: store,
		vault: vault,
		audit: auditStore,
	}
}

func (s *SSHKeyService) vaultReady() bool {
	return s.vault != nil && s.vault.Available()
}

func (s *SSHKeyService) runTx(ctx context.Context, fn func(*sql.Tx) error) error {
	for attempt := 0; attempt < organizationTxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := s.runTxAttempt(ctx, fn)
		if err == nil {
			return nil
		}
		if isConcurrentUpdate(err) && attempt+1 < organizationTxAttempts {
			if err := waitOrganizationBackoff(ctx, attempt); err != nil {
				return err
			}
			continue
		}
		return err
	}
	return ErrConcurrentUpdate
}

func (s *SSHKeyService) runTxAttempt(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.store.db.BeginTx(ctx, nil)
	if err != nil {
		return classifyDBError(err, "")
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return classifyDBError(err, "")
	}
	if err := tx.Commit(); err != nil {
		return classifyDBError(err, "")
	}
	committed = true
	return nil
}

func (s *SSHKeyService) writeAudit(
	ctx context.Context,
	tx *sql.Tx,
	actorID int64,
	action string,
	keyID int64,
	metadata map[string]any,
) error {
	if s.audit == nil {
		return ErrAuditUnavailable
	}
	corr, err := newCorrelationID()
	if err != nil {
		return fmt.Errorf("%w: correlation id: %v", ErrAuditUnavailable, err)
	}
	uid := actorPtr(actorID)
	rid := keyID
	values := make(map[string]any, len(metadata))
	for k, v := range metadata {
		values[k] = v
	}
	if err := s.audit.InsertTx(ctx, tx, audit.Event{
		UserID:        uid,
		Action:        action,
		ResourceType:  audit.ResourceTypeSSHKey,
		ResourceID:    &rid,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: corr,
		Metadata:      values,
		CreatedAt:     s.store.clock(),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
	}
	return nil
}

func actorPtr(actorID int64) *int64 {
	if actorID <= 0 {
		return nil
	}
	v := actorID
	return &v
}

func (s *SSHKeyService) encryptKeyMaterial(id int64, privateKeyPEM, passphrase string) (encPriv []byte, encPass []byte, hasPassphrase bool, err error) {
	if !s.vaultReady() {
		return nil, nil, false, ErrVaultUnavailable
	}
	sealedPriv, err := s.vault.Encrypt([]byte(privateKeyPEM), sshKeyPrivateAAD(id))
	if err != nil {
		return nil, nil, false, fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
	}
	if passphrase != "" {
		sealedPass, err := s.vault.Encrypt([]byte(passphrase), sshKeyPassphraseAAD(id))
		if err != nil {
			return nil, nil, false, fmt.Errorf("%w: %v", ErrVaultUnavailable, err)
		}
		encPass = []byte(sealedPass)
		hasPassphrase = true
	}
	return []byte(sealedPriv), encPass, hasPassphrase, nil
}

// List returns all SSH keys ordered by LOWER(name) with attached server counts.
func (s *SSHKeyService) List(ctx context.Context) ([]SSHKey, error) {
	return s.store.ListSSHKeys(ctx)
}

// Get returns one SSH key and its attached servers.
func (s *SSHKeyService) Get(ctx context.Context, id int64) (SSHKeyDetail, error) {
	return s.store.GetSSHKeyDetail(ctx, id)
}

// Create validates and imports an existing private key into the central vault.
func (s *SSHKeyService) Create(ctx context.Context, actorID int64, in CreateSSHKeyInput) (SSHKey, error) {
	name, err := ValidateSSHKeyName(in.Name)
	if err != nil {
		return SSHKey{}, err
	}
	desc, err := ValidateSSHKeyDescription(in.Description)
	if err != nil {
		return SSHKey{}, err
	}
	if len(in.Passphrase) > MaxPassphraseLen {
		return SSHKey{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalid, MaxPassphraseLen)
	}
	normalized, err := ParseAndNormalizePrivateKey(in.PrivateKey, in.Passphrase)
	if err != nil {
		return SSHKey{}, err
	}
	if !s.vaultReady() {
		return SSHKey{}, ErrVaultUnavailable
	}
	if s.audit == nil {
		return SSHKey{}, ErrAuditUnavailable
	}

	return s.createWithMaterial(ctx, actorID, name, desc, in.PrivateKey, in.Passphrase, normalized, audit.ActionSSHKeyCreated)
}

// Generate creates a new Ed25519 key pair inside the central vault.
func (s *SSHKeyService) Generate(ctx context.Context, actorID int64, in GenerateSSHKeyInput) (SSHKey, error) {
	name, err := ValidateSSHKeyName(in.Name)
	if err != nil {
		return SSHKey{}, err
	}
	desc, err := ValidateSSHKeyDescription(in.Description)
	if err != nil {
		return SSHKey{}, err
	}
	if len(in.Passphrase) > MaxPassphraseLen {
		return SSHKey{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalid, MaxPassphraseLen)
	}
	if !s.vaultReady() {
		return SSHKey{}, ErrVaultUnavailable
	}
	if s.audit == nil {
		return SSHKey{}, ErrAuditUnavailable
	}

	privateKeyPEM, normalized, err := GenerateEd25519Key(name, in.Passphrase)
	if err != nil {
		return SSHKey{}, err
	}

	return s.createWithMaterial(ctx, actorID, name, desc, privateKeyPEM, in.Passphrase, normalized, audit.ActionSSHKeyGenerated)
}

func (s *SSHKeyService) createWithMaterial(
	ctx context.Context,
	actorID int64,
	name, desc, privateKeyPEM, passphrase string,
	normalized NormalizedSSHKey,
	auditAction string,
) (SSHKey, error) {
	var created SSHKey
	uid := actorPtr(actorID)

	err := s.runTx(ctx, func(tx *sql.Tx) error {
		id, err := s.store.NextSSHKeyID(ctx, tx)
		if err != nil {
			return err
		}
		encPriv, encPass, hasPassphrase, err := s.encryptKeyMaterial(id, privateKeyPEM, passphrase)
		if err != nil {
			return err
		}
		now := s.store.clock()
		k, err := s.store.InsertSSHKey(ctx, tx, sshKeyInsertRow{
			ID:                  id,
			Name:                name,
			Description:         desc,
			KeyType:             normalized.KeyType,
			FingerprintSHA256:   normalized.FingerprintSHA256,
			PublicKey:           normalized.PublicKey,
			EncryptedPrivateKey: encPriv,
			EncryptedPassphrase: encPass,
			HasPassphrase:       hasPassphrase,
			CreatedBy:           uid,
			UpdatedBy:           uid,
			CreatedAt:           now,
			UpdatedAt:           now,
		})
		if err != nil {
			return err
		}
		if err := s.writeAudit(ctx, tx, actorID, auditAction, k.ID, map[string]any{
			"name":           k.Name,
			"key_type":       k.KeyType,
			"fingerprint":    k.FingerprintSHA256,
			"has_passphrase": k.HasPassphrase,
		}); err != nil {
			return err
		}
		created = k
		return nil
	})
	return created, err
}

// Update edits an SSH key's name and/or description and writes a fail-closed audit event.
func (s *SSHKeyService) Update(ctx context.Context, actorID, id int64, in UpdateSSHKeyInput) (SSHKey, error) {
	if id <= 0 {
		return SSHKey{}, ErrSSHKeyNotFound
	}
	if in.Name == nil && in.Description == nil {
		return SSHKey{}, fmt.Errorf("%w: no fields to update", ErrInvalid)
	}

	var cleanName *string
	if in.Name != nil {
		name, err := ValidateSSHKeyName(*in.Name)
		if err != nil {
			return SSHKey{}, err
		}
		cleanName = &name
	}
	var cleanDesc *string
	if in.Description != nil {
		desc, err := ValidateSSHKeyDescription(*in.Description)
		if err != nil {
			return SSHKey{}, err
		}
		cleanDesc = &desc
	}
	if s.audit == nil {
		return SSHKey{}, ErrAuditUnavailable
	}

	var updated SSHKey
	uid := actorPtr(actorID)
	err := s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.store.GetSSHKeyForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		nextName := cur.Name
		if cleanName != nil {
			nextName = *cleanName
		}
		nextDesc := cur.Description
		if cleanDesc != nil {
			nextDesc = *cleanDesc
		}
		attachedCount, err := s.store.CountSSHKeyServers(ctx, tx, id)
		if err != nil {
			return err
		}
		if nextName == cur.Name && nextDesc == cur.Description {
			cur.AttachedServerCount = attachedCount
			updated = cur
			return nil
		}
		k, err := s.store.UpdateSSHKeyMetadata(ctx, tx, id, nextName, nextDesc, uid, s.store.clock())
		if err != nil {
			return err
		}
		if err := s.writeAudit(ctx, tx, actorID, audit.ActionSSHKeyUpdated, k.ID, map[string]any{
			"name":        k.Name,
			"fingerprint": k.FingerprintSHA256,
		}); err != nil {
			return err
		}
		k.AttachedServerCount = attachedCount
		updated = k
		return nil
	})
	return updated, err
}

// Rotate replaces an SSH key's private/public key material in place while preserving its ID.
func (s *SSHKeyService) Rotate(ctx context.Context, actorID, id int64, in RotateSSHKeyInput) (SSHKey, error) {
	if id <= 0 {
		return SSHKey{}, ErrSSHKeyNotFound
	}
	if len(in.Passphrase) > MaxPassphraseLen {
		return SSHKey{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalid, MaxPassphraseLen)
	}
	switch in.Mode {
	case RotateSSHKeyModeGenerate, RotateSSHKeyModeImport:
	default:
		return SSHKey{}, fmt.Errorf("%w: mode must be %q or %q", ErrInvalid, RotateSSHKeyModeGenerate, RotateSSHKeyModeImport)
	}

	var (
		importedPEM  string
		importedNorm NormalizedSSHKey
		err          error
	)
	if in.Mode == RotateSSHKeyModeImport {
		importedNorm, err = ParseAndNormalizePrivateKey(in.PrivateKey, in.Passphrase)
		if err != nil {
			return SSHKey{}, err
		}
		importedPEM = in.PrivateKey
	}

	if !s.vaultReady() {
		return SSHKey{}, ErrVaultUnavailable
	}
	if s.audit == nil {
		return SSHKey{}, ErrAuditUnavailable
	}

	var rotated SSHKey
	uid := actorPtr(actorID)
	err = s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.store.GetSSHKeyForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		oldFingerprint := cur.FingerprintSHA256

		privateKeyPEM := importedPEM
		normalized := importedNorm
		if in.Mode == RotateSSHKeyModeGenerate {
			privateKeyPEM, normalized, err = GenerateEd25519Key(cur.Name, in.Passphrase)
			if err != nil {
				return err
			}
		}

		encPriv, encPass, hasPassphrase, err := s.encryptKeyMaterial(id, privateKeyPEM, in.Passphrase)
		if err != nil {
			return err
		}
		k, err := s.store.UpdateSSHKeyMaterial(ctx, tx, id, sshKeyRotateRow{
			KeyType:             normalized.KeyType,
			FingerprintSHA256:   normalized.FingerprintSHA256,
			PublicKey:           normalized.PublicKey,
			EncryptedPrivateKey: encPriv,
			EncryptedPassphrase: encPass,
			HasPassphrase:       hasPassphrase,
			UpdatedBy:           uid,
			UpdatedAt:           s.store.clock(),
		})
		if err != nil {
			return err
		}
		attachedCount, err := s.store.CountSSHKeyServers(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.writeAudit(ctx, tx, actorID, audit.ActionSSHKeyRotated, k.ID, map[string]any{
			"old_fingerprint":       oldFingerprint,
			"new_fingerprint":       k.FingerprintSHA256,
			"attached_server_count": attachedCount,
			"mode":                  in.Mode,
		}); err != nil {
			return err
		}
		k.AttachedServerCount = attachedCount
		rotated = k
		return nil
	})
	return rotated, err
}

// Delete removes an unused SSH key and writes a fail-closed audit event.
// Keys still referenced by any server are rejected with ErrSSHKeyInUse.
func (s *SSHKeyService) Delete(ctx context.Context, actorID, id int64) error {
	if id <= 0 {
		return ErrSSHKeyNotFound
	}
	if s.audit == nil {
		return ErrAuditUnavailable
	}

	return s.runTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.store.GetSSHKeyForUpdate(ctx, tx, id)
		if err != nil {
			return err
		}
		attachedCount, err := s.store.CountSSHKeyServers(ctx, tx, id)
		if err != nil {
			return err
		}
		if attachedCount > 0 {
			return ErrSSHKeyInUse
		}
		if err := s.store.DeleteSSHKey(ctx, tx, id); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, actorID, audit.ActionSSHKeyDeleted, id, map[string]any{
			"name":        cur.Name,
			"fingerprint": cur.FingerprintSHA256,
		})
	})
}
