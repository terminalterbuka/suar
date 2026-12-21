package server

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"suar/internal/auth"
)

const sshKeySelectColumns = `k.id, k.name, k.description, k.key_type, k.fingerprint_sha256,
	k.public_key, k.has_passphrase, k.created_by, k.updated_by, k.created_at, k.updated_at`

type sshKeyInsertRow struct {
	ID                  int64
	Name                string
	Description         string
	KeyType             string
	FingerprintSHA256   string
	PublicKey           string
	EncryptedPrivateKey []byte
	EncryptedPassphrase []byte
	HasPassphrase       bool
	CreatedBy           *int64
	UpdatedBy           *int64
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

type sshKeyRotateRow struct {
	KeyType             string
	FingerprintSHA256   string
	PublicKey           string
	EncryptedPrivateKey []byte
	EncryptedPassphrase []byte
	HasPassphrase       bool
	UpdatedBy           *int64
	UpdatedAt           time.Time
}

func scanSSHKeyRow(row interface{ Scan(...any) error }, withCount bool) (SSHKey, error) {
	var (
		k         SSHKey
		createdBy sql.NullInt64
		updatedBy sql.NullInt64
		createdAt time.Time
		updatedAt time.Time
	)
	dest := []any{
		&k.ID, &k.Name, &k.Description, &k.KeyType, &k.FingerprintSHA256,
		&k.PublicKey, &k.HasPassphrase, &createdBy, &updatedBy, &createdAt, &updatedAt,
	}
	if withCount {
		dest = append(dest, &k.AttachedServerCount)
	}
	if err := row.Scan(dest...); err != nil {
		return SSHKey{}, err
	}
	if createdBy.Valid {
		v := createdBy.Int64
		k.CreatedBy = &v
	}
	if updatedBy.Valid {
		v := updatedBy.Int64
		k.UpdatedBy = &v
	}
	k.CreatedAt = createdAt.UTC()
	k.UpdatedAt = updatedAt.UTC()
	return k, nil
}

func classifySSHKeyDBError(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrDuplicate{Constraint: "name"}
		case "23503":
			if pgErr.ConstraintName == "servers_ssh_key_id_fkey" {
				return ErrSSHKeyInUse
			}
		}
	}
	return classifyDBError(err, "")
}

// NextSSHKeyID allocates the next primary key from ssh_keys's sequence inside exec.
func (s *Store) NextSSHKeyID(ctx context.Context, exec dbExecer) (int64, error) {
	var id int64
	if err := exec.QueryRowContext(ctx, `SELECT nextval(pg_get_serial_sequence('ssh_keys', 'id'))`).Scan(&id); err != nil {
		return 0, classifySSHKeyDBError(err)
	}
	return id, nil
}

// InsertSSHKey inserts an SSH key with a pre-allocated ID.
func (s *Store) InsertSSHKey(ctx context.Context, exec dbExecer, row sshKeyInsertRow) (SSHKey, error) {
	var encPass any
	if len(row.EncryptedPassphrase) > 0 {
		encPass = row.EncryptedPassphrase
	}
	created, err := scanSSHKeyRow(exec.QueryRowContext(ctx, `
		INSERT INTO ssh_keys (
			id, name, description, key_type, fingerprint_sha256, public_key,
			encrypted_private_key, encrypted_passphrase, has_passphrase,
			created_by, updated_by, created_at, updated_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING id, name, description, key_type, fingerprint_sha256, public_key,
			has_passphrase, created_by, updated_by, created_at, updated_at`,
		row.ID, row.Name, row.Description, row.KeyType, row.FingerprintSHA256, row.PublicKey,
		row.EncryptedPrivateKey, encPass, row.HasPassphrase,
		row.CreatedBy, row.UpdatedBy, row.CreatedAt.UTC(), row.UpdatedAt.UTC(),
	), false)
	if err != nil {
		return SSHKey{}, classifySSHKeyDBError(err)
	}
	return created, nil
}

// ListSSHKeys returns all stored SSH keys ordered by LOWER(name) with scoped attached server counts.
func (s *Store) ListSSHKeys(ctx context.Context) ([]SSHKey, error) {
	filter := auth.ScopeFilterFrom(ctx)
	joinCond := `s.ssh_key_id = k.id`
	var args []any
	if !filter.Unrestricted {
		clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 1)
		if clause != "" {
			joinCond += ` AND ` + clause
			args = append(args, scopeArgs...)
		}
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+sshKeySelectColumns+`, COUNT(s.id) AS attached_server_count
		FROM ssh_keys k
		LEFT JOIN servers s ON `+joinCond+`
		GROUP BY k.id
		ORDER BY LOWER(k.name) ASC, k.id ASC`, args...)
	if err != nil {
		return nil, classifySSHKeyDBError(err)
	}
	defer rows.Close()

	out := []SSHKey{}
	for rows.Next() {
		k, err := scanSSHKeyRow(rows, true)
		if err != nil {
			return nil, classifySSHKeyDBError(err)
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, classifySSHKeyDBError(err)
	}
	return out, nil
}

// GetSSHKeyDetail returns one SSH key and its accessible attached servers in a consistent read snapshot.
func (s *Store) GetSSHKeyDetail(ctx context.Context, id int64) (SSHKeyDetail, error) {
	if id <= 0 {
		return SSHKeyDetail{}, ErrSSHKeyNotFound
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return SSHKeyDetail{}, classifySSHKeyDBError(err)
	}
	defer func() { _ = tx.Rollback() }()

	k, err := scanSSHKeyRow(tx.QueryRowContext(ctx, `
		SELECT `+sshKeySelectColumns+`
		FROM ssh_keys k
		WHERE k.id = $1`, id), false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SSHKeyDetail{}, ErrSSHKeyNotFound
		}
		return SSHKeyDetail{}, classifySSHKeyDBError(err)
	}

	filter := auth.ScopeFilterFrom(ctx)
	attached := []AttachedServer{}
	if !filter.IsEmpty() {
		query := `SELECT s.id, s.name, s.hostname FROM servers s WHERE s.ssh_key_id = $1`
		args := []any{id}
		if !filter.Unrestricted {
			clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 2)
			if clause != "" {
				query += ` AND ` + clause
				args = append(args, scopeArgs...)
			}
		}
		query += ` ORDER BY ` + NaturalSortExpr("s.name") + `, LOWER(s.name) ASC, s.id ASC`

		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return SSHKeyDetail{}, classifySSHKeyDBError(err)
		}
		defer rows.Close()

		for rows.Next() {
			var srv AttachedServer
			if err := rows.Scan(&srv.ID, &srv.Name, &srv.Host); err != nil {
				return SSHKeyDetail{}, classifySSHKeyDBError(err)
			}
			attached = append(attached, srv)
		}
		if err := rows.Err(); err != nil {
			return SSHKeyDetail{}, classifySSHKeyDBError(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return SSHKeyDetail{}, classifySSHKeyDBError(err)
	}

	k.AttachedServerCount = len(attached)
	return SSHKeyDetail{
		SSHKey:          k,
		AttachedServers: attached,
	}, nil
}

// SSHKeyExists reports whether an SSH key with id exists.
func (s *Store) SSHKeyExists(ctx context.Context, id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM ssh_keys WHERE id = $1`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, classifySSHKeyDBError(err)
	}
	return true, nil
}

// GetSSHKeyForUpdate locks and reads an SSH key inside an active transaction.
func (s *Store) GetSSHKeyForUpdate(ctx context.Context, exec dbExecer, id int64) (SSHKey, error) {
	k, err := scanSSHKeyRow(exec.QueryRowContext(ctx, `
		SELECT `+sshKeySelectColumns+`
		FROM ssh_keys k
		WHERE k.id = $1
		FOR UPDATE`, id), false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SSHKey{}, ErrSSHKeyNotFound
		}
		return SSHKey{}, classifySSHKeyDBError(err)
	}
	return k, nil
}

// CountSSHKeyServers counts servers referencing an SSH key.
func (s *Store) CountSSHKeyServers(ctx context.Context, exec dbExecer, id int64) (int, error) {
	var n int
	if err := exec.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE ssh_key_id = $1`, id).Scan(&n); err != nil {
		return 0, classifySSHKeyDBError(err)
	}
	return n, nil
}

// UpdateSSHKeyMetadata updates name, description, updated_by, and updated_at.
func (s *Store) UpdateSSHKeyMetadata(ctx context.Context, exec dbExecer, id int64, name, description string, updatedBy *int64, updatedAt time.Time) (SSHKey, error) {
	k, err := scanSSHKeyRow(exec.QueryRowContext(ctx, `
		UPDATE ssh_keys
		SET name = $1, description = $2, updated_by = $3, updated_at = $4
		WHERE id = $5
		RETURNING id, name, description, key_type, fingerprint_sha256, public_key,
			has_passphrase, created_by, updated_by, created_at, updated_at`,
		name, description, updatedBy, updatedAt.UTC(), id,
	), false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SSHKey{}, ErrSSHKeyNotFound
		}
		return SSHKey{}, classifySSHKeyDBError(err)
	}
	return k, nil
}

// UpdateSSHKeyMaterial replaces an SSH key's cryptographic material in place.
func (s *Store) UpdateSSHKeyMaterial(ctx context.Context, exec dbExecer, id int64, row sshKeyRotateRow) (SSHKey, error) {
	var encPass any
	if len(row.EncryptedPassphrase) > 0 {
		encPass = row.EncryptedPassphrase
	}
	k, err := scanSSHKeyRow(exec.QueryRowContext(ctx, `
		UPDATE ssh_keys
		SET key_type = $1,
			fingerprint_sha256 = $2,
			public_key = $3,
			encrypted_private_key = $4,
			encrypted_passphrase = $5,
			has_passphrase = $6,
			updated_by = $7,
			updated_at = $8
		WHERE id = $9
		RETURNING id, name, description, key_type, fingerprint_sha256, public_key,
			has_passphrase, created_by, updated_by, created_at, updated_at`,
		row.KeyType, row.FingerprintSHA256, row.PublicKey,
		row.EncryptedPrivateKey, encPass, row.HasPassphrase,
		row.UpdatedBy, row.UpdatedAt.UTC(), id,
	), false)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SSHKey{}, ErrSSHKeyNotFound
		}
		return SSHKey{}, classifySSHKeyDBError(err)
	}
	return k, nil
}

// DeleteSSHKey deletes an SSH key row inside exec.
func (s *Store) DeleteSSHKey(ctx context.Context, exec dbExecer, id int64) error {
	res, err := exec.ExecContext(ctx, `DELETE FROM ssh_keys WHERE id = $1`, id)
	if err != nil {
		return classifySSHKeyDBError(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return classifySSHKeyDBError(err)
	}
	if n == 0 {
		return ErrSSHKeyNotFound
	}
	return nil
}
