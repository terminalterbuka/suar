package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"suar/internal/auth"
)

// Store persists servers and capabilities in PostgreSQL with TIMESTAMPTZ UTC
// timestamps.
type Store struct {
	db *sql.DB
	// now is injectable for deterministic timestamp tests.
	now func() time.Time
}

// NewStore wraps db for server-inventory persistence.
func NewStore(db *sql.DB) *Store { return &Store{db: db, now: time.Now} }

// SetClock replaces the time source (tests only).
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// clock returns the current time, truncated to seconds.
func (s *Store) clock() time.Time { return s.now().UTC().Truncate(time.Second) }

// ErrNoServer is returned when a lookup finds nothing.
var ErrNoServer = errors.New("server not found")

const serverColumns = `s.id, s.name, s.hostname, s.port, s.username, s.auth_method,
	s.credential_ciphertext, s.ssh_key_id, k.name, k.fingerprint_sha256,
	k.encrypted_private_key, k.encrypted_passphrase,
	s.jump_host_id, jh.name,
	s.power_mode, s.idle_watts, s.max_watts,
	s.host_key, s.host_key_added_at,
	s.os, s.kernel, s.architecture, s.remote_hostname,
	s.status, s.last_tested_at, s.created_at, s.updated_at`

const serverFrom = ` FROM servers s LEFT JOIN ssh_keys k ON k.id = s.ssh_key_id LEFT JOIN servers jh ON jh.id = s.jump_host_id`

func scanServer(row interface{ Scan(...any) error }) (Server, error) {
	var s Server
	var hostKeyAdded, lastTested sql.NullTime
	var createdAt, updatedAt time.Time
	var credential, hostKey, osName, kernel, arch, remoteHostname sql.NullString
	var sshKeyID, jumpHostID sql.NullInt64
	var sshKeyName, sshKeyFingerprint, jumpHostName sql.NullString
	var idleWatts, maxWatts sql.NullFloat64
	var encPriv, encPass []byte
	err := row.Scan(&s.ID, &s.Name, &s.Hostname, &s.Port, &s.Username, &s.AuthMethod,
		&credential, &sshKeyID, &sshKeyName, &sshKeyFingerprint,
		&encPriv, &encPass,
		&jumpHostID, &jumpHostName,
		&s.PowerMode, &idleWatts, &maxWatts,
		&hostKey, &hostKeyAdded,
		&osName, &kernel, &arch, &remoteHostname,
		&s.Status, &lastTested, &createdAt, &updatedAt)
	if err != nil {
		return Server{}, err
	}
	s.Credential = credential.String
	if sshKeyID.Valid {
		id := sshKeyID.Int64
		s.SSHKeyID = &id
	}
	if jumpHostID.Valid {
		id := jumpHostID.Int64
		s.JumpHostID = &id
	}
	s.JumpHostName = jumpHostName.String
	if idleWatts.Valid {
		v := idleWatts.Float64
		s.IdleWatts = &v
	}
	if maxWatts.Valid {
		v := maxWatts.Float64
		s.MaxWatts = &v
	}
	s.SSHKeyName = sshKeyName.String
	s.SSHKeyFingerprint = sshKeyFingerprint.String
	if len(encPriv) > 0 {
		s.sshKeyEncryptedPrivate = append([]byte(nil), encPriv...)
	}
	if len(encPass) > 0 {
		s.sshKeyEncryptedPassphrase = append([]byte(nil), encPass...)
	}
	s.HostKey = hostKey.String
	s.OS = osName.String
	s.Kernel = kernel.String
	s.Architecture = arch.String
	s.RemoteHostname = remoteHostname.String
	if hostKeyAdded.Valid {
		s.HostKeyAdded = hostKeyAdded.Time.UTC()
	}
	if lastTested.Valid {
		s.LastTested = lastTested.Time.UTC()
	}
	s.CreatedAt = createdAt.UTC()
	s.UpdatedAt = updatedAt.UTC()
	return s, nil
}

// ErrDuplicate is returned when a unique constraint fires (name or
// host:port). The transport maps it to 409.
type ErrDuplicate struct{ Constraint string }

func (e ErrDuplicate) Error() string {
	return fmt.Sprintf("duplicate %s", e.Constraint)
}

// classifyConstraint maps a server insert/update UNIQUE or FK failure to the
// existing domain error.
func classifyConstraint(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}
	switch pgErr.Code {
	case "23503":
		switch pgErr.ConstraintName {
		case "servers_ssh_key_id_fkey":
			return ErrSSHKeyNotFound
		case "servers_jump_host_id_fkey":
			return ErrJumpHostForeignKey
		}
		return err
	case "23505":
		switch pgErr.ConstraintName {
		case "servers_name_lower":
			return ErrDuplicate{Constraint: "name"}
		default:
			return ErrDuplicate{Constraint: "hostname/port"}
		}
	default:
		return err
	}
}

// Create inserts a server configuration without credential ciphertext or
// host key. It runs inside tx when one is given (the service's
// create-with-credential transaction); with a nil tx it autocommits.
// The returned Server carries the database-assigned ID.
func (s *Store) Create(ctx context.Context, tx *sql.Tx, in Server) (Server, error) {
	now := s.clock()
	in.CreatedAt, in.UpdatedAt = now, now

	var exec interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
		QueryRowContext(context.Context, string, ...any) *sql.Row
	} = s.db
	if tx != nil {
		exec = tx
	}

	if in.PowerMode == "" {
		in.PowerMode = PowerModeAuto
	}

	err := exec.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method,
			credential_ciphertext, ssh_key_id, jump_host_id, power_mode, idle_watts, max_watts,
			host_key, host_key_added_at,
			os, kernel, architecture, remote_hostname, status, last_tested_at,
			created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
		RETURNING id`,
		in.Name, in.Hostname, in.Port, in.Username, in.AuthMethod,
		nullString(in.Credential), in.SSHKeyID, in.JumpHostID, in.PowerMode, in.IdleWatts, in.MaxWatts,
		nullString(in.HostKey), nullTime(in.HostKeyAdded),
		nullString(in.OS), nullString(in.Kernel), nullString(in.Architecture),
		nullString(in.RemoteHostname), in.Status, nullTime(in.LastTested),
		in.CreatedAt, in.UpdatedAt,
	).Scan(&in.ID)
	if err != nil {
		return Server{}, classifyConstraint(err)
	}
	return in, nil
}

// SetCredential updates the credential ciphertext for a server. Used by
// both the create transaction (AAD binding needs the ID first) and
// credential replacement in the service.
func (s *Store) SetCredential(ctx context.Context, tx *sql.Tx, id int64, ciphertext string) error {
	var exec interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	} = s.db
	if tx != nil {
		exec = tx
	}
	res, err := exec.ExecContext(ctx,
		`UPDATE servers SET credential_ciphertext = $1, updated_at = $2 WHERE id = $3`,
		nullString(ciphertext), s.clock(), id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoServer
	}
	return nil
}

// GetByID fetches a server by primary key.
func (s *Store) GetByID(ctx context.Context, id int64) (Server, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+serverColumns+serverFrom+` WHERE s.id = $1`, id)
	srv, err := scanServer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNoServer
	}
	return srv, err
}

// CanAccessServer reports whether serverID exists and is visible under filter.
func (s *Store) CanAccessServer(ctx context.Context, filter auth.AccessScopeFilter, serverID int64) (bool, error) {
	if serverID <= 0 {
		return false, nil
	}
	if filter.Unrestricted {
		var exists bool
		err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)`, serverID).Scan(&exists)
		return exists, err
	}
	if filter.IsEmpty() {
		return false, nil
	}
	clause, args, _ := auth.SQLServerScopeClause("s", filter, 2)
	query := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM servers s WHERE s.id = $1 AND %s)`, clause)
	queryArgs := append([]any{serverID}, args...)
	var allowed bool
	if err := s.db.QueryRowContext(ctx, query, queryArgs...).Scan(&allowed); err != nil {
		return false, err
	}
	return allowed, nil
}

// List returns every visible server ordered by name.
func (s *Store) List(ctx context.Context) ([]Server, error) {
	filter := auth.ScopeFilterFrom(ctx)
	if filter.IsEmpty() {
		return []Server{}, nil
	}
	query := `SELECT ` + serverColumns + serverFrom
	var args []any
	if !filter.Unrestricted {
		clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 1)
		if clause != "" {
			query += ` WHERE ` + clause
			args = append(args, scopeArgs...)
		}
	}
	query += ` ORDER BY LOWER(s.name)`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Server
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListAfter returns a bounded, ID-ordered batch of servers whose ID is
// greater than afterID. It is used by the monitoring scheduler to enumerate
// a large fleet incrementally without loading every server into memory.
func (s *Store) ListAfter(ctx context.Context, afterID int64, limit int) ([]Server, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("invalid batch limit %d", limit)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+serverColumns+serverFrom+` WHERE s.id > $1 ORDER BY s.id ASC LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, classifyDBError(err, "")
	}
	defer rows.Close()
	out := []Server{}
	for rows.Next() {
		srv, err := scanServer(rows)
		if err != nil {
			return nil, classifyDBError(err, "")
		}
		out = append(out, srv)
	}
	if err := rows.Err(); err != nil {
		return nil, classifyDBError(err, "")
	}
	return out, nil
}

// Update persists metadata changes supplied by the service. Only non-nil
// pointer fields are written; nils keep the stored value.
func (s *Store) Update(ctx context.Context, id int64, f UpdateFields) error {
	if f.Port != nil {
		if err := ValidatePort(*f.Port); err != nil {
			return err
		}
	}
	sets := []string{"updated_at = $1"}
	args := []any{s.clock()}
	addSet := func(col string, val any) {
		args = append(args, val)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	if f.Name != nil {
		addSet("name", *f.Name)
	}
	if f.Hostname != nil {
		addSet("hostname", *f.Hostname)
	}
	if f.Port != nil {
		addSet("port", *f.Port)
	}
	if f.Username != nil {
		addSet("username", *f.Username)
	}
	if f.AuthMethod != nil {
		addSet("auth_method", *f.AuthMethod)
	}
	if f.Credential != nil {
		addSet("credential_ciphertext", nullString(*f.Credential))
	}
	if f.SSHKeyIDSet {
		addSet("ssh_key_id", f.SSHKeyID)
	}
	if f.JumpHostIDSet {
		addSet("jump_host_id", f.JumpHostID)
	}
	if f.PowerMode != nil {
		addSet("power_mode", *f.PowerMode)
	}
	if f.IdleWattsSet {
		addSet("idle_watts", f.IdleWatts)
	}
	if f.MaxWattsSet {
		addSet("max_watts", f.MaxWatts)
	}
	args = append(args, id)
	res, err := s.db.ExecContext(ctx,
		fmt.Sprintf(`UPDATE servers SET %s WHERE id = $%d`, strings.Join(sets, ", "), len(args)), args...)
	if err != nil {
		return classifyConstraint(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoServer
	}
	return nil
}

// UpdateFields carries optional field updates for Update.
type UpdateFields struct {
	Name          *string
	Hostname      *string
	Port          *int
	Username      *string
	AuthMethod    *string
	Credential    *string
	SSHKeyIDSet   bool
	SSHKeyID      *int64
	JumpHostIDSet bool
	JumpHostID    *int64
	PowerMode     *string
	IdleWattsSet  bool
	IdleWatts     *float64
	MaxWattsSet   bool
	MaxWatts      *float64
}

// SetConnectivityResult stores the outcome of the latest connectivity
// attempt: status, last_tested_at and the detected system metadata.
// System fields are cleared when unknown.
func (s *Store) SetConnectivityResult(ctx context.Context, id int64, status string,
	osName, kernel, arch, remoteHostname string) error {
	now := s.clock()
	res, err := s.db.ExecContext(ctx,
		`UPDATE servers SET status = $1, last_tested_at = $2, os = $3, kernel = $4,
			architecture = $5, remote_hostname = $6, updated_at = $7 WHERE id = $8`,
		status, now,
		nullString(osName), nullString(kernel), nullString(arch), nullString(remoteHostname),
		now, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoServer
	}
	return nil
}

// SetHostKey stores the operator-approved public key and its timestamp.
// Passing an empty key revokes trust.
func (s *Store) SetHostKey(ctx context.Context, id int64, hostKey string) error {
	now := s.clock()
	var added any
	if hostKey != "" {
		added = now
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE servers SET host_key = $1, host_key_added_at = $2, updated_at = $3 WHERE id = $4`,
		nullString(hostKey), added,
		now, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoServer
	}
	return nil
}

// Delete removes a server; capabilities cascade.
func (s *Store) Delete(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id = $1`, id)
	if err != nil {
		return classifyConstraint(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNoServer
	}
	return nil
}

// ListDependentServers returns servers that use jumpHostID as their jump host.
func (s *Store) ListDependentServers(ctx context.Context, jumpHostID int64) ([]ServerRef, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name FROM servers WHERE jump_host_id = $1 ORDER BY LOWER(name), id`, jumpHostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ServerRef
	for rows.Next() {
		var ref ServerRef
		if err := rows.Scan(&ref.ID, &ref.Name); err != nil {
			return nil, err
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}

// ReplaceCapabilities overwrites a server's capability rows inside tx.
func (s *Store) ReplaceCapabilities(ctx context.Context, tx *sql.Tx, serverID int64, caps []Capability) error {
	var exec interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	} = s.db
	if tx != nil {
		exec = tx
	}
	if _, err := exec.ExecContext(ctx, `DELETE FROM capabilities WHERE server_id = $1`, serverID); err != nil {
		return err
	}
	now := s.clock()
	for _, c := range caps {
		if _, err := exec.ExecContext(ctx,
			`INSERT INTO capabilities (server_id, capability, available, version, detected_at)
			VALUES ($1, $2, $3, $4, $5)`,
			serverID, c.Capability, c.Available, nullString(c.Version), now); err != nil {
			return err
		}
	}
	return nil
}

// CapabilitiesByServer returns the stored capabilities of a server,
// ordered by name.
func (s *Store) CapabilitiesByServer(ctx context.Context, serverID int64) ([]Capability, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT capability, available, version, detected_at
		FROM capabilities WHERE server_id = $1 ORDER BY capability`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Capability
	for rows.Next() {
		var c Capability
		var version sql.NullString
		var detected time.Time
		if err := rows.Scan(&c.Capability, &c.Available, &version, &detected); err != nil {
			return nil, err
		}
		c.Version = version.String
		c.DetectedAt = detected.UTC()
		out = append(out, c)
	}
	return out, rows.Err()
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Truncate(time.Second)
}
