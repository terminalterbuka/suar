package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Store persists servers and capabilities over a plain *sql.DB. SQL stays
// close to the portable subset (ADR-005); timestamps are RFC 3339 UTC
// strings, the same convention schema_migrations uses.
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

func toTime(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}

func fromTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

const serverColumns = `id, name, hostname, port, username, auth_method,
	credential_ciphertext, host_key, host_key_added_at,
	os, kernel, architecture, remote_hostname,
	status, last_tested_at, created_at, updated_at`

func scanServer(row interface{ Scan(...any) error }) (Server, error) {
	var s Server
	var hostKeyAdded, lastTested sql.NullString
	var createdAt, updatedAt string
	var credential, hostKey, osName, kernel, arch, remoteHostname sql.NullString
	err := row.Scan(&s.ID, &s.Name, &s.Hostname, &s.Port, &s.Username, &s.AuthMethod,
		&credential, &hostKey, &hostKeyAdded,
		&osName, &kernel, &arch, &remoteHostname,
		&s.Status, &lastTested, &createdAt, &updatedAt)
	if err != nil {
		return Server{}, err
	}
	s.Credential = credential.String
	s.HostKey = hostKey.String
	s.OS = osName.String
	s.Kernel = kernel.String
	s.Architecture = arch.String
	s.RemoteHostname = remoteHostname.String
	if hostKeyAdded.Valid {
		if s.HostKeyAdded, err = toTime(hostKeyAdded.String); err != nil {
			return Server{}, err
		}
	}
	if lastTested.Valid {
		if s.LastTested, err = toTime(lastTested.String); err != nil {
			return Server{}, err
		}
	}
	if s.CreatedAt, err = toTime(createdAt); err != nil {
		return Server{}, err
	}
	if s.UpdatedAt, err = toTime(updatedAt); err != nil {
		return Server{}, err
	}
	return s, nil
}

// ErrDuplicate is returned when a unique constraint fires (name or
// host:port). The transport maps it to 409.
type ErrDuplicate struct{ Constraint string }

func (e ErrDuplicate) Error() string {
	return fmt.Sprintf("duplicate %s", e.Constraint)
}

// classifyConstraint maps a server insert UNIQUE failure to the existing
// domain conflict name. The driver code is classified centrally in
// classifyDBError; this helper only selects which server constraint lost.
func classifyConstraint(err error) error {
	if !isUniqueViolation(err) {
		return err
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "servers_name_lower"):
		return ErrDuplicate{Constraint: "name"}
	default:
		return ErrDuplicate{Constraint: "hostname/port"}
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
	} = s.db
	if tx != nil {
		exec = tx
	}

	res, err := exec.ExecContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method,
			credential_ciphertext, host_key, host_key_added_at,
			os, kernel, architecture, remote_hostname, status, last_tested_at,
			created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.Name, in.Hostname, in.Port, in.Username, in.AuthMethod,
		nullString(in.Credential), nullString(in.HostKey), nullTime(in.HostKeyAdded),
		nullString(in.OS), nullString(in.Kernel), nullString(in.Architecture),
		nullString(in.RemoteHostname), in.Status, nullTime(in.LastTested),
		fromTime(in.CreatedAt), fromTime(in.UpdatedAt),
	)
	if err != nil {
		return Server{}, classifyConstraint(err)
	}
	in.ID, err = res.LastInsertId()
	if err != nil {
		return Server{}, err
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
		`UPDATE servers SET credential_ciphertext = ?, updated_at = ? WHERE id = ?`,
		nullString(ciphertext), fromTime(s.clock()), id)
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
	row := s.db.QueryRowContext(ctx, `SELECT `+serverColumns+` FROM servers WHERE id = ?`, id)
	srv, err := scanServer(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNoServer
	}
	return srv, err
}

// List returns every server ordered by name.
func (s *Store) List(ctx context.Context) ([]Server, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+serverColumns+` FROM servers ORDER BY LOWER(name)`)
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
		`SELECT `+serverColumns+` FROM servers WHERE id > ? ORDER BY id ASC LIMIT ?`, afterID, limit)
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
	sets := []string{"updated_at = ?"}
	args := []any{fromTime(s.clock())}
	if f.Name != nil {
		sets = append(sets, "name = ?")
		args = append(args, *f.Name)
	}
	if f.Hostname != nil {
		sets = append(sets, "hostname = ?")
		args = append(args, *f.Hostname)
	}
	if f.Port != nil {
		sets = append(sets, "port = ?")
		args = append(args, *f.Port)
	}
	if f.Username != nil {
		sets = append(sets, "username = ?")
		args = append(args, *f.Username)
	}
	if f.AuthMethod != nil {
		sets = append(sets, "auth_method = ?")
		args = append(args, *f.AuthMethod)
	}
	if f.Credential != nil {
		sets = append(sets, "credential_ciphertext = ?")
		args = append(args, *f.Credential)
	}
	args = append(args, id)
	res, err := s.db.ExecContext(ctx,
		`UPDATE servers SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...)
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
	Name       *string
	Hostname   *string
	Port       *int
	Username   *string
	AuthMethod *string
	Credential *string
}

// SetConnectivityResult stores the outcome of the latest connectivity
// attempt: status, last_tested_at and the detected system metadata.
// System fields are cleared when unknown.
func (s *Store) SetConnectivityResult(ctx context.Context, id int64, status string,
	osName, kernel, arch, remoteHostname string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE servers SET status = ?, last_tested_at = ?, os = ?, kernel = ?,
			architecture = ?, remote_hostname = ?, updated_at = ? WHERE id = ?`,
		status, fromTime(s.clock()),
		nullString(osName), nullString(kernel), nullString(arch), nullString(remoteHostname),
		fromTime(s.clock()), id)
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
	var added any
	if hostKey != "" {
		added = fromTime(s.clock())
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE servers SET host_key = ?, host_key_added_at = ?, updated_at = ? WHERE id = ?`,
		nullString(hostKey), added,
		fromTime(s.clock()), id)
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
	res, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, id)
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

// ReplaceCapabilities overwrites a server's capability rows inside tx.
func (s *Store) ReplaceCapabilities(ctx context.Context, tx *sql.Tx, serverID int64, caps []Capability) error {
	var exec interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	} = s.db
	if tx != nil {
		exec = tx
	}
	if _, err := exec.ExecContext(ctx, `DELETE FROM capabilities WHERE server_id = ?`, serverID); err != nil {
		return err
	}
	now := fromTime(s.clock())
	for _, c := range caps {
		avail := 0
		if c.Available {
			avail = 1
		}
		if _, err := exec.ExecContext(ctx,
			`INSERT INTO capabilities (server_id, capability, available, version, detected_at)
			VALUES (?, ?, ?, ?, ?)`,
			serverID, c.Capability, avail, nullString(c.Version), now); err != nil {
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
		FROM capabilities WHERE server_id = ? ORDER BY capability`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Capability
	for rows.Next() {
		var c Capability
		var available int
		var version sql.NullString
		var detected string
		if err := rows.Scan(&c.Capability, &available, &version, &detected); err != nil {
			return nil, err
		}
		c.Available = available == 1
		c.Version = version.String
		if c.DetectedAt, err = toTime(detected); err != nil {
			return nil, err
		}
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
	return fromTime(t)
}
