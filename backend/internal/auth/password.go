// Package auth implements Suar's authentication core: Argon2id password
// hashing, user/session persistence, login, logout, bootstrap and the
// process-local login rate limiter.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters follow the OWASP password-storage recommendation
// (m=19 MiB, t=2, p=1). They are deliberately conservative about memory so
// the distroless container stays within typical limits.
const (
	argon2MemoryKiB = 19 * 1024
	argon2Time      = 2
	argon2Parallel  = 1
	argon2KeyLen    = 32
	argon2SaltLen   = 16
)

// hashFormat is the PHC string layout produced and consumed here.
const hashFormat = "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s"

var (
	// ErrInvalidPassword is returned when a password does not match its hash.
	ErrInvalidPassword = errors.New("password does not match")
	// ErrMalformedHash is returned for hashes this package did not write.
	ErrMalformedHash = errors.New("malformed password hash")

	hashParts = regexp.MustCompile(`^\$argon2id\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$`)

	fastTestKDF atomic.Bool
)

// EnableFastTestKDF lowers Argon2id cost to (m=8 MiB, t=1, p=1) for non-crypto
// integration test fixtures. Production code must never call this.
func EnableFastTestKDF() {
	if !testing.Testing() {
		panic("EnableFastTestKDF must only be called from go test")
	}
	fastTestKDF.Store(true)
}

// HashPassword derives an Argon2id hash in PHC string format. It never
// returns the plaintext or an empty hash.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	mem := uint32(argon2MemoryKiB)
	tCost := uint32(argon2Time)
	par := uint8(argon2Parallel)
	if fastTestKDF.Load() {
		mem = 8 * 1024
		tCost = 1
		par = 1
	}
	key := argon2.IDKey([]byte(password), salt, tCost, mem, par, argon2KeyLen)
	return fmt.Sprintf(hashFormat,
		argon2.Version, mem, tCost, par,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword reports whether password matches the stored PHC hash.
// Malformed hashes and malformed passwords never match; the comparison of
// derived keys is constant time.
func VerifyPassword(password, hash string) error {
	m := hashParts.FindStringSubmatch(hash)
	if m == nil {
		return ErrMalformedHash
	}
	var version, memory, time, parallel uint32
	if _, err := fmt.Sscanf(m[1]+" "+m[2]+" "+m[3]+" "+m[4], "%d %d %d %d",
		&version, &memory, &time, &parallel); err != nil {
		return ErrMalformedHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(m[5])
	if err != nil || len(salt) == 0 {
		return ErrMalformedHash
	}
	want, err := base64.RawStdEncoding.DecodeString(m[6])
	if err != nil || len(want) == 0 {
		return ErrMalformedHash
	}
	got := argon2.IDKey([]byte(password), salt, time, memory, uint8(parallel), uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrInvalidPassword
	}
	return nil
}

// UsernamePattern is the accepted username shape: 3-64 characters of
// ASCII letters, digits, dots, underscores and hyphens.
var UsernamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`)

// ValidUsername reports whether name is an acceptable username.
func ValidUsername(name string) bool { return UsernamePattern.MatchString(name) }

// MinPasswordLength is the minimum accepted password length.
const MinPasswordLength = 8

// ValidPassword reports whether password meets the minimum policy. Length
// is the only rule: composition requirements push users toward weaker,
// predictable passwords.
func ValidPassword(password string) bool {
	return len(password) >= MinPasswordLength && strings.TrimSpace(password) == password
}
