// Package auth implements Suar's authentication core: Argon2id password
// hashing, user/session persistence, login, logout, bootstrap and the
// process-local login rate limiter.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"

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

	// Strict verification bounds enforced on PHC hashes read from storage to
	// prevent integer overflow (G115) and CPU/memory DoS from tampered hashes.
	minArgon2MemoryKiB uint64 = 1024
	maxArgon2MemoryKiB uint64 = 256 * 1024
	minArgon2Time      uint64 = 1
	maxArgon2Time      uint64 = 16
	minArgon2Parallel  uint64 = 1
	maxArgon2Parallel  uint64 = 16
	minArgon2SaltLen          = 8
	maxArgon2SaltLen          = 64
	minArgon2KeyLen           = 16
	maxArgon2KeyLen           = 64
)

// hashFormat is the PHC string layout produced and consumed here.
const hashFormat = "$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s"

var (
	// ErrInvalidPassword is returned when a password does not match its hash.
	ErrInvalidPassword = errors.New("password does not match")
	// ErrMalformedHash is returned for hashes this package did not write.
	ErrMalformedHash = errors.New("malformed password hash")
	// ErrPasswordTooLong is returned when a password exceeds MaxPasswordLength.
	ErrPasswordTooLong = errors.New("password exceeds maximum length")

	hashParts = regexp.MustCompile(`^\$argon2id\$v=(\d+)\$m=(\d+),t=(\d+),p=(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$`)

	fastTestKDF atomic.Bool
	argon2Sem   = newArgon2Semaphore()
)

func newArgon2Semaphore() chan struct{} {
	n := runtime.GOMAXPROCS(0)
	if n < 2 {
		n = 2
	}
	if n > 4 {
		n = 4
	}
	return make(chan struct{}, n)
}

func acquireArgon2(ctx context.Context) (func(), error) {
	if ctx == nil {
		argon2Sem <- struct{}{}
		return func() { <-argon2Sem }, nil
	}
	select {
	case argon2Sem <- struct{}{}:
		return func() { <-argon2Sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// EnableFastTestKDF lowers Argon2id cost to (m=8 MiB, t=1, p=1) for non-crypto
// integration test fixtures. Production binaries never import package testing,
// so flag.Lookup("test.v") is guaranteed nil and any production call panics.
func EnableFastTestKDF() {
	if flag.Lookup("test.v") == nil {
		panic("EnableFastTestKDF must only be called from go test")
	}
	fastTestKDF.Store(true)
}

// HashPassword derives an Argon2id hash in PHC string format. It never
// returns the plaintext or an empty hash.
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext derives an Argon2id hash in PHC string format while
// bounding concurrent memory-hard derivations via a package semaphore.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	if len(password) > MaxPasswordLength {
		return "", ErrPasswordTooLong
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
	release, err := acquireArgon2(ctx)
	if err != nil {
		return "", err
	}
	defer release()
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
	return VerifyPasswordContext(context.Background(), password, hash)
}

// VerifyPasswordContext verifies password against hash while respecting the
// Argon2id concurrency semaphore and context cancellation.
func VerifyPasswordContext(ctx context.Context, password, hash string) error {
	m := hashParts.FindStringSubmatch(hash)
	if m == nil {
		return ErrMalformedHash
	}
	version, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil || version != uint64(argon2.Version) {
		return ErrMalformedHash
	}
	memory, err := strconv.ParseUint(m[2], 10, 32)
	if err != nil || memory < minArgon2MemoryKiB || memory > maxArgon2MemoryKiB {
		return ErrMalformedHash
	}
	timeCost, err := strconv.ParseUint(m[3], 10, 32)
	if err != nil || timeCost < minArgon2Time || timeCost > maxArgon2Time {
		return ErrMalformedHash
	}
	parallel, err := strconv.ParseUint(m[4], 10, 8)
	if err != nil || parallel < minArgon2Parallel || parallel > maxArgon2Parallel {
		return ErrMalformedHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(m[5])
	if err != nil || len(salt) < minArgon2SaltLen || len(salt) > maxArgon2SaltLen {
		return ErrMalformedHash
	}
	want, err := base64.RawStdEncoding.DecodeString(m[6])
	if err != nil || len(want) < minArgon2KeyLen || len(want) > maxArgon2KeyLen {
		return ErrMalformedHash
	}
	if len(password) > MaxPasswordLength {
		return ErrInvalidPassword
	}
	release, err := acquireArgon2(ctx)
	if err != nil {
		return err
	}
	defer release()
	got := argon2.IDKey([]byte(password), salt, uint32(timeCost), uint32(memory), uint8(parallel), uint32(len(want)))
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

// MinPasswordLength and MaxPasswordLength bound accepted password lengths.
const (
	MinPasswordLength = 8
	MaxPasswordLength = 1024
)

// ValidPassword reports whether password meets the length policy. Length
// is the only rule: composition requirements push users toward weaker,
// predictable passwords.
func ValidPassword(password string) bool {
	return len(password) >= MinPasswordLength &&
		len(password) <= MaxPasswordLength &&
		strings.TrimSpace(password) == password
}
