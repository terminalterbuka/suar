package vault

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Environment variables carrying the master key material. Exactly one may
// be set; both together is a configuration error and neither means the
// vault runs unavailable (soft-fail).
const (
	// EnvKey names a base64-encoded 32-byte key given inline. The value is
	// never logged.
	EnvKey = "SUAR_CREDENTIAL_KEY"
	// EnvKeyFile names a file whose entire content is a base64-encoded
	// 32-byte key, as consumed by Docker/Podman secret mounts. The path
	// may be logged; the content never is.
	EnvKeyFile = "SUAR_CREDENTIAL_KEY_FILE"
)

// ErrKeyConfigured is the actionable error for ambiguous key configuration.
var ErrKeyConfigured = errors.New(
	"set either SUAR_CREDENTIAL_KEY or SUAR_CREDENTIAL_KEY_FILE, not both")

// LoadKey resolves the master key from the environment. It returns
//
//	(nil, nil)      when neither source is set   (vault unavailable),
//	(key, nil)      when exactly one source yields a valid key,
//	(nil, err)      when both are set or the chosen source is invalid.
//
// lookup and readFile are injectable for tests; production passes
// os.LookupEnv and os.ReadFile. File contents and env values are never
// included in returned errors.
func LoadKey(lookup func(string) (string, bool), readFile func(string) ([]byte, error)) ([]byte, error) {
	_, envSet := lookup(EnvKey)
	_, fileSet := lookup(EnvKeyFile)

	if envSet && fileSet {
		return nil, ErrKeyConfigured
	}
	if envSet {
		return parseKey(EnvKey, lookupValue(lookup, EnvKey))
	}
	if fileSet {
		return loadKeyFile(EnvKeyFile, lookupValue(lookup, EnvKeyFile), readFile)
	}
	return nil, nil
}

// lookupValue fetches a value known to exist. It keeps the
// presence/absence checks above free of tuple unpacking.
func lookupValue(lookup func(string) (string, bool), name string) string {
	v, ok := lookup(name)
	if !ok {
		return ""
	}
	return v
}

// parseKey decodes a base64-encoded 32-byte key from an env value.
func parseKey(name, value string) ([]byte, error) {
	key, err := decodeKey(name, strings.TrimSpace(value))
	if err != nil {
		return nil, err
	}
	return key, nil
}

// loadKeyFile reads and decodes a key file. The file must be a regular
// file: directories, FIFOs and symlinks (pointing anywhere) are rejected,
// and mode bits such as 0400/0444 are accepted because container secret
// mounts commonly ship them. The path appears in errors; the content
// never does.
func loadKeyFile(name, path string, readFile func(string) ([]byte, error)) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%s: stat %s: %w", name, path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: %s is not a regular file (mode %s)", name, path, info.Mode())
	}
	raw, err := readFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: read %s: %w", name, path, err)
	}
	return decodeKey(name, strings.TrimSpace(string(raw)))
}

// decodeKey base64-decodes and validates the 32-byte length requirement.
func decodeKey(name, value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s: must be a base64-encoded 32-byte key", name)
	}
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(key) != keySize {
		return nil, fmt.Errorf("%s: key must be 32 bytes, got %d", name, len(key))
	}
	return key, nil
}
