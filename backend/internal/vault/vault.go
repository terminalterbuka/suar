// Package vault provides the credential encryption vault: AES-256-GCM
// encryption and decryption with additional authenticated data (AAD),
// plus loading of the master key from the environment or a secret file.
//
// The vault is deliberately domain-free: it knows nothing about servers,
// SSH or the database. Callers build the AAD that binds a ciphertext to
// its purpose (for credentials, the owning server ID), so the binding
// stays with the domain that owns the identity.
//
// A vault without a key is "unavailable" rather than an error: Suar runs
// soft-failed, with inventory readable and any credential operation
// returning an actionable error. There is never a plaintext fallback.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Ciphertext format: "v1.<base64 nonce>.<base64 sealed>". The version
// prefix lets the format evolve (key rotation tooling, algorithm changes)
// without a database migration.
const ciphertextVersion = "v1"

const (
	// keySize is the AES-256 key length in bytes.
	keySize = 32
	// nonceSize is the GCM standard nonce length.
	nonceSize = 12
	// maxPlaintext bounds what the vault will encrypt in one operation.
	// Credential payloads are far smaller; the cap prevents an accidental
	// unbounded allocation through a caller bug.
	maxPlaintext = 64 << 10 // 64 KiB
	// maxCiphertext bounds the accepted stored form symmetrically
	// (version, two base64 blobs and separators, decrypted size capped).
	maxCiphertext = 128 << 10 // 128 KiB
)

// b64 encodes the raw binary parts of the ciphertext (standard alphabet,
// no padding).
var b64 = base64.RawStdEncoding

// Errors returned by the vault. ErrDecrypt intentionally does not
// distinguish between a wrong key, a wrong AAD and tampering: none of
// them change what an operator should do.
var (
	// ErrUnavailable is returned when the vault has no key loaded.
	ErrUnavailable = errors.New("credential encryption key not configured")
	// ErrDecrypt is returned when decryption or authentication fails.
	ErrDecrypt = errors.New("credential decryption failed")
	// ErrInvalidCiphertext is returned for malformed stored ciphertexts.
	ErrInvalidCiphertext = errors.New("malformed ciphertext")
)

// Vault encrypts and decrypts credential material with AES-256-GCM.
type Vault struct {
	key []byte
}

// New builds a vault around a 32-byte master key. A nil or empty key
// yields an unavailable vault (soft-fail mode); Encrypt and Decrypt then
// return ErrUnavailable and every other behaviour stays unchanged.
func New(key []byte) *Vault {
	return &Vault{key: key}
}

// Available reports whether credential operations can run.
func (v *Vault) Available() bool { return len(v.key) == keySize }

// Encrypt seals plaintext with AES-256-GCM under aad and returns the
// versioned ciphertext string. A fresh random nonce is drawn per call,
// so encrypting the same plaintext twice yields different ciphertexts.
func (v *Vault) Encrypt(plaintext, aad []byte) (string, error) {
	if !v.Available() {
		return "", ErrUnavailable
	}
	if len(plaintext) > maxPlaintext {
		return "", fmt.Errorf("plaintext exceeds %d bytes", maxPlaintext)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	sealed, err := v.seal(nonce, plaintext, aad)
	if err != nil {
		return "", err
	}
	return ciphertextVersion + "." +
		b64.EncodeToString(nonce) + "." +
		b64.EncodeToString(sealed), nil
}

// Decrypt opens a versioned ciphertext produced by Encrypt under the
// same aad. Wrong key, wrong AAD, tampering and truncation all surface
// as ErrDecrypt; malformed structure as ErrInvalidCiphertext. No failure
// path panics.
func (v *Vault) Decrypt(ciphertext string, aad []byte) ([]byte, error) {
	if !v.Available() {
		return nil, ErrUnavailable
	}
	nonce, sealed, err := split(ciphertext)
	if err != nil {
		return nil, err
	}
	plaintext, err := v.aes(nonce, sealed, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// seal appends the GCM tag to the ciphertext in one output buffer.
func (v *Vault) seal(nonce, plaintext, aad []byte) ([]byte, error) {
	gcm, err := v.cipher()
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nil
}

// aes is the raw open step; it wraps the cipher error so callers see
// ErrDecrypt instead of the underlying failure reason.
func (v *Vault) aes(nonce, sealed, aad []byte) ([]byte, error) {
	if len(sealed) > maxCiphertext {
		return nil, ErrInvalidCiphertext
	}
	gcm, err := v.cipher()
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, sealed, aad)
}

func (v *Vault) cipher() (cipher.AEAD, error) {
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, fmt.Errorf("build cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("build GCM: %w", err)
	}
	return gcm, nil
}

// split parses "v1.<nonce>.<sealed>" into its raw parts.
func split(ciphertext string) (nonce, sealed []byte, err error) {
	if len(ciphertext) > maxCiphertext {
		return nil, nil, ErrInvalidCiphertext
	}
	parts := strings.Split(ciphertext, ".")
	if len(parts) != 3 {
		return nil, nil, ErrInvalidCiphertext
	}
	if parts[0] != ciphertextVersion {
		return nil, nil, fmt.Errorf("%w: unsupported version %q", ErrInvalidCiphertext, parts[0])
	}
	if nonce, err = b64.DecodeString(parts[1]); err != nil {
		return nil, nil, fmt.Errorf("%w: nonce: %v", ErrInvalidCiphertext, err)
	}
	if len(nonce) != nonceSize {
		return nil, nil, fmt.Errorf("%w: nonce length %d", ErrInvalidCiphertext, len(nonce))
	}
	if sealed, err = b64.DecodeString(parts[2]); err != nil {
		return nil, nil, fmt.Errorf("%w: payload: %v", ErrInvalidCiphertext, err)
	}
	return nonce, sealed, nil
}
