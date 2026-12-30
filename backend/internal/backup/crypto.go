package backup

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

var fastBackupTestKDF atomic.Bool

// EnableFastTestKDF lowers Argon2id parameters in SealBundle to (m=8 MiB, t=1, p=1)
// for non-crypto integration test fixtures. Production binaries never import
// package testing, so flag.Lookup("test.v") is guaranteed nil and panics.
func EnableFastTestKDF() {
	if flag.Lookup("test.v") == nil {
		panic("EnableFastTestKDF must only be called from go test")
	}
	fastBackupTestKDF.Store(true)
}

const (
	kdfAlgorithmArgon2id = "argon2id"
	cipherAES256GCM      = "aes-256-gcm"

	saltSize  = 16
	keySize   = 32
	nonceSize = 12

	// Default Argon2id parameters tuned for strong offline resistance with
	// practical export/import latency on small self-hosted instances.
	defaultArgonTime    uint32 = 3
	defaultArgonMemory  uint32 = 64 * 1024 // 64 MiB
	defaultArgonThreads uint8  = 4

	// Safe bounds enforced during OpenBundle to prevent CPU/memory DoS from
	// crafted backup headers.
	minArgonTime    uint32 = 1
	maxArgonTime    uint32 = 10
	minArgonMemory  uint32 = 8 * 1024   // 8 MiB
	maxArgonMemory  uint32 = 256 * 1024 // 256 MiB
	minArgonThreads uint8  = 1
	maxArgonThreads uint8  = 16
)

// KDFParams stores the key-derivation parameters serialized in the envelope header.
type KDFParams struct {
	Algorithm string `json:"algorithm"`
	Salt      string `json:"salt"`
	Time      uint32 `json:"time"`
	Memory    uint32 `json:"memory"`
	Threads   uint8  `json:"threads"`
}

// EncryptedBundle is the self-describing JSON envelope persisted as a .suarbak file.
type EncryptedBundle struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	ExportedAt  string    `json:"exportedAt"`
	SuarVersion string    `json:"suarVersion"`
	KDF         KDFParams `json:"kdf"`
	Cipher      string    `json:"cipher"`
	Nonce       string    `json:"nonce"`
	Ciphertext  string    `json:"ciphertext"`
}

// SealBundle validates payload, compresses its JSON representation with gzip,
// derives a 32-byte key via Argon2id, and encrypts it with AES-256-GCM binding
// header metadata as Additional Authenticated Data (AAD).
func SealBundle(payload *BundlePayload, passphrase string, suarVersion string, now time.Time) ([]byte, error) {
	if len(passphrase) < MinPassphraseLength || strings.TrimSpace(passphrase) == "" {
		return nil, fmt.Errorf("%w: must be at least %d characters", ErrInvalidPassphrase, MinPassphraseLength)
	}
	if payload == nil {
		return nil, fmt.Errorf("%w: payload is nil", ErrInvalidPayload)
	}

	normalized := *payload
	normalized.Format = BundleFormat
	normalized.Version = CurrentBundleVersion
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	normalized.ExportedAt = now
	if strings.TrimSpace(suarVersion) != "" {
		normalized.SuarVersion = strings.TrimSpace(suarVersion)
	}

	if err := ValidatePayload(&normalized); err != nil {
		return nil, err
	}

	plaintextJSON, err := json.Marshal(&normalized)
	if err != nil {
		return nil, fmt.Errorf("marshal backup payload: %w", err)
	}

	compressed, err := gzipCompress(plaintextJSON)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	kdfTime := defaultArgonTime
	kdfMemory := defaultArgonMemory
	kdfThreads := defaultArgonThreads
	if fastBackupTestKDF.Load() {
		kdfTime = minArgonTime
		kdfMemory = minArgonMemory
		kdfThreads = minArgonThreads
	}

	env := EncryptedBundle{
		Format:      BundleFormat,
		Version:     CurrentBundleVersion,
		ExportedAt:  now.Format(time.RFC3339),
		SuarVersion: normalized.SuarVersion,
		KDF: KDFParams{
			Algorithm: kdfAlgorithmArgon2id,
			Salt:      base64.StdEncoding.EncodeToString(salt),
			Time:      kdfTime,
			Memory:    kdfMemory,
			Threads:   kdfThreads,
		},
		Cipher: cipherAES256GCM,
		Nonce:  base64.StdEncoding.EncodeToString(nonce),
	}

	key := argon2.IDKey([]byte(passphrase), salt, env.KDF.Time, env.KDF.Memory, env.KDF.Threads, keySize)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, compressed, buildAAD(&env))
	env.Ciphertext = base64.StdEncoding.EncodeToString(sealed)

	raw, err := json.Marshal(&env)
	if err != nil {
		return nil, fmt.Errorf("marshal encrypted bundle: %w", err)
	}
	if len(raw) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds %d", ErrBundleTooLarge, len(raw), MaxBundleBytes)
	}
	return raw, nil
}

// OpenBundle parses, authenticates, decrypts, decompresses, and validates a
// .suarbak envelope. Any wrong passphrase or tampering error maps to
// ErrInvalidPassphraseOrCorrupt.
func OpenBundle(raw []byte, passphrase string) (*BundlePayload, error) {
	if len(raw) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds %d", ErrBundleTooLarge, len(raw), MaxBundleBytes)
	}
	if passphrase == "" {
		return nil, fmt.Errorf("%w: passphrase is required", ErrInvalidPassphrase)
	}

	var env EncryptedBundle
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: malformed envelope", ErrInvalidPassphraseOrCorrupt)
	}

	if env.Format != BundleFormat {
		return nil, fmt.Errorf("%w: unexpected format %q", ErrInvalidPayload, env.Format)
	}
	if env.Version != CurrentBundleVersion {
		return nil, fmt.Errorf("%w: version %d", ErrUnsupportedVersion, env.Version)
	}
	if env.Cipher != cipherAES256GCM {
		return nil, fmt.Errorf("%w: unsupported cipher %q", ErrInvalidPassphraseOrCorrupt, env.Cipher)
	}

	salt, err := validateKDF(env.KDF)
	if err != nil {
		return nil, err
	}

	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return nil, fmt.Errorf("%w: invalid nonce", ErrInvalidPassphraseOrCorrupt)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return nil, fmt.Errorf("%w: invalid ciphertext", ErrInvalidPassphraseOrCorrupt)
	}

	key := argon2.IDKey([]byte(passphrase), salt, env.KDF.Time, env.KDF.Memory, env.KDF.Threads, keySize)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	compressed, err := gcm.Open(nil, nonce, ciphertext, buildAAD(&env))
	if err != nil {
		return nil, ErrInvalidPassphraseOrCorrupt
	}

	decompressed, err := gzipDecompress(compressed)
	if err != nil {
		return nil, err
	}

	var payload BundlePayload
	if err := json.Unmarshal(decompressed, &payload); err != nil {
		return nil, fmt.Errorf("%w: malformed payload JSON", ErrInvalidPassphraseOrCorrupt)
	}
	if err := ValidatePayload(&payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

func validateKDF(p KDFParams) ([]byte, error) {
	if p.Algorithm != kdfAlgorithmArgon2id {
		return nil, fmt.Errorf("%w: unsupported KDF %q", ErrInvalidPassphraseOrCorrupt, p.Algorithm)
	}
	if p.Time < minArgonTime || p.Time > maxArgonTime {
		return nil, fmt.Errorf("%w: KDF time %d out of bounds", ErrInvalidPassphraseOrCorrupt, p.Time)
	}
	if p.Memory < minArgonMemory || p.Memory > maxArgonMemory {
		return nil, fmt.Errorf("%w: KDF memory %d out of bounds", ErrInvalidPassphraseOrCorrupt, p.Memory)
	}
	if p.Threads < minArgonThreads || p.Threads > maxArgonThreads {
		return nil, fmt.Errorf("%w: KDF threads %d out of bounds", ErrInvalidPassphraseOrCorrupt, p.Threads)
	}
	salt, err := base64.StdEncoding.DecodeString(p.Salt)
	if err != nil || len(salt) != saltSize {
		return nil, fmt.Errorf("%w: invalid salt", ErrInvalidPassphraseOrCorrupt)
	}
	return salt, nil
}

func buildAAD(env *EncryptedBundle) []byte {
	return []byte(fmt.Sprintf(
		"%s|%d|%s|%s|%d|%d|%d|%s",
		env.Format,
		env.Version,
		env.KDF.Algorithm,
		env.KDF.Salt,
		env.KDF.Time,
		env.KDF.Memory,
		env.KDF.Threads,
		env.Cipher,
	))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return gcm, nil
}

func gzipCompress(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("gzip write: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("gzip close: %w", err)
	}
	return buf.Bytes(), nil
}

func gzipDecompress(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip stream", ErrInvalidPassphraseOrCorrupt)
	}
	defer func() { _ = zr.Close() }()

	limited := io.LimitReader(zr, MaxDecompressedBytes+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: gzip read failed", ErrInvalidPassphraseOrCorrupt)
	}
	if len(out) > MaxDecompressedBytes {
		return nil, fmt.Errorf("%w: decompressed payload exceeds %d bytes", ErrBundleTooLarge, MaxDecompressedBytes)
	}
	return out, nil
}
