package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	cryptossh "golang.org/x/crypto/ssh"
)

// Limits for SSH key vault entries.
// MaxPassphraseLen (1024) is defined in payload.go.
const (
	MaxSSHKeyNameLen    = 120
	MaxSSHKeyDescLen    = 500
	MaxSSHKeyPrivateLen = 64 << 10 // 64 KiB
)

// Supported rotation modes.
const (
	RotateSSHKeyModeGenerate = "generate"
	RotateSSHKeyModeImport   = "import"
)

// Sentinel errors returned by the SSH key vault domain and service.
var (
	ErrSSHKeyNotFound    = errors.New("ssh key not found")
	ErrInvalidPrivateKey = errors.New("invalid private key")
	ErrSSHKeyInUse       = errors.New("ssh key is attached to one or more servers")
	ErrAuditUnavailable  = errors.New("audit logging unavailable")
)

// SSHKey is the safe metadata projection of a vault-stored SSH key.
// Encrypted key material never leaves the store/service boundary.
type SSHKey struct {
	ID                  int64
	Name                string
	Description         string
	KeyType             string
	FingerprintSHA256   string
	PublicKey           string
	HasPassphrase       bool
	AttachedServerCount int
	CreatedBy           *int64
	UpdatedBy           *int64
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// AttachedServer identifies a server currently referencing an SSH key.
type AttachedServer struct {
	ID   int64
	Name string
	Host string
}

// SSHKeyDetail is the full view of an SSH key including attached servers.
type SSHKeyDetail struct {
	SSHKey
	AttachedServers []AttachedServer
}

// NormalizedSSHKey holds derived public metadata extracted from a validated private key.
type NormalizedSSHKey struct {
	KeyType           string
	PublicKey         string
	FingerprintSHA256 string
}

// CreateSSHKeyInput carries parameters for importing an existing private key.
type CreateSSHKeyInput struct {
	Name        string
	Description string
	PrivateKey  string
	Passphrase  string
}

// GenerateSSHKeyInput carries parameters for generating a new Ed25519 key pair.
type GenerateSSHKeyInput struct {
	Name        string
	Description string
	Passphrase  string
}

// UpdateSSHKeyInput carries optional metadata edits for an existing SSH key.
type UpdateSSHKeyInput struct {
	Name        *string
	Description *string
}

// RotateSSHKeyInput carries parameters for replacing an existing key's material in place.
type RotateSSHKeyInput struct {
	Mode       string
	PrivateKey string
	Passphrase string
}

// sshKeyPrivateAAD binds encrypted private key material to its owning key ID.
func sshKeyPrivateAAD(id int64) []byte {
	return []byte(fmt.Sprintf("suar:ssh_key:v1:%d:private_key", id))
}

// sshKeyPassphraseAAD binds encrypted passphrase material to its owning key ID.
func sshKeyPassphraseAAD(id int64) []byte {
	return []byte(fmt.Sprintf("suar:ssh_key:v1:%d:passphrase", id))
}

// ValidateSSHKeyName trims and validates an SSH key display name.
func ValidateSSHKeyName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w: name must not be empty", ErrInvalid)
	}
	if utf8.RuneCountInString(name) > MaxSSHKeyNameLen {
		return "", fmt.Errorf("%w: name exceeds %d characters", ErrInvalid, MaxSSHKeyNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: name must not contain control characters", ErrInvalid)
		}
	}
	return name, nil
}

// ValidateSSHKeyDescription trims and validates an optional SSH key description.
func ValidateSSHKeyDescription(raw string) (string, error) {
	desc := strings.TrimSpace(raw)
	if utf8.RuneCountInString(desc) > MaxSSHKeyDescLen {
		return "", fmt.Errorf("%w: description exceeds %d characters", ErrInvalid, MaxSSHKeyDescLen)
	}
	for _, r := range desc {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return "", fmt.Errorf("%w: description contains invalid control character", ErrInvalid)
		}
	}
	return desc, nil
}

// ParseAndNormalizePrivateKey parses a PEM/OpenSSH private key (using passphrase
// when non-empty) and extracts its canonical SSH key type, authorized_keys public
// key string, and SHA-256 fingerprint.
func ParseAndNormalizePrivateKey(privateKeyPEM, passphrase string) (NormalizedSSHKey, error) {
	if strings.TrimSpace(privateKeyPEM) == "" {
		return NormalizedSSHKey{}, fmt.Errorf("%w: private key is required", ErrInvalidPrivateKey)
	}
	if len(privateKeyPEM) > MaxSSHKeyPrivateLen {
		return NormalizedSSHKey{}, fmt.Errorf("%w: private key exceeds %d bytes", ErrInvalidPrivateKey, MaxSSHKeyPrivateLen)
	}
	if len(passphrase) > MaxPassphraseLen {
		return NormalizedSSHKey{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalidPrivateKey, MaxPassphraseLen)
	}

	var (
		signer cryptossh.Signer
		err    error
	)
	if passphrase != "" {
		signer, err = cryptossh.ParsePrivateKeyWithPassphrase([]byte(privateKeyPEM), []byte(passphrase))
	} else {
		signer, err = cryptossh.ParsePrivateKey([]byte(privateKeyPEM))
	}
	if err != nil {
		return NormalizedSSHKey{}, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}

	pub := signer.PublicKey()
	return NormalizedSSHKey{
		KeyType:           pub.Type(),
		PublicKey:         strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(pub))),
		FingerprintSHA256: cryptossh.FingerprintSHA256(pub),
	}, nil
}

// GenerateEd25519Key generates a new Ed25519 key pair encoded in OpenSSH PEM format,
// optionally protected with passphrase, along with its normalized public metadata.
func GenerateEd25519Key(comment, passphrase string) (privateKeyPEM string, normalized NormalizedSSHKey, err error) {
	if len(passphrase) > MaxPassphraseLen {
		return "", NormalizedSSHKey{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrInvalid, MaxPassphraseLen)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", NormalizedSSHKey{}, fmt.Errorf("generate ed25519 key: %w", err)
	}

	var block *pem.Block
	if passphrase != "" {
		block, err = cryptossh.MarshalPrivateKeyWithPassphrase(priv, comment, []byte(passphrase))
	} else {
		block, err = cryptossh.MarshalPrivateKey(priv, comment)
	}
	if err != nil {
		return "", NormalizedSSHKey{}, fmt.Errorf("marshal private key: %w", err)
	}

	sshPub, err := cryptossh.NewPublicKey(pub)
	if err != nil {
		return "", NormalizedSSHKey{}, fmt.Errorf("derive ssh public key: %w", err)
	}

	pemBytes := pem.EncodeToMemory(block)
	if len(pemBytes) == 0 {
		return "", NormalizedSSHKey{}, errors.New("encode private key PEM")
	}

	return string(pemBytes), NormalizedSSHKey{
		KeyType:           sshPub.Type(),
		PublicKey:         strings.TrimSpace(string(cryptossh.MarshalAuthorizedKey(sshPub))),
		FingerprintSHA256: cryptossh.FingerprintSHA256(sshPub),
	}, nil
}
