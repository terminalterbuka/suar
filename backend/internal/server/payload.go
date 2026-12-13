// Package server holds the server inventory domain: registration data,
// credential payloads, host-key trust state and the application service
// that orchestrates storage, encryption and connectivity.
package server

import (
	"errors"
	"fmt"
)

// Credential payload version and authentication methods.
const (
	// PayloadVersion is the current credential payload format version.
	PayloadVersion = 1
	// AuthMethodPassword registers password authentication.
	AuthMethodPassword = "password"
	// AuthMethodSSHKey registers public-key authentication.
	AuthMethodSSHKey = "ssh_key"
	// AuthMethodVaultKey registers central SSH key vault authentication.
	AuthMethodVaultKey = "vault_key"
)

// Resource limits for credential inputs. They bound memory use and reject
// obviously broken input before any crypto happens.
const (
	MaxPasswordLen   = 1024
	MaxPassphraseLen = 1024
	MaxPrivateKeyLen = 32 << 10 // 32 KiB: covers PEM keys far larger than RSA-4096
	MinPrivateKeyLen = 100      // a real PEM block cannot be shorter
)

// Errors describing malformed credential payloads. HTTP mapping and
// wording live in the transport layer.
var (
	// ErrUnknownPayloadVersion is returned when a payload carries a
	// version this build cannot interpret.
	ErrUnknownPayloadVersion = errors.New("unsupported credential payload version")
	// ErrPayloadInvalid covers shape errors: wrong type, missing fields,
	// oversized values.
	ErrPayloadInvalid = errors.New("invalid credential payload")
)

// CredentialPayload is the structured, versioned plaintext that is
// encrypted as a whole. Exactly one authentication method's fields are
// populated. Plaintext instances live only in memory for the duration of
// the encrypt or connect operation: they are never logged and never
// returned through the API.
type CredentialPayload struct {
	Version int    `json:"v"`
	Type    string `json:"type"`
	// Password is set when Type is AuthMethodPassword.
	Password string `json:"password,omitempty"`
	// PrivateKeyPEM is the OpenSSH/PEM private key when Type is
	// AuthMethodSSHKey.
	PrivateKeyPEM string `json:"privateKeyPEM,omitempty"`
	// Passphrase decrypts an encrypted private key; optional.
	Passphrase string `json:"passphrase,omitempty"`
}

// NewPasswordPayload builds a password credential after enforcing the
// input bounds.
func NewPasswordPayload(password string) (CredentialPayload, error) {
	if len(password) == 0 {
		return CredentialPayload{}, fmt.Errorf("%w: password must not be empty", ErrPayloadInvalid)
	}
	if len(password) > MaxPasswordLen {
		return CredentialPayload{}, fmt.Errorf("%w: password exceeds %d bytes", ErrPayloadInvalid, MaxPasswordLen)
	}
	return CredentialPayload{
		Version:  PayloadVersion,
		Type:     AuthMethodPassword,
		Password: password,
	}, nil
}

// NewKeyPayload builds a private-key credential, optionally encrypted
// with a passphrase, after enforcing the input bounds. The PEM is not
// parsed here; the SSH layer rejects unusable keys at connect time.
func NewKeyPayload(privateKeyPEM, passphrase string) (CredentialPayload, error) {
	if len(privateKeyPEM) < MinPrivateKeyLen {
		return CredentialPayload{}, fmt.Errorf("%w: private key too short", ErrPayloadInvalid)
	}
	if len(privateKeyPEM) > MaxPrivateKeyLen {
		return CredentialPayload{}, fmt.Errorf("%w: private key exceeds %d bytes", ErrPayloadInvalid, MaxPrivateKeyLen)
	}
	if len(passphrase) > MaxPassphraseLen {
		return CredentialPayload{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrPayloadInvalid, MaxPassphraseLen)
	}
	return CredentialPayload{
		Version:       PayloadVersion,
		Type:          AuthMethodSSHKey,
		PrivateKeyPEM: privateKeyPEM,
		Passphrase:    passphrase,
	}, nil
}

// Encode serializes the payload to the JSON form stored in the vault.
func (p CredentialPayload) Encode() ([]byte, error) {
	if p.Version != PayloadVersion {
		return nil, fmt.Errorf("%w: %d", ErrUnknownPayloadVersion, p.Version)
	}
	switch p.Type {
	case AuthMethodPassword:
		if p.Password == "" || p.PrivateKeyPEM != "" {
			return nil, fmt.Errorf("%w: password payload shape", ErrPayloadInvalid)
		}
	case AuthMethodSSHKey:
		if p.PrivateKeyPEM == "" || p.Password != "" {
			return nil, fmt.Errorf("%w: ssh_key payload shape", ErrPayloadInvalid)
		}
	default:
		return nil, fmt.Errorf("%w: unknown type %q", ErrPayloadInvalid, p.Type)
	}
	// json.Marshal never fails on this string-only struct.
	return jsonMarshal(p), nil
}

// Decode parses and validates a stored payload. Unknown versions and
// shapes that do not match the declared type are rejected so a future
// format cannot be silently misread.
func Decode(data []byte) (CredentialPayload, error) {
	p, err := jsonUnmarshal(data)
	if err != nil {
		return CredentialPayload{}, fmt.Errorf("%w: %v", ErrPayloadInvalid, err)
	}
	if p.Version != PayloadVersion {
		return CredentialPayload{}, fmt.Errorf("%w: %d", ErrUnknownPayloadVersion, p.Version)
	}
	switch p.Type {
	case AuthMethodPassword:
		if p.Password == "" || p.PrivateKeyPEM != "" || p.Passphrase != "" {
			return CredentialPayload{}, fmt.Errorf("%w: password payload shape", ErrPayloadInvalid)
		}
		if len(p.Password) > MaxPasswordLen {
			return CredentialPayload{}, fmt.Errorf("%w: password exceeds %d bytes", ErrPayloadInvalid, MaxPasswordLen)
		}
	case AuthMethodSSHKey:
		if p.PrivateKeyPEM == "" || p.Password != "" {
			return CredentialPayload{}, fmt.Errorf("%w: ssh_key payload shape", ErrPayloadInvalid)
		}
		if len(p.PrivateKeyPEM) > MaxPrivateKeyLen {
			return CredentialPayload{}, fmt.Errorf("%w: private key exceeds %d bytes", ErrPayloadInvalid, MaxPrivateKeyLen)
		}
		if len(p.Passphrase) > MaxPassphraseLen {
			return CredentialPayload{}, fmt.Errorf("%w: passphrase exceeds %d bytes", ErrPayloadInvalid, MaxPassphraseLen)
		}
	default:
		return CredentialPayload{}, fmt.Errorf("%w: unknown type %q", ErrPayloadInvalid, p.Type)
	}
	return p, nil
}

// AuthMethod reports the authentication method matching the payload type,
// i.e. the value stored in the servers.auth_method column. An invalid
// payload has no method; callers treat that as an integrity error.
func (p CredentialPayload) AuthMethod() string {
	switch p.Type {
	case AuthMethodPassword, AuthMethodSSHKey:
		return p.Type
	default:
		return ""
	}
}
