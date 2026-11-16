package server

import (
	"errors"
	"strings"
	"testing"
)

func TestPasswordPayloadRoundtrip(t *testing.T) {
	p, err := NewPasswordPayload("hunter2")
	if err != nil {
		t.Fatalf("NewPasswordPayload: %v", err)
	}
	if p.Type != AuthMethodPassword || p.AuthMethod() != AuthMethodPassword {
		t.Fatalf("payload type = %q", p.Type)
	}
	data, err := p.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got != p {
		t.Fatalf("roundtrip mismatch: %+v vs %+v", got, p)
	}
}

func TestKeyPayloadRoundtrip(t *testing.T) {
	pem := strings.Repeat("-----BEGIN OPENSSH PRIVATE KEY-----\n", 4) // > MinPrivateKeyLen bytes
	p, err := NewKeyPayload(pem, "phrase")
	if err != nil {
		t.Fatalf("NewKeyPayload: %v", err)
	}
	if p.AuthMethod() != AuthMethodSSHKey {
		t.Fatalf("payload type = %q", p.Type)
	}
	data, err := p.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if got != p {
		t.Fatalf("roundtrip mismatch")
	}
}

func TestKeyPayloadWithoutPassphrase(t *testing.T) {
	pem := strings.Repeat("k\n", 60)
	p, err := NewKeyPayload(pem, "")
	if err != nil {
		t.Fatalf("NewKeyPayload: %v", err)
	}
	if p.Passphrase != "" {
		t.Fatal("passphrase should be empty")
	}
}

func TestPayloadLimits(t *testing.T) {
	longPass := strings.Repeat("p", MaxPasswordLen+1)
	if _, err := NewPasswordPayload(longPass); !errors.Is(err, ErrPayloadInvalid) {
		t.Fatalf("over-long password: err = %v", err)
	}
	if _, err := NewPasswordPayload(""); !errors.Is(err, ErrPayloadInvalid) {
		t.Fatalf("empty password: err = %v", err)
	}
	if _, err := NewPasswordPayload(strings.Repeat("p", MaxPasswordLen)); err != nil {
		t.Fatalf("max-length password rejected: %v", err)
	}

	if _, err := NewKeyPayload(strings.Repeat("k", MinPrivateKeyLen-1), ""); !errors.Is(err, ErrPayloadInvalid) {
		t.Fatalf("too-short key: err = %v", err)
	}
	if _, err := NewKeyPayload(strings.Repeat("k", MaxPrivateKeyLen+1), ""); !errors.Is(err, ErrPayloadInvalid) {
		t.Fatalf("over-long key: err = %v", err)
	}
	if _, err := NewKeyPayload(strings.Repeat("k", MinPrivateKeyLen), strings.Repeat("p", MaxPassphraseLen+1)); !errors.Is(err, ErrPayloadInvalid) {
		t.Fatalf("over-long passphrase: err = %v", err)
	}
}

func TestDecodeUnknownVersion(t *testing.T) {
	if _, err := Decode([]byte(`{"v":2,"type":"password","password":"x"}`)); !errors.Is(err, ErrUnknownPayloadVersion) {
		t.Fatalf("unknown version: err = %v", err)
	}
	if _, err := Decode([]byte(`{"type":"password","password":"x"}`)); err == nil {
		t.Fatal("missing version accepted, want rejection")
	}
}

func TestDecodeUnknownType(t *testing.T) {
	if _, err := Decode([]byte(`{"v":1,"type":"oauth","token":"x"}`)); !errors.Is(err, ErrPayloadInvalid) {
		t.Fatalf("unknown type: err = %v", err)
	}
}

func TestDecodeShapeMismatch(t *testing.T) {
	cases := []string{
		`{"v":1,"type":"password"}`,                                    // missing password
		`{"v":1,"type":"password","password":"x","privateKeyPEM":"y"}`, // extra field
		`{"v":1,"type":"ssh_key"}`,                                     // missing key
		`{"v":1,"type":"ssh_key","privateKeyPEM":"x","password":"y"}`,  // extra field
		`not json`,
	}
	for _, data := range cases {
		if _, err := Decode([]byte(data)); !errors.Is(err, ErrPayloadInvalid) && !errors.Is(err, ErrUnknownPayloadVersion) {
			t.Errorf("Decode(%s): err = %v, want payload invalid family", data, err)
		}
	}
}

func TestEncodeRejectsMismatchedShape(t *testing.T) {
	bad := CredentialPayload{Version: PayloadVersion, Type: AuthMethodSSHKey}
	if _, err := bad.Encode(); err == nil {
		t.Fatal("ssh_key payload without key accepted")
	}
	bad = CredentialPayload{Version: 0, Type: AuthMethodPassword, Password: "x"}
	if _, err := bad.Encode(); !errors.Is(err, ErrUnknownPayloadVersion) {
		t.Fatalf("wrong version: err = %v", err)
	}
}

func TestPayloadJSONShape(t *testing.T) {
	// Field names are part of the stored format; they must not drift.
	p, err := NewKeyPayload(strings.Repeat("k", 120), "phrase")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := p.Encode()
	for _, field := range []string{`"v":1`, `"type":"ssh_key"`, `"privateKeyPEM"`, `"passphrase"`} {
		if !strings.Contains(string(data), field) {
			t.Errorf("missing %s in %s", field, data)
		}
	}
}

func TestAuthMethodOfInvalidPayload(t *testing.T) {
	p := CredentialPayload{Version: PayloadVersion, Type: "bogus"}
	if p.AuthMethod() != "" {
		t.Fatalf("AuthMethod of bogus type = %q", p.AuthMethod())
	}
}
