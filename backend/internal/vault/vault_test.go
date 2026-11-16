package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	key := bytes.Repeat([]byte{0x2a}, keySize)
	return key
}

func testVault(t *testing.T) *Vault {
	t.Helper()
	return New(testKey(t))
}

func mustEncrypt(t *testing.T, v *Vault, plaintext, aad string) string {
	t.Helper()
	ct, err := v.Encrypt([]byte(plaintext), []byte(aad))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return ct
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	v := testVault(t)
	aad := "suar:server-credential:v1:server-id:7"
	for _, pt := range []string{"", "s3cret", string(bytes.Repeat([]byte{0xff}, maxPlaintext))} {
		ct := mustEncrypt(t, v, pt, aad)
		got, err := v.Decrypt(ct, []byte(aad))
		if err != nil {
			t.Fatalf("Decrypt(%q): %v", pt, err)
		}
		if string(got) != pt {
			t.Fatalf("roundtrip mismatch: got %q want %q", got, pt)
		}
	}
}

func TestCiphertextFormatVersioned(t *testing.T) {
	v := testVault(t)
	ct := mustEncrypt(t, v, "payload", "aad")
	parts := strings.Split(ct, ".")
	if len(parts) != 3 {
		t.Fatalf("want 3 dot-separated parts, got %d (%q)", len(parts), ct)
	}
	if parts[0] != ciphertextVersion {
		t.Fatalf("version prefix = %q, want %q", parts[0], ciphertextVersion)
	}
	nonce, err := b64.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("nonce not base64: %v", err)
	}
	if len(nonce) != nonceSize {
		t.Fatalf("nonce length = %d, want %d", len(nonce), nonceSize)
	}
}

func TestEncryptFreshNonceEachCall(t *testing.T) {
	v := testVault(t)
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		ct := mustEncrypt(t, v, "same plaintext", "aad")
		if seen[ct] {
			t.Fatalf("repeated ciphertext at iteration %d", i)
		}
		seen[ct] = true
	}
}

func TestDecryptTamperFails(t *testing.T) {
	v := testVault(t)
	aad := "aad"
	ct := mustEncrypt(t, v, "payload", aad)

	corrupt := func(mutation func([]byte) []byte) string {
		parts := strings.Split(ct, ".")
		sealed, err := b64.DecodeString(parts[2])
		if err != nil {
			t.Fatalf("decode sealed: %v", err)
		}
		parts[2] = b64.EncodeToString(mutation(sealed))
		return strings.Join(parts, ".")
	}

	cases := map[string]string{
		"flip last byte":      corrupt(func(b []byte) []byte { b[len(b)-1] ^= 0x01; return b }),
		"flip first byte":     corrupt(func(b []byte) []byte { b[0] ^= 0x01; return b }),
		"truncated payload":   corrupt(func(b []byte) []byte { return b[:len(b)-2] }),
		"unknown version":     "v9.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"missing separator":   strings.ReplaceAll(ct, ".", ""),
		"too few parts":       strings.Join(strings.Split(ct, ".")[:2], "."),
		"invalid base64":      "v1.!!invalid!!.!!invalid!!",
		"empty":               "",
		"oversized plaintext": "v1." + b64.EncodeToString(bytes.Repeat([]byte{0}, nonceSize)) + "." + b64.EncodeToString(bytes.Repeat([]byte{0}, maxCiphertext)),
	}

	for name, bad := range cases {
		if _, err := v.Decrypt(bad, []byte(aad)); err == nil {
			t.Errorf("%s: Decrypt succeeded, want error", name)
		}
	}
}

func TestDecryptWrongAADFails(t *testing.T) {
	v := testVault(t)
	ct := mustEncrypt(t, v, "payload", "suar:server-credential:v1:server-id:1")
	if _, err := v.Decrypt(ct, []byte("suar:server-credential:v1:server-id:2")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("cross-AAD decrypt: err = %v, want ErrDecrypt", err)
	}
	// The correct AAD still opens it.
	if got, err := v.Decrypt(ct, []byte("suar:server-credential:v1:server-id:1")); err != nil || string(got) != "payload" {
		t.Fatalf("correct AAD: got %q, err %v", got, err)
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	a := New(bytes.Repeat([]byte{0x11}, keySize))
	b := New(bytes.Repeat([]byte{0x22}, keySize))
	ct := mustEncrypt(t, a, "payload", "aad")
	if _, err := b.Decrypt(ct, []byte("aad")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("cross-key decrypt: err = %v, want ErrDecrypt", err)
	}
}

func TestCiphertextCannotMoveBetweenServers(t *testing.T) {
	// Simulates the production flow: each server's credential is sealed
	// with an AAD bound to that server's ID.
	servers := map[string]*Vault{} // server id -> the single vault implementation
	v := testVault(t)
	for id := 1; id <= 3; id++ {
		aad := fmt.Sprintf("suar:server-credential:v1:server-id:%d", id)
		// Encrypt once per server, then try to open it under every id.
		ct := mustEncrypt(t, v, "secret-"+fmt.Sprint(id), aad)
		servers[fmt.Sprint(id)] = v
		_ = servers
		for other := 1; other <= 3; other++ {
			otherAAD := fmt.Sprintf("suar:server-credential:v1:server-id:%d", other)
			_, err := v.Decrypt(ct, []byte(otherAAD))
			if other == id && err != nil {
				t.Fatalf("own id %d: unexpected error %v", id, err)
			}
			if other != id && !errors.Is(err, ErrDecrypt) {
				t.Fatalf("moved ciphertext from server %d to %d: err = %v, want ErrDecrypt", id, other, err)
			}
		}
	}
}

func TestDecryptNeverPanics(t *testing.T) {
	v := testVault(t)
	corpus := []string{
		"", ".", "..", "...", "v1.", "v1..", "v1.x.y", "v2.a.b",
		"v1." + b64.EncodeToString(bytes.Repeat([]byte{0}, nonceSize)) + ".",
		"v1." + strings.Repeat("A", 200) + "." + strings.Repeat("B", 200),
		"\x00\xff\x01", "v1.eyJhIjoxfQ.eyJhIjoxfQ",
	}
	for _, ct := range corpus {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Decrypt(%q) panicked: %v", ct, r)
				}
			}()
			_, err := v.Decrypt(ct, []byte("aad"))
			if err == nil {
				t.Fatalf("Decrypt(%q) succeeded, want error", ct)
			}
		}()
	}
}

func TestWrongKeyIndistinguishableFromTamper(t *testing.T) {
	// Error messages must not reveal which of the two causes applied.
	a := New(bytes.Repeat([]byte{0x11}, keySize))
	b := New(bytes.Repeat([]byte{0x22}, keySize))
	wrongKey := func() error {
		_, err := b.Decrypt(mustEncrypt(t, a, "payload", "aad"), []byte("aad"))
		return err
	}
	tamper := func() error {
		ct := mustEncrypt(t, a, "payload", "aad")
		parts := strings.Split(ct, ".")
		sealed, _ := b64.DecodeString(parts[2])
		sealed[len(sealed)-1] ^= 0xff
		parts[2] = b64.EncodeToString(sealed)
		_, err := a.Decrypt(strings.Join(parts, "."), []byte("aad"))
		return err
	}
	if wrongKey().Error() != tamper().Error() {
		t.Fatalf("error messages differ: %q vs %q", wrongKey(), tamper())
	}
}

func TestUnavailableVault(t *testing.T) {
	for _, key := range [][]byte{nil, {}, bytes.Repeat([]byte{0x01}, keySize-1)} {
		v := New(key)
		if v.Available() {
			t.Fatalf("key len %d: Available() = true", len(key))
		}
		if _, err := v.Encrypt([]byte("x"), nil); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("key len %d: Encrypt err = %v, want ErrUnavailable", len(key), err)
		}
		if _, err := v.Decrypt("v1.a.b", nil); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("key len %d: Decrypt err = %v, want ErrUnavailable", len(key), err)
		}
	}
}

func TestEncryptPlaintextCap(t *testing.T) {
	v := testVault(t)
	if _, err := v.Encrypt(bytes.Repeat([]byte{0}, maxPlaintext+1), nil); err == nil {
		t.Fatal("Encrypt over cap succeeded, want error")
	}
}

func TestEncryptOversizedDecryptFailsCleanly(t *testing.T) {
	v := testVault(t)
	huge := "v1." + b64.EncodeToString(bytes.Repeat([]byte{0}, nonceSize)) + "." +
		b64.EncodeToString(bytes.Repeat([]byte{0}, maxCiphertext+1))
	_, err := v.Decrypt(huge, nil)
	if !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("oversized ciphertext: err = %v, want ErrInvalidCiphertext", err)
	}
}

// --- LoadKey ---

func lookupOf(env map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}
}

func validEnvKey() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x2a}, keySize))
}

func TestLoadKeyEnvOnly(t *testing.T) {
	key, err := LoadKey(lookupOf(map[string]string{EnvKey: validEnvKey()}), os.ReadFile)
	if err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	if len(key) != keySize {
		t.Fatalf("key length = %d, want %d", len(key), keySize)
	}
}

func TestLoadKeyFileOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "credential.key")
	if err := os.WriteFile(path, []byte(validEnvKey()+"\n"), 0o400); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	key, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: path}), os.ReadFile)
	if err != nil {
		t.Fatalf("LoadKey: %v", err)
	}
	if len(key) != keySize {
		t.Fatalf("key length = %d, want %d", len(key), keySize)
	}
}

func TestLoadKeyBothSetFails(t *testing.T) {
	_, err := LoadKey(lookupOf(map[string]string{
		EnvKey:     validEnvKey(),
		EnvKeyFile: "/tmp/whatever.key",
	}), os.ReadFile)
	if !errors.Is(err, ErrKeyConfigured) {
		t.Fatalf("both set: err = %v, want ErrKeyConfigured", err)
	}
}

func TestLoadKeyNeitherSet(t *testing.T) {
	key, err := LoadKey(lookupOf(map[string]string{}), os.ReadFile)
	if err != nil {
		t.Fatalf("neither set: err = %v, want nil error", err)
	}
	if key != nil {
		t.Fatalf("neither set: key = %v, want nil", key)
	}
}

func TestLoadKeyEnvInvalid(t *testing.T) {
	cases := map[string]string{
		"not base64":  "!!not base64!!",
		"too short":   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, keySize-1)),
		"too long":    base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, keySize+1)),
		"empty":       "",
		"whitespace":  "   ",
		"truncated b": validEnvKey()[:len(validEnvKey())-1],
	}
	for name, val := range cases {
		if _, err := LoadKey(lookupOf(map[string]string{EnvKey: val}), os.ReadFile); err == nil {
			t.Errorf("env %s: LoadKey succeeded, want error", name)
		}
	}
}

func TestLoadKeyFileRegularFileRequired(t *testing.T) {
	dir := t.TempDir()

	// A FIFO is not a regular file.
	fifo := filepath.Join(dir, "fifo.key")
	if err := mkfifo(fifo); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: fifo}), os.ReadFile); err == nil {
		t.Error("FIFO accepted, want rejection")
	}

	// A symlink, even to a valid key file, is rejected via Lstat.
	target := filepath.Join(dir, "real.key")
	if err := os.WriteFile(target, []byte(validEnvKey()), 0o400); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: link}), os.ReadFile); err == nil {
		t.Error("symlink accepted, want rejection")
	}

	// A directory is rejected.
	if _, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: dir}), os.ReadFile); err == nil {
		t.Error("directory accepted, want rejection")
	}
}

func TestLoadKeyFileMissing(t *testing.T) {
	_, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: filepath.Join(t.TempDir(), "nope.key")}), os.ReadFile)
	if err == nil {
		t.Fatal("missing file accepted, want error")
	}
}

func TestLoadKeyFileContentInvalid(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"not base64": "!!!",
		"too short":  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, keySize-1)),
		"empty":      "",
	} {
		path := filepath.Join(dir, "k-"+name+".key")
		if err := os.WriteFile(path, []byte(content), 0o400); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: path}), os.ReadFile); err == nil {
			t.Errorf("content %s: LoadKey succeeded, want error", name)
		}
	}
}

func TestLoadKeyAcceptsSecretMountModes(t *testing.T) {
	// Docker/Podman secret mounts commonly ship 0400/0444 files.
	for _, mode := range []os.FileMode{0o400, 0o444, 0o600} {
		dir := t.TempDir()
		path := filepath.Join(dir, "credential.key")
		if err := os.WriteFile(path, []byte(validEnvKey()), mode); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		key, err := LoadKey(lookupOf(map[string]string{EnvKeyFile: path}), os.ReadFile)
		if err != nil {
			t.Fatalf("mode %#o: LoadKey: %v", mode, err)
		}
		if len(key) != keySize {
			t.Fatalf("mode %#o: key length = %d", mode, len(key))
		}
	}
}

func TestKeyMaterialNeverInErrors(t *testing.T) {
	secret := validEnvKey()
	_, err := LoadKey(lookupOf(map[string]string{EnvKey: "!!!invalid!!!"}), os.ReadFile)
	if err != nil && strings.Contains(err.Error(), secret) {
		t.Fatalf("error contains secret: %v", err)
	}
}
