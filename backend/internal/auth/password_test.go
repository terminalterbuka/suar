package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestHashPasswordProducesPHCFormat(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=") {
		t.Fatalf("hash = %q, want argon2id PHC string", hash)
	}
	if strings.Contains(hash, "correct") {
		t.Fatal("hash contains plaintext")
	}
}

func TestHashPasswordRejectsEmpty(t *testing.T) {
	if _, err := HashPassword(""); err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestVerifyPasswordAcceptsAndRejects(t *testing.T) {
	hash, err := HashPassword("s3cret-pass")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword("s3cret-pass", hash); err != nil {
		t.Fatalf("correct password rejected: %v", err)
	}
	if err := VerifyPassword("wrong-pass", hash); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("wrong password: got %v, want ErrInvalidPassword", err)
	}
	if err := VerifyPassword("s3cret-pass", "not-a-hash"); !errors.Is(err, ErrMalformedHash) {
		t.Fatalf("malformed hash: got %v, want ErrMalformedHash", err)
	}
	if err := VerifyPassword("s3cret-pass", "$argon2id$v=19$m=19456,t=2,p=1$!!$!!"); !errors.Is(err, ErrMalformedHash) {
		t.Fatalf("corrupt hash: got %v, want ErrMalformedHash", err)
	}
}

func TestHashesAreUniquePerCall(t *testing.T) {
	a, err := HashPassword("same password")
	if err != nil {
		t.Fatal(err)
	}
	b, err := HashPassword("same password")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two hashes for one password are identical: salt missing")
	}
}

func TestValidUsername(t *testing.T) {
	for _, name := range []string{"admin", "op.1", "user_name", "a-b_c.d", "a1234567890123456789012345678901234567890123456789012345678901"} {
		if !ValidUsername(name) {
			t.Errorf("%q should be valid", name)
		}
	}
	for _, name := range []string{"", "ab", "has space", "bad!name", "very-long-" + strings.Repeat("x", 64)} {
		if ValidUsername(name) {
			t.Errorf("%q should be invalid", name)
		}
	}
}

func TestValidPassword(t *testing.T) {
	if ValidPassword("short") {
		t.Error("short password accepted")
	}
	if ValidPassword(" padded ") {
		t.Error("padded password accepted")
	}
	if !ValidPassword("long-enough-passphrase") {
		t.Error("reasonable password rejected")
	}
}
