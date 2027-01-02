package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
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
	if !ValidPassword(strings.Repeat("a", MaxPasswordLength)) {
		t.Error("password at MaxPasswordLength rejected")
	}
	overlong := strings.Repeat("a", MaxPasswordLength+1)
	if ValidPassword(overlong) {
		t.Error("password exceeding MaxPasswordLength accepted")
	}
	if _, err := HashPassword(overlong); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("HashPassword(overlong) = %v, want ErrPasswordTooLong", err)
	}
	hash, err := HashPassword("valid-secret-pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(overlong, hash); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("VerifyPassword(overlong) = %v, want ErrInvalidPassword", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	// Fill semaphore slots so acquireArgon2 must select on ctx.Done().
	held := cap(argon2Sem)
	for i := 0; i < held; i++ {
		argon2Sem <- struct{}{}
	}
	_, ctxErr := HashPasswordContext(canceled, "valid-secret-pw")
	for i := 0; i < held; i++ {
		<-argon2Sem
	}
	if !errors.Is(ctxErr, context.Canceled) {
		t.Fatalf("HashPasswordContext(canceled) = %v, want context.Canceled", ctxErr)
	}
}

func TestVerifyPasswordRejectsOutOfBoundsPHCParameters(t *testing.T) {
	validSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	validKey := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	shortSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 4))
	longSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 80))
	shortKey := base64.RawStdEncoding.EncodeToString(make([]byte, 8))
	longKey := base64.RawStdEncoding.EncodeToString(make([]byte, 80))

	badHashes := []struct {
		name string
		hash string
	}{
		{"wrong_version", fmt.Sprintf("$argon2id$v=18$m=19456,t=2,p=1$%s$%s", validSalt, validKey)},
		{"memory_too_low", fmt.Sprintf("$argon2id$v=19$m=512,t=2,p=1$%s$%s", validSalt, validKey)},
		{"memory_too_high", fmt.Sprintf("$argon2id$v=19$m=524288,t=2,p=1$%s$%s", validSalt, validKey)},
		{"memory_overflow_uint32", fmt.Sprintf("$argon2id$v=19$m=99999999999999,t=2,p=1$%s$%s", validSalt, validKey)},
		{"time_zero", fmt.Sprintf("$argon2id$v=19$m=19456,t=0,p=1$%s$%s", validSalt, validKey)},
		{"time_too_high", fmt.Sprintf("$argon2id$v=19$m=19456,t=32,p=1$%s$%s", validSalt, validKey)},
		{"parallel_zero", fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=0$%s$%s", validSalt, validKey)},
		{"parallel_too_high", fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=300$%s$%s", validSalt, validKey)},
		{"salt_too_short", fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=1$%s$%s", shortSalt, validKey)},
		{"salt_too_long", fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=1$%s$%s", longSalt, validKey)},
		{"key_too_short", fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=1$%s$%s", validSalt, shortKey)},
		{"key_too_long", fmt.Sprintf("$argon2id$v=19$m=19456,t=2,p=1$%s$%s", validSalt, longKey)},
	}
	for _, tc := range badHashes {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyPassword("any-password", tc.hash); !errors.Is(err, ErrMalformedHash) {
				t.Fatalf("VerifyPassword(%s) = %v, want ErrMalformedHash", tc.name, err)
			}
		})
	}
}
