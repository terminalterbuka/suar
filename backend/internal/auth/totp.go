package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP specifies HMAC-SHA1 for authenticator compatibility
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"
)

const (
	// TOTPPeriodSeconds is the RFC 6238 time-step duration.
	TOTPPeriodSeconds = 30
	// TOTPDigits is the number of digits in a TOTP code.
	TOTPDigits = 6
	// TOTPSecretBytes is the raw key length (160 bits per RFC 6238).
	TOTPSecretBytes = 20
	// RecoveryCodeCount is the number of one-time recovery codes per enrollment.
	RecoveryCodeCount = 8
	// LoginChallengeTTL bounds the lifetime of a pending step-2 2FA challenge.
	LoginChallengeTTL = 5 * time.Minute
	// MaxLoginChallengeAttempts caps failed 2FA attempts per login challenge.
	MaxLoginChallengeAttempts = 5

	qrQuietZoneModules    = 4
	recoveryCodeAlphabet  = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	recoveryCodeGroupLen  = 4
	recoveryCodeGroups    = 4
	recoveryCodeRawLength = recoveryCodeGroupLen * recoveryCodeGroups
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret creates a fresh random 20-byte secret encoded as unpadded
// uppercase Base32.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate totp secret: %w", err)
	}
	return totpBase32.EncodeToString(raw), nil
}

// BuildTOTPURI constructs the otpauth provisioning URI for authenticator apps.
func BuildTOTPURI(username, secretBase32 string) string {
	return fmt.Sprintf(
		"otpauth://totp/Suar:%s?secret=%s&issuer=Suar&algorithm=SHA1&digits=%d&period=%d",
		url.PathEscape(username),
		secretBase32,
		TOTPDigits,
		TOTPPeriodSeconds,
	)
}

func decodeTOTPSecret(secretBase32 string) ([]byte, error) {
	clean := strings.TrimRight(strings.ToUpper(strings.TrimSpace(secretBase32)), "=")
	if clean == "" {
		return nil, errors.New("empty totp secret")
	}
	raw, err := totpBase32.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("decode totp secret: %w", err)
	}
	return raw, nil
}

// GenerateTOTPCode computes the 6-digit RFC 6238 HMAC-SHA1 code for step.
func GenerateTOTPCode(secret []byte, step int64) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("empty totp secret")
	}
	if step < 0 {
		return "", errors.New("negative totp step")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp), nil
}

func isSixDigits(s string) bool {
	if len(s) != TOTPDigits {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// VerifyTOTP checks a 6-digit code against [step-1, step, step+1] at now in
// constant time and returns the matched step on success.
func VerifyTOTP(secretBase32, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if !isSixDigits(code) {
		return 0, false
	}
	secret, err := decodeTOTPSecret(secretBase32)
	if err != nil {
		return 0, false
	}
	unixSec := now.UTC().Unix()
	if unixSec < 0 {
		return 0, false
	}
	currentStep := unixSec / TOTPPeriodSeconds

	var matchedStep int64
	matched := false
	for delta := int64(-1); delta <= 1; delta++ {
		step := currentStep + delta
		if step < 0 {
			continue
		}
		expected, err := GenerateTOTPCode(secret, step)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 && !matched {
			matchedStep = step
			matched = true
		}
	}
	return matchedStep, matched
}

// RenderQRSVG encodes content at medium error correction (qr.M) as a crisp,
// theme-independent SVG with a 4-module white quiet zone.
func RenderQRSVG(content string) (string, error) {
	if content == "" {
		return "", errors.New("qr content must not be empty")
	}
	code, err := qr.Encode(content, qr.M)
	if err != nil {
		return "", fmt.Errorf("encode qr: %w", err)
	}
	total := code.Size + 2*qrQuietZoneModules
	var path strings.Builder
	for y := 0; y < code.Size; y++ {
		x := 0
		for x < code.Size {
			if !code.Black(x, y) {
				x++
				continue
			}
			run := 1
			for x+run < code.Size && code.Black(x+run, y) {
				run++
			}
			path.WriteByte('M')
			path.WriteString(strconv.Itoa(x + qrQuietZoneModules))
			path.WriteByte(',')
			path.WriteString(strconv.Itoa(y + qrQuietZoneModules))
			path.WriteByte('h')
			path.WriteString(strconv.Itoa(run))
			path.WriteString("v1h-")
			path.WriteString(strconv.Itoa(run))
			path.WriteByte('z')
			x += run
		}
	}

	dim := strconv.Itoa(total)
	var svg strings.Builder
	svg.Grow(len(path.String()) + 185)
	svg.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" width="192" height="192" viewBox="0 0 `)
	svg.WriteString(dim)
	svg.WriteByte(' ')
	svg.WriteString(dim)
	svg.WriteString(`" shape-rendering="crispEdges"><rect width="`)
	svg.WriteString(dim)
	svg.WriteString(`" height="`)
	svg.WriteString(dim)
	svg.WriteString(`" fill="#ffffff"/><path fill="#000000" d="`)
	svg.WriteString(path.String())
	svg.WriteString(`"/></svg>`)
	return svg.String(), nil
}

// GenerateRecoveryCodes produces RecoveryCodeCount unique recovery codes
// formatted as XXXX-XXXX-XXXX-XXXX from an unambiguous 32-character alphabet.
func GenerateRecoveryCodes() ([]string, error) {
	codes := make([]string, 0, RecoveryCodeCount)
	seen := make(map[string]struct{}, RecoveryCodeCount)
	raw := make([]byte, recoveryCodeRawLength)

	for len(codes) < RecoveryCodeCount {
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		var b strings.Builder
		b.Grow(recoveryCodeRawLength + recoveryCodeGroups - 1)
		for i := 0; i < recoveryCodeRawLength; i++ {
			if i > 0 && i%recoveryCodeGroupLen == 0 {
				b.WriteByte('-')
			}
			b.WriteByte(recoveryCodeAlphabet[raw[i]&31])
		}
		code := b.String()
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		codes = append(codes, code)
	}
	return codes, nil
}

// NormalizeRecoveryCode canonicalizes user-entered recovery codes by trimming,
// uppercasing, and stripping dashes and spaces.
func NormalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// HashRecoveryCode returns the SHA-256 hex digest of the normalized recovery code.
func HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}
