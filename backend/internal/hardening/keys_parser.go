package hardening

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"sort"
	"strings"

	"golang.org/x/crypto/ssh"

	"suar/internal/secposture"
)

const (
	maxCommentBytes      = 128
	maxOptionsFlagsBytes = 128
	maxPathBytes         = 256
	maxOwnerBytes        = 64
	maxExecSummaryBytes  = 160
)

// ParseAuthorizedKeysLines parses raw tab-separated collector lines
// (`<os_user>\t<source_path>\t<authorized_keys_line>`) using
// golang.org/x/crypto/ssh. Malformed lines are skipped safely; raw key blobs
// are never retained and option argument values (e.g. command="..." or
// environment="...") are stripped to prevent secret leakage.
func ParseAuthorizedKeysLines(rawLines []string) []AuthorizedKeyEntry {
	seen := make(map[string]struct{}, len(rawLines))
	out := make([]AuthorizedKeyEntry, 0, len(rawLines))

	for _, line := range rawLines {
		if len(out) >= MaxAuthorizedKeysPerServer {
			break
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		osUser := secposture.SanitizeSingleLine(parts[0], maxOwnerBytes)
		sourcePath := secposture.SanitizeSingleLine(parts[1], maxPathBytes)
		keyLine := strings.TrimSpace(parts[2])
		if osUser == "" || sourcePath == "" || keyLine == "" {
			continue
		}

		var (
			fp      string
			keyType string
			bits    int
			isWeak  bool
			comment string
			options []string
		)

		pubKey, cmt, opts, _, err := ssh.ParseAuthorizedKey([]byte(keyLine))
		if err == nil && pubKey != nil {
			fp = ssh.FingerprintSHA256(pubKey)
			keyType = pubKey.Type()
			bits = extractPublicKeyBits(pubKey)
			isWeak = keyType == "ssh-dss" || (keyType == ssh.KeyAlgoRSA && bits > 0 && bits < 2048)
			comment = cmt
			options = opts
		} else if dsaFP, dsaBits, dsaComment, dsaOpts, ok := parseLegacyDSAAuthorizedKey(keyLine); ok {
			fp = dsaFP
			keyType = "ssh-dss"
			bits = dsaBits
			isWeak = true
			comment = dsaComment
			options = dsaOpts
		} else {
			continue
		}

		if fp == "" {
			continue
		}

		dedupKey := osUser + "\x00" + sourcePath + "\x00" + fp
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		out = append(out, AuthorizedKeyEntry{
			OSUser:            osUser,
			SourcePath:        sourcePath,
			FingerprintSHA256: fp,
			KeyType:           keyType,
			KeyBits:           bits,
			IsWeak:            isWeak,
			Comment:           secposture.SanitizeSingleLine(comment, maxCommentBytes),
			OptionsFlags:      ExtractSafeAuthorizedKeyOptions(options),
			Status:            KeyStatusUnclassified,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].OSUser != out[j].OSUser {
			return out[i].OSUser < out[j].OSUser
		}
		if out[i].SourcePath != out[j].SourcePath {
			return out[i].SourcePath < out[j].SourcePath
		}
		return out[i].FingerprintSHA256 < out[j].FingerprintSHA256
	})

	return out
}

// ExtractSafeAuthorizedKeyOptions extracts ONLY sanitized option keyword names
// from authorized_keys options (stripping any `="..."` argument payload such as
// command="..." or environment="..." so embedded tokens/secrets never leak).
func ExtractSafeAuthorizedKeyOptions(options []string) string {
	if len(options) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(options))
	flags := make([]string, 0, len(options))
	for _, opt := range options {
		name := opt
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name = name[:eq]
		}
		name = strings.ToLower(secposture.SanitizeSingleLine(name, 48))
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		flags = append(flags, name)
	}
	sort.Strings(flags)
	return secposture.SanitizeSingleLine(strings.Join(flags, ","), maxOptionsFlagsBytes)
}

func extractPublicKeyBits(pubKey ssh.PublicKey) int {
	if cpk, ok := pubKey.(ssh.CryptoPublicKey); ok {
		switch k := cpk.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			if k != nil && k.N != nil {
				return k.N.BitLen()
			}
		case *ecdsa.PublicKey:
			if k != nil && k.Curve != nil {
				return k.Curve.Params().BitSize
			}
		case ed25519.PublicKey:
			return 256
		}
	}
	if pubKey.Type() == "ssh-dss" {
		return extractDSAWireBits(pubKey.Marshal())
	}
	return 0
}

// parseLegacyDSAAuthorizedKey parses deprecated RFC 4253 ssh-dss authorized_keys
// lines that modern golang.org/x/crypto/ssh rejects, so Suar can still detect
// and flag weak DSA keys on legacy Linux targets.
func parseLegacyDSAAuthorizedKey(line string) (fp string, bits int, comment string, options []string, ok bool) {
	s := strings.TrimSpace(line)
	if !strings.Contains(s, "ssh-dss ") {
		return "", 0, "", nil, false
	}
	// Separate optional leading options before "ssh-dss ".
	rest := s
	if !strings.HasPrefix(rest, "ssh-dss ") {
		optPart, after, found := splitAuthorizedKeyOptions(rest, "ssh-dss ")
		if !found {
			return "", 0, "", nil, false
		}
		options = splitCSVRespectingQuotes(optPart)
		rest = after
	}
	rest = strings.TrimSpace(strings.TrimPrefix(rest, "ssh-dss "))
	if rest == "" {
		return "", 0, "", nil, false
	}
	b64Part := rest
	if sp := strings.IndexAny(rest, " \t"); sp > 0 {
		b64Part = rest[:sp]
		comment = strings.TrimSpace(rest[sp+1:])
	}
	wire, err := base64.StdEncoding.DecodeString(b64Part)
	if err != nil || len(wire) < 12 {
		return "", 0, "", nil, false
	}
	typeLen := int(binary.BigEndian.Uint32(wire[:4]))
	if typeLen != len("ssh-dss") || 4+typeLen > len(wire) || string(wire[4:4+typeLen]) != "ssh-dss" {
		return "", 0, "", nil, false
	}
	sum := sha256.Sum256(wire)
	fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	bits = extractDSAWireBits(wire)
	return fp, bits, comment, options, true
}

func splitAuthorizedKeyOptions(line, keyPrefix string) (optPart, rest string, ok bool) {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			after := strings.TrimLeft(line[i:], " \t")
			if strings.HasPrefix(after, keyPrefix) {
				return strings.TrimSpace(line[:i]), after, true
			}
			return "", "", false
		}
	}
	return "", "", false
}

func splitCSVRespectingQuotes(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuote {
			if tok := strings.TrimSpace(cur.String()); tok != "" {
				out = append(out, tok)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if tok := strings.TrimSpace(cur.String()); tok != "" {
		out = append(out, tok)
	}
	return out
}

// extractDSAWireBits reads the bit length of prime p from RFC 4253 ssh-dss wire
// encoding (string "ssh-dss" || mpint p || ...) without importing deprecated crypto/dsa.
func extractDSAWireBits(wire []byte) int {
	if len(wire) < 8 {
		return 1024
	}
	typeLen := int(binary.BigEndian.Uint32(wire[:4]))
	off := 4 + typeLen
	if off+4 > len(wire) {
		return 1024
	}
	pLen := int(binary.BigEndian.Uint32(wire[off : off+4]))
	off += 4
	if pLen <= 0 || off+pLen > len(wire) {
		return 1024
	}
	p := new(big.Int).SetBytes(wire[off : off+pLen])
	if bits := p.BitLen(); bits > 0 {
		return bits
	}
	return 1024
}

// ParsePersistenceLines parses raw tab-separated collector lines
// (`<kind>\t<path>\t<owner>\t<sha256>\t<exec_summary>`), deduplicating and
// sorting deterministically by (Kind, Path).
func ParsePersistenceLines(rawLines []string) []PersistenceItem {
	seen := make(map[string]struct{}, len(rawLines))
	out := make([]PersistenceItem, 0, len(rawLines))

	for _, line := range rawLines {
		if len(out) >= MaxPersistenceItemsPerServer {
			break
		}
		parts := strings.SplitN(line, "\t", 5)
		if len(parts) < 4 {
			continue
		}
		kind := strings.ToLower(secposture.SanitizeSingleLine(parts[0], 24))
		switch kind {
		case PersistenceKindPreload, PersistenceKindCron, PersistenceKindSystemd, PersistenceKindStartup:
		default:
			continue
		}
		p := secposture.SanitizeSingleLine(parts[1], maxPathBytes)
		if p == "" {
			continue
		}
		dedupKey := kind + "\x00" + p
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		owner := secposture.SanitizeSingleLine(parts[2], maxOwnerBytes)
		sha := strings.ToLower(secposture.SanitizeSingleLine(parts[3], 64))
		execSummary := ""
		if len(parts) >= 5 {
			execSummary = sanitizeExecToken(parts[4])
		}

		out = append(out, PersistenceItem{
			Kind:        kind,
			Path:        p,
			Owner:       owner,
			SHA256:      sha,
			ExecSummary: execSummary,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Path < out[j].Path
	})
	return out
}

// sanitizeExecToken keeps only the executable binary token (stripping any
// accidental CLI arguments or inline env assignments).
func sanitizeExecToken(raw string) string {
	cleaned := secposture.SanitizeSingleLine(raw, maxExecSummaryBytes)
	if cleaned == "" {
		return ""
	}
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return ""
	}
	tok := strings.TrimLeft(fields[0], "-@+!:")
	return secposture.SanitizeSingleLine(tok, maxExecSummaryBytes)
}
