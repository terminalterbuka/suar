package backup

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func strPtr(s string) *string        { return &s }
func f64Ptr(v float64) *float64      { return &v }
func timePtr(t time.Time) *time.Time { return &t }

func samplePayload() *BundlePayload {
	cron := "0 3 * * *"
	return &BundlePayload{
		Format:      BundleFormat,
		Version:     CurrentBundleVersion,
		ExportedAt:  time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC),
		SuarVersion: "2.5.0",
		Selection: ExportSelection{
			Servers:    true,
			Watchlists: true,
			Alerts:     true,
			Runbooks:   true,
		},
		ServerGroups: []GroupEntry{
			{Ref: "grp-1", Name: "Production", Description: strPtr("Core prod nodes")},
		},
		ServerTags: []TagEntry{
			{Ref: "tag-1", Name: "web"},
		},
		Servers: []ServerEntry{
			{
				Ref:             "srv-bastion",
				Name:            "bastion-01",
				Hostname:        "bastion.example.com",
				Port:            22,
				Username:        "ops",
				AuthMethod:      "ssh_key",
				Credential:      "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-key\n-----END OPENSSH PRIVATE KEY-----",
				HostKey:         strPtr("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"),
				PowerMode:       "manual_estimate",
				IdleWatts:       f64Ptr(15.5),
				MaxWatts:        f64Ptr(65.0),
				HiddenFromFleet: true,
				WatchlistMode:   "inherit",
				GroupRefs:       []string{"grp-1"},
				TagRefs:         []string{"tag-1"},
			},
			{
				Ref:           "srv-1",
				Name:          "web-01",
				Hostname:      "10.0.0.10",
				Port:          2222,
				Username:      "deploy",
				AuthMethod:    "password",
				Credential:    "super-secret-password!",
				PowerMode:     "auto",
				WatchlistMode: "override",
				GroupRefs:     []string{"grp-1"},
				JumpHostRefs:  []string{"srv-bastion"},
			},
		},
		WatchlistItems: []WatchlistEntry{
			{ScopeType: "group", TargetRef: "grp-1", Runtime: "systemd", UnitName: "nginx.service", DisplayName: "Nginx", Enabled: true},
			{ScopeType: "server", TargetRef: "srv-1", Runtime: "docker", UnitName: "app-web", DisplayName: "Web App", Enabled: true},
		},
		AlertChannels: []AlertChannelEntry{
			{
				Ref:     "ch-1",
				Name:    "Ops Telegram",
				Kind:    "telegram",
				Enabled: true,
				Config:  AlertChannelSecret{BotToken: "123456:ABC-DEF", ChatID: "-100998877"},
			},
			{
				Ref:     "ch-2",
				Name:    "Pager Webhook",
				Kind:    "webhook",
				Enabled: true,
				Config: AlertChannelSecret{
					URL:               "https://hooks.example.com/suar",
					Secret:            "whsec_12345",
					CustomHeaderName:  "X-Hook-Token",
					CustomHeaderValue: "secret-header-val",
				},
			},
		},
		AlertRules: []AlertRuleEntry{
			{
				Ref:                "rule-1",
				Name:               "High CPU",
				Enabled:            true,
				Severity:           "warning",
				Condition:          "cpu_high",
				Threshold:          f64Ptr(85),
				ConsecutiveSamples: 3,
				CooldownMinutes:    15,
				NotifyOnResolve:    true,
				ScopeType:          "group",
				ScopeRef:           strPtr("grp-1"),
				ChannelRefs:        []string{"ch-1", "ch-2"},
			},
		},
		Runbooks: []RunbookEntry{
			{
				Ref:              "rb-1",
				Name:             "Disk Cleanup",
				Description:      "Prune old logs",
				Script:           "echo ok",
				Interpreter:      "sh",
				TimeoutSeconds:   60,
				MaxConcurrency:   5,
				DefaultScopeType: "all",
				Parameters: []RunbookParamEntry{
					{Name: "days", Label: "Days", DefaultValue: "7", Required: false, Secret: false},
				},
			},
		},
		RunbookSchedules: []RunbookScheduleEntry{
			{
				Ref:             "sch-1",
				Name:            "Nightly Cleanup",
				RunbookRef:      "rb-1",
				Enabled:         true,
				ScheduleType:    "recurring",
				CronExpr:        &cron,
				Timezone:        "UTC",
				ScopeMode:       "override",
				ScopeType:       "custom",
				ServerRefs:      []string{"srv-1"},
				ParameterValues: map[string]string{"days": "14"},
				OverlapPolicy:   "skip",
				MisfirePolicy:   "skip",
				TimeoutSeconds:  120,
			},
		},
	}
}

func sealRawWithParams(t *testing.T, plaintext []byte, passphrase string, timeCost, memCost uint32, threads uint8) []byte {
	t.Helper()
	compressed, err := gzipCompress(plaintext)
	if err != nil {
		t.Fatalf("gzipCompress: %v", err)
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("rand salt: %v", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand nonce: %v", err)
	}
	env := EncryptedBundle{
		Format:      BundleFormat,
		Version:     CurrentBundleVersion,
		ExportedAt:  time.Now().UTC().Format(time.RFC3339),
		SuarVersion: "2.5.0",
		KDF: KDFParams{
			Algorithm: kdfAlgorithmArgon2id,
			Salt:      base64.StdEncoding.EncodeToString(salt),
			Time:      timeCost,
			Memory:    memCost,
			Threads:   threads,
		},
		Cipher: cipherAES256GCM,
		Nonce:  base64.StdEncoding.EncodeToString(nonce),
	}
	key := argon2.IDKey([]byte(passphrase), salt, timeCost, memCost, threads, keySize)
	gcm, err := newGCM(key)
	if err != nil {
		t.Fatalf("newGCM: %v", err)
	}
	env.Ciphertext = base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, compressed, buildAAD(&env)))
	raw, err := json.Marshal(&env)
	if err != nil {
		t.Fatalf("marshal env: %v", err)
	}
	return raw
}

func TestSealAndOpenRoundtrip(t *testing.T) {
	pass := "correct horse battery staple"
	in := samplePayload()
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	raw, err := SealBundle(in, pass, "2.5.0", now)
	if err != nil {
		t.Fatalf("SealBundle failed: %v", err)
	}

	out, err := OpenBundle(raw, pass)
	if err != nil {
		t.Fatalf("OpenBundle failed: %v", err)
	}

	if out.Format != BundleFormat || out.Version != CurrentBundleVersion {
		t.Fatalf("unexpected header: %+v", out)
	}
	if out.SuarVersion != "2.5.0" {
		t.Fatalf("expected suarVersion 2.5.0, got %q", out.SuarVersion)
	}
	if len(out.Servers) != 2 || out.Servers[1].Credential != "super-secret-password!" {
		t.Fatalf("server secret did not roundtrip: %+v", out.Servers)
	}
	if !out.Servers[0].HiddenFromFleet || out.Servers[1].WatchlistMode != "override" {
		t.Fatalf("server flags did not roundtrip: %+v", out.Servers)
	}
	if len(out.AlertChannels) != 2 || out.AlertChannels[0].Config.BotToken != "123456:ABC-DEF" {
		t.Fatalf("alert channel secret did not roundtrip: %+v", out.AlertChannels)
	}
	if out.AlertChannels[1].Config.CustomHeaderValue != "secret-header-val" {
		t.Fatalf("webhook header secret did not roundtrip: %+v", out.AlertChannels[1])
	}
	if len(out.RunbookSchedules) != 1 || out.RunbookSchedules[0].ParameterValues["days"] != "14" {
		t.Fatalf("schedule did not roundtrip: %+v", out.RunbookSchedules)
	}
}

func TestSealBundlePassphraseAndNilValidation(t *testing.T) {
	p := samplePayload()
	if _, err := SealBundle(p, "short", "2.5.0", time.Time{}); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase for short passphrase, got %v", err)
	}
	if _, err := SealBundle(p, "            ", "2.5.0", time.Time{}); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase for whitespace-only passphrase, got %v", err)
	}
	if _, err := SealBundle(nil, "valid-passphrase-123", "2.5.0", time.Time{}); !errors.Is(err, ErrInvalidPayload) {
		t.Fatalf("expected ErrInvalidPayload for nil payload, got %v", err)
	}
}

func TestOpenBundlePassphraseAndTampering(t *testing.T) {
	pass := "strong-backup-passphrase"
	raw, err := SealBundle(samplePayload(), pass, "2.5.0", time.Now())
	if err != nil {
		t.Fatalf("SealBundle: %v", err)
	}

	if _, err := OpenBundle(raw, ""); !errors.Is(err, ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase for empty passphrase, got %v", err)
	}
	if _, err := OpenBundle(raw, "wrong-backup-passphrase"); !errors.Is(err, ErrInvalidPassphraseOrCorrupt) {
		t.Fatalf("expected ErrInvalidPassphraseOrCorrupt for wrong passphrase, got %v", err)
	}
	if _, err := OpenBundle([]byte("not-json"), pass); !errors.Is(err, ErrInvalidPassphraseOrCorrupt) {
		t.Fatalf("expected ErrInvalidPassphraseOrCorrupt for non-JSON, got %v", err)
	}

	mutate := func(name string, fn func(*EncryptedBundle), wantErr error) {
		t.Run(name, func(t *testing.T) {
			var env EncryptedBundle
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			fn(&env)
			bad, err := json.Marshal(&env)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if _, err := OpenBundle(bad, pass); !errors.Is(err, wantErr) {
				t.Fatalf("%s: expected %v, got %v", name, wantErr, err)
			}
		})
	}

	mutate("tampered_ciphertext", func(e *EncryptedBundle) {
		ct, _ := base64.StdEncoding.DecodeString(e.Ciphertext)
		ct[0] ^= 0xff
		e.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("tampered_nonce", func(e *EncryptedBundle) {
		n, _ := base64.StdEncoding.DecodeString(e.Nonce)
		n[0] ^= 0xff
		e.Nonce = base64.StdEncoding.EncodeToString(n)
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("tampered_salt_aad", func(e *EncryptedBundle) {
		s, _ := base64.StdEncoding.DecodeString(e.KDF.Salt)
		s[0] ^= 0xff
		e.KDF.Salt = base64.StdEncoding.EncodeToString(s)
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("tampered_kdf_time_aad", func(e *EncryptedBundle) {
		e.KDF.Time++
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("unsupported_version", func(e *EncryptedBundle) {
		e.Version = 99
	}, ErrUnsupportedVersion)

	mutate("unexpected_format", func(e *EncryptedBundle) {
		e.Format = "other-format"
	}, ErrInvalidPayload)

	mutate("unsupported_cipher", func(e *EncryptedBundle) {
		e.Cipher = "chacha20"
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("unsupported_kdf", func(e *EncryptedBundle) {
		e.KDF.Algorithm = "pbkdf2"
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("kdf_time_out_of_bounds", func(e *EncryptedBundle) {
		e.KDF.Time = 999
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("kdf_memory_out_of_bounds", func(e *EncryptedBundle) {
		e.KDF.Memory = 1024 * 1024
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("kdf_threads_out_of_bounds", func(e *EncryptedBundle) {
		e.KDF.Threads = 64
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("invalid_salt_length", func(e *EncryptedBundle) {
		e.KDF.Salt = base64.StdEncoding.EncodeToString([]byte("short"))
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("invalid_nonce_length", func(e *EncryptedBundle) {
		e.Nonce = base64.StdEncoding.EncodeToString([]byte("short"))
	}, ErrInvalidPassphraseOrCorrupt)

	mutate("empty_ciphertext", func(e *EncryptedBundle) {
		e.Ciphertext = ""
	}, ErrInvalidPassphraseOrCorrupt)
}

func TestOpenBundleSizeLimitsAndGzipBomb(t *testing.T) {
	pass := "valid-passphrase-123"
	oversized := make([]byte, MaxBundleBytes+1)
	if _, err := OpenBundle(oversized, pass); !errors.Is(err, ErrBundleTooLarge) {
		t.Fatalf("expected ErrBundleTooLarge for raw bundle > MaxBundleBytes, got %v", err)
	}

	// Build a highly compressible payload slightly larger than MaxDecompressedBytes.
	bombPlaintext := make([]byte, MaxDecompressedBytes+1)
	bombRaw := sealRawWithParams(t, bombPlaintext, pass, minArgonTime, minArgonMemory, minArgonThreads)
	if _, err := OpenBundle(bombRaw, pass); !errors.Is(err, ErrBundleTooLarge) {
		t.Fatalf("expected ErrBundleTooLarge for gzip bomb, got %v", err)
	}

	// Invalid JSON inside valid gzip & encryption envelope.
	badJSONRaw := sealRawWithParams(t, []byte("{not-json"), pass, minArgonTime, minArgonMemory, minArgonThreads)
	if _, err := OpenBundle(badJSONRaw, pass); !errors.Is(err, ErrInvalidPassphraseOrCorrupt) {
		t.Fatalf("expected ErrInvalidPassphraseOrCorrupt for malformed payload JSON, got %v", err)
	}

	// Invalid gzip stream error path.
	if _, err := gzipDecompress([]byte("not-gzip")); !errors.Is(err, ErrInvalidPassphraseOrCorrupt) {
		t.Fatalf("expected ErrInvalidPassphraseOrCorrupt for invalid gzip, got %v", err)
	}
}
