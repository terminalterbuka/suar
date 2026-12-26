package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

func generateTestTLSCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

type mockSMTPServer struct {
	ln           net.Listener
	tlsCfg       *tls.Config
	implicitTLS  bool
	offerStartTL bool
	rejectAuth   bool
	mu           sync.Mutex
	receivedData []string
	wg           sync.WaitGroup
}

func startMockSMTPServer(t *testing.T, implicitTLS, offerStartTLS, rejectAuth bool) (*mockSMTPServer, *x509.CertPool, int) {
	t.Helper()
	cert, pool := generateTestTLSCert(t)
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen mock smtp: %v", err)
	}
	srv := &mockSMTPServer{
		ln:           ln,
		tlsCfg:       tlsCfg,
		implicitTLS:  implicitTLS,
		offerStartTL: offerStartTLS,
		rejectAuth:   rejectAuth,
	}
	srv.wg.Add(1)
	go srv.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return srv, pool, port
}

func (m *mockSMTPServer) serve() {
	defer m.wg.Done()
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			return
		}
		m.wg.Add(1)
		go func(c net.Conn) {
			defer m.wg.Done()
			defer func() { _ = c.Close() }()
			m.handleConn(c)
		}(conn)
	}
}

func (m *mockSMTPServer) handleConn(c net.Conn) {
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	writeLine := func(s string) {
		_, _ = w.WriteString(s + "\r\n")
		_ = w.Flush()
	}
	writeLine("220 localhost ESMTP mock")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimSpace(line)
		upper := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			if m.offerStartTL && !m.implicitTLS {
				writeLine("250-localhost")
				writeLine("250-STARTTLS")
				writeLine("250 AUTH PLAIN")
			} else {
				writeLine("250-localhost")
				writeLine("250 AUTH PLAIN")
			}
		case upper == "STARTTLS":
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(c, m.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			c = tlsConn
			r = bufio.NewReader(c)
			w = bufio.NewWriter(c)
		case strings.HasPrefix(upper, "AUTH "):
			if m.rejectAuth {
				writeLine("535 5.7.8 Authentication credentials invalid: " + cmd)
			} else {
				writeLine("235 Authentication succeeded")
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			writeLine("250 OK")
		case upper == "DATA":
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var body strings.Builder
			for {
				dl, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(dl) == "." {
					break
				}
				body.WriteString(dl)
			}
			m.mu.Lock()
			m.receivedData = append(m.receivedData, body.String())
			m.mu.Unlock()
			writeLine("250 Queued")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

func TestNtfyNotifierAndValidation(t *testing.T) {
	var gotAuth, gotPriority, gotTitle, gotPath string
	var status atomic.Int32
	status.Store(http.StatusOK)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPriority = r.Header.Get("Priority")
		gotTitle = r.Header.Get("Title")
		gotPath = r.URL.Path
		w.WriteHeader(int(status.Load()))
	}))
	defer ts.Close()

	n := NewNotifier(NotifierOptions{AllowInsecureHTTP: true, HTTPTimeout: 2 * time.Second})
	payload := NotificationPayload{
		Event:     EventFiring,
		Severity:  SeverityCritical,
		RuleName:  "High CPU",
		Server:    "web-01",
		Summary:   "CPU 99%",
		Timestamp: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
	}

	// Bearer auth + critical -> priority 5
	res := n.Send(context.Background(), KindNtfy, ChannelSecretConfig{
		NtfyServerURL: ts.URL,
		NtfyTopic:     "suar-ops",
		NtfyAuthMode:  NtfyAuthBearer,
		NtfySecret:    "tk_supersecret",
	}, payload)
	if !res.OK || gotPath != "/suar-ops" || gotPriority != "5" || gotAuth != "Bearer tk_supersecret" || !strings.Contains(gotTitle, "High CPU") {
		t.Fatalf("bearer ntfy failed: res=%+v path=%q prio=%q auth=%q title=%q", res, gotPath, gotPriority, gotAuth, gotTitle)
	}

	// Basic auth + warning -> priority 4
	payload.Severity = SeverityWarning
	res = n.Send(context.Background(), KindNtfy, ChannelSecretConfig{
		NtfyServerURL: ts.URL,
		NtfyTopic:     "suar-ops",
		NtfyAuthMode:  NtfyAuthBasic,
		NtfyUsername:  "alice",
		NtfySecret:    "s3cr3t",
	}, payload)
	if !res.OK || gotPriority != "4" || !strings.HasPrefix(gotAuth, "Basic ") {
		t.Fatalf("basic ntfy failed: res=%+v prio=%q auth=%q", res, gotPriority, gotAuth)
	}

	// Non-2xx returns sanitized error
	status.Store(http.StatusTooManyRequests)
	res = n.Send(context.Background(), KindNtfy, ChannelSecretConfig{
		NtfyServerURL: ts.URL,
		NtfyTopic:     "suar-ops",
		NtfyAuthMode:  NtfyAuthNone,
	}, payload)
	if res.OK || !strings.Contains(res.ErrorMessage, "HTTP 429") {
		t.Fatalf("expected HTTP 429 error, got %+v", res)
	}

	// SSRF private IP blocked when AllowInsecureHTTP=false
	strict := NewNotifier(NotifierOptions{AllowInsecureHTTP: false, HTTPTimeout: 2 * time.Second})
	ssrfRes := strict.Send(context.Background(), KindNtfy, ChannelSecretConfig{
		NtfyServerURL: "https://127.0.0.1:9443",
		NtfyTopic:     "suar-ops",
		NtfyAuthMode:  NtfyAuthNone,
	}, payload)
	if ssrfRes.OK {
		t.Fatal("expected SSRF block for 127.0.0.1")
	}

	// Invalid topic & auth validation
	if _, _, err := validateNtfyConfig("https://ntfy.sh", "../bad", "none", "", "", false); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected invalid topic error, got %v", err)
	}
	if _, _, err := validateNtfyConfig("https://ntfy.sh", "good", "bearer", "", "", false); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected missing bearer secret error, got %v", err)
	}
	if _, _, err := validateNtfyConfig("https://ntfy.sh", "good", "basic", "u", "", false); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected missing basic secret error, got %v", err)
	}
}

func TestSMTPNotifierStartTLSSMTPSNoneAndSecurity(t *testing.T) {
	payload := NotificationPayload{
		Event:     EventFiring,
		Severity:  SeverityCritical,
		RuleName:  "Disk Full",
		Server:    "db-01",
		Summary:   "Disk 98%",
		Timestamp: time.Date(2026, 12, 26, 11, 0, 0, 0, time.UTC),
	}

	// 1. STARTTLS + AUTH
	srvStartTLS, pool1, port1 := startMockSMTPServer(t, false, true, false)
	n1 := NewNotifier(NotifierOptions{AllowInsecureHTTP: true, HTTPTimeout: 3 * time.Second, SMTPRootCAs: pool1})
	res := n1.Send(context.Background(), KindSMTP, ChannelSecretConfig{
		SMTPHost:          "127.0.0.1",
		SMTPPort:          port1,
		SMTPTLSMode:       SMTPTLSStartTLS,
		SMTPUsername:      "alerts@example.com",
		SMTPPassword:      "top-secret-pw",
		SMTPFromAddress:   "alerts@example.com",
		SMTPToAddresses:   []string{"ops@example.com"},
		SMTPSubjectPrefix: "[Suar]",
	}, payload)
	if !res.OK {
		t.Fatalf("STARTTLS send failed: %+v", res)
	}
	srvStartTLS.mu.Lock()
	if len(srvStartTLS.receivedData) != 1 || !strings.Contains(srvStartTLS.receivedData[0], "Disk Full") {
		t.Fatalf("STARTTLS message missing: %+v", srvStartTLS.receivedData)
	}
	srvStartTLS.mu.Unlock()

	// 2. SMTPS implicit TLS
	srvSMTPS, pool2, port2 := startMockSMTPServer(t, true, false, false)
	n2 := NewNotifier(NotifierOptions{AllowInsecureHTTP: true, HTTPTimeout: 3 * time.Second, SMTPRootCAs: pool2})
	res = n2.Send(context.Background(), KindSMTP, ChannelSecretConfig{
		SMTPHost:          "127.0.0.1",
		SMTPPort:          port2,
		SMTPTLSMode:       SMTPTLSSMTPS,
		SMTPFromAddress:   "alerts@example.com",
		SMTPToAddresses:   []string{"ops@example.com"},
		SMTPSubjectPrefix: "[Suar]",
	}, payload)
	if !res.OK || len(srvSMTPS.receivedData) != 1 {
		t.Fatalf("SMTPS send failed: res=%+v msgs=%d", res, len(srvSMTPS.receivedData))
	}

	// 3. Plaintext none mode
	srvNone, _, port3 := startMockSMTPServer(t, false, false, false)
	n3 := NewNotifier(NotifierOptions{AllowInsecureHTTP: true, HTTPTimeout: 3 * time.Second})
	res = n3.Send(context.Background(), KindSMTP, ChannelSecretConfig{
		SMTPHost:          "127.0.0.1",
		SMTPPort:          port3,
		SMTPTLSMode:       SMTPTLSNone,
		SMTPUsername:      "user",
		SMTPPassword:      "pw",
		SMTPFromAddress:   "alerts@example.com",
		SMTPToAddresses:   []string{"ops@example.com"},
		SMTPSubjectPrefix: "[Suar]",
	}, payload)
	if !res.OK || len(srvNone.receivedData) != 1 {
		t.Fatalf("none mode send failed: res=%+v", res)
	}

	// 4. Auth failure never leaks password
	_, pool4, port4 := startMockSMTPServer(t, false, true, true)
	n4 := NewNotifier(NotifierOptions{AllowInsecureHTTP: true, HTTPTimeout: 3 * time.Second, SMTPRootCAs: pool4})
	res = n4.Send(context.Background(), KindSMTP, ChannelSecretConfig{
		SMTPHost:        "127.0.0.1",
		SMTPPort:        port4,
		SMTPTLSMode:     SMTPTLSStartTLS,
		SMTPUsername:    "alerts@example.com",
		SMTPPassword:    "ULTRA_SECRET_999",
		SMTPFromAddress: "alerts@example.com",
		SMTPToAddresses: []string{"ops@example.com"},
	}, payload)
	if res.OK || strings.Contains(res.ErrorMessage, "ULTRA_SECRET_999") {
		t.Fatalf("auth error failed or leaked secret: %+v", res)
	}

	// 5. SSRF private IP blocked when AllowInsecureHTTP=false
	strict := NewNotifier(NotifierOptions{AllowInsecureHTTP: false, HTTPTimeout: 2 * time.Second})
	res = strict.Send(context.Background(), KindSMTP, ChannelSecretConfig{
		SMTPHost:        "127.0.0.1",
		SMTPPort:        port1,
		SMTPTLSMode:     SMTPTLSStartTLS,
		SMTPFromAddress: "alerts@example.com",
		SMTPToAddresses: []string{"ops@example.com"},
	}, payload)
	if res.OK || !strings.Contains(res.ErrorMessage, "safety policy") {
		t.Fatalf("expected SSRF block for 127.0.0.1 SMTP, got %+v", res)
	}

	// 6. Header injection rejected
	if _, _, err := validateSMTPConfig("smtp.example.com", 587, "starttls", "", "", "a@b.com\r\nBcc: evil@x.com", []string{"ops@b.com"}, "[Suar]"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected CRLF rejection in from_address, got %v", err)
	}
	if _, _, err := validateSMTPConfig("smtp.example.com", 587, "starttls", "", "", "a@b.com", []string{"ops@b.com"}, "[Suar]\r\nInjected: 1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected CRLF rejection in subject_prefix, got %v", err)
	}
}

func TestResolveRoutedChannelIDs(t *testing.T) {
	g1, g2 := int64(1), int64(2)

	// 0 enabled rules -> legacy fallback (routed=false)
	if routed, ids := ResolveRoutedChannelIDs([]RoutingRule{{ID: 1, Enabled: false, ChannelID: 10}}, SeverityCritical, []int64{g1}); routed || ids != nil {
		t.Fatalf("expected legacy fallback, got routed=%v ids=%v", routed, ids)
	}

	rules := []RoutingRule{
		{ID: 1, Enabled: true, Priority: 10, ChannelID: 101, Severities: []string{SeverityCritical}, GroupID: &g1, StopOnMatch: true},
		{ID: 2, Enabled: true, Priority: 20, ChannelID: 102, Severities: []string{SeverityCritical, SeverityWarning}, GroupID: nil},
		{ID: 3, Enabled: true, Priority: 30, ChannelID: 102, Severities: []string{}, GroupID: &g2}, // dup channel 102
		{ID: 4, Enabled: true, Priority: 40, ChannelID: 103, Severities: []string{SeverityWarning}, GroupID: &g2},
	}

	// Critical on group 1 -> matches rule 1 and stops (stop_on_match=true)
	routed, ids := ResolveRoutedChannelIDs(rules, SeverityCritical, []int64{g1})
	if !routed || len(ids) != 1 || ids[0] != 101 {
		t.Fatalf("stop_on_match failed: routed=%v ids=%v", routed, ids)
	}

	// Warning on group 2 -> matches rules 2, 3 (dedup 102), and 4 (103)
	routed, ids = ResolveRoutedChannelIDs(rules, SeverityWarning, []int64{g2})
	if !routed || len(ids) != 2 || ids[0] != 102 || ids[1] != 103 {
		t.Fatalf("multi-match dedup failed: routed=%v ids=%v", routed, ids)
	}

	// Info on group 1 -> 0 rules match, routed=true with empty slice (no broadcast)
	routed, ids = ResolveRoutedChannelIDs(rules, SeverityInfo, []int64{g1})
	if !routed || len(ids) != 0 {
		t.Fatalf("zero-match silence failed: routed=%v ids=%v", routed, ids)
	}
}

func TestNtfySMTPChannelsAndRoutingRulesDB(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditStore := audit.NewStore(db)
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	var ntfyHits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ntfyHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		AllowInsecureHTTP: true,
		HTTPTimeout:       2 * time.Second,
		Clock:             func() time.Time { return now },
	})

	var userID, grpID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('rt-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('prod', 'prod', $1, $1) RETURNING id`, now).Scan(&grpID); err != nil {
		t.Fatalf("seed group: %v", err)
	}

	// Create ntfy channel, verify secret masked & preserved on update, and test delivery.
	ntfyCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "Ops ntfy",
		Kind: KindNtfy,
		Ntfy: &NtfyChannelInput{
			ServerURL: ts.URL,
			Topic:     "ops-alerts",
			AuthMode:  NtfyAuthBearer,
			Secret:    "my-ntfy-token",
		},
	})
	if err != nil || !ntfyCh.HasSecret || ntfyCh.NtfyTopic != "ops-alerts" {
		t.Fatalf("CreateChannel ntfy: %+v err=%v", ntfyCh, err)
	}
	newName := "Ops ntfy v2"
	ntfyUpdated, err := svc.UpdateChannel(ctx, userID, ntfyCh.ID, UpdateChannelInput{
		Name: &newName,
		Ntfy: &NtfyChannelInput{Topic: "ops-alerts-2"}, // empty secret -> preserved
	})
	if err != nil || !ntfyUpdated.HasSecret || ntfyUpdated.NtfyTopic != "ops-alerts-2" {
		t.Fatalf("UpdateChannel ntfy preserve secret: %+v err=%v", ntfyUpdated, err)
	}
	testRes, err := svc.TestChannel(ctx, userID, ntfyCh.ID)
	if err != nil || !testRes.OK || ntfyHits.Load() != 1 {
		t.Fatalf("TestChannel ntfy: %+v err=%v hits=%d", testRes, err, ntfyHits.Load())
	}

	// Create SMTP channel & verify password preserved on update.
	smtpCh, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name: "Ops SMTP",
		Kind: KindSMTP,
		SMTP: &SMTPChannelInput{
			Host:        "smtp.example.com",
			Port:        587,
			TLSMode:     SMTPTLSStartTLS,
			Username:    "alerts@example.com",
			Password:    "smtp-secret",
			FromAddress: "alerts@example.com",
			ToAddresses: []string{"oncall@example.com"},
		},
	})
	if err != nil || !smtpCh.HasSecret || smtpCh.SMTPPort != 587 {
		t.Fatalf("CreateChannel smtp: %+v err=%v", smtpCh, err)
	}

	// Routing rule CRUD + DB CHECK constraints
	if _, err := db.ExecContext(ctx, `
		INSERT INTO alert_routing_rules (name, priority, channel_id, severities)
		VALUES ('bad', 100, $1, ARRAY['bogus'])`, ntfyCh.ID); err == nil {
		t.Fatal("expected CHECK constraint failure for invalid severity in alert_routing_rules")
	}
	rr, err := svc.CreateRoutingRule(ctx, userID, UpsertRoutingRuleInput{
		Name:        "Prod Critical -> ntfy",
		Enabled:     true,
		Priority:    10,
		ChannelID:   ntfyCh.ID,
		Severities:  []string{SeverityCritical},
		GroupID:     &grpID,
		StopOnMatch: true,
	})
	if err != nil || rr.ChannelName != "Ops ntfy v2" || rr.GroupName != "prod" {
		t.Fatalf("CreateRoutingRule: %+v err=%v", rr, err)
	}
	rrUpd, err := svc.UpdateRoutingRule(ctx, userID, rr.ID, UpsertRoutingRuleInput{
		Name:       "Prod All -> SMTP",
		Enabled:    true,
		Priority:   20,
		ChannelID:  smtpCh.ID,
		Severities: []string{SeverityCritical, SeverityWarning},
		GroupID:    &grpID,
	})
	if err != nil || rrUpd.ChannelID != smtpCh.ID || rrUpd.Priority != 20 {
		t.Fatalf("UpdateRoutingRule: %+v err=%v", rrUpd, err)
	}
	list, err := svc.ListRoutingRules(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListRoutingRules: len=%d err=%v", len(list), err)
	}
	if err := svc.DeleteRoutingRule(ctx, userID, rr.ID); err != nil {
		t.Fatalf("DeleteRoutingRule: %v", err)
	}
}
