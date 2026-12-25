package network

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/database"
)

type fakeSession struct {
	handler func(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error)
	closed  bool
}

func (f *fakeSession) Run(ctx context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error) {
	return f.handler(ctx, cmd, timeout, maxBytes)
}

func (f *fakeSession) Close() error {
	f.closed = true
	return nil
}

type fakeNetworkStore struct {
	mu           sync.Mutex
	baseline     *database.ServerNetworkBaselineRecord
	initResult   bool
	initHook     func()
	initCalls    int
	saved        []database.ServerNetworkSnapshotRecord
	dueIDs       []int64
	dueErr       error
	getBaseErr   error
	initErr      error
	upsertErr    error
	savedEntries []database.NetworkBaselineEntry
}

func (s *fakeNetworkStore) ListServerIDsDueForNetworkPoll(context.Context, time.Time, int) ([]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dueErr != nil {
		return nil, s.dueErr
	}
	return append([]int64(nil), s.dueIDs...), nil
}

func (s *fakeNetworkStore) UpsertServerNetworkSnapshot(_ context.Context, snap database.ServerNetworkSnapshotRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upsertErr != nil {
		return s.upsertErr
	}
	s.saved = append(s.saved, snap)
	return nil
}

func (s *fakeNetworkStore) GetServerNetworkBaseline(_ context.Context, serverID int64) (*database.ServerNetworkBaselineRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getBaseErr != nil {
		return nil, s.getBaseErr
	}
	if s.baseline == nil {
		return &database.ServerNetworkBaselineRecord{ServerID: serverID}, nil
	}
	cp := *s.baseline
	cp.Entries = append([]database.NetworkBaselineEntry(nil), s.baseline.Entries...)
	return &cp, nil
}

func (s *fakeNetworkStore) InitializeServerNetworkBaselineIfUnset(_ context.Context, serverID int64, entries []database.NetworkBaselineEntry) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initCalls++
	if s.initErr != nil {
		return false, s.initErr
	}
	if s.initHook != nil {
		s.initHook()
	}
	if !s.initResult {
		return false, nil
	}
	s.baseline = &database.ServerNetworkBaselineRecord{
		ServerID:    serverID,
		Initialized: true,
		Source:      "auto",
		Entries:     append([]database.NetworkBaselineEntry(nil), entries...),
	}
	s.savedEntries = append([]database.NetworkBaselineEntry(nil), entries...)
	return true, nil
}

func newMapSession(outputs map[string]CommandResult) *fakeSession {
	return &fakeSession{
		handler: func(_ context.Context, cmd string, timeout time.Duration, maxBytes int) (CommandResult, error) {
			if timeout <= 0 || maxBytes <= 0 {
				return CommandResult{}, errors.New("expected positive timeout and maxBytes")
			}
			if res, ok := outputs[cmd]; ok {
				return res, nil
			}
			return CommandResult{ExitCode: 1}, nil
		},
	}
}

func TestCollectorNormalAutoBaselineAndDrift(t *testing.T) {
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	store := &fakeNetworkStore{initResult: true}

	ssScan1 := `tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=100,fd=3))
tcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=200,fd=5))
`
	ufwActive := `Status: active
Default: deny (incoming), allow (outgoing)
To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
`
	sess1 := newMapSession(map[string]CommandResult{
		cmdCheckSS:    {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader: {Stdout: ssScan1, ExitCode: 0},
		cmdCheckUFW:   {Stdout: "/usr/sbin/ufw\n", ExitCode: 0},
		cmdUFWStatus:  {Stdout: ufwActive, ExitCode: 0},
	})
	col := NewCollector(CollectorOptions{
		Store: store,
		Now:   func() time.Time { return now },
		Open:  func(context.Context, int64) (Session, error) { return sess1, nil },
	})

	res1, err := col.CollectServer(context.Background(), 10)
	if err != nil {
		t.Fatalf("CollectServer scan1: %v", err)
	}
	if !sess1.closed {
		t.Fatal("expected SSH session closed after CollectServer")
	}
	if res1.Snapshot.OverallStatus != string(StatusHealthy) || res1.Snapshot.DriftPortCount != 0 {
		t.Fatalf("scan1 unexpected: %+v", res1.Snapshot)
	}
	if len(store.savedEntries) != 1 || store.savedEntries[0].Port != 22 {
		t.Fatalf("expected auto baseline [tcp/22], got %+v", store.savedEntries)
	}
	if !res1.Payload.ProcessAttributionAvailable || res1.Snapshot.FirewallBackend != "ufw" {
		t.Fatalf("unexpected payload metadata: %+v", res1.Payload)
	}

	// Second scan introduces exposed Redis port 6379 -> drift + sensitive count = 1.
	ssScan2 := ssScan1 + `tcp LISTEN 0 4096 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=300,fd=6))` + "\n"
	sess2 := newMapSession(map[string]CommandResult{
		cmdCheckSS:    {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader: {Stdout: ssScan2, ExitCode: 0},
		cmdCheckUFW:   {Stdout: "/usr/sbin/ufw\n", ExitCode: 0},
		cmdUFWStatus:  {Stdout: ufwActive, ExitCode: 0},
	})
	col2 := NewCollector(CollectorOptions{
		Store: store,
		Now:   func() time.Time { return now.Add(time.Minute) },
		Open:  func(context.Context, int64) (Session, error) { return sess2, nil },
	})

	res2, err := col2.CollectServer(context.Background(), 10)
	if err != nil {
		t.Fatalf("CollectServer scan2: %v", err)
	}
	if res2.Snapshot.OverallStatus != string(StatusDrift) || res2.Snapshot.DriftPortCount != 1 || res2.Snapshot.SensitiveExposedCount != 1 {
		t.Fatalf("scan2 unexpected: %+v", res2.Snapshot)
	}
}

func TestCollectorNonRootPermissionDeniedAndSudoFallback(t *testing.T) {
	store := &fakeNetworkStore{initResult: true}
	sess := newMapSession(map[string]CommandResult{
		cmdCheckSS:       {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader:    {Stdout: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", ExitCode: 0},
		cmdSSSudo:        {Stderr: "sudo: a password is required", ExitCode: 1},
		cmdCheckUFW:      {Stdout: "/usr/sbin/ufw\n", ExitCode: 0},
		cmdUFWStatus:     {Stderr: "ERROR: You need to be root to run this script", ExitCode: 1},
		cmdUFWStatusSudo: {Stderr: "sudo: a password is required", ExitCode: 1},
	})
	col := NewCollector(CollectorOptions{
		Store: store,
		Open:  func(context.Context, int64) (Session, error) { return sess, nil },
	})
	res, err := col.CollectServer(context.Background(), 1)
	if err != nil {
		t.Fatalf("CollectServer non-root: %v", err)
	}
	if res.Snapshot.SocketsCapability != string(CapabilityAvailable) || res.Payload.ProcessAttributionAvailable {
		t.Fatalf("expected non-root sockets available without process attribution: %+v", res.Payload)
	}
	if res.Snapshot.FirewallCapability != string(CapabilityPermissionDenied) || res.Snapshot.OverallStatus != string(StatusPermissionDenied) {
		t.Fatalf("expected firewall permission_denied, got %+v", res.Snapshot)
	}
	if !strings.Contains(res.Payload.Firewall.Detail, "/etc/sudoers.d/suar-network") {
		t.Fatalf("expected sudoers hint in detail, got %q", res.Payload.Firewall.Detail)
	}

	// Also verify sudo -n ss succeeds and upgrades process attribution.
	store2 := &fakeNetworkStore{initResult: true}
	sess2 := newMapSession(map[string]CommandResult{
		cmdCheckSS:    {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader: {Stdout: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", ExitCode: 0},
		cmdSSSudo:     {Stdout: `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=77,fd=3))` + "\n", ExitCode: 0},
	})
	col2 := NewCollector(CollectorOptions{
		Store: store2,
		Open:  func(context.Context, int64) (Session, error) { return sess2, nil },
	})
	res2, err := col2.CollectServer(context.Background(), 2)
	if err != nil {
		t.Fatalf("CollectServer sudo ss: %v", err)
	}
	if !res2.Payload.ProcessAttributionAvailable || res2.Payload.Sockets[0].Process != "sshd" {
		t.Fatalf("expected sudo ss process attribution, got %+v", res2.Payload)
	}
	// Cloud VPS with no firewall installed -> unsupported, NOT inactive/error!
	if res2.Snapshot.FirewallCapability != string(CapabilityUnsupported) || res2.Snapshot.FirewallBackend != "none" || res2.Snapshot.OverallStatus != string(StatusHealthy) {
		t.Fatalf("expected healthy VPS without firewall, got %+v", res2.Snapshot)
	}
}

func TestCollectorNetstatFallbackAndAllFirewallBackends(t *testing.T) {
	// 1. Legacy host without ss -> netstat fallback.
	store := &fakeNetworkStore{initResult: true}
	netstatOut := `Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name
tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 55/sshd
`
	sess := newMapSession(map[string]CommandResult{
		cmdCheckNetstat: {Stdout: "/bin/netstat\n", ExitCode: 0},
		cmdNetstatProc:  {Stdout: netstatOut, ExitCode: 0},
		cmdCheckIptables: {
			Stdout:   "/sbin/iptables\n",
			ExitCode: 0,
		},
		cmdIptablesInput: {
			Stdout:   "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
			ExitCode: 0,
		},
	})
	res, err := NewCollector(CollectorOptions{
		Store: store,
		Open:  func(context.Context, int64) (Session, error) { return sess, nil },
	}).CollectServer(context.Background(), 3)
	if err != nil {
		t.Fatalf("netstat + iptables: %v", err)
	}
	if res.Snapshot.TotalListeningCount != 1 || res.Snapshot.FirewallBackend != "iptables" || res.Snapshot.FirewallStatus != "active" {
		t.Fatalf("unexpected netstat/iptables result: %+v", res.Snapshot)
	}

	// 2. firewalld not running -> firewall_inactive.
	storeFD := &fakeNetworkStore{initResult: true}
	sessFD := newMapSession(map[string]CommandResult{
		cmdCheckSS:        {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader:     {Stdout: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", ExitCode: 0},
		cmdSSSudo:         {ExitCode: 1},
		cmdCheckFirewalld: {Stdout: "/usr/bin/firewall-cmd\n", ExitCode: 0},
		cmdFirewalldState: {Stdout: "not running\n", ExitCode: 0},
	})
	resFD, err := NewCollector(CollectorOptions{
		Store: storeFD,
		Open:  func(context.Context, int64) (Session, error) { return sessFD, nil },
	}).CollectServer(context.Background(), 4)
	if err != nil {
		t.Fatalf("firewalld not running: %v", err)
	}
	if resFD.Snapshot.FirewallBackend != "firewalld" || resFD.Snapshot.FirewallStatus != "inactive" || resFD.Snapshot.OverallStatus != string(StatusFirewallInactive) {
		t.Fatalf("unexpected firewalld result: %+v", resFD.Snapshot)
	}

	// 3. firewalld running + --list-all via sudo -n.
	storeFD2 := &fakeNetworkStore{initResult: true}
	sessFD2 := newMapSession(map[string]CommandResult{
		cmdCheckFirewalld: {Stdout: "/usr/bin/firewall-cmd\n", ExitCode: 0},
		cmdFirewalldState: {Stdout: "running\n", ExitCode: 0},
		cmdFirewalldList:  {Stderr: "Authorization failed: permission denied", ExitCode: 1},
		cmdFirewalldListS: {Stdout: "services: ssh https\nports: 8443/tcp\n", ExitCode: 0},
	})
	resFD2, err := NewCollector(CollectorOptions{
		Store: storeFD2,
		Open:  func(context.Context, int64) (Session, error) { return sessFD2, nil },
	}).CollectServer(context.Background(), 5)
	if err != nil {
		t.Fatalf("firewalld running: %v", err)
	}
	if resFD2.Snapshot.FirewallStatus != "active" || resFD2.Payload.Firewall.RuleCount != 3 || resFD2.Snapshot.SocketsCapability != string(CapabilityUnsupported) {
		t.Fatalf("unexpected firewalld running result: %+v", resFD2.Snapshot)
	}

	// 4. nftables with systemctl + sudo -n nft list ruleset.
	storeNft := &fakeNetworkStore{initResult: true}
	sessNft := newMapSession(map[string]CommandResult{
		cmdCheckNft:       {Stdout: "/usr/sbin/nft\n", ExitCode: 0},
		cmdCheckSystemctl: {Stdout: "/bin/systemctl\n", ExitCode: 0},
		cmdNftActive:      {Stdout: "active\n", ExitCode: 0},
		cmdNftRuleset:     {Stderr: "Operation not permitted", ExitCode: 1},
		cmdNftRulesetSudo: {Stdout: "table inet filter {\n chain input {\n type filter hook input priority 0; policy drop;\n tcp dport 22 accept\n }\n}\n", ExitCode: 0},
	})
	resNft, err := NewCollector(CollectorOptions{
		Store: storeNft,
		Open:  func(context.Context, int64) (Session, error) { return sessNft, nil },
	}).CollectServer(context.Background(), 6)
	if err != nil {
		t.Fatalf("nftables: %v", err)
	}
	if resNft.Snapshot.FirewallBackend != "nftables" || resNft.Snapshot.FirewallStatus != "active" || resNft.Payload.Firewall.RuleCount != 1 {
		t.Fatalf("unexpected nftables result: %+v", resNft.Snapshot)
	}
}

func TestCollectorAutoBaselineRaceAndErrors(t *testing.T) {
	// Race: baseline gets initialized by another writer with only port 22 before our init call returns false.
	store := &fakeNetworkStore{
		initResult: false,
		initHook: func() {
			// Winning concurrent baseline already set to tcp/22 only.
		},
	}
	store.initHook = func() {
		store.baseline = &database.ServerNetworkBaselineRecord{
			ServerID:    99,
			Initialized: true,
			Source:      "manual",
			Entries:     []database.NetworkBaselineEntry{{Protocol: "tcp", Port: 22}},
		}
	}
	sess := newMapSession(map[string]CommandResult{
		cmdCheckSS:    {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader: {Stdout: "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n", ExitCode: 0},
		cmdSSSudo:     {ExitCode: 1},
	})
	res, err := NewCollector(CollectorOptions{
		Store: store,
		Open:  func(context.Context, int64) (Session, error) { return sess, nil },
	}).CollectServer(context.Background(), 99)
	if err != nil {
		t.Fatalf("CollectServer race: %v", err)
	}
	if res.Snapshot.DriftPortCount != 1 || res.Snapshot.OverallStatus != string(StatusDrift) {
		t.Fatalf("expected re-evaluation against winning baseline to flag port 8080 drift, got %+v", res.Snapshot)
	}

	// Nil opener / nil store / SSH open failure.
	var nilCol *Collector
	if _, err := nilCol.CollectServer(context.Background(), 1); err == nil {
		t.Fatal("expected error for nil collector")
	}
	if _, err := NewCollector(CollectorOptions{Open: func(context.Context, int64) (Session, error) { return sess, nil }}).CollectServer(context.Background(), 1); err == nil {
		t.Fatal("expected error for nil store")
	}
	if _, err := NewCollector(CollectorOptions{
		Store: store,
		Open:  func(context.Context, int64) (Session, error) { return nil, errors.New("ssh dial failed") },
	}).CollectServer(context.Background(), 1); err == nil {
		t.Fatal("expected error on SSH open failure")
	}

	// ss -H failure falls back to ss -tulnp; netstat -tulnp failure falls back to -tuln.
	ssFallbackSess := newMapSession(map[string]CommandResult{
		cmdCheckSS:      {Stdout: "/usr/bin/ss\n", ExitCode: 0},
		cmdSSNoHeader:   {Stderr: "ss: invalid option -- 'H'", ExitCode: 1},
		cmdSSWithHeader: {Stdout: "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\ntcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", ExitCode: 0},
		cmdSSSudo:       {ExitCode: 1},
	})
	if resFB, err := NewCollector(CollectorOptions{
		Store: &fakeNetworkStore{initResult: true},
		Open:  func(context.Context, int64) (Session, error) { return ssFallbackSess, nil },
	}).CollectServer(context.Background(), 101); err != nil || resFB.Snapshot.TotalListeningCount != 1 {
		t.Fatalf("ss -tulnp fallback failed: res=%+v err=%v", resFB, err)
	}

	netstatFallbackSess := newMapSession(map[string]CommandResult{
		cmdCheckNetstat:  {Stdout: "/bin/netstat\n", ExitCode: 0},
		cmdNetstatProc:   {ExitCode: 1},
		cmdNetstatNoProc: {Stdout: "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN\n", ExitCode: 0},
		cmdCheckIptables: {Stdout: "/sbin/iptables\n", ExitCode: 0},
		cmdIptablesInput: {Stderr: "Permission denied", ExitCode: 1},
		cmdIptablesInputS: {
			Stderr:   "sudo: a password is required",
			ExitCode: 1,
		},
	})
	if resNF, err := NewCollector(CollectorOptions{
		Store: &fakeNetworkStore{initResult: true},
		Open:  func(context.Context, int64) (Session, error) { return netstatFallbackSess, nil },
	}).CollectServer(context.Background(), 102); err != nil || resNF.Snapshot.FirewallCapability != string(CapabilityPermissionDenied) {
		t.Fatalf("netstat/iptables sudo denied fallback failed: res=%+v err=%v", resNF, err)
	}

	// sanitizeErrorSummary strips newlines and truncates.
	longMsg := strings.Repeat("x", maxErrorSummaryBytes+50)
	if got := sanitizeErrorSummary("line1\nline2\r" + longMsg); len(got) != maxErrorSummaryBytes || strings.ContainsAny(got, "\r\n") {
		t.Fatalf("unexpected sanitizeErrorSummary len=%d", len(got))
	}
	if got := firstNonEmpty("", "  ", "chosen", "other"); got != "chosen" {
		t.Fatalf("firstNonEmpty = %q, want chosen", got)
	}
}
