package notifications

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"suar/internal/database"
)

func seedNotificationFixtures(t *testing.T, ctx context.Context, db *sql.DB) (userA, userB, srv1, srv2, probe1, probe2 int64) {
	t.Helper()
	now := time.Now().UTC()
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('notif_admin', 'hash', 'admin', $1, $1)
		RETURNING id`, now).Scan(&userA); err != nil {
		t.Fatalf("insert userA: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('notif_viewer', 'hash', 'viewer', $1, $1)
		RETURNING id`, now).Scan(&userB); err != nil {
		t.Fatalf("insert userB: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-1', '10.0.0.1', 22, 'ops', 'ssh_key', 'reachable', $1, $1)
		RETURNING id`, now).Scan(&srv1); err != nil {
		t.Fatalf("insert srv1: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-2', '10.0.0.2', 22, 'ops', 'ssh_key', 'reachable', $1, $1)
		RETURNING id`, now).Scan(&srv2); err != nil {
		t.Fatalf("insert srv2: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target, created_at, updated_at)
		VALUES ('probe-1', 'https', 'https://p1.example.com', $1, $1)
		RETURNING id`, now).Scan(&probe1); err != nil {
		t.Fatalf("insert probe1: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target, created_at, updated_at)
		VALUES ('probe-2', 'https', 'https://p2.example.com', $1, $1)
		RETURNING id`, now).Scan(&probe2); err != nil {
		t.Fatalf("insert probe2: %v", err)
	}
	return userA, userB, srv1, srv2, probe1, probe2
}

func TestStoreInsertValidationAndRetention(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	store.SetRetention(30, 5)

	// Nil store guards.
	var nilStore *Store
	if _, err := nilStore.Insert(ctx, Notification{Kind: KindSystemInfo, Severity: SeverityInfo, Title: "x"}); err == nil {
		t.Fatal("expected error on nil store Insert")
	}
	if _, err := nilStore.ListForScope(ctx, 1, ScopeIDs{Unrestricted: true}, ListFilter{}); err == nil {
		t.Fatal("expected error on nil store ListForScope")
	}
	if _, err := nilStore.ListSinceIDForScope(ctx, ScopeIDs{Unrestricted: true}, 0, 10); err == nil {
		t.Fatal("expected error on nil store ListSinceIDForScope")
	}
	if _, _, err := nilStore.CountUnreadForScope(ctx, 1, ScopeIDs{Unrestricted: true}); err == nil {
		t.Fatal("expected error on nil store CountUnreadForScope")
	}
	if _, err := nilStore.LatestIDForScope(ctx, ScopeIDs{Unrestricted: true}); err == nil {
		t.Fatal("expected error on nil store LatestIDForScope")
	}
	if _, err := nilStore.MarkReadUpTo(ctx, 1, 1); err == nil {
		t.Fatal("expected error on nil store MarkReadUpTo")
	}
	if _, err := nilStore.GetPrefs(ctx, 1); err == nil {
		t.Fatal("expected error on nil store GetPrefs")
	}

	// Validation checks.
	if _, err := store.Insert(ctx, Notification{Kind: "bad", Severity: SeverityInfo, Title: "x"}); err == nil {
		t.Fatal("expected error on invalid kind")
	}
	if _, err := store.Insert(ctx, Notification{Kind: KindSystemInfo, Severity: "bad", Title: "x"}); err == nil {
		t.Fatal("expected error on invalid severity")
	}
	if _, err := store.Insert(ctx, Notification{Kind: KindSystemInfo, Severity: SeverityInfo, Title: "   \n\t "}); err == nil {
		t.Fatal("expected error on empty title")
	}

	// Sanitization: multi-line and UTF-8 safe truncation.
	longTitle := strings.Repeat("🔥", 210)
	longBody := "line1\n\tline2   " + strings.Repeat("a", 520)
	n, err := store.Insert(ctx, Notification{
		Kind:     KindSystemInfo,
		Severity: SeverityInfo,
		Title:    longTitle,
		Body:     longBody,
		LinkPath: "/alerts\n",
	})
	if err != nil {
		t.Fatalf("Insert sanitized: %v", err)
	}
	if len([]rune(n.Title)) != MaxTitleRunes {
		t.Fatalf("title rune len = %d, want %d", len([]rune(n.Title)), MaxTitleRunes)
	}
	if strings.ContainsAny(n.Body, "\r\n\t") || len([]rune(n.Body)) > MaxBodyRunes {
		t.Fatalf("body not sanitized: len=%d", len([]rune(n.Body)))
	}
	if n.LinkPath != "/alerts" {
		t.Fatalf("linkPath = %q, want /alerts", n.LinkPath)
	}

	// Insert 7 more rows with retentionMaxRows = 5; table should cap at 5.
	for i := 0; i < 7; i++ {
		if _, err := store.Insert(ctx, Notification{
			Kind:     KindSystemInfo,
			Severity: SeverityInfo,
			Title:    "retention check",
		}); err != nil {
			t.Fatalf("Insert %d: %v", i, err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM in_app_notifications`).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != 5 {
		t.Fatalf("row count after retention pruning = %d, want 5", count)
	}

	// Insert an old row (35 days ago relative to NOW) and verify next Insert prunes it.
	oldTime := time.Now().UTC().AddDate(0, 0, -35)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO in_app_notifications (kind, severity, title, body, link_path, created_at)
		VALUES ('system.info', 'info', 'ancient', '', '', $1)`, oldTime); err != nil {
		t.Fatalf("insert ancient row: %v", err)
	}
	if _, err := store.Insert(ctx, Notification{
		Kind:     KindSystemInfo,
		Severity: SeverityInfo,
		Title:    "fresh",
	}); err != nil {
		t.Fatalf("Insert fresh: %v", err)
	}
	var ancientCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM in_app_notifications WHERE title = 'ancient'`).Scan(&ancientCount); err != nil {
		t.Fatalf("count ancient: %v", err)
	}
	if ancientCount != 0 {
		t.Fatalf("ancient row not pruned: count = %d", ancientCount)
	}
}

func TestStoreScopeIsolationPaginationAndReplay(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)

	userAdmin, userRestricted, srv1, srv2, probe1, probe2 := seedNotificationFixtures(t, ctx, db)

	n1, err := store.Insert(ctx, Notification{
		Kind: KindAlertFiring, Severity: SeverityCritical, Title: "srv1 down", ServerID: &srv1, LinkPath: "/servers/1",
	})
	if err != nil {
		t.Fatalf("insert n1: %v", err)
	}
	n2, err := store.Insert(ctx, Notification{
		Kind: KindAlertFiring, Severity: SeverityCritical, Title: "srv2 down", ServerID: &srv2, LinkPath: "/servers/2",
	})
	if err != nil {
		t.Fatalf("insert n2: %v", err)
	}
	n3, err := store.Insert(ctx, Notification{
		Kind: KindAlertFiring, Severity: SeverityWarning, Title: "probe1 tls", ProbeID: &probe1, LinkPath: "/alerts",
	})
	if err != nil {
		t.Fatalf("insert n3: %v", err)
	}
	n4, err := store.Insert(ctx, Notification{
		Kind: KindAlertFiring, Severity: SeverityCritical, Title: "probe2 down", ProbeID: &probe2, LinkPath: "/alerts",
	})
	if err != nil {
		t.Fatalf("insert n4: %v", err)
	}
	n5, err := store.Insert(ctx, Notification{
		Kind: KindSystemInfo, Severity: SeverityInfo, Title: "system notice", LinkPath: "/",
	})
	if err != nil {
		t.Fatalf("insert n5: %v", err)
	}

	// Unrestricted user sees all 5 notifications.
	allScope := ScopeIDs{Unrestricted: true}
	page, err := store.ListForScope(ctx, userAdmin, allScope, ListFilter{Limit: 3})
	if err != nil {
		t.Fatalf("ListForScope unrestricted: %v", err)
	}
	if len(page.Items) != 3 || !page.HasMore || page.UnreadCount != 5 || page.LastReadID != 0 {
		t.Fatalf("unrestricted page = len:%d hasMore:%v unread:%d lastRead:%d, want 3/true/5/0",
			len(page.Items), page.HasMore, page.UnreadCount, page.LastReadID)
	}
	if page.Items[0].ID != n5.ID || page.Items[1].ID != n4.ID || page.Items[2].ID != n3.ID {
		t.Fatalf("unexpected DESC order: %v", []int64{page.Items[0].ID, page.Items[1].ID, page.Items[2].ID})
	}

	// Second page using beforeID.
	page2, err := store.ListForScope(ctx, userAdmin, allScope, ListFilter{Limit: 3, BeforeID: page.Items[2].ID})
	if err != nil {
		t.Fatalf("ListForScope page2: %v", err)
	}
	if len(page2.Items) != 2 || page2.HasMore {
		t.Fatalf("page2 = len:%d hasMore:%v, want 2/false", len(page2.Items), page2.HasMore)
	}

	// Restricted user with srv1 + probe1 sees ONLY n1, n3, n5 (NOT n2 or n4).
	restrictedScope := ScopeIDs{Unrestricted: false, ServerIDs: []int64{srv1}, ProbeIDs: []int64{probe1}}
	rPage, err := store.ListForScope(ctx, userRestricted, restrictedScope, ListFilter{Limit: 20})
	if err != nil {
		t.Fatalf("ListForScope restricted: %v", err)
	}
	if len(rPage.Items) != 3 || rPage.HasMore || rPage.UnreadCount != 3 {
		t.Fatalf("restricted page = len:%d hasMore:%v unread:%d, want 3/false/3",
			len(rPage.Items), rPage.HasMore, rPage.UnreadCount)
	}
	if rPage.Items[0].ID != n5.ID || rPage.Items[1].ID != n3.ID || rPage.Items[2].ID != n1.ID {
		t.Fatalf("restricted items leaked out-of-scope: %v", []int64{rPage.Items[0].ID, rPage.Items[1].ID, rPage.Items[2].ID})
	}
	if !restrictedScope.Allows(n1) || restrictedScope.Allows(n2) || !restrictedScope.Allows(n3) || restrictedScope.Allows(n4) || !restrictedScope.Allows(n5) {
		t.Fatal("ScopeIDs.Allows mismatch")
	}
	if !allScope.Allows(n2) {
		t.Fatal("unrestricted ScopeIDs.Allows must be true")
	}

	// LatestIDForScope checks.
	latestAll, err := store.LatestIDForScope(ctx, allScope)
	if err != nil || latestAll != n5.ID {
		t.Fatalf("LatestIDForScope all = %d, err=%v, want %d", latestAll, err, n5.ID)
	}
	latestRestricted, err := store.LatestIDForScope(ctx, ScopeIDs{ServerIDs: []int64{srv1}})
	if err != nil || latestRestricted != n5.ID {
		t.Fatalf("LatestIDForScope restricted = %d, err=%v, want %d", latestRestricted, err, n5.ID)
	}

	// ListSinceIDForScope replay: ascending order and scope-filtered.
	replayed, err := store.ListSinceIDForScope(ctx, restrictedScope, n1.ID, 50)
	if err != nil {
		t.Fatalf("ListSinceIDForScope restricted: %v", err)
	}
	if len(replayed) != 2 || replayed[0].ID != n3.ID || replayed[1].ID != n5.ID {
		t.Fatalf("replayed restricted = %+v, want [n3, n5]", replayed)
	}
	replayedAll, err := store.ListSinceIDForScope(ctx, allScope, n2.ID, 100)
	if err != nil {
		t.Fatalf("ListSinceIDForScope all: %v", err)
	}
	if len(replayedAll) != 3 || replayedAll[0].ID != n3.ID || replayedAll[2].ID != n5.ID {
		t.Fatalf("replayed all = %+v, want [n3, n4, n5]", replayedAll)
	}
}

func TestStoreMarkReadMonotonicAndPreservesLastSeenVersion(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)

	userA, _, srv1, _, _, _ := seedNotificationFixtures(t, ctx, db)

	// Zero prefs before any row exists.
	prefs, err := store.GetPrefs(ctx, userA)
	if err != nil {
		t.Fatalf("GetPrefs initial: %v", err)
	}
	if prefs.UserID != userA || prefs.LastReadNotificationID != 0 || prefs.LastSeenVersion != "" {
		t.Fatalf("initial prefs = %+v, want zero values", prefs)
	}

	// Pre-seed last_seen_version to ensure MarkReadUpTo never overwrites it.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO user_notification_prefs (user_id, last_read_notification_id, last_seen_version)
		VALUES ($1, 0, '2.9.0')`, userA); err != nil {
		t.Fatalf("seed prefs: %v", err)
	}

	if _, err := store.MarkReadUpTo(ctx, 0, 10); err == nil {
		t.Fatal("expected error for invalid userID")
	}

	got, err := store.MarkReadUpTo(ctx, userA, 10)
	if err != nil || got != 10 {
		t.Fatalf("MarkReadUpTo(10) = %d, err=%v, want 10", got, err)
	}
	// Attempting to move backwards must keep 10.
	got, err = store.MarkReadUpTo(ctx, userA, 5)
	if err != nil || got != 10 {
		t.Fatalf("MarkReadUpTo(5) = %d, err=%v, want 10", got, err)
	}
	got, err = store.MarkReadUpTo(ctx, userA, -3)
	if err != nil || got != 10 {
		t.Fatalf("MarkReadUpTo(-3) = %d, err=%v, want 10", got, err)
	}

	prefs, err = store.GetPrefs(ctx, userA)
	if err != nil {
		t.Fatalf("GetPrefs after mark: %v", err)
	}
	if prefs.LastReadNotificationID != 10 {
		t.Fatalf("LastReadNotificationID = %d, want 10", prefs.LastReadNotificationID)
	}
	if prefs.LastSeenVersion != "2.9.0" {
		t.Fatalf("LastSeenVersion overwritten: got %q, want 2.9.0", prefs.LastSeenVersion)
	}

	// Insert notification with ID < 10? Sequence starts at 1, so insert 1 and verify unreadCount is 0.
	if _, err := store.Insert(ctx, Notification{
		Kind: KindAlertFiring, Severity: SeverityCritical, Title: "already read", ServerID: &srv1,
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	unread, lastRead, err := store.CountUnreadForScope(ctx, userA, ScopeIDs{Unrestricted: true})
	if err != nil || unread != 0 || lastRead != 10 {
		t.Fatalf("CountUnreadForScope = unread:%d lastRead:%d err:%v, want 0/10/nil", unread, lastRead, err)
	}
}

func TestStoreSetLastSeenVersionPreservesLastReadID(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)

	userA, userB, _, _, _, _ := seedNotificationFixtures(t, ctx, db)

	// Nil store and validation guards.
	var nilStore *Store
	if err := nilStore.SetLastSeenVersion(ctx, userA, "2.8.1"); err == nil {
		t.Fatal("expected error on nil store SetLastSeenVersion")
	}
	if err := store.SetLastSeenVersion(ctx, 0, "2.8.1"); err == nil {
		t.Fatal("expected error on invalid userID")
	}
	if err := store.SetLastSeenVersion(ctx, userA, "   \n "); err == nil {
		t.Fatal("expected error on empty version")
	}

	// Fresh insert via SetLastSeenVersion (no prior prefs row).
	if err := store.SetLastSeenVersion(ctx, userA, "2.8.1"); err != nil {
		t.Fatalf("SetLastSeenVersion initial: %v", err)
	}
	prefs, err := store.GetPrefs(ctx, userA)
	if err != nil {
		t.Fatalf("GetPrefs userA: %v", err)
	}
	if prefs.LastSeenVersion != "2.8.1" || prefs.LastReadNotificationID != 0 {
		t.Fatalf("userA prefs = %+v, want version=2.8.1 lastRead=0", prefs)
	}

	// Update existing row: must NOT reset last_read_notification_id.
	if _, err := store.MarkReadUpTo(ctx, userB, 42); err != nil {
		t.Fatalf("MarkReadUpTo(42): %v", err)
	}
	if err := store.SetLastSeenVersion(ctx, userB, "2.8.1"); err != nil {
		t.Fatalf("SetLastSeenVersion 2.8.1: %v", err)
	}
	if err := store.SetLastSeenVersion(ctx, userB, "2.9.0"); err != nil {
		t.Fatalf("SetLastSeenVersion 2.9.0: %v", err)
	}
	prefsB, err := store.GetPrefs(ctx, userB)
	if err != nil {
		t.Fatalf("GetPrefs userB: %v", err)
	}
	if prefsB.LastSeenVersion != "2.9.0" || prefsB.LastReadNotificationID != 42 {
		t.Fatalf("userB prefs = %+v, want version=2.9.0 lastRead=42", prefsB)
	}
}
