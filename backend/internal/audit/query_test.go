package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAndValidateQueryParams(t *testing.T) {
	q := NormalizeQueryParams(QueryParams{Q: "  alice  ", Action: " users "})
	if q.Q != "alice" || q.Action != "users" || q.Page != DefaultPage || q.PageSize != DefaultPageSize {
		t.Fatalf("normalized = %+v", q)
	}
	if err := ValidateQueryParams(q); err != nil {
		t.Fatalf("valid query err = %v", err)
	}

	invalid := []QueryParams{
		{Page: 0, PageSize: 25},
		{Page: MaxPage + 1, PageSize: 25},
		{Page: 1, PageSize: 0},
		{Page: 1, PageSize: MaxPageSize + 1},
		{Page: 1, PageSize: 25, UserID: -1},
		{Page: 1, PageSize: 25, Q: strings.Repeat("a", MaxQueryRunes+1)},
		{Page: 1, PageSize: 25, Action: strings.Repeat("b", MaxQueryRunes+1)},
		{Page: 1, PageSize: 25, Source: "cli"},
	}
	for i, tc := range invalid {
		if err := ValidateQueryParams(tc); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("case %d: err = %v, want ErrInvalidQuery", i, err)
		}
	}
}

func TestEscapeLike(t *testing.T) {
	if got := escapeLike(`100%_a\b`); got != `100\%\_a\\b` {
		t.Fatalf("escapeLike = %q", got)
	}
}

func TestListEventsFiltersPaginationAndMetadata(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	var aliceID, bobID int64
	if err := store.db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('alice', 'hash', 'admin', $1, $1) RETURNING id`, now,
	).Scan(&aliceID); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('Bob', 'hash', 'operator', $1, $1) RETURNING id`, now,
	).Scan(&bobID); err != nil {
		t.Fatal(err)
	}

	rid1 := int64(10)
	events := []Event{
		{
			UserID:        &aliceID,
			Action:        ActionUserCreated,
			ResourceType:  ResourceTypeUser,
			ResourceID:    &bobID,
			Outcome:       OutcomeSuccess,
			CorrelationID: "corr-100%-literal",
			Metadata:      map[string]any{"target_username": "Bob", "role": "operator"},
			CreatedAt:     now.Add(1 * time.Minute),
		},
		{
			UserID:        &bobID,
			Action:        ActionFilesUpload,
			ResourceType:  ResourceTypeServer,
			ResourceID:    &rid1,
			Outcome:       OutcomeSuccess,
			CorrelationID: "corr-upload",
			Metadata:      map[string]any{},
			CreatedAt:     now.Add(2 * time.Minute),
		},
		{
			UserID:        &aliceID,
			Action:        ActionUserDisabled,
			ResourceType:  ResourceTypeUser,
			ResourceID:    &bobID,
			Outcome:       OutcomeSuccess,
			CorrelationID: "corr-disable",
			Metadata:      nil,
			CreatedAt:     now.Add(3 * time.Minute),
		},
		{
			UserID:        nil,
			Action:        ActionMonitoringRefreshCompleted,
			ResourceType:  ResourceTypeServer,
			ResourceID:    &rid1,
			Outcome:       OutcomeSuccess,
			CorrelationID: "corr-mon",
			Metadata:      map[string]any{"server_id": 10},
			CreatedAt:     now.Add(4 * time.Minute),
		},
		{
			UserID:        &aliceID,
			Action:        ActionMCPToolCall,
			ResourceType:  ResourceTypeMCPTool,
			ResourceID:    &rid1,
			Outcome:       OutcomeSuccess,
			CorrelationID: "corr-mcp",
			Source:        SourceMCP,
			Metadata:      map[string]any{"tool": "list_servers"},
			CreatedAt:     now.Add(5 * time.Minute),
		},
	}
	for _, ev := range events {
		if err := store.Insert(ctx, ev); err != nil {
			t.Fatalf("insert event %s: %v", ev.Action, err)
		}
	}

	// Default listing: newest first, pagination, filters populated.
	res, err := store.ListEvents(ctx, QueryParams{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if res.Pagination.Total != 5 || res.Pagination.TotalPages != 3 || len(res.Items) != 2 {
		t.Fatalf("pagination/items = %+v, len=%d", res.Pagination, len(res.Items))
	}
	if res.Items[0].Action != ActionMCPToolCall || res.Items[0].Source != SourceMCP {
		t.Fatalf("first item = %+v", res.Items[0])
	}
	if res.Items[1].Action != ActionMonitoringRefreshCompleted || res.Items[1].Username != nil || res.Items[1].UserRole != nil || res.Items[1].Source != SourceWeb {
		t.Fatalf("second item = %+v", res.Items[1])
	}
	if len(res.Filters.Actions) != 5 || len(res.Filters.Users) != 2 {
		t.Fatalf("filters = %+v", res.Filters)
	}
	if res.Filters.Users[0].Username != "alice" || res.Filters.Users[1].Username != "Bob" {
		t.Fatalf("filter users order = %+v", res.Filters.Users)
	}

	// Page 2 verifies empty {} metadata comes back nil.
	page2, err := store.ListEvents(ctx, QueryParams{Page: 2, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page2.Items[0].Action != ActionUserDisabled || page2.Items[0].Metadata != nil {
		t.Fatalf("page2 first item = %+v", page2.Items[0])
	}
	if page2.Items[1].Action != ActionFilesUpload || page2.Items[1].Metadata != nil {
		t.Fatalf("empty metadata item = %+v", page2.Items[1])
	}

	// Source filter ("mcp" vs "web").
	mcpRes, err := store.ListEvents(ctx, QueryParams{Source: "mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if mcpRes.Pagination.Total != 1 || mcpRes.Items[0].CorrelationID != "corr-mcp" {
		t.Fatalf("mcp source filter = %+v", mcpRes)
	}
	webRes, err := store.ListEvents(ctx, QueryParams{Source: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if webRes.Pagination.Total != 4 {
		t.Fatalf("web source filter = %d, want 4", webRes.Pagination.Total)
	}

	// Category prefix action filter ("users" matches users.created and users.disabled).
	catRes, err := store.ListEvents(ctx, QueryParams{Action: "users"})
	if err != nil {
		t.Fatal(err)
	}
	if catRes.Pagination.Total != 2 {
		t.Fatalf("category 'users' total = %d, want 2", catRes.Pagination.Total)
	}

	// Exact action filter ("users.created").
	exactRes, err := store.ListEvents(ctx, QueryParams{Action: ActionUserCreated})
	if err != nil {
		t.Fatal(err)
	}
	if exactRes.Pagination.Total != 1 || exactRes.Items[0].Action != ActionUserCreated {
		t.Fatalf("exact action = %+v", exactRes)
	}

	// Escaped ILIKE q filter matching literal '%' in correlation_id.
	qRes, err := store.ListEvents(ctx, QueryParams{Q: "100%"})
	if err != nil {
		t.Fatal(err)
	}
	if qRes.Pagination.Total != 1 || qRes.Items[0].CorrelationID != "corr-100%-literal" {
		t.Fatalf("escaped q = %+v", qRes)
	}

	// UserID + From/To time range filter.
	from := now.Add(2 * time.Minute)
	to := now.Add(3 * time.Minute)
	filtered, err := store.ListEvents(ctx, QueryParams{UserID: aliceID, From: &from, To: &to})
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Pagination.Total != 1 || filtered.Items[0].Action != ActionUserDisabled {
		t.Fatalf("user+time filter = %+v", filtered)
	}
}
