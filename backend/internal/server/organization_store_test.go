package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestGroupCRUDAndUniqueName(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	description := "production hosts"
	group, err := store.CreateGroup(ctx, nil, Group{Name: " Ops ", Description: &description})
	if err != nil {
		t.Fatal(err)
	}
	if group.Name != "Ops" || group.NameKey != "ops" || group.Description == nil || *group.Description != description {
		t.Fatalf("unexpected group: %+v", group)
	}

	got, err := store.GetGroup(ctx, group.ID)
	if err != nil || got.ID != group.ID {
		t.Fatalf("GetGroup: %+v, %v", got, err)
	}
	groups, err := store.ListGroups(ctx)
	if err != nil || len(groups) != 1 {
		t.Fatalf("ListGroups: %d, %v", len(groups), err)
	}

	newName := "Platform"
	updated, err := store.UpdateGroup(ctx, nil, group.ID, GroupPatch{Name: &newName})
	if err != nil || updated.NameKey != "platform" {
		t.Fatalf("UpdateGroup: %+v, %v", updated, err)
	}

	duplicate := Group{Name: "PLATFORM"}
	_, err = store.CreateGroup(ctx, nil, duplicate)
	var dup ErrDuplicate
	if !errors.As(err, &dup) {
		t.Fatalf("duplicate group err = %v", err)
	}
	if !errors.As(err, &dup) || dup.Constraint != "group_name_key" {
		t.Fatalf("duplicate constraint = %+v", dup)
	}

	if err := store.DeleteGroup(ctx, nil, group.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetGroup(ctx, group.ID); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("GetGroup after delete = %v", err)
	}
}

func TestTagCRUDAndUniqueName(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	tag, err := store.CreateTag(ctx, nil, Tag{Name: " PROD "})
	if err != nil {
		t.Fatal(err)
	}
	if tag.Name != "PROD" || tag.NameKey != "prod" {
		t.Fatalf("unexpected tag: %+v", tag)
	}
	updated, err := store.UpdateTag(ctx, nil, tag.ID, "Production")
	if err != nil || updated.NameKey != "production" {
		t.Fatalf("UpdateTag: %+v, %v", updated, err)
	}
	var dup ErrDuplicate
	if _, err := store.CreateTag(ctx, nil, Tag{Name: "PRODUCTION"}); !errors.As(err, &dup) {
		t.Fatalf("duplicate tag err = %v", err)
	}
	if err := store.DeleteTag(ctx, nil, tag.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetTag(ctx, tag.ID); !errors.Is(err, ErrNoTag) {
		t.Fatalf("GetTag after delete = %v", err)
	}
}

func TestOrganizationNameAndDescriptionBounds(t *testing.T) {
	if _, err := ValidateOrganizationName("   "); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("whitespace name err = %v", err)
	}
	name64 := strings.Repeat("a", MaxOrganizationNameLen)
	if _, err := ValidateOrganizationName(name64); err != nil {
		t.Fatalf("64 char name rejected: %v", err)
	}
	name65 := strings.Repeat("a", MaxOrganizationNameLen+1)
	if _, err := ValidateOrganizationName(name65); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("65 char name err = %v", err)
	}
	desc255 := strings.Repeat("d", MaxDescriptionLen)
	if _, err := ValidateDescription(&desc255); err != nil {
		t.Fatalf("255 char description rejected: %v", err)
	}
	desc256 := strings.Repeat("d", MaxDescriptionLen+1)
	if _, err := ValidateDescription(&desc256); !errors.Is(err, ErrInvalidDescription) {
		t.Fatalf("256 char description err = %v", err)
	}
}

func membershipCount(t *testing.T, store *Store, table string) int {
	t.Helper()
	var n int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestMembershipReplacementValidatesBeforeMutation(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	servers := make([]int64, 3)
	for i := range servers {
		created, err := store.Create(ctx, nil, sampleServer(fmt.Sprintf("m-%d", i)))
		if err != nil {
			t.Fatal(err)
		}
		servers[i] = created.ID
	}
	group, err := store.CreateGroup(ctx, nil, Group{Name: "members"})
	if err != nil {
		t.Fatal(err)
	}
	tags := make([]int64, 3)
	for i := range tags {
		created, err := store.CreateTag(ctx, nil, Tag{Name: fmt.Sprintf("tag-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		tags[i] = created.ID
	}

	if _, err := store.ReplaceGroupServers(ctx, nil, group.ID, servers[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceServerTags(ctx, nil, servers[0], tags[:2]); err != nil {
		t.Fatal(err)
	}
	beforeGroups := membershipCount(t, store, "server_group_members")
	beforeTags := membershipCount(t, store, "server_tag_members")

	if _, err := store.ReplaceGroupServers(ctx, nil, group.ID, []int64{servers[0], servers[0]}); !errors.Is(err, ErrDuplicateIDs) {
		t.Fatalf("duplicate ids err = %v", err)
	}
	if got := membershipCount(t, store, "server_group_members"); got != beforeGroups {
		t.Fatalf("duplicate ids mutated membership: %d -> %d", beforeGroups, got)
	}

	if _, err := store.ReplaceServerTags(ctx, nil, servers[0], []int64{tags[0], 999999}); !errors.Is(err, ErrNoTag) {
		t.Fatalf("unknown tag err = %v", err)
	}
	if got := membershipCount(t, store, "server_tag_members"); got != beforeTags {
		t.Fatalf("unknown tag mutated membership: %d -> %d", beforeTags, got)
	}

	if _, err := store.ReplaceServerGroups(ctx, nil, 999999, []int64{group.ID}); !errors.Is(err, ErrNoServer) {
		t.Fatalf("unknown server err = %v", err)
	}
}

func TestMembershipCallerTransactionOwnership(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)

	server, err := store.Create(ctx, nil, sampleServer("tx-owner"))
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, nil, Group{Name: "tx-group"})
	if err != nil {
		t.Fatal(err)
	}

	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceServerGroups(ctx, tx, server.ID, []int64{group.ID}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := membershipCount(t, store, "server_group_members"); got != 0 {
		t.Fatalf("rollback left %d memberships", got)
	}

	tx, err = store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReplaceServerGroups(ctx, tx, server.ID, []int64{group.ID}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := membershipCount(t, store, "server_group_members"); got != 1 {
		t.Fatalf("commit stored %d memberships", got)
	}
}

func TestExecForDoesNotAcceptTypedNil(t *testing.T) {
	_, store := testDB(t)
	var tx *sql.Tx
	if execFor(store.db, tx) != dbExecer(store.db) {
		t.Fatal("typed nil tx must resolve to db")
	}
}
