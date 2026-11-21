package server

import (
	"context"
	"testing"
)

func TestListAfterIsBoundedAndOrderedByID(t *testing.T) {
	ctx := context.Background()
	store := testStore(t)

	for _, name := range []string{"a", "b", "c", "d"} {
		if _, err := store.Create(ctx, nil, sampleServer(name)); err != nil {
			t.Fatal(err)
		}
	}

	first, err := store.ListAfter(ctx, 0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || first[0].ID >= first[1].ID {
		t.Fatalf("first batch = %+v", first)
	}

	second, err := store.ListAfter(ctx, first[1].ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 2 || second[0].ID <= first[1].ID || second[0].ID >= second[1].ID {
		t.Fatalf("second batch = %+v", second)
	}

	empty, err := store.ListAfter(ctx, second[1].ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("tail batch = %+v", empty)
	}
}

func TestListAfterRejectsNonPositiveLimit(t *testing.T) {
	store := testStore(t)
	if _, err := store.ListAfter(context.Background(), 0, 0); err == nil {
		t.Fatal("zero limit accepted")
	}
}
