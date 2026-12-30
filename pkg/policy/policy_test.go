package policy

import (
	"context"
	"path/filepath"
	"testing"
)

func TestPublicPolicyFacade(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "facade.db")

	store, err := OpenSQLite(ctx, dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	eng := NewEngine(store, nil)
	src := `permit(principal == Aether::User::"alice", action == Aether::Action::"ReadSecret", resource == Aether::Secret::"s1");`
	if _, err := eng.CreatePolicy(ctx, "p1", src, SchemaVersion, true); err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}

	dec, err := eng.Authorize(ctx, Request{
		Principal: EntityRef{Type: PrincipalUser, ID: "alice"},
		Action:    ActionReadSecret,
		Resource:  EntityRef{Type: ResourceSecret, ID: "s1"},
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allow, got dec=%+v err=%v", dec, err)
	}
}
