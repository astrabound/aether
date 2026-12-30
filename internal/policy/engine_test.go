package policy

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/astrabound/aether/internal/storage/sqlite"
)

type mockGate struct {
	sealed bool
}

func (m *mockGate) RequireUnsealed() error {
	if m.sealed {
		return errors.New("sealed")
	}
	return nil
}

func openTestEngine(t *testing.T, gate VaultStateGate) (*Engine, *sqlite.Store, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "policy.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return NewEngine(store, gate), store, dbPath
}

func TestAuthorizationDecisions(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := openTestEngine(t, nil)

	req := Request{
		Principal: EntityRef{Type: PrincipalUser, ID: "alice"},
		Action:    ActionReadSecret,
		Resource:  EntityRef{Type: ResourceSecret, ID: "prod/db"},
	}

	// Empty policy set denies.
	dec, err := eng.Authorize(ctx, req)
	if err != nil || dec.Allowed {
		t.Fatalf("expected default deny on empty policy set, got dec=%+v err=%v", dec, err)
	}

	// Explicit permit allows.
	permitSrc := `permit(
		principal == Aether::User::"alice",
		action == Aether::Action::"ReadSecret",
		resource == Aether::Secret::"prod/db"
	);`
	if _, err := eng.CreatePolicy(ctx, "allow-alice", permitSrc, SchemaVersion, true); err != nil {
		t.Fatalf("CreatePolicy permit: %v", err)
	}

	dec, err = eng.Authorize(ctx, req)
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allow, got dec=%+v err=%v", dec, err)
	}

	// Explicit forbid overrides permit.
	forbidSrc := `forbid(
		principal == Aether::User::"alice",
		action == Aether::Action::"ReadSecret",
		resource == Aether::Secret::"prod/db"
	);`
	if _, err := eng.CreatePolicy(ctx, "deny-alice", forbidSrc, SchemaVersion, true); err != nil {
		t.Fatalf("CreatePolicy forbid: %v", err)
	}

	dec, err = eng.Authorize(ctx, req)
	if err != nil || dec.Allowed {
		t.Fatalf("expected forbid to override permit, got dec=%+v err=%v", dec, err)
	}
}

func TestRequestValidationAndUnknownEntities(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := openTestEngine(t, nil)

	cases := []struct {
		name string
		req  Request
		want error
	}{
		{
			name: "malformed empty principal",
			req:  Request{Principal: EntityRef{Type: PrincipalUser, ID: ""}, Action: ActionReadSecret, Resource: EntityRef{Type: ResourceSecret, ID: "x"}},
			want: ErrInvalidRequest,
		},
		{
			name: "unknown principal type",
			req:  Request{Principal: EntityRef{Type: "Robot", ID: "r1"}, Action: ActionReadSecret, Resource: EntityRef{Type: ResourceSecret, ID: "x"}},
			want: ErrUnknownPrincipalType,
		},
		{
			name: "unknown resource type",
			req:  Request{Principal: EntityRef{Type: PrincipalUser, ID: "u1"}, Action: ActionReadSecret, Resource: EntityRef{Type: "Bucket", ID: "b1"}},
			want: ErrUnknownResourceType,
		},
		{
			name: "unknown action",
			req:  Request{Principal: EntityRef{Type: PrincipalUser, ID: "u1"}, Action: "DropTable", Resource: EntityRef{Type: ResourceSecret, ID: "x"}},
			want: ErrUnknownAction,
		},
		{
			name: "invalid action-resource mapping",
			req:  Request{Principal: EntityRef{Type: PrincipalUser, ID: "u1"}, Action: ActionManageVault, Resource: EntityRef{Type: ResourceSecret, ID: "x"}},
			want: ErrInvalidActionResource,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := eng.Authorize(ctx, tc.req)
			if !errors.Is(err, tc.want) || dec.Allowed {
				t.Fatalf("expected %v and Allowed=false, got dec=%+v err=%v", tc.want, dec, err)
			}
		})
	}
}

func TestPolicyCRUDVersioningAndPersistence(t *testing.T) {
	ctx := context.Background()
	eng, _, dbPath := openTestEngine(t, nil)

	// Invalid policy syntax & unsupported schema version.
	if _, err := eng.CreatePolicy(ctx, "bad-syntax", "permit(;", SchemaVersion, true); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("expected ErrInvalidPolicy, got %v", err)
	}
	if _, err := eng.CreatePolicy(ctx, "bad-schema", `permit(principal, action, resource);`, 99, true); !errors.Is(err, ErrUnsupportedSchemaVersion) {
		t.Fatalf("expected ErrUnsupportedSchemaVersion, got %v", err)
	}

	// Create.
	src1 := `permit(principal == Aether::User::"bob", action == Aether::Action::"ReadSecret", resource == Aether::Secret::"s1");`
	rec, err := eng.CreatePolicy(ctx, "p1", src1, SchemaVersion, true)
	if err != nil || rec.Version != 1 {
		t.Fatalf("CreatePolicy: rec=%+v err=%v", rec, err)
	}

	// Update with stale version -> ErrPolicyVersionConflict.
	if _, err := eng.UpdatePolicy(ctx, "p1", src1, SchemaVersion, true, 99); !errors.Is(err, ErrPolicyVersionConflict) {
		t.Fatalf("expected ErrPolicyVersionConflict, got %v", err)
	}

	// Update with correct version -> Version 2.
	src2 := `permit(principal == Aether::User::"bob", action == Aether::Action::"WriteSecret", resource == Aether::Secret::"s1");`
	rec, err = eng.UpdatePolicy(ctx, "p1", src2, SchemaVersion, true, 1)
	if err != nil || rec.Version != 2 {
		t.Fatalf("UpdatePolicy: rec=%+v err=%v", rec, err)
	}

	// Persistence after restart.
	store2, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = store2.Close() }()

	eng2 := NewEngine(store2, nil)
	if err := eng2.Load(ctx); err != nil {
		t.Fatalf("eng2.Load: %v", err)
	}

	dec, err := eng2.Authorize(ctx, Request{
		Principal: EntityRef{Type: PrincipalUser, ID: "bob"},
		Action:    ActionWriteSecret,
		Resource:  EntityRef{Type: ResourceSecret, ID: "s1"},
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allow after restart, got dec=%+v err=%v", dec, err)
	}

	// Delete.
	if err := eng2.DeletePolicy(ctx, "p1"); err != nil {
		t.Fatalf("DeletePolicy: %v", err)
	}
	dec, err = eng2.Authorize(ctx, Request{
		Principal: EntityRef{Type: PrincipalUser, ID: "bob"},
		Action:    ActionWriteSecret,
		Resource:  EntityRef{Type: ResourceSecret, ID: "s1"},
	})
	if err != nil || dec.Allowed {
		t.Fatalf("expected deny after delete, got dec=%+v err=%v", dec, err)
	}
}

func TestSealedStateAndContextCancellation(t *testing.T) {
	gate := &mockGate{sealed: true}
	eng, _, _ := openTestEngine(t, gate)

	ctx := context.Background()
	if _, err := eng.CreatePolicy(ctx, "p1", `permit(principal, action, resource);`, SchemaVersion, true); !errors.Is(err, ErrVaultSealed) {
		t.Fatalf("expected ErrVaultSealed on CreatePolicy, got %v", err)
	}

	dec, err := eng.Authorize(ctx, Request{
		Principal: EntityRef{Type: PrincipalUser, ID: "alice"},
		Action:    ActionReadSecret,
		Resource:  EntityRef{Type: ResourceSecret, ID: "s1"},
	})
	if !errors.Is(err, ErrVaultSealed) || dec.Allowed {
		t.Fatalf("expected ErrVaultSealed on Authorize, got dec=%+v err=%v", dec, err)
	}

	// Context cancellation.
	gate.sealed = false
	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := eng.Authorize(cCtx, Request{
		Principal: EntityRef{Type: PrincipalUser, ID: "alice"},
		Action:    ActionReadSecret,
		Resource:  EntityRef{Type: ResourceSecret, ID: "s1"},
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestConcurrentAuthorizationAndPolicyUpdates(t *testing.T) {
	ctx := context.Background()
	eng, _, _ := openTestEngine(t, nil)

	src := `permit(principal == Aether::User::"alice", action == Aether::Action::"ReadSecret", resource == Aether::Secret::"s1");`
	if _, err := eng.CreatePolicy(ctx, "p1", src, SchemaVersion, true); err != nil {
		t.Fatalf("CreatePolicy: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 20 {
				_, _ = eng.Authorize(ctx, Request{
					Principal: EntityRef{Type: PrincipalUser, ID: "alice"},
					Action:    ActionReadSecret,
					Resource:  EntityRef{Type: ResourceSecret, ID: "s1"},
				})
				if j%10 == 0 {
					_, _ = eng.CreatePolicy(ctx, fmt.Sprintf("p-%d-%d", id, j), src, SchemaVersion, true)
				}
			}
		}(i)
	}
	wg.Wait()
}
