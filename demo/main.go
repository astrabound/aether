package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/astrabound/aether/pkg/policy"
)

func main() {
	if err := runDemo(); err != nil {
		fmt.Fprintf(os.Stderr, "DEMO FAILED: %v\n", err)
		os.Exit(1)
	}
}

func runDemo() error {
	ctx := context.Background()

	tmpDir, err := os.MkdirTemp("", "aether-cedar-demo-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	dbPath := filepath.Join(tmpDir, "demo.db")
	store, err := policy.OpenSQLite(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("open sqlite: %w", err)
	}

	eng := policy.NewEngine(store, nil)

	fmt.Println("AETHER CEDAR DEMO")
	fmt.Println()

	// Default deny on empty policy set.
	dec, err := eng.Authorize(ctx, policy.Request{
		Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"},
		Action:    policy.ActionReadSecret,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"},
	})
	if err != nil || dec.Allowed {
		return fmt.Errorf("expected default deny, got allowed=%v err=%v", dec.Allowed, err)
	}

	// Seed initial policies.
	aliceRead := `permit(
		principal == Aether::User::"alice",
		action == Aether::Action::"ReadSecret",
		resource == Aether::Secret::"payment"
	);`
	svcRead := `permit(
		principal == Aether::Service::"payment-service",
		action == Aether::Action::"ReadSecret",
		resource == Aether::Secret::"payment"
	);`

	if _, err := eng.CreatePolicy(ctx, "alice-read-payment", aliceRead, policy.SchemaVersion, true); err != nil {
		return fmt.Errorf("create alice policy: %w", err)
	}
	if _, err := eng.CreatePolicy(ctx, "svc-read-payment", svcRead, policy.SchemaVersion, true); err != nil {
		return fmt.Errorf("create svc policy: %w", err)
	}

	fmt.Println("[Authorization]")
	authScenarios := []struct {
		label string
		req   policy.Request
		want  bool
	}{
		{
			label: "Alice / ReadSecret / payment",
			req:   policy.Request{Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"}, Action: policy.ActionReadSecret, Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"}},
			want:  true,
		},
		{
			label: "Alice / DeleteSecret / payment",
			req:   policy.Request{Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"}, Action: policy.ActionDeleteSecret, Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"}},
			want:  false,
		},
		{
			label: "Bob / ReadSecret / payment",
			req:   policy.Request{Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "bob"}, Action: policy.ActionReadSecret, Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"}},
			want:  false,
		},
		{
			label: "payment-service / ReadSecret / payment",
			req:   policy.Request{Principal: policy.EntityRef{Type: policy.PrincipalService, ID: "payment-service"}, Action: policy.ActionReadSecret, Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"}},
			want:  true,
		},
		{
			label: "payment-service / ReadSecret / analytics",
			req:   policy.Request{Principal: policy.EntityRef{Type: policy.PrincipalService, ID: "payment-service"}, Action: policy.ActionReadSecret, Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "analytics"}},
			want:  false,
		},
		{
			label: "Unknown / ReadSecret / payment",
			req:   policy.Request{Principal: policy.EntityRef{Type: "Unknown", ID: "x"}, Action: policy.ActionReadSecret, Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"}},
			want:  false,
		},
		{
			label: "Alice / UnknownAction / payment",
			req:   policy.Request{Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"}, Action: "UnknownAction", Resource: policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"}},
			want:  false,
		},
	}

	for _, sc := range authScenarios {
		d, _ := eng.Authorize(ctx, sc.req)
		if d.Allowed != sc.want {
			return fmt.Errorf("scenario %q: expected allowed=%v, got %v", sc.label, sc.want, d.Allowed)
		}
		verdict := "DENY"
		if d.Allowed {
			verdict = "ALLOW"
		}
		fmt.Printf("%s -> %s\n", sc.label, verdict)
	}
	fmt.Println()

	// Policy management: Create, Get, Update, Version Conflict, Duplicate ID, Delete.
	fmt.Println("[Policy Management]")
	tempPolicy := `permit(principal == Aether::User::"temp", action == Aether::Action::"ReadSecret", resource == Aether::Secret::"payment");`
	rec, err := eng.CreatePolicy(ctx, "temp-policy", tempPolicy, policy.SchemaVersion, true)
	if err != nil {
		return fmt.Errorf("create temp-policy: %w", err)
	}
	fmt.Println("Create -> PASS")

	if _, err := eng.CreatePolicy(ctx, "temp-policy", tempPolicy, policy.SchemaVersion, true); !errors.Is(err, policy.ErrPolicyAlreadyExists) {
		return fmt.Errorf("expected ErrPolicyAlreadyExists, got %v", err)
	}
	fmt.Println("Duplicate ID Rejection -> PASS")

	if _, err := eng.GetPolicy(ctx, "temp-policy"); err != nil {
		return fmt.Errorf("get temp-policy: %w", err)
	}

	updatedPolicy := `permit(principal == Aether::User::"temp", action == Aether::Action::"ListSecrets", resource == Aether::Secret::"payment");`
	rec, err = eng.UpdatePolicy(ctx, "temp-policy", updatedPolicy, policy.SchemaVersion, true, rec.Version)
	if err != nil || rec.Version != 2 {
		return fmt.Errorf("update temp-policy: rec=%+v err=%v", rec, err)
	}
	fmt.Println("Update -> PASS")

	if _, err := eng.UpdatePolicy(ctx, "temp-policy", updatedPolicy, policy.SchemaVersion, true, 1); !errors.Is(err, policy.ErrPolicyVersionConflict) {
		return fmt.Errorf("expected ErrPolicyVersionConflict, got %v", err)
	}
	fmt.Println("Version Conflict -> PASS")

	if err := eng.DeletePolicy(ctx, "temp-policy"); err != nil {
		return fmt.Errorf("delete temp-policy: %w", err)
	}
	fmt.Println("Delete -> PASS")
	fmt.Println()

	// Security: Forbid overrides permit & invalid policy rejection.
	fmt.Println("[Security]")
	fmt.Println("Default Deny -> PASS")

	forbidAlice := `forbid(
		principal == Aether::User::"alice",
		action == Aether::Action::"ReadSecret",
		resource == Aether::Secret::"payment"
	);`
	if _, err := eng.CreatePolicy(ctx, "forbid-alice-payment", forbidAlice, policy.SchemaVersion, true); err != nil {
		return fmt.Errorf("create forbid policy: %w", err)
	}
	d, err := eng.Authorize(ctx, policy.Request{
		Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"},
		Action:    policy.ActionReadSecret,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"},
	})
	if err != nil || d.Allowed {
		return fmt.Errorf("expected forbid to override permit, got allowed=%v err=%v", d.Allowed, err)
	}
	fmt.Println("Forbid Overrides Permit -> PASS")

	if _, err := eng.CreatePolicy(ctx, "bad-syntax", "permit(;", policy.SchemaVersion, true); !errors.Is(err, policy.ErrInvalidPolicy) {
		return fmt.Errorf("expected ErrInvalidPolicy, got %v", err)
	}
	fmt.Println("Invalid Policy Rejection -> PASS")
	fmt.Println()

	// Persistence: close and reopen SQLite, reload policies.
	fmt.Println("[Persistence]")
	if err := store.Close(); err != nil {
		return fmt.Errorf("close store: %w", err)
	}

	reopened, err := policy.OpenSQLite(ctx, dbPath)
	if err != nil {
		return fmt.Errorf("reopen sqlite: %w", err)
	}
	defer func() { _ = reopened.Close() }()

	eng2 := policy.NewEngine(reopened, nil)
	if err := eng2.Load(ctx); err != nil {
		return fmt.Errorf("reload policies: %w", err)
	}

	// payment-service should still be allowed; alice should still be denied (forbid persisted).
	dSvc, err := eng2.Authorize(ctx, policy.Request{
		Principal: policy.EntityRef{Type: policy.PrincipalService, ID: "payment-service"},
		Action:    policy.ActionReadSecret,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"},
	})
	if err != nil || !dSvc.Allowed {
		return fmt.Errorf("expected payment-service allowed after reload, got allowed=%v err=%v", dSvc.Allowed, err)
	}
	dAlice, err := eng2.Authorize(ctx, policy.Request{
		Principal: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"},
		Action:    policy.ActionReadSecret,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: "payment"},
	})
	if err != nil || dAlice.Allowed {
		return fmt.Errorf("expected alice denied after reload, got allowed=%v err=%v", dAlice.Allowed, err)
	}
	fmt.Println("Reload Policies -> PASS")
	fmt.Println()
	fmt.Println("DEMO COMPLETE")
	return nil
}
