package policy

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/storage"
	"github.com/cedar-policy/cedar-go"
)

// VaultStateGate checks whether the vault is unsealed.
type VaultStateGate interface {
	RequireUnsealed() error
}

type policySnapshot struct {
	policySet *cedar.PolicySet
}

// Engine manages Cedar policy persistence, atomic snapshot activation,
// and concurrent authorization evaluation.
type Engine struct {
	mu      sync.Mutex
	repo    *Repository
	gate    VaultStateGate
	auditor audit.Service
	active  atomic.Pointer[policySnapshot]
}

// SetAuditor configures an optional audit.Service for recording authorization
// decisions and policy mutations.
func (e *Engine) SetAuditor(a audit.Service) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.auditor = a
}

// NewEngine constructs a policy Engine. If gate is non-nil, policy mutations
// and authorization checks enforce that the vault is unsealed.
func NewEngine(store storage.Store, gate VaultStateGate) *Engine {
	e := &Engine{
		repo: NewRepository(store),
		gate: gate,
	}
	e.active.Store(&policySnapshot{policySet: cedar.NewPolicySet()})
	return e
}

// Load reads all enabled policies from storage, validates them, and atomically
// activates the new snapshot. On any failure, the previous snapshot is preserved.
func (e *Engine) Load(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.activateLocked(ctx)
}

func (e *Engine) activateLocked(ctx context.Context) error {
	records, err := e.repo.List(ctx)
	if err != nil {
		return err
	}

	ps := cedar.NewPolicySet()
	for _, rec := range records {
		if !rec.Enabled {
			continue
		}
		p, err := ValidatePolicy(rec.SchemaVersion, rec.ID, rec.Source)
		if err != nil {
			return err
		}
		ps.Add(cedar.PolicyID(rec.ID), p)
	}

	e.active.Store(&policySnapshot{policySet: ps})
	return nil
}

// CreatePolicy persists a new policy and atomically activates it.
func (e *Engine) CreatePolicy(ctx context.Context, id, source string, schemaVersion int, enabled bool) (*PolicyRecord, error) {
	if err := e.checkUnsealed(); err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	rec, err := e.repo.Create(ctx, id, source, schemaVersion, enabled)
	if err != nil {
		return nil, err
	}
	if err := e.activateLocked(ctx); err != nil {
		return nil, err
	}
	if e.auditor != nil {
		if err := e.auditor.Record(ctx, audit.Event{
			EventType: audit.EventPolicyCreate,
			Action:    ActionManagePolicy,
			Resource:  ResourcePolicy + ":" + id,
			Outcome:   audit.OutcomeSuccess,
		}); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

// UpdatePolicy updates an existing policy with optimistic version locking and
// atomically activates the updated policy set.
func (e *Engine) UpdatePolicy(ctx context.Context, id, source string, schemaVersion int, enabled bool, expectedVersion uint64) (*PolicyRecord, error) {
	if err := e.checkUnsealed(); err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	rec, err := e.repo.Update(ctx, id, source, schemaVersion, enabled, expectedVersion)
	if err != nil {
		return nil, err
	}
	if err := e.activateLocked(ctx); err != nil {
		return nil, err
	}
	if e.auditor != nil {
		if err := e.auditor.Record(ctx, audit.Event{
			EventType: audit.EventPolicyUpdate,
			Action:    ActionManagePolicy,
			Resource:  ResourcePolicy + ":" + id,
			Outcome:   audit.OutcomeSuccess,
		}); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

// DeletePolicy removes a policy and atomically activates the remaining set.
func (e *Engine) DeletePolicy(ctx context.Context, id string) error {
	if err := e.checkUnsealed(); err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.repo.Delete(ctx, id); err != nil {
		return err
	}
	if err := e.activateLocked(ctx); err != nil {
		return err
	}
	if e.auditor != nil {
		if err := e.auditor.Record(ctx, audit.Event{
			EventType: audit.EventPolicyDelete,
			Action:    ActionManagePolicy,
			Resource:  ResourcePolicy + ":" + id,
			Outcome:   audit.OutcomeSuccess,
		}); err != nil {
			return err
		}
	}
	return nil
}

// GetPolicy retrieves a policy record by ID.
func (e *Engine) GetPolicy(ctx context.Context, id string) (*PolicyRecord, error) {
	if err := e.checkUnsealed(); err != nil {
		return nil, err
	}
	return e.repo.Get(ctx, id)
}

// ListPolicies returns all persisted policy records.
func (e *Engine) ListPolicies(ctx context.Context) ([]PolicyRecord, error) {
	if err := e.checkUnsealed(); err != nil {
		return nil, err
	}
	return e.repo.List(ctx)
}

// Authorize evaluates req against the active immutable Cedar policy snapshot.
func (e *Engine) Authorize(ctx context.Context, req Request) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{Allowed: false, Reason: "context canceled"}, err
	}
	if err := e.checkUnsealed(); err != nil {
		return Decision{Allowed: false, Reason: "vault sealed"}, err
	}
	if err := ValidateRequest(req); err != nil {
		return Decision{Allowed: false, Reason: "invalid request"}, err
	}

	snap := e.active.Load()
	if snap == nil || snap.policySet == nil {
		return Decision{Allowed: false, Reason: "policy state unavailable"}, nil
	}

	ns := req.Namespace
	if ns == "" {
		ns = "root"
	}
	ctxMap := toCedarRecordMap(req.Context)
	if ctxMap == nil {
		ctxMap = make(cedar.RecordMap, 1)
	}
	ctxMap[cedar.String("namespace")] = cedar.String(ns)
	cedarCtx := cedar.NewRecord(ctxMap)
	cedarReq := cedar.Request{
		Principal: cedar.NewEntityUID(cedar.EntityType(Namespace+"::"+req.Principal.Type), cedar.String(req.Principal.ID)),
		Action:    cedar.NewEntityUID(cedar.EntityType(Namespace+"::Action"), cedar.String(req.Action)),
		Resource:  cedar.NewEntityUID(cedar.EntityType(Namespace+"::"+req.Resource.Type), cedar.String(req.Resource.ID)),
		Context:   cedarCtx,
	}

	decision, diag := snap.policySet.IsAuthorized(cedar.EntityMap{}, cedarReq)
	if len(diag.Errors) > 0 {
		return Decision{Allowed: false, Reason: "evaluation error"}, fmt.Errorf("policy: evaluation failed (%d errors)", len(diag.Errors))
	}

	matching := make([]string, 0, len(diag.Reasons))
	for _, r := range diag.Reasons {
		matching = append(matching, string(r.PolicyID))
	}

	if decision == cedar.Allow {
		if e.auditor != nil {
			if err := e.auditor.Record(ctx, audit.Event{
				EventType:   audit.EventAuthorizationAllow,
				PrincipalID: req.Principal.Type + ":" + req.Principal.ID,
				Action:      req.Action,
				Resource:    req.Resource.Type + ":" + req.Resource.ID,
				Outcome:     audit.OutcomeAllow,
			}); err != nil {
				return Decision{Allowed: false, Reason: "audit failure"}, err
			}
		}
		return Decision{
			Allowed:          true,
			Reason:           "permitted",
			MatchingPolicies: matching,
		}, nil
	}

	if e.auditor != nil {
		if err := e.auditor.Record(ctx, audit.Event{
			EventType:   audit.EventAuthorizationDeny,
			PrincipalID: req.Principal.Type + ":" + req.Principal.ID,
			Action:      req.Action,
			Resource:    req.Resource.Type + ":" + req.Resource.ID,
			Outcome:     audit.OutcomeDeny,
		}); err != nil {
			return Decision{Allowed: false, Reason: "audit failure"}, err
		}
	}

	return Decision{
		Allowed:          false,
		Reason:           "denied",
		MatchingPolicies: matching,
	}, nil
}

func (e *Engine) checkUnsealed() error {
	if e.gate == nil {
		return nil
	}
	if err := e.gate.RequireUnsealed(); err != nil {
		return ErrVaultSealed
	}
	return nil
}

func toCedarRecordMap(m map[string]any) cedar.RecordMap {
	if len(m) == 0 {
		return nil
	}
	out := make(cedar.RecordMap, len(m))
	for k, v := range m {
		switch val := v.(type) {
		case string:
			out[cedar.String(k)] = cedar.String(val)
		case bool:
			out[cedar.String(k)] = cedar.Boolean(val)
		case int:
			out[cedar.String(k)] = cedar.Long(val)
		case int64:
			out[cedar.String(k)] = cedar.Long(val)
		}
	}
	return out
}
