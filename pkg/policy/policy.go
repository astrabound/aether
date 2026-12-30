package policy

import (
	"context"

	"github.com/astrabound/aether/internal/policy"
	"github.com/astrabound/aether/internal/storage"
	"github.com/astrabound/aether/internal/storage/sqlite"
)

const (
	SchemaVersion = policy.SchemaVersion

	PrincipalUser     = policy.PrincipalUser
	PrincipalWorkload = policy.PrincipalWorkload
	PrincipalService  = policy.PrincipalService

	ResourceSecret = policy.ResourceSecret
	ResourcePolicy = policy.ResourcePolicy
	ResourceVault  = policy.ResourceVault

	ActionReadSecret   = policy.ActionReadSecret
	ActionWriteSecret  = policy.ActionWriteSecret
	ActionDeleteSecret = policy.ActionDeleteSecret
	ActionListSecrets  = policy.ActionListSecrets
	ActionReadPolicy   = policy.ActionReadPolicy
	ActionManagePolicy = policy.ActionManagePolicy
	ActionManageVault  = policy.ActionManageVault
)

var (
	ErrInvalidPolicy         = policy.ErrInvalidPolicy
	ErrPolicyAlreadyExists   = policy.ErrPolicyAlreadyExists
	ErrPolicyVersionConflict = policy.ErrPolicyVersionConflict
)

type (
	EntityRef      = policy.EntityRef
	Request        = policy.Request
	Decision       = policy.Decision
	Engine         = policy.Engine
	VaultStateGate = policy.VaultStateGate
	Store          = storage.Store
)

// OpenSQLite opens a SQLite-backed storage.Store for policy persistence.
func OpenSQLite(ctx context.Context, dbPath string) (Store, error) {
	return sqlite.Open(ctx, dbPath)
}

// NewEngine constructs a Cedar policy Engine backed by store.
func NewEngine(store Store, gate VaultStateGate) *Engine {
	return policy.NewEngine(store, gate)
}
