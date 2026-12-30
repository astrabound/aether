package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/astrabound/aether/internal/storage"
)

const (
	policyKeyPrefix = "sys/policies/"
	policyIndexKey  = "sys/policy_index"
)

// PolicyRecord is the persisted representation of a Cedar policy.
type PolicyRecord struct {
	ID            string `json:"id"`
	Source        string `json:"source"`
	SchemaVersion int    `json:"schema_version"`
	Version       uint64 `json:"version"`
	Enabled       bool   `json:"enabled"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

// Repository manages atomic policy persistence over storage.Store.
type Repository struct {
	store storage.Store
}

// NewRepository constructs a policy repository backed by store.
func NewRepository(store storage.Store) *Repository {
	return &Repository{store: store}
}

func policyKey(id string) string {
	return policyKeyPrefix + id
}

// Create atomically persists a new policy with Version 1.
func (r *Repository) Create(ctx context.Context, id, source string, schemaVersion int, enabled bool) (*PolicyRecord, error) {
	if _, err := ValidatePolicy(schemaVersion, id, source); err != nil {
		return nil, err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := PolicyRecord{
		ID:            id,
		Source:        source,
		SchemaVersion: schemaVersion,
		Version:       1,
		Enabled:       enabled,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("policy: marshal: %w", err)
	}

	tx, err := r.store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}

	if err := tx.PutIfAbsent(ctx, policyKey(id), raw); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrAlreadyExists) {
			return nil, ErrPolicyAlreadyExists
		}
		return nil, err
	}

	if err := addToIndex(ctx, tx, id); err != nil {
		_ = tx.Rollback()
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &rec, nil
}

// Get retrieves a policy by ID.
func (r *Repository) Get(ctx context.Context, id string) (*PolicyRecord, error) {
	raw, err := r.store.Get(ctx, policyKey(id))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrPolicyNotFound
		}
		return nil, err
	}

	var rec PolicyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("policy: decode: %w", err)
	}
	return &rec, nil
}

// Update atomically updates an existing policy if expectedVersion matches.
func (r *Repository) Update(ctx context.Context, id, source string, schemaVersion int, enabled bool, expectedVersion uint64) (*PolicyRecord, error) {
	if _, err := ValidatePolicy(schemaVersion, id, source); err != nil {
		return nil, err
	}

	tx, err := r.store.BeginTx(ctx)
	if err != nil {
		return nil, err
	}

	raw, err := tx.Get(ctx, policyKey(id))
	if err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrPolicyNotFound
		}
		return nil, err
	}

	var cur PolicyRecord
	if err := json.Unmarshal(raw, &cur); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("policy: decode: %w", err)
	}

	if cur.Version != expectedVersion {
		_ = tx.Rollback()
		return nil, ErrPolicyVersionConflict
	}

	cur.Source = source
	cur.SchemaVersion = schemaVersion
	cur.Enabled = enabled
	cur.Version++
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)

	nextRaw, err := json.Marshal(cur)
	if err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("policy: marshal: %w", err)
	}

	if err := tx.Put(ctx, policyKey(id), nextRaw); err != nil {
		_ = tx.Rollback()
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &cur, nil
}

// Delete atomically removes a policy by ID.
func (r *Repository) Delete(ctx context.Context, id string) error {
	tx, err := r.store.BeginTx(ctx)
	if err != nil {
		return err
	}

	if _, err := tx.Get(ctx, policyKey(id)); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrNotFound) {
			return ErrPolicyNotFound
		}
		return err
	}

	if err := tx.Delete(ctx, policyKey(id)); err != nil {
		_ = tx.Rollback()
		return err
	}

	if err := removeFromIndex(ctx, tx, id); err != nil {
		_ = tx.Rollback()
		return err
	}

	return tx.Commit()
}

// List returns all persisted policies.
func (r *Repository) List(ctx context.Context) ([]PolicyRecord, error) {
	ids, err := loadIndex(ctx, r.store)
	if err != nil {
		return nil, err
	}

	out := make([]PolicyRecord, 0, len(ids))
	for _, id := range ids {
		rec, err := r.Get(ctx, id)
		if err != nil {
			if errors.Is(err, ErrPolicyNotFound) {
				continue
			}
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, nil
}

func loadIndex(ctx context.Context, q storage.Operations) ([]string, error) {
	raw, err := q.Get(ctx, policyIndexKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, fmt.Errorf("policy: decode index: %w", err)
	}
	return ids, nil
}

func addToIndex(ctx context.Context, tx storage.Tx, id string) error {
	ids, err := loadIndex(ctx, tx)
	if err != nil {
		return err
	}
	for _, existing := range ids {
		if existing == id {
			return nil
		}
	}
	ids = append(ids, id)
	raw, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return tx.Put(ctx, policyIndexKey, raw)
}

func removeFromIndex(ctx context.Context, tx storage.Tx, id string) error {
	ids, err := loadIndex(ctx, tx)
	if err != nil {
		return err
	}
	filtered := make([]string, 0, len(ids))
	for _, existing := range ids {
		if existing != id {
			filtered = append(filtered, existing)
		}
	}
	raw, err := json.Marshal(filtered)
	if err != nil {
		return err
	}
	return tx.Put(ctx, policyIndexKey, raw)
}
