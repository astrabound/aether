package kv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/astrabound/aether/internal/storage"
)

const (
	metaPrefix = "kv/meta/"
	dataPrefix = "kv/data/"
)

type pathMetadata struct {
	CurrentVersion uint64   `json:"current_version"`
	Versions       []uint64 `json:"versions"`
}

// Repository manages versioned, encrypted secret records in storage.Store.
type Repository struct {
	store storage.Store
}

// NewRepository constructs a KV v2 repository.
func NewRepository(store storage.Store) *Repository {
	return &Repository{store: store}
}

func metaKey(p string) string { return metaPrefix + p }
func versionKey(p string, v uint64) string {
	return fmt.Sprintf("%s%s/v%d", dataPrefix, p, v)
}

// PutVersion atomically allocates the next version, enforces optional CAS,
// and persists the encrypted SecretRecord.
func (r *Repository) PutVersion(
	ctx context.Context,
	p string,
	cas *uint64,
	customMeta map[string]string,
	encryptFn func(version uint64) ([]byte, error),
) (SecretRecord, error) {
	tx, err := r.store.BeginTx(ctx)
	if err != nil {
		return SecretRecord{}, err
	}

	var pm pathMetadata
	rawMeta, err := tx.Get(ctx, metaKey(p))
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			_ = tx.Rollback()
			return SecretRecord{}, err
		}
		pm = pathMetadata{CurrentVersion: 0}
	} else {
		if err := json.Unmarshal(rawMeta, &pm); err != nil {
			_ = tx.Rollback()
			return SecretRecord{}, fmt.Errorf("kv: decode metadata: %w", err)
		}
	}

	if cas != nil && *cas != pm.CurrentVersion {
		_ = tx.Rollback()
		return SecretRecord{}, ErrCASConflict
	}

	nextVer := pm.CurrentVersion + 1
	envBytes, err := encryptFn(nextVer)
	if err != nil {
		_ = tx.Rollback()
		return SecretRecord{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	rec := SecretRecord{
		Path:           p,
		Version:        nextVer,
		Envelope:       envBytes,
		CreatedAt:      now,
		CustomMetadata: customMeta,
	}

	rawRec, err := json.Marshal(rec)
	if err != nil {
		_ = tx.Rollback()
		return SecretRecord{}, fmt.Errorf("kv: marshal record: %w", err)
	}

	if err := tx.PutIfAbsent(ctx, versionKey(p, nextVer), rawRec); err != nil {
		_ = tx.Rollback()
		return SecretRecord{}, err
	}

	pm.CurrentVersion = nextVer
	pm.Versions = append(pm.Versions, nextVer)
	nextMetaBytes, err := json.Marshal(pm)
	if err != nil {
		_ = tx.Rollback()
		return SecretRecord{}, fmt.Errorf("kv: marshal metadata: %w", err)
	}

	if err := tx.Put(ctx, metaKey(p), nextMetaBytes); err != nil {
		_ = tx.Rollback()
		return SecretRecord{}, err
	}

	if err := tx.Commit(); err != nil {
		return SecretRecord{}, err
	}
	return rec, nil
}

// GetVersion retrieves the latest (version == 0) or a specific secret version.
func (r *Repository) GetVersion(ctx context.Context, p string, version uint64) (SecretRecord, error) {
	if version == 0 {
		rawMeta, err := r.store.Get(ctx, metaKey(p))
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return SecretRecord{}, ErrNotFound
			}
			return SecretRecord{}, err
		}
		var pm pathMetadata
		if err := json.Unmarshal(rawMeta, &pm); err != nil {
			return SecretRecord{}, fmt.Errorf("kv: decode metadata: %w", err)
		}
		if pm.CurrentVersion == 0 {
			return SecretRecord{}, ErrNotFound
		}
		version = pm.CurrentVersion
	}

	rawRec, err := r.store.Get(ctx, versionKey(p, version))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return SecretRecord{}, ErrVersionNotFound
		}
		return SecretRecord{}, err
	}

	var rec SecretRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		return SecretRecord{}, fmt.Errorf("kv: decode record: %w", err)
	}
	return rec, nil
}

// ListVersions returns metadata for all versions of p.
func (r *Repository) ListVersions(ctx context.Context, p string) ([]VersionMetadata, error) {
	rawMeta, err := r.store.Get(ctx, metaKey(p))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var pm pathMetadata
	if err := json.Unmarshal(rawMeta, &pm); err != nil {
		return nil, fmt.Errorf("kv: decode metadata: %w", err)
	}

	out := make([]VersionMetadata, 0, len(pm.Versions))
	for _, v := range pm.Versions {
		rec, err := r.GetVersion(ctx, p, v)
		if err != nil {
			return nil, err
		}
		out = append(out, VersionMetadata{
			Version:        rec.Version,
			CreatedAt:      rec.CreatedAt,
			DeletionTime:   rec.DeletionTime,
			Destroyed:      rec.Destroyed,
			CustomMetadata: rec.CustomMetadata,
		})
	}
	return out, nil
}

// SetDeletion atomically soft-deletes (deleted=true) or restores (deleted=false) a version.
func (r *Repository) SetDeletion(ctx context.Context, p string, version uint64, deleted bool) error {
	return r.mutateVersion(ctx, p, version, func(rec *SecretRecord) error {
		if rec.Destroyed {
			return ErrDestroyed
		}
		if deleted {
			rec.DeletionTime = time.Now().UTC().Format(time.RFC3339Nano)
		} else {
			rec.DeletionTime = ""
		}
		return nil
	})
}

// Destroy permanently wipes the encrypted payload of a version while keeping metadata.
func (r *Repository) Destroy(ctx context.Context, p string, version uint64) error {
	return r.mutateVersion(ctx, p, version, func(rec *SecretRecord) error {
		rec.Destroyed = true
		rec.Envelope = nil
		return nil
	})
}

func (r *Repository) mutateVersion(ctx context.Context, p string, version uint64, fn func(*SecretRecord) error) error {
	if version == 0 {
		return ErrVersionNotFound
	}
	tx, err := r.store.BeginTx(ctx)
	if err != nil {
		return err
	}

	rawRec, err := tx.Get(ctx, versionKey(p, version))
	if err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrNotFound) {
			return ErrVersionNotFound
		}
		return err
	}

	var rec SecretRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("kv: decode record: %w", err)
	}

	if err := fn(&rec); err != nil {
		_ = tx.Rollback()
		return err
	}

	nextRaw, err := json.Marshal(rec)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("kv: marshal record: %w", err)
	}
	if err := tx.Put(ctx, versionKey(p, version), nextRaw); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
