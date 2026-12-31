package namespace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/astrabound/aether/internal/crypto"
	"github.com/astrabound/aether/internal/storage"
)

var (
	ErrInvalidNamespace = errors.New("namespace: invalid namespace ID")
	ErrAlreadyExists    = errors.New("namespace: already exists")
	ErrNotFound         = errors.New("namespace: not found")
	ErrDestroyed        = errors.New("namespace: key destroyed")
)

const (
	nsMetaPrefix = "sys/namespaces/"
	nsKeyPrefix  = "sys/namespace_keys/"
	nsIndexKey   = "sys/namespace_index"
)

var validIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// RootKeyProvider supplies the vault's in-memory root key when unsealed.
type RootKeyProvider interface {
	WithRootKey(fn func(key []byte) error) error
}

// Namespace represents an isolated tenant namespace.
type Namespace struct {
	ID         string `json:"id"`
	CreatedAt  string `json:"created_at"`
	KeyVersion uint32 `json:"key_version"`
	Destroyed  bool   `json:"destroyed"`
}

// Manager manages tenant namespaces and per-namespace encryption keys.
type Manager struct {
	store storage.Store
	keys  RootKeyProvider
}

// NewManager constructs a namespace Manager.
func NewManager(store storage.Store, keys RootKeyProvider) *Manager {
	return &Manager{store: store, keys: keys}
}

// Create creates a new tenant namespace with its own wrapped 32-byte encryption key.
func (m *Manager) Create(ctx context.Context, id string) (Namespace, error) {
	if !validIDRe.MatchString(id) {
		return Namespace{}, ErrInvalidNamespace
	}

	var ns Namespace
	err := m.keys.WithRootKey(func(rootKey []byte) error {
		nsKey, err := crypto.GenerateKey()
		if err != nil {
			return err
		}
		defer clear(nsKey)

		env, err := crypto.SealEnvelope(rootKey, 1, nsKey, nsAAD(id))
		if err != nil {
			return err
		}
		envBytes, err := crypto.MarshalEnvelope(env)
		if err != nil {
			return err
		}

		ns = Namespace{
			ID:         id,
			CreatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
			KeyVersion: 1,
		}
		nsBytes, err := json.Marshal(ns)
		if err != nil {
			return err
		}

		tx, err := m.store.BeginTx(ctx)
		if err != nil {
			return err
		}
		if err := tx.PutIfAbsent(ctx, nsMetaPrefix+id, nsBytes); err != nil {
			_ = tx.Rollback()
			if errors.Is(err, storage.ErrAlreadyExists) {
				return ErrAlreadyExists
			}
			return err
		}
		if err := tx.PutIfAbsent(ctx, nsKeyPrefix+id, envBytes); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := addNSIndex(ctx, tx, id); err != nil {
			_ = tx.Rollback()
			return err
		}
		return tx.Commit()
	})
	return ns, err
}

// Get retrieves namespace metadata by ID.
func (m *Manager) Get(ctx context.Context, id string) (Namespace, error) {
	raw, err := m.store.Get(ctx, nsMetaPrefix+id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return Namespace{}, ErrNotFound
		}
		return Namespace{}, err
	}
	var ns Namespace
	if err := json.Unmarshal(raw, &ns); err != nil {
		return Namespace{}, err
	}
	return ns, nil
}

// List returns all registered namespaces.
func (m *Manager) List(ctx context.Context) ([]Namespace, error) {
	raw, err := m.store.Get(ctx, nsIndexKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil, err
	}
	out := make([]Namespace, 0, len(ids))
	for _, id := range ids {
		ns, err := m.Get(ctx, id)
		if err == nil {
			out = append(out, ns)
		}
	}
	return out, nil
}

// Delete performs cryptographic erasure by destroying the namespace's wrapped key.
func (m *Manager) Delete(ctx context.Context, id string) error {
	tx, err := m.store.BeginTx(ctx)
	if err != nil {
		return err
	}
	raw, err := tx.Get(ctx, nsMetaPrefix+id)
	if err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	var ns Namespace
	if err := json.Unmarshal(raw, &ns); err != nil {
		_ = tx.Rollback()
		return err
	}
	ns.Destroyed = true
	nextBytes, _ := json.Marshal(ns)
	if err := tx.Put(ctx, nsMetaPrefix+id, nextBytes); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Delete(ctx, nsKeyPrefix+id); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// WithNamespaceKey unwraps the tenant's 32-byte key and passes it to fn.
func (m *Manager) WithNamespaceKey(ctx context.Context, id string, fn func(nsKey []byte) error) error {
	ns, err := m.Get(ctx, id)
	if err != nil {
		return err
	}
	if ns.Destroyed {
		return ErrDestroyed
	}
	return m.keys.WithRootKey(func(rootKey []byte) error {
		rawEnv, err := m.store.Get(ctx, nsKeyPrefix+id)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				return ErrDestroyed
			}
			return err
		}
		env, err := crypto.UnmarshalEnvelope(rawEnv)
		if err != nil {
			return err
		}
		nsKey, err := crypto.OpenEnvelope(rootKey, env, nsAAD(id))
		if err != nil {
			return err
		}
		defer clear(nsKey)
		return fn(nsKey)
	})
}

func nsAAD(id string) []byte {
	return []byte(fmt.Sprintf("aether:namespace:v1:%s", id))
}

func addNSIndex(ctx context.Context, tx storage.Tx, id string) error {
	var ids []string
	if raw, err := tx.Get(ctx, nsIndexKey); err == nil {
		_ = json.Unmarshal(raw, &ids)
	}
	ids = append(ids, id)
	b, _ := json.Marshal(ids)
	return tx.Put(ctx, nsIndexKey, b)
}
