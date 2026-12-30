package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/astrabound/aether/internal/crypto"
	"github.com/astrabound/aether/internal/storage"
)

const initMetadataKey = "sys/init_metadata"

// Vault manages the lifecycle state machine (Uninitialized -> Sealed <-> Unsealed).
// It never persists unsealed state or plaintext root keys; on startup, an
// initialized vault always begins sealed until valid key material is provided.
type Vault struct {
	mu          sync.RWMutex
	store       storage.Store
	initialized bool
	unsealKey   []byte
}

// New initializes a Vault instance by reading persisted initialization metadata
// from store. An initialized vault always starts in the Sealed state.
func New(ctx context.Context, store storage.Store) (*Vault, error) {
	if store == nil {
		return nil, errors.New("vault: store must not be nil")
	}

	v := &Vault{store: store}

	raw, err := store.Get(ctx, initMetadataKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return v, nil
		}
		return nil, fmt.Errorf("vault: load init metadata: %w", err)
	}

	var meta InitMetadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("vault: decode init metadata: %w", err)
	}
	if meta.Version < 1 {
		return nil, errors.New("vault: invalid init metadata version")
	}

	v.initialized = true
	return v, nil
}

// Status returns the current lifecycle status.
func (v *Vault) Status() Status {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if !v.initialized {
		return Status{
			State:       StateUninitialized,
			Initialized: false,
			Sealed:      true,
		}
	}

	if len(v.unsealKey) != crypto.KeySize {
		return Status{
			State:       StateSealed,
			Initialized: true,
			Sealed:      true,
		}
	}

	return Status{
		State:       StateUnsealed,
		Initialized: true,
		Sealed:      false,
	}
}

// Initialize atomically records initialization metadata in storage.
// The vault remains Sealed after initialization until Unseal is called.
func (v *Vault) Initialize(ctx context.Context, sealType string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.initialized {
		return ErrAlreadyInitialized
	}

	if sealType == "" {
		sealType = "pending"
	}

	meta := InitMetadata{
		Version:       1,
		InitializedAt: time.Now().UTC().Format(time.RFC3339Nano),
		KeyVersion:    1,
		SealType:      sealType,
	}

	raw, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("vault: marshal init metadata: %w", err)
	}

	if err := v.store.PutIfAbsent(ctx, initMetadataKey, raw); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			v.initialized = true
			return ErrAlreadyInitialized
		}
		return fmt.Errorf("vault: persist init metadata: %w", err)
	}

	v.initialized = true
	return nil
}

// Unseal transitions an initialized, sealed vault to Unsealed when provided
// with valid 32-byte key material.
func (v *Vault) Unseal(key []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.initialized {
		return ErrNotInitialized
	}
	if len(v.unsealKey) == crypto.KeySize {
		return ErrAlreadyUnsealed
	}
	if len(key) != crypto.KeySize {
		return ErrInvalidKeyMaterial
	}

	v.unsealKey = bytes.Clone(key)
	return nil
}

// Seal clears in-memory key material and transitions the vault to Sealed.
func (v *Vault) Seal() error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.initialized {
		return ErrNotInitialized
	}
	if len(v.unsealKey) == 0 {
		return ErrAlreadySealed
	}

	clear(v.unsealKey)
	v.unsealKey = nil
	return nil
}

// RequireUnsealed returns nil only if the vault is initialized and unsealed.
func (v *Vault) RequireUnsealed() error {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if !v.initialized {
		return ErrNotInitialized
	}
	if len(v.unsealKey) != crypto.KeySize {
		return ErrSealed
	}
	return nil
}
