package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/crypto"
	"github.com/astrabound/aether/internal/storage"
)

const (
	initMetadataKey   = "sys/init_metadata"
	rootKeyStorageKey = "sys/root_key"
)

// Vault manages the lifecycle state machine (Uninitialized -> Sealed <-> Unsealed),
// Shamir initialization, and manual threshold unsealing.
// It never persists unsealed state, plaintext root keys, or Shamir shares.
type Vault struct {
	mu           sync.RWMutex
	store        storage.Store
	auditor      audit.Service
	pendingAudit []audit.Event
	initialized  bool
	meta         InitMetadata
	rootKey      []byte
	unsealShares [][]byte
}

// SetAuditor configures an optional audit.Service for lifecycle events.
func (v *Vault) SetAuditor(a audit.Service) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.auditor = a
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
	if meta.Version < 1 || meta.SecretThreshold < 2 || meta.SecretThreshold > meta.SecretShares {
		return nil, errors.New("vault: invalid init metadata")
	}

	v.initialized = true
	v.meta = meta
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

	if len(v.rootKey) != crypto.KeySize {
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

// Initialize generates an unseal key and root encryption key, encrypts the root
// key with the unseal key, splits the unseal key into Shamir shares, and
// atomically persists the encrypted root key and initialization metadata.
// The vault remains Sealed after initialization.
func (v *Vault) Initialize(ctx context.Context, cfg InitConfig) (*InitResult, error) {
	if cfg.SecretThreshold < 2 || cfg.SecretThreshold > cfg.SecretShares {
		return nil, ErrInvalidThreshold
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.initialized {
		return nil, ErrAlreadyInitialized
	}

	unsealKey, err := crypto.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("vault: generate unseal key: %w", err)
	}
	defer clear(unsealKey)

	rootKey, err := crypto.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("vault: generate root key: %w", err)
	}
	defer clear(rootKey)

	meta := InitMetadata{
		Version:         1,
		InitializedAt:   time.Now().UTC().Format(time.RFC3339Nano),
		KeyVersion:      1,
		SealType:        "shamir",
		SecretShares:    cfg.SecretShares,
		SecretThreshold: cfg.SecretThreshold,
	}

	aad := rootKeyAAD(meta)
	env, err := crypto.SealEnvelope(unsealKey, meta.KeyVersion, rootKey, aad)
	if err != nil {
		return nil, fmt.Errorf("vault: encrypt root key: %w", err)
	}

	envBytes, err := crypto.MarshalEnvelope(env)
	if err != nil {
		return nil, fmt.Errorf("vault: marshal root key envelope: %w", err)
	}

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("vault: marshal init metadata: %w", err)
	}

	shares, err := shamirSplit(unsealKey, cfg.SecretShares, cfg.SecretThreshold)
	if err != nil {
		return nil, fmt.Errorf("vault: split unseal key: %w", err)
	}

	tx, err := v.store.BeginTx(ctx)
	if err != nil {
		return nil, fmt.Errorf("vault: begin init tx: %w", err)
	}

	if err := tx.PutIfAbsent(ctx, initMetadataKey, metaBytes); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrAlreadyExists) {
			return nil, ErrAlreadyInitialized
		}
		return nil, fmt.Errorf("vault: persist init metadata: %w", err)
	}

	if err := tx.PutIfAbsent(ctx, rootKeyStorageKey, envBytes); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, storage.ErrAlreadyExists) {
			return nil, ErrAlreadyInitialized
		}
		return nil, fmt.Errorf("vault: persist root key: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("vault: commit init tx: %w", err)
	}

	v.initialized = true
	v.meta = meta
	v.recordLifecycleLocked(ctx, audit.EventVaultInitialize, "initialize", audit.OutcomeSuccess)
	return &InitResult{Shares: shares}, nil
}

// Unseal accepts one Shamir share at a time, tracks progress, and attempts
// reconstruction and authenticated root-key decryption once threshold is reached.
func (v *Vault) Unseal(ctx context.Context, share []byte) (UnsealProgress, error) {
	if len(share) < 2 {
		return UnsealProgress{}, ErrInvalidShare
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.initialized {
		return UnsealProgress{}, ErrNotInitialized
	}
	if len(v.rootKey) == crypto.KeySize {
		return UnsealProgress{}, ErrAlreadyUnsealed
	}

	for _, existing := range v.unsealShares {
		if bytes.Equal(existing, share) {
			return v.progressLocked(), ErrDuplicateShare
		}
	}

	v.unsealShares = append(v.unsealShares, bytes.Clone(share))

	if len(v.unsealShares) < v.meta.SecretThreshold {
		return v.progressLocked(), nil
	}

	// Threshold reached: always clear accumulated shares after reconstruction attempt.
	shares := v.unsealShares
	v.unsealShares = nil
	defer func() {
		for _, s := range shares {
			clear(s)
		}
	}()

	unsealKey, err := shamirCombine(shares)
	if err != nil {
		v.recordLifecycleLocked(ctx, audit.EventVaultUnseal, "unseal", audit.OutcomeFailure)
		return UnsealProgress{
			Sealed:          true,
			Threshold:       v.meta.SecretThreshold,
			Progress:        0,
			SharesRemaining: v.meta.SecretThreshold,
		}, ErrInvalidShare
	}
	defer clear(unsealKey)

	if len(unsealKey) != crypto.KeySize {
		v.recordLifecycleLocked(ctx, audit.EventVaultUnseal, "unseal", audit.OutcomeFailure)
		return UnsealProgress{
			Sealed:          true,
			Threshold:       v.meta.SecretThreshold,
			Progress:        0,
			SharesRemaining: v.meta.SecretThreshold,
		}, ErrUnsealVerificationFailed
	}

	rawEnv, err := v.store.Get(ctx, rootKeyStorageKey)
	if err != nil {
		return UnsealProgress{}, fmt.Errorf("vault: load root key: %w", err)
	}

	env, err := crypto.UnmarshalEnvelope(rawEnv)
	if err != nil {
		v.recordLifecycleLocked(ctx, audit.EventVaultUnseal, "unseal", audit.OutcomeFailure)
		return UnsealProgress{}, ErrUnsealVerificationFailed
	}

	rootKey, err := crypto.OpenEnvelope(unsealKey, env, rootKeyAAD(v.meta))
	if err != nil {
		v.recordLifecycleLocked(ctx, audit.EventVaultUnseal, "unseal", audit.OutcomeFailure)
		return UnsealProgress{
			Sealed:          true,
			Threshold:       v.meta.SecretThreshold,
			Progress:        0,
			SharesRemaining: v.meta.SecretThreshold,
		}, ErrUnsealVerificationFailed
	}

	v.rootKey = rootKey
	v.flushPendingAuditLocked(ctx)
	v.recordLifecycleLocked(ctx, audit.EventVaultUnseal, "unseal", audit.OutcomeSuccess)
	return UnsealProgress{
		Sealed:          false,
		Threshold:       v.meta.SecretThreshold,
		Progress:        v.meta.SecretThreshold,
		SharesRemaining: 0,
	}, nil
}

// Seal clears in-memory root key material and any partial unseal shares,
// transitioning the vault to Sealed.
func (v *Vault) Seal() error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.initialized {
		return ErrNotInitialized
	}
	if len(v.rootKey) == 0 {
		return ErrAlreadySealed
	}

	v.recordLifecycleLocked(context.Background(), audit.EventVaultSeal, "seal", audit.OutcomeSuccess)

	clear(v.rootKey)
	v.rootKey = nil

	for _, s := range v.unsealShares {
		clear(s)
	}
	v.unsealShares = nil

	return nil
}

// RequireUnsealed returns nil only if the vault is initialized and unsealed.
func (v *Vault) RequireUnsealed() error {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if !v.initialized {
		return ErrNotInitialized
	}
	if len(v.rootKey) != crypto.KeySize {
		return ErrSealed
	}
	return nil
}

// WithRootKey executes fn with the in-memory root key while holding a read lock,
// returning ErrNotInitialized or ErrSealed if the vault is not unsealed.
func (v *Vault) WithRootKey(fn func(key []byte) error) error {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if !v.initialized {
		return ErrNotInitialized
	}
	if len(v.rootKey) != crypto.KeySize {
		return ErrSealed
	}
	return fn(v.rootKey)
}

func (v *Vault) progressLocked() UnsealProgress {
	p := len(v.unsealShares)
	rem := v.meta.SecretThreshold - p
	if rem < 0 {
		rem = 0
	}
	return UnsealProgress{
		Sealed:          true,
		Threshold:       v.meta.SecretThreshold,
		Progress:        p,
		SharesRemaining: rem,
	}
}

func rootKeyAAD(meta InitMetadata) []byte {
	return []byte(fmt.Sprintf("aether:root_key:v%d:%s:%d:%d",
		meta.Version, meta.SealType, meta.SecretShares, meta.SecretThreshold))
}

func (v *Vault) recordLifecycleLocked(ctx context.Context, eventType, action, outcome string) {
	if v.auditor == nil {
		return
	}
	ev := audit.Event{
		EventID:       audit.NewEventID(),
		SchemaVersion: audit.SchemaVersion,
		Timestamp:     time.Now().UTC(),
		EventType:     eventType,
		Action:        action,
		Resource:      "vault:sys",
		Outcome:       outcome,
	}
	if err := v.auditor.Record(ctx, ev); errors.Is(err, audit.ErrMissingMACKey) {
		v.pendingAudit = append(v.pendingAudit, ev)
	}
}

func (v *Vault) flushPendingAuditLocked(ctx context.Context) {
	if v.auditor == nil || len(v.pendingAudit) == 0 {
		return
	}
	remaining := v.pendingAudit[:0]
	for _, ev := range v.pendingAudit {
		if err := v.auditor.Record(ctx, ev); err != nil {
			remaining = append(remaining, ev)
		}
	}
	v.pendingAudit = remaining
}
