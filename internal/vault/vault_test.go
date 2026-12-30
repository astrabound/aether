package vault

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/astrabound/aether/internal/crypto"
	"github.com/astrabound/aether/internal/storage/sqlite"
)

func openTestVault(t *testing.T) (*Vault, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vault.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	v, err := New(ctx, store)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	return v, dbPath
}

func TestNewVaultStateAndLifecycle(t *testing.T) {
	ctx := context.Background()
	v, _ := openTestVault(t)

	st := v.Status()
	if st.State != StateUninitialized || st.Initialized || !st.Sealed {
		t.Fatalf("expected uninitialized+sealed, got %+v", st)
	}
	if err := v.RequireUnsealed(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized, got %v", err)
	}

	// Invalid transitions before initialization.
	key, _ := crypto.GenerateKey()
	if err := v.Unseal(key); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized on Unseal, got %v", err)
	}
	if err := v.Seal(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("expected ErrNotInitialized on Seal, got %v", err)
	}

	// Initialize -> Sealed.
	if err := v.Initialize(ctx, "pending"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	st = v.Status()
	if st.State != StateSealed || !st.Initialized || !st.Sealed {
		t.Fatalf("expected sealed after init, got %+v", st)
	}
	if err := v.Initialize(ctx, "pending"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("expected ErrAlreadyInitialized, got %v", err)
	}

	// Invalid key material rejected.
	if err := v.Unseal([]byte("short")); !errors.Is(err, ErrInvalidKeyMaterial) {
		t.Fatalf("expected ErrInvalidKeyMaterial, got %v", err)
	}

	// Unseal -> Unsealed.
	if err := v.Unseal(key); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	st = v.Status()
	if st.State != StateUnsealed || !st.Initialized || st.Sealed {
		t.Fatalf("expected unsealed, got %+v", st)
	}
	if err := v.RequireUnsealed(); err != nil {
		t.Fatalf("RequireUnsealed: %v", err)
	}
	if err := v.Unseal(key); !errors.Is(err, ErrAlreadyUnsealed) {
		t.Fatalf("expected ErrAlreadyUnsealed, got %v", err)
	}

	// Seal -> Sealed.
	if err := v.Seal(); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := v.RequireUnsealed(); !errors.Is(err, ErrSealed) {
		t.Fatalf("expected ErrSealed, got %v", err)
	}
	if err := v.Seal(); !errors.Is(err, ErrAlreadySealed) {
		t.Fatalf("expected ErrAlreadySealed, got %v", err)
	}
}

func TestRestartAlwaysStartsSealed(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "restart.db")

	store1, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store1: %v", err)
	}
	v1, err := New(ctx, store1)
	if err != nil {
		t.Fatalf("v1.New: %v", err)
	}
	if err := v1.Initialize(ctx, "pending"); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	key, _ := crypto.GenerateKey()
	if err := v1.Unseal(key); err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	_ = store1.Close()

	// Reopen: must be initialized AND sealed.
	store2, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store2: %v", err)
	}
	defer func() { _ = store2.Close() }()

	v2, err := New(ctx, store2)
	if err != nil {
		t.Fatalf("v2.New: %v", err)
	}
	st := v2.Status()
	if st.State != StateSealed || !st.Initialized || !st.Sealed {
		t.Fatalf("expected initialized+sealed after restart, got %+v", st)
	}
}

func TestConcurrentInitialization(t *testing.T) {
	ctx := context.Background()
	v, _ := openTestVault(t)

	const workers = 12
	var wg sync.WaitGroup
	var successes atomic.Int32

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := v.Initialize(ctx, "pending"); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()

	if successes.Load() != 1 {
		t.Fatalf("expected exactly 1 successful initialization, got %d", successes.Load())
	}
}

func TestInitializeContextCanceled(t *testing.T) {
	v, _ := openTestVault(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := v.Initialize(ctx, "pending"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if v.Status().Initialized {
		t.Fatal("failed initialization must not mark vault initialized")
	}
}
