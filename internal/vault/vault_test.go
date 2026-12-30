package vault

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/astrabound/aether/internal/crypto"
	"github.com/astrabound/aether/internal/storage/sqlite"
)

func openTestStore(t *testing.T) (*sqlite.Store, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "vault.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dbPath
}

func openTestVault(t *testing.T) (*Vault, *sqlite.Store, string) {
	t.Helper()
	ctx := context.Background()
	store, dbPath := openTestStore(t)
	v, err := New(ctx, store)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	return v, store, dbPath
}

func TestInitializeValidationAndSuccess(t *testing.T) {
	ctx := context.Background()
	v, store, _ := openTestVault(t)

	// Invalid thresholds.
	for _, cfg := range []InitConfig{
		{SecretShares: 0, SecretThreshold: 0},
		{SecretShares: 3, SecretThreshold: 1},
		{SecretShares: 3, SecretThreshold: 4},
	} {
		if _, err := v.Initialize(ctx, cfg); !errors.Is(err, ErrInvalidThreshold) {
			t.Fatalf("cfg %+v: expected ErrInvalidThreshold, got %v", cfg, err)
		}
	}

	// Successful initialization.
	res, err := v.Initialize(ctx, InitConfig{SecretShares: 5, SecretThreshold: 3})
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if len(res.Shares) != 5 {
		t.Fatalf("expected 5 shares, got %d", len(res.Shares))
	}

	// Vault remains sealed after initialization.
	st := v.Status()
	if st.State != StateSealed || !st.Initialized || !st.Sealed {
		t.Fatalf("expected initialized+sealed, got %+v", st)
	}

	// Repeated initialization must fail.
	if _, err := v.Initialize(ctx, InitConfig{SecretShares: 5, SecretThreshold: 3}); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("expected ErrAlreadyInitialized, got %v", err)
	}

	// Verify no plaintext key is persisted in root_key record.
	rawEnv, err := store.Get(ctx, rootKeyStorageKey)
	if err != nil {
		t.Fatalf("get rootKeyStorageKey: %v", err)
	}
	if _, err := crypto.UnmarshalEnvelope(rawEnv); err != nil {
		t.Fatalf("expected valid encrypted envelope in storage, got %v", err)
	}
}

func TestConcurrentInitialization(t *testing.T) {
	ctx := context.Background()
	v, _, _ := openTestVault(t)

	const workers = 10
	var wg sync.WaitGroup
	var successes atomic.Int32

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Initialize(ctx, InitConfig{SecretShares: 3, SecretThreshold: 2}); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()

	if successes.Load() != 1 {
		t.Fatalf("expected exactly 1 successful initialization, got %d", successes.Load())
	}
}

func TestInitializeContextCanceledRollback(t *testing.T) {
	v, store, _ := openTestVault(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := v.Initialize(ctx, InitConfig{SecretShares: 3, SecretThreshold: 2}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if v.Status().Initialized {
		t.Fatal("failed initialization must not mark vault initialized")
	}
	if _, err := store.Get(context.Background(), initMetadataKey); err == nil {
		t.Fatal("failed initialization must not leave init metadata in storage")
	}
}

func TestManualShamirUnsealAndSealCycles(t *testing.T) {
	ctx := context.Background()
	v, _, dbPath := openTestVault(t)

	res, err := v.Initialize(ctx, InitConfig{SecretShares: 5, SecretThreshold: 3})
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	// Submit 1st share -> sealed, progress 1/3.
	prog, err := v.Unseal(ctx, res.Shares[0])
	if err != nil || !prog.Sealed || prog.Progress != 1 || prog.SharesRemaining != 2 {
		t.Fatalf("step 1: got prog=%+v err=%v", prog, err)
	}

	// Duplicate share rejected.
	if _, err := v.Unseal(ctx, res.Shares[0]); !errors.Is(err, ErrDuplicateShare) {
		t.Fatalf("expected ErrDuplicateShare, got %v", err)
	}

	// Malformed share rejected.
	if _, err := v.Unseal(ctx, []byte{0x01}); !errors.Is(err, ErrInvalidShare) {
		t.Fatalf("expected ErrInvalidShare, got %v", err)
	}

	// Submit 2nd share -> sealed, progress 2/3.
	prog, err = v.Unseal(ctx, res.Shares[1])
	if err != nil || !prog.Sealed || prog.Progress != 2 || prog.SharesRemaining != 1 {
		t.Fatalf("step 2: got prog=%+v err=%v", prog, err)
	}

	// Submit 3rd share -> unsealed!
	prog, err = v.Unseal(ctx, res.Shares[2])
	if err != nil || prog.Sealed || prog.Progress != 3 || prog.SharesRemaining != 0 {
		t.Fatalf("step 3: got prog=%+v err=%v", prog, err)
	}
	if err := v.RequireUnsealed(); err != nil {
		t.Fatalf("RequireUnsealed: %v", err)
	}

	// Unseal when already unsealed -> ErrAlreadyUnsealed.
	if _, err := v.Unseal(ctx, res.Shares[3]); !errors.Is(err, ErrAlreadyUnsealed) {
		t.Fatalf("expected ErrAlreadyUnsealed, got %v", err)
	}

	// Seal -> Sealed.
	if err := v.Seal(); err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := v.RequireUnsealed(); !errors.Is(err, ErrSealed) {
		t.Fatalf("expected ErrSealed, got %v", err)
	}

	// Re-unseal with a different subset of 3 shares.
	for _, idx := range []int{2, 3, 4} {
		prog, err = v.Unseal(ctx, res.Shares[idx])
		if err != nil {
			t.Fatalf("re-unseal idx %d: %v", idx, err)
		}
	}
	if prog.Sealed {
		t.Fatal("expected unsealed after second cycle")
	}

	// Restart -> must be sealed, and unlockable with shares.
	store2, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer func() { _ = store2.Close() }()

	v2, err := New(ctx, store2)
	if err != nil {
		t.Fatalf("v2.New: %v", err)
	}
	if !v2.Status().Sealed {
		t.Fatal("expected sealed after restart")
	}
	for _, idx := range []int{0, 2, 4} {
		prog, err = v2.Unseal(ctx, res.Shares[idx])
		if err != nil {
			t.Fatalf("restart unseal idx %d: %v", idx, err)
		}
	}
	if prog.Sealed {
		t.Fatal("expected unsealed after restart")
	}
}

func TestUnsealRejectsIncorrectAndMixedShares(t *testing.T) {
	ctx := context.Background()
	v1, _, _ := openTestVault(t)
	v2, _, _ := openTestVault(t)

	res1, err := v1.Initialize(ctx, InitConfig{SecretShares: 3, SecretThreshold: 2})
	if err != nil {
		t.Fatalf("v1.Initialize: %v", err)
	}
	res2, err := v2.Initialize(ctx, InitConfig{SecretShares: 3, SecretThreshold: 2})
	if err != nil {
		t.Fatalf("v2.Initialize: %v", err)
	}

	// Mix shares from v2 into v1: reconstruction produces wrong key -> ErrUnsealVerificationFailed.
	if _, err := v1.Unseal(ctx, res2.Shares[0]); err != nil {
		t.Fatalf("first share: %v", err)
	}
	if _, err := v1.Unseal(ctx, res2.Shares[1]); !errors.Is(err, ErrUnsealVerificationFailed) {
		t.Fatalf("expected ErrUnsealVerificationFailed for wrong shares, got %v", err)
	}
	if !v1.Status().Sealed {
		t.Fatal("vault must remain sealed after failed unseal")
	}

	// Accumulated shares must have been cleared; valid shares should now succeed.
	if _, err := v1.Unseal(ctx, res1.Shares[0]); err != nil {
		t.Fatalf("valid share 0: %v", err)
	}
	prog, err := v1.Unseal(ctx, res1.Shares[1])
	if err != nil || prog.Sealed {
		t.Fatalf("expected unsealed with valid shares, got prog=%+v err=%v", prog, err)
	}
}

func TestUnsealFailsOnTamperedRootKey(t *testing.T) {
	ctx := context.Background()
	v, store, _ := openTestVault(t)

	res, err := v.Initialize(ctx, InitConfig{SecretShares: 3, SecretThreshold: 2})
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	rawEnv, err := store.Get(ctx, rootKeyStorageKey)
	if err != nil {
		t.Fatalf("get rootKeyStorageKey: %v", err)
	}
	tampered := bytes.Replace(rawEnv, []byte(`"version":1`), []byte(`"version":2`), 1)
	if err := store.Put(ctx, rootKeyStorageKey, tampered); err != nil {
		t.Fatalf("put tampered: %v", err)
	}

	_, _ = v.Unseal(ctx, res.Shares[0])
	if _, err := v.Unseal(ctx, res.Shares[1]); !errors.Is(err, ErrUnsealVerificationFailed) {
		t.Fatalf("expected ErrUnsealVerificationFailed on tampered envelope, got %v", err)
	}
	if !v.Status().Sealed {
		t.Fatal("vault must remain sealed on tampered root key")
	}
}

func TestConcurrentShareSubmissions(t *testing.T) {
	ctx := context.Background()
	v, _, _ := openTestVault(t)

	res, err := v.Initialize(ctx, InitConfig{SecretShares: 5, SecretThreshold: 3})
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _ = v.Unseal(ctx, res.Shares[idx])
		}(i)
	}
	wg.Wait()

	if v.Status().Sealed {
		t.Fatal("expected vault to be unsealed after concurrent valid share submissions")
	}
}
