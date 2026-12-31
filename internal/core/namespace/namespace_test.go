package namespace_test

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/astrabound/aether/internal/core/namespace"
	"github.com/astrabound/aether/internal/storage/sqlite"
	"github.com/astrabound/aether/internal/vault"
)

func TestNamespaceIsolationAndCryptographicErasure(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ns.db")
	store, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = store.Close() }()

	v, err := vault.New(ctx, store)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	res, err := v.Initialize(ctx, vault.InitConfig{SecretShares: 3, SecretThreshold: 2})
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	for _, s := range res.Shares[:2] {
		if _, err := v.Unseal(ctx, s); err != nil {
			t.Fatalf("Unseal: %v", err)
		}
	}

	mgr := namespace.NewManager(store, v)

	if _, err := mgr.Create(ctx, "INVALID!"); !errors.Is(err, namespace.ErrInvalidNamespace) {
		t.Fatalf("expected ErrInvalidNamespace, got %v", err)
	}

	if _, err := mgr.Create(ctx, "tenant-a"); err != nil {
		t.Fatalf("Create tenant-a: %v", err)
	}
	if _, err := mgr.Create(ctx, "tenant-b"); err != nil {
		t.Fatalf("Create tenant-b: %v", err)
	}

	var keyA, keyB []byte
	if err := mgr.WithNamespaceKey(ctx, "tenant-a", func(k []byte) error {
		keyA = bytes.Clone(k)
		return nil
	}); err != nil {
		t.Fatalf("WithNamespaceKey tenant-a: %v", err)
	}
	if err := mgr.WithNamespaceKey(ctx, "tenant-b", func(k []byte) error {
		keyB = bytes.Clone(k)
		return nil
	}); err != nil {
		t.Fatalf("WithNamespaceKey tenant-b: %v", err)
	}
	if bytes.Equal(keyA, keyB) {
		t.Fatal("expected distinct keys per namespace")
	}

	// Cryptographic erasure.
	if err := mgr.Delete(ctx, "tenant-a"); err != nil {
		t.Fatalf("Delete tenant-a: %v", err)
	}
	if err := mgr.WithNamespaceKey(ctx, "tenant-a", func([]byte) error { return nil }); !errors.Is(err, namespace.ErrDestroyed) {
		t.Fatalf("expected ErrDestroyed after Delete, got %v", err)
	}
}
