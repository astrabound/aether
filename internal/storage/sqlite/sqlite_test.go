package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/astrabound/aether/internal/storage"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, dbPath
}

func TestMigrationsInitializationAndIdempotency(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "migrate.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("first open: %v", err)
	}
	if err := store.Put(ctx, "k1", []byte("v1")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Re-open must be idempotent and preserve existing data.
	reopened, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	got, err := reopened.Get(ctx, "k1")
	if err != nil {
		t.Fatalf("get after reopen: %v", err)
	}
	if !bytes.Equal(got, []byte("v1")) {
		t.Fatalf("expected v1, got %q", got)
	}
}

func TestMigrationFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "fail.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	badMigrations := []Migration{
		defaultMigrations[0],
		{
			Version: 99,
			Name:    "broken_migration",
			SQL:     `THIS IS INVALID SQL;`,
		},
	}

	err = runMigrations(ctx, db, badMigrations)
	if err == nil {
		t.Fatal("expected migration error, got nil")
	}

	applied, err := loadAppliedMigrations(ctx, db)
	if err != nil {
		t.Fatalf("loadAppliedMigrations: %v", err)
	}
	if !applied[1] {
		t.Fatal("expected migration 1 to be recorded")
	}
	if applied[99] {
		t.Fatal("expected failed migration 99 not to be recorded")
	}
}

func TestStorePutGetDeleteAndMissing(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)

	_, err := store.Get(ctx, "missing")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	if err := store.Put(ctx, "k", []byte("v1")); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := store.Get(ctx, "k")
	if err != nil || !bytes.Equal(got, []byte("v1")) {
		t.Fatalf("get: got=%q err=%v", got, err)
	}

	if err := store.Delete(ctx, "k"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	_, err = store.Get(ctx, "k")
	if !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestTransactionCommitAndRollback(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)

	// Commit path.
	tx, err := store.BeginTx(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if err := tx.Put(ctx, "tx/a", []byte("1")); err != nil {
		t.Fatalf("tx put a: %v", err)
	}
	if err := tx.Put(ctx, "tx/b", []byte("2")); err != nil {
		t.Fatalf("tx put b: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	// Double commit must fail with ErrTxClosed.
	if err := tx.Commit(); !errors.Is(err, storage.ErrTxClosed) {
		t.Fatalf("expected ErrTxClosed on double commit, got %v", err)
	}

	got, err := store.Get(ctx, "tx/a")
	if err != nil || !bytes.Equal(got, []byte("1")) {
		t.Fatalf("expected committed value 1, got %q (err=%v)", got, err)
	}

	// Rollback path.
	tx2, err := store.BeginTx(ctx)
	if err != nil {
		t.Fatalf("begin tx2: %v", err)
	}
	if err := tx2.Put(ctx, "tx/a", []byte("overwritten")); err != nil {
		t.Fatalf("tx2 put: %v", err)
	}
	if err := tx2.Rollback(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	// Double rollback must fail with ErrTxClosed.
	if err := tx2.Rollback(); !errors.Is(err, storage.ErrTxClosed) {
		t.Fatalf("expected ErrTxClosed on double rollback, got %v", err)
	}

	got, err = store.Get(ctx, "tx/a")
	if err != nil || !bytes.Equal(got, []byte("1")) {
		t.Fatalf("expected original value 1 after rollback, got %q (err=%v)", got, err)
	}
}

func TestPutIfAbsentAndCompareAndSwap(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)

	if err := store.PutIfAbsent(ctx, "cas/key", []byte("v1")); err != nil {
		t.Fatalf("PutIfAbsent: %v", err)
	}
	if err := store.PutIfAbsent(ctx, "cas/key", []byte("v2")); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// CAS on missing key -> ErrNotFound.
	if err := store.CompareAndSwap(ctx, "cas/missing", []byte("v1"), []byte("v2")); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// CAS with wrong expected -> ErrConflict.
	if err := store.CompareAndSwap(ctx, "cas/key", []byte("wrong"), []byte("v2")); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}

	// CAS with matching expected -> succeeds.
	if err := store.CompareAndSwap(ctx, "cas/key", []byte("v1"), []byte("v2")); err != nil {
		t.Fatalf("CompareAndSwap: %v", err)
	}
	got, err := store.Get(ctx, "cas/key")
	if err != nil || !bytes.Equal(got, []byte("v2")) {
		t.Fatalf("expected v2, got %q (err=%v)", got, err)
	}
}

func TestConcurrentWrites(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)

	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("concurrent/%d", id)
			val := []byte(fmt.Sprintf("val-%d", id))
			if err := store.Put(ctx, key, val); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent put failed: %v", err)
	}

	for i := range workers {
		key := fmt.Sprintf("concurrent/%d", i)
		got, err := store.Get(ctx, key)
		if err != nil {
			t.Fatalf("get %s: %v", key, err)
		}
		want := fmt.Sprintf("val-%d", i)
		if string(got) != want {
			t.Fatalf("expected %q, got %q", want, got)
		}
	}
}

func TestContextCancellation(t *testing.T) {
	store, _ := openTestStore(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := store.Put(ctx, "canceled", []byte("v")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
