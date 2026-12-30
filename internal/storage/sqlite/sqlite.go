package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/astrabound/aether/internal/storage"
	_ "modernc.org/sqlite"
)

// Store implements storage.Store backed by a local SQLite database.
// This is a development storage foundation; do not store plaintext secrets here.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) a file-based SQLite database at dbPath,
// configures it for single-node durability, applies pending migrations,
// and restricts file permissions where supported.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("sqlite: dbPath must not be empty")
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}

	// Single-node SQLite with MaxOpenConns(1) ensures connection-scoped pragmas
	// apply consistently and prevents SQLITE_BUSY under concurrent goroutines.
	db.SetMaxOpenConns(1)

	if err := configure(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}

	if err := runMigrations(ctx, db, defaultMigrations); err != nil {
		_ = db.Close()
		return nil, err
	}

	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		_ = os.Chmod(dbPath, 0o600)
	}

	return &Store{db: db}, nil
}

func configure(ctx context.Context, db *sql.DB) error {
	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = FULL;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("sqlite: pragma %q: %w", p, err)
		}
	}
	return nil
}

type queryRunner interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Get retrieves the value for key, returning storage.ErrNotFound if absent.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	return getEntry(ctx, s.db, key)
}

// Put inserts or updates the value for key.
func (s *Store) Put(ctx context.Context, key string, value []byte) error {
	return putEntry(ctx, s.db, key, value)
}

// PutIfAbsent inserts key only if it does not already exist.
func (s *Store) PutIfAbsent(ctx context.Context, key string, value []byte) error {
	return putIfAbsentEntry(ctx, s.db, key, value)
}

// CompareAndSwap atomically updates key from expected to next.
func (s *Store) CompareAndSwap(ctx context.Context, key string, expected, next []byte) error {
	tx, err := s.BeginTx(ctx)
	if err != nil {
		return err
	}
	if err := tx.CompareAndSwap(ctx, key, expected, next); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Delete removes key from storage.
func (s *Store) Delete(ctx context.Context, key string) error {
	return deleteEntry(ctx, s.db, key)
}

// BeginTx starts a new atomic storage transaction.
func (s *Store) BeginTx(ctx context.Context) (storage.Tx, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, mapError("begin tx", err)
	}
	return &sqliteTx{tx: tx}, nil
}

// Close closes the underlying SQLite database connection.
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB returns the underlying *sql.DB for subsystems that require relational
// table access (such as append-only audit logging) within the same database.
func (s *Store) DB() *sql.DB {
	return s.db
}

type sqliteTx struct {
	mu     sync.Mutex
	tx     *sql.Tx
	closed bool
}

func (t *sqliteTx) Get(ctx context.Context, key string) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, storage.ErrTxClosed
	}
	return getEntry(ctx, t.tx, key)
}

func (t *sqliteTx) Put(ctx context.Context, key string, value []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return storage.ErrTxClosed
	}
	return putEntry(ctx, t.tx, key, value)
}

func (t *sqliteTx) PutIfAbsent(ctx context.Context, key string, value []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return storage.ErrTxClosed
	}
	return putIfAbsentEntry(ctx, t.tx, key, value)
}

func (t *sqliteTx) CompareAndSwap(ctx context.Context, key string, expected, next []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return storage.ErrTxClosed
	}
	return casEntry(ctx, t.tx, key, expected, next)
}

func (t *sqliteTx) Delete(ctx context.Context, key string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return storage.ErrTxClosed
	}
	return deleteEntry(ctx, t.tx, key)
}

func (t *sqliteTx) Commit() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return storage.ErrTxClosed
	}
	t.closed = true
	if err := t.tx.Commit(); err != nil {
		return mapError("commit", err)
	}
	return nil
}

func (t *sqliteTx) Rollback() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return storage.ErrTxClosed
	}
	t.closed = true
	if err := t.tx.Rollback(); err != nil {
		return mapError("rollback", err)
	}
	return nil
}

func getEntry(ctx context.Context, q queryRunner, key string) ([]byte, error) {
	const query = `SELECT value FROM entries WHERE key = ?;`
	var val []byte
	err := q.QueryRowContext(ctx, query, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, mapError("get", err)
	}
	return val, nil
}

func putEntry(ctx context.Context, q queryRunner, key string, value []byte) error {
	const query = `
INSERT INTO entries (key, value, updated_at) VALUES (?, ?, datetime('now'))
ON CONFLICT(key) DO UPDATE SET
	value = excluded.value,
	updated_at = excluded.updated_at;`
	if _, err := q.ExecContext(ctx, query, key, value); err != nil {
		return mapError("put", err)
	}
	return nil
}

func putIfAbsentEntry(ctx context.Context, q queryRunner, key string, value []byte) error {
	const query = `INSERT INTO entries (key, value, updated_at) VALUES (?, ?, datetime('now'));`
	if _, err := q.ExecContext(ctx, query, key, value); err != nil {
		if isUniqueConstraint(err) {
			return storage.ErrAlreadyExists
		}
		return mapError("put if absent", err)
	}
	return nil
}

func casEntry(ctx context.Context, q queryRunner, key string, expected, next []byte) error {
	const updateQuery = `
UPDATE entries
SET value = ?, updated_at = datetime('now')
WHERE key = ? AND value = ?;`
	res, err := q.ExecContext(ctx, updateQuery, next, key, expected)
	if err != nil {
		return mapError("compare and swap", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return mapError("compare and swap rows", err)
	}
	if rows > 0 {
		return nil
	}

	// Distinguish missing key from value mismatch.
	var exists int
	err = q.QueryRowContext(ctx, `SELECT 1 FROM entries WHERE key = ?;`, key).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return storage.ErrNotFound
	}
	if err != nil {
		return mapError("compare and swap check", err)
	}
	return storage.ErrConflict
}

func deleteEntry(ctx context.Context, q queryRunner, key string) error {
	const query = `DELETE FROM entries WHERE key = ?;`
	if _, err := q.ExecContext(ctx, query, key); err != nil {
		return mapError("delete", err)
	}
	return nil
}

func isUniqueConstraint(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed")
}

func mapError(op string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	msg := err.Error()
	if strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "SQLITE_LOCKED") {
		return fmt.Errorf("sqlite: %s: %w", op, storage.ErrUnavailable)
	}
	return fmt.Errorf("sqlite: %s: %w", op, err)
}
