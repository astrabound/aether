package storage

import (
	"context"
	"errors"
)

var (
	// ErrNotFound is returned when a requested key does not exist in storage.
	ErrNotFound = errors.New("storage: key not found")

	// ErrAlreadyExists is returned when creating a key that already exists.
	ErrAlreadyExists = errors.New("storage: key already exists")

	// ErrConflict is returned when a conditional update (such as compare-and-swap)
	// fails because the stored value changed concurrently.
	ErrConflict = errors.New("storage: conflict")

	// ErrUnavailable is returned when the storage backend is temporarily
	// unavailable or locked.
	ErrUnavailable = errors.New("storage: unavailable")

	// ErrTxClosed is returned when Commit or Rollback is called on a
	// transaction that has already been committed or rolled back.
	ErrTxClosed = errors.New("storage: transaction already closed")
)

// Operations defines the core key-value and atomic operations supported
// by both Store and Tx.
//
// NOTE: This interface is provisional for Phase 0 Milestone 0.2 and will
// expand with namespace scoping in Phase 1.
type Operations interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	PutIfAbsent(ctx context.Context, key string, value []byte) error
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) error
	Delete(ctx context.Context, key string) error
}

// Store defines the storage abstraction for Aether.
type Store interface {
	Operations
	BeginTx(ctx context.Context) (Tx, error)
	Close() error
}

// Tx represents an atomic storage transaction.
type Tx interface {
	Operations
	Commit() error
	Rollback() error
}
