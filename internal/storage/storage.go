package storage

import (
	"context"
	"errors"
)

// ErrNotFound is returned when a requested key does not exist in storage.
var ErrNotFound = errors.New("storage: key not found")

// Store defines the minimal storage abstraction for Aether.
//
// NOTE: This interface is provisional for Phase 0 Milestone 0.1.
// Future vault operations (KV versioning, leases, audit) will require
// explicit transaction support and namespace scoping.
type Store interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Put(ctx context.Context, key string, value []byte) error
	Delete(ctx context.Context, key string) error
	Close() error
}
