package kv

import "errors"

var (
	ErrInvalidPath     = errors.New("kv: invalid secret path")
	ErrNotFound        = errors.New("kv: secret not found")
	ErrVersionNotFound = errors.New("kv: secret version not found")
	ErrDeleted         = errors.New("kv: secret version is soft-deleted")
	ErrDestroyed       = errors.New("kv: secret version is permanently destroyed")
	ErrCASConflict     = errors.New("kv: compare-and-swap version conflict")
	ErrVaultSealed     = errors.New("kv: vault is sealed")
	ErrUnauthorized    = errors.New("kv: unauthorized")
	ErrAuditFailed     = errors.New("kv: audit recording failed")
)
