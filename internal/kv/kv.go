package kv

import (
	"path"
	"strings"
)

// VersionMetadata describes a single version of a secret.
type VersionMetadata struct {
	Version        uint64            `json:"version"`
	CreatedAt      string            `json:"created_at"`
	DeletionTime   string            `json:"deletion_time,omitempty"`
	Destroyed      bool              `json:"destroyed"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
}

// SecretRecord is the persisted, encrypted representation of a secret version.
type SecretRecord struct {
	Path           string            `json:"path"`
	Version        uint64            `json:"version"`
	Envelope       []byte            `json:"envelope,omitempty"`
	CreatedAt      string            `json:"created_at"`
	DeletionTime   string            `json:"deletion_time,omitempty"`
	Destroyed      bool              `json:"destroyed"`
	CustomMetadata map[string]string `json:"custom_metadata,omitempty"`
}

// Secret is the decrypted secret returned to authorized callers.
type Secret struct {
	Path     string
	Version  uint64
	Data     []byte
	Metadata VersionMetadata
}

// NormalizePath validates and normalizes a secret path, rejecting traversal
// segments, backslashes, null bytes, and empty paths.
func NormalizePath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", ErrInvalidPath
	}
	trimmed := strings.Trim(raw, "/")
	if trimmed == "" || strings.Contains(trimmed, "//") {
		return "", ErrInvalidPath
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidPath
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", ErrInvalidPath
	}
	return cleaned, nil
}
