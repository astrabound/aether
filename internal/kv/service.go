package kv

import (
	"context"
	"fmt"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/crypto"
	"github.com/astrabound/aether/internal/policy"
	"github.com/astrabound/aether/internal/storage"
)

// KeyProvider supplies the vault's in-memory root key when unsealed.
type KeyProvider interface {
	WithRootKey(fn func(key []byte) error) error
}

// Service implements the encrypted KV v2 secrets engine with Cedar authorization
// and tamper-evident audit logging.
type Service struct {
	repo    *Repository
	keys    KeyProvider
	authz   policy.Authorizer
	auditor audit.Service
}

// NewService constructs a KV v2 Service.
func NewService(store storage.Store, keys KeyProvider, authz policy.Authorizer, auditor audit.Service) *Service {
	return &Service{
		repo:    NewRepository(store),
		keys:    keys,
		authz:   authz,
		auditor: auditor,
	}
}

// Put encrypts and stores a new version of the secret at rawPath.
func (s *Service) Put(ctx context.Context, principal policy.EntityRef, rawPath string, plaintext []byte, cas *uint64, customMeta map[string]string) (VersionMetadata, error) {
	p, err := NormalizePath(rawPath)
	if err != nil {
		return VersionMetadata{}, err
	}
	if err := s.authorize(ctx, principal, policy.ActionWriteSecret, p); err != nil {
		return VersionMetadata{}, err
	}

	var rec SecretRecord
	err = s.keys.WithRootKey(func(key []byte) error {
		var pErr error
		rec, pErr = s.repo.PutVersion(ctx, p, cas, customMeta, func(ver uint64) ([]byte, error) {
			env, eErr := crypto.SealEnvelope(key, 1, plaintext, kvAAD(p, ver))
			if eErr != nil {
				return nil, eErr
			}
			return crypto.MarshalEnvelope(env)
		})
		return pErr
	})
	if err != nil {
		return VersionMetadata{}, err
	}

	if err := s.recordAudit(ctx, audit.EventSecretWrite, principal, policy.ActionWriteSecret, p, audit.OutcomeSuccess); err != nil {
		return VersionMetadata{}, err
	}

	return VersionMetadata{
		Version:        rec.Version,
		CreatedAt:      rec.CreatedAt,
		CustomMetadata: rec.CustomMetadata,
	}, nil
}

// Get retrieves and decrypts the latest (version == 0) or specified version of rawPath.
func (s *Service) Get(ctx context.Context, principal policy.EntityRef, rawPath string, version uint64) (Secret, error) {
	p, err := NormalizePath(rawPath)
	if err != nil {
		return Secret{}, err
	}
	if err := s.authorize(ctx, principal, policy.ActionReadSecret, p); err != nil {
		return Secret{}, err
	}

	var out Secret
	err = s.keys.WithRootKey(func(key []byte) error {
		rec, gErr := s.repo.GetVersion(ctx, p, version)
		if gErr != nil {
			return gErr
		}
		if rec.Destroyed {
			return ErrDestroyed
		}
		if rec.DeletionTime != "" {
			return ErrDeleted
		}

		env, uErr := crypto.UnmarshalEnvelope(rec.Envelope)
		if uErr != nil {
			return uErr
		}
		pt, dErr := crypto.OpenEnvelope(key, env, kvAAD(p, rec.Version))
		if dErr != nil {
			return dErr
		}

		out = Secret{
			Path:    rec.Path,
			Version: rec.Version,
			Data:    pt,
			Metadata: VersionMetadata{
				Version:        rec.Version,
				CreatedAt:      rec.CreatedAt,
				DeletionTime:   rec.DeletionTime,
				Destroyed:      rec.Destroyed,
				CustomMetadata: rec.CustomMetadata,
			},
		}
		return nil
	})
	if err != nil {
		return Secret{}, err
	}

	if err := s.recordAudit(ctx, audit.EventSecretRead, principal, policy.ActionReadSecret, p, audit.OutcomeSuccess); err != nil {
		return Secret{}, err
	}
	return out, nil
}

// ListVersions returns version metadata for rawPath.
func (s *Service) ListVersions(ctx context.Context, principal policy.EntityRef, rawPath string) ([]VersionMetadata, error) {
	p, err := NormalizePath(rawPath)
	if err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, principal, policy.ActionListSecrets, p); err != nil {
		return nil, err
	}

	var list []VersionMetadata
	err = s.keys.WithRootKey(func([]byte) error {
		var lErr error
		list, lErr = s.repo.ListVersions(ctx, p)
		return lErr
	})
	return list, err
}

// SoftDelete marks a secret version as deleted without destroying its ciphertext.
func (s *Service) SoftDelete(ctx context.Context, principal policy.EntityRef, rawPath string, version uint64) error {
	p, err := NormalizePath(rawPath)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, principal, policy.ActionDeleteSecret, p); err != nil {
		return err
	}
	if err := s.keys.WithRootKey(func([]byte) error {
		return s.repo.SetDeletion(ctx, p, version, true)
	}); err != nil {
		return err
	}
	return s.recordAudit(ctx, audit.EventSecretDelete, principal, policy.ActionDeleteSecret, p, audit.OutcomeSuccess)
}

// Undelete restores a soft-deleted secret version.
func (s *Service) Undelete(ctx context.Context, principal policy.EntityRef, rawPath string, version uint64) error {
	p, err := NormalizePath(rawPath)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, principal, policy.ActionWriteSecret, p); err != nil {
		return err
	}
	if err := s.keys.WithRootKey(func([]byte) error {
		return s.repo.SetDeletion(ctx, p, version, false)
	}); err != nil {
		return err
	}
	return s.recordAudit(ctx, audit.EventSecretWrite, principal, policy.ActionWriteSecret, p, audit.OutcomeSuccess)
}

// Destroy permanently wipes the encrypted payload of a secret version.
func (s *Service) Destroy(ctx context.Context, principal policy.EntityRef, rawPath string, version uint64) error {
	p, err := NormalizePath(rawPath)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, principal, policy.ActionDeleteSecret, p); err != nil {
		return err
	}
	if err := s.keys.WithRootKey(func([]byte) error {
		return s.repo.Destroy(ctx, p, version)
	}); err != nil {
		return err
	}
	return s.recordAudit(ctx, audit.EventSecretDelete, principal, policy.ActionDeleteSecret, p, audit.OutcomeSuccess)
}

func (s *Service) authorize(ctx context.Context, principal policy.EntityRef, action, p string) error {
	if s.authz == nil {
		return ErrUnauthorized
	}
	dec, err := s.authz.Authorize(ctx, policy.Request{
		Principal: principal,
		Action:    action,
		Resource:  policy.EntityRef{Type: policy.ResourceSecret, ID: p},
	})
	if err != nil || !dec.Allowed {
		return ErrUnauthorized
	}
	return nil
}

func (s *Service) recordAudit(ctx context.Context, eventType string, principal policy.EntityRef, action, p, outcome string) error {
	if s.auditor == nil {
		return nil
	}
	if err := s.auditor.Record(ctx, audit.Event{
		EventType:   eventType,
		PrincipalID: principal.Type + ":" + principal.ID,
		Action:      action,
		Resource:    policy.ResourceSecret + ":" + p,
		Outcome:     outcome,
	}); err != nil {
		return ErrAuditFailed
	}
	return nil
}

func kvAAD(p string, version uint64) []byte {
	return []byte(fmt.Sprintf("aether:kv:v2:%s:%d", p, version))
}
