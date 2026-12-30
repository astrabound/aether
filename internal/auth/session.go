package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/astrabound/aether/internal/policy"
)

// Session represents an authenticated human user session.
// No OIDC access, refresh, or ID tokens are persisted.
type Session struct {
	ID        string
	Principal policy.EntityRef
	ExpiresAt time.Time
}

// SessionStore manages short-lived, in-memory user sessions.
type SessionStore struct {
	mu       sync.RWMutex
	sessions map[string]Session
}

// NewSessionStore constructs an empty SessionStore.
func NewSessionStore() *SessionStore {
	return &SessionStore{
		sessions: make(map[string]Session),
	}
}

// Create generates a cryptographically random 256-bit session ID for principal.
func (s *SessionStore) Create(principal policy.EntityRef, ttl time.Duration) (Session, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return Session{}, err
	}
	sess := Session{
		ID:        hex.EncodeToString(b[:]),
		Principal: principal,
		ExpiresAt: time.Now().UTC().Add(ttl),
	}

	s.mu.Lock()
	s.sessions[sess.ID] = sess
	s.mu.Unlock()
	return sess, nil
}

// Get returns the session if it exists and has not expired.
func (s *SessionStore) Get(id string) (Session, error) {
	s.mu.RLock()
	sess, ok := s.sessions[id]
	s.mu.RUnlock()
	if !ok {
		return Session{}, ErrSessionNotFound
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		s.Delete(id)
		return Session{}, ErrSessionExpired
	}
	return sess, nil
}

// Delete invalidates a session.
func (s *SessionStore) Delete(id string) {
	s.mu.Lock()
	delete(s.sessions, id)
	s.mu.Unlock()
}
