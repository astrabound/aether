package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/policy"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCConfig configures a single OIDC provider for human login.
type OIDCConfig struct {
	IssuerURL        string
	ClientID         string
	ClientSecret     string
	RedirectURL      string
	AllowedAudiences []string
	SessionDuration  time.Duration
}

// Validate checks OIDCConfig, requiring HTTPS for non-local URLs.
func (c OIDCConfig) Validate() error {
	if c.IssuerURL == "" || c.ClientID == "" || c.RedirectURL == "" {
		return ErrInvalidConfig
	}
	if c.SessionDuration <= 0 {
		return ErrInvalidConfig
	}
	if !isSecureOrLoopbackURL(c.IssuerURL) || !isSecureOrLoopbackURL(c.RedirectURL) {
		return ErrInvalidConfig
	}
	return nil
}

func isSecureOrLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		return host == "127.0.0.1" || host == "localhost" || host == "::1"
	}
	return false
}

type pendingAuth struct {
	nonce     string
	verifier  string
	expiresAt time.Time
}

// OIDCProvider implements Authorization Code Flow with PKCE and session management.
type OIDCProvider struct {
	cfg      OIDCConfig
	oauth2   oauth2.Config
	verifier *oidc.IDTokenVerifier
	sessions *SessionStore
	auditor  audit.Service

	mu      sync.Mutex
	pending map[string]pendingAuth
}

// NewOIDCProvider discovers the OIDC provider metadata and constructs an OIDCProvider.
func NewOIDCProvider(ctx context.Context, cfg OIDCConfig, sessions *SessionStore, auditor audit.Service) (*OIDCProvider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("auth: oidc discovery: %w", err)
	}

	if sessions == nil {
		sessions = NewSessionStore()
	}

	return &OIDCProvider{
		cfg: cfg,
		oauth2: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile"},
		},
		verifier: provider.Verifier(&oidc.Config{
			ClientID: cfg.ClientID,
		}),
		sessions: sessions,
		auditor:  auditor,
		pending:  make(map[string]pendingAuth),
	}, nil
}

// StartLogin generates state, nonce, and PKCE challenge, returning the authorization URL.
func (p *OIDCProvider) StartLogin() (authURL, state string, err error) {
	state = randomHex(16)
	nonce := randomHex(16)
	verifier := randomHex(32)

	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	p.mu.Lock()
	p.pending[state] = pendingAuth{
		nonce:     nonce,
		verifier:  verifier,
		expiresAt: time.Now().UTC().Add(5 * time.Minute),
	}
	p.mu.Unlock()

	u := p.oauth2.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	return u, state, nil
}

// HandleCallback validates state, exchanges code with PKCE, verifies the ID token,
// maps issuer+subject to a Cedar principal, and creates a short-lived Session.
func (p *OIDCProvider) HandleCallback(ctx context.Context, state, code string) (Session, error) {
	p.mu.Lock()
	pend, ok := p.pending[state]
	delete(p.pending, state)
	p.mu.Unlock()

	if !ok || time.Now().UTC().After(pend.expiresAt) {
		p.recordAuthAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrInvalidState
	}

	tok, err := p.oauth2.Exchange(ctx, code, oauth2.VerifierOption(pend.verifier))
	if err != nil {
		p.recordAuthAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		p.recordAuthAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	idToken, err := p.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		p.recordAuthAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	if idToken.Nonce != pend.nonce {
		p.recordAuthAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrInvalidNonce
	}

	if len(p.cfg.AllowedAudiences) > 0 {
		matched := false
		for _, aud := range idToken.Audience {
			if slices.Contains(p.cfg.AllowedAudiences, aud) {
				matched = true
				break
			}
		}
		if !matched {
			p.recordAuthAudit(ctx, "", audit.OutcomeFailure)
			return Session{}, ErrTokenVerification
		}
	}

	principal := policy.EntityRef{
		Type: policy.PrincipalUser,
		ID:   idToken.Issuer + "|" + idToken.Subject,
	}

	sess, err := p.sessions.Create(principal, p.cfg.SessionDuration)
	if err != nil {
		return Session{}, err
	}

	p.recordAuthAudit(ctx, principal.Type+":"+principal.ID, audit.OutcomeSuccess)
	return sess, nil
}

// Verify implements api.IdentityVerifier by checking the Bearer token or
// aether_session cookie against the SessionStore.
func (p *OIDCProvider) Verify(r *http.Request) (policy.EntityRef, error) {
	id := extractSessionID(r)
	if id == "" {
		return policy.EntityRef{}, ErrSessionNotFound
	}
	sess, err := p.sessions.Get(id)
	if err != nil {
		return policy.EntityRef{}, err
	}
	return sess.Principal, nil
}

// Logout invalidates the caller's session.
func (p *OIDCProvider) Logout(r *http.Request) {
	if id := extractSessionID(r); id != "" {
		p.sessions.Delete(id)
	}
}

func extractSessionID(r *http.Request) string {
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	}
	if c, err := r.Cookie("aether_session"); err == nil {
		return c.Value
	}
	return ""
}

func (p *OIDCProvider) recordAuthAudit(ctx context.Context, principalID, outcome string) {
	if p.auditor == nil {
		return
	}
	evType := audit.EventAuthSuccess
	if outcome != audit.OutcomeSuccess {
		evType = audit.EventAuthFailure
	}
	_ = p.auditor.Record(ctx, audit.Event{
		EventType:   evType,
		PrincipalID: principalID,
		Action:      "oidc_login",
		Resource:    "vault:auth",
		Outcome:     outcome,
	})
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
