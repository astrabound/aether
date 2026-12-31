package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/core/namespace"
	"github.com/astrabound/aether/internal/policy"
)

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota
	ctxKeyIdentity
	ctxKeyNamespace
)

// RequestIDFromContext returns the generated request ID from ctx, if present.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

// IdentityFromContext returns the verified principal identity from ctx, if present.
func IdentityFromContext(ctx context.Context) (policy.EntityRef, bool) {
	v, ok := ctx.Value(ctxKeyIdentity).(policy.EntityRef)
	return v, ok
}

// WithIdentity attaches a verified principal identity to ctx.
func WithIdentity(ctx context.Context, id policy.EntityRef) context.Context {
	return context.WithValue(ctx, ctxKeyIdentity, id)
}

// NamespaceFromContext returns the resolved tenant namespace from ctx (default "root").
func NamespaceFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyNamespace).(string); ok && v != "" {
		return v
	}
	return "root"
}

// NamespaceMiddleware resolves X-Aether-Namespace (defaulting to "root") and
// verifies non-root namespaces exist and are not destroyed.
func NamespaceMiddleware(nsMgr *namespace.Manager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.Header.Get("X-Aether-Namespace")
		if ns == "" {
			ns = "root"
		}
		if nsMgr != nil && ns != "root" {
			rec, err := nsMgr.Get(r.Context(), ns)
			if err != nil {
				WriteError(w, r, http.StatusNotFound, "namespace_not_found", "Namespace not found")
				return
			}
			if rec.Destroyed {
				WriteError(w, r, http.StatusForbidden, "namespace_destroyed", "Namespace is destroyed")
				return
			}
		}
		ctx := context.WithValue(r.Context(), ctxKeyNamespace, ns)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequestIDMiddleware generates a fresh 128-bit request ID for every request,
// ignoring any client-supplied X-Request-ID header.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b [16]byte
		_, _ = rand.Read(b[:])
		reqID := hex.EncodeToString(b[:])

		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// SecurityHeadersMiddleware sets API-appropriate security headers.
// HSTS is added only when isTLS is true.
func SecurityHeadersMiddleware(isTLS bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if isTLS {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// MaxBodySizeMiddleware bounds request body size and returns HTTP 413 if exceeded.
func MaxBodySizeMiddleware(maxBytes int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBytes {
			WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "Request body too large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

// RateLimiter implements a bounded, per-IP fixed-window rate limiter.
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	maxKeys int
	clients map[string]*rateEntry
}

type rateEntry struct {
	count   int
	resetAt time.Time
}

// NewRateLimiter constructs a RateLimiter allowing limit requests per window
// per remote IP, capping tracked IPs at maxKeys to bound memory.
func NewRateLimiter(limit int, window time.Duration, maxKeys int) *RateLimiter {
	if maxKeys <= 0 {
		maxKeys = 10000
	}
	return &RateLimiter{
		limit:   limit,
		window:  window,
		maxKeys: maxKeys,
		clients: make(map[string]*rateEntry),
	}
}

// Allow reports whether a request from ip is within the rate limit.
func (rl *RateLimiter) Allow(ip string) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.clients) >= rl.maxKeys {
		for k, e := range rl.clients {
			if now.After(e.resetAt) {
				delete(rl.clients, k)
			}
		}
		if len(rl.clients) >= rl.maxKeys {
			return false
		}
	}

	e, ok := rl.clients[ip]
	if !ok || now.After(e.resetAt) {
		rl.clients[ip] = &rateEntry{count: 1, resetAt: now.Add(rl.window)}
		return true
	}
	if e.count >= rl.limit {
		return false
	}
	e.count++
	return true
}

// Middleware wraps next with rate limiting based on r.RemoteAddr (never trusting
// spoofable forwarding headers).
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.Context().Err(); err != nil {
			WriteError(w, r, http.StatusRequestTimeout, "request_canceled", "Request canceled")
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if !rl.Allow(host) {
			WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "Rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// IdentityVerifier verifies an incoming request and returns a trusted EntityRef.
type IdentityVerifier interface {
	Verify(r *http.Request) (policy.EntityRef, error)
}

// AuthMiddleware enforces authentication on protected routes.
// If verifier is nil or returns an error, the request is denied (401).
func AuthMiddleware(verifier IdentityVerifier, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if verifier == nil {
			WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "Authentication required")
			return
		}
		id, err := verifier.Verify(r)
		if err != nil || id.ID == "" || id.Type == "" {
			WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "Authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

// AuthorizeMiddleware enforces Cedar authorization and records audit events.
func AuthorizeMiddleware(authz policy.Authorizer, action string, resource policy.EntityRef, auditor audit.Service, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authz == nil {
			WriteError(w, r, http.StatusForbidden, "forbidden", "Access denied")
			return
		}
		principal, ok := IdentityFromContext(r.Context())
		if !ok {
			WriteError(w, r, http.StatusUnauthorized, "unauthenticated", "Authentication required")
			return
		}

		ns := NamespaceFromContext(r.Context())
		dec, err := authz.Authorize(r.Context(), policy.Request{
			Namespace: ns,
			Principal: principal,
			Action:    action,
			Resource:  resource,
		})

		outcome := audit.OutcomeDeny
		eventType := audit.EventAuthorizationDeny
		if err == nil && dec.Allowed {
			outcome = audit.OutcomeAllow
			eventType = audit.EventAuthorizationAllow
		}

		if auditor != nil {
			if aErr := auditor.Record(r.Context(), audit.Event{
				EventType:   eventType,
				PrincipalID: principal.Type + ":" + principal.ID,
				Action:      action,
				Resource:    resource.Type + ":" + resource.ID,
				Outcome:     outcome,
				RequestID:   RequestIDFromContext(r.Context()),
			}); aErr != nil {
				WriteError(w, r, http.StatusInternalServerError, "audit_failure", "Unable to record audit event")
				return
			}
		}

		if err != nil || !dec.Allowed {
			if errors.Is(err, policy.ErrVaultSealed) {
				WriteError(w, r, http.StatusServiceUnavailable, "vault_sealed", "Vault is sealed")
				return
			}
			WriteError(w, r, http.StatusForbidden, "forbidden", "Access denied")
			return
		}

		next.ServeHTTP(w, r)
	})
}
