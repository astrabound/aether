package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/policy"
	"github.com/astrabound/aether/internal/vault"
)

type stubVault struct {
	status vault.Status
	err    error
}

func (s *stubVault) Status() vault.Status   { return s.status }
func (s *stubVault) RequireUnsealed() error { return s.err }

type stubVerifier struct {
	id  policy.EntityRef
	err error
}

func (s *stubVerifier) Verify(*http.Request) (policy.EntityRef, error) {
	return s.id, s.err
}

type stubAuthorizer struct {
	dec policy.Decision
	err error
}

func (s *stubAuthorizer) Authorize(context.Context, policy.Request) (policy.Decision, error) {
	return s.dec, s.err
}

type stubAuditor struct {
	err    error
	events []audit.Event
}

func (s *stubAuditor) Record(_ context.Context, ev audit.Event) error {
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, ev)
	return nil
}

func (s *stubAuditor) Verify(context.Context) (audit.VerificationResult, error) {
	return audit.VerificationResult{Valid: true}, nil
}

func TestHealthEndpointAndSecurityHeaders(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer("127.0.0.1:0", logger, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	req.Header.Set("X-Request-ID", "spoofed-client-id")
	rec := httptest.NewRecorder()

	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	reqID := rec.Header().Get("X-Request-ID")
	if reqID == "" || reqID == "spoofed-client-id" {
		t.Fatalf("expected freshly generated X-Request-ID, got %q", reqID)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing X-Content-Type-Options: nosniff")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing Cache-Control: no-store")
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("missing Referrer-Policy: no-referrer")
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS must not be set on non-TLS server")
	}

	var got HealthResponse
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Status != "development" || got.Initialized != false || got.Sealed != true {
		t.Fatalf("unexpected health response: %+v", got)
	}
}

func TestSecurityHeadersWithTLS(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer("127.0.0.1:0", logger, nil, ServerOptions{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)

	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS header when TLS is configured")
	}
}

func TestTLSConfigValidation(t *testing.T) {
	if _, err := TLSConfig("", ""); err == nil {
		t.Fatal("expected error for empty TLS paths")
	}
	if _, err := TLSConfig("nonexistent.crt", "nonexistent.key"); err == nil {
		t.Fatal("expected error for missing TLS files")
	}
}

func TestSealedMiddlewareAndSafeErrorResponse(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	sv := &stubVault{
		status: vault.Status{State: vault.StateSealed, Initialized: true, Sealed: true},
		err:    vault.ErrSealed,
	}
	srv := NewServer("127.0.0.1:0", logger, sv)

	req := httptest.NewRequest(http.MethodGet, "/v1/secret/data/foo", nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when sealed, got %d", rec.Code)
	}

	var errResp ErrorResponse
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if errResp.Error.Code != "vault_sealed" || errResp.RequestID == "" {
		t.Fatalf("unexpected error response: %+v", errResp)
	}
}

func TestMaxBodySizeMiddleware(t *testing.T) {
	h := RequestIDMiddleware(MaxBodySizeMiddleware(10, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader("this-is-way-too-large"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(2, time.Minute, 100)
	h := RequestIDMiddleware(rl.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("req %d: expected 200, got %d", i, rec.Code)
		}
	}

	// 3rd request exceeds limit.
	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec.Code)
	}
}

func TestAuthAndAuthorizeBoundaries(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Nil verifier denies by default (even if caller sends spoofed header).
	hUnauth := RequestIDMiddleware(AuthMiddleware(nil, okHandler))
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("X-Aether-Principal", "User:admin")
	rec := httptest.NewRecorder()
	hUnauth.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without verifier, got %d", rec.Code)
	}

	// Verified identity + Cedar deny -> 403.
	verifier := &stubVerifier{id: policy.EntityRef{Type: policy.PrincipalUser, ID: "alice"}}
	authzDeny := &stubAuthorizer{dec: policy.Decision{Allowed: false}}
	aud := &stubAuditor{}
	hDeny := RequestIDMiddleware(AuthMiddleware(verifier, AuthorizeMiddleware(authzDeny, policy.ActionReadSecret, policy.EntityRef{Type: policy.ResourceSecret, ID: "s1"}, aud, okHandler)))
	rec2 := httptest.NewRecorder()
	hDeny.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on Cedar deny, got %d", rec2.Code)
	}
	if len(aud.events) != 1 || aud.events[0].Outcome != audit.OutcomeDeny || aud.events[0].RequestID == "" {
		t.Fatalf("expected audited deny with request_id, got %+v", aud.events)
	}

	// Audit failure -> fail closed (500).
	authzAllow := &stubAuthorizer{dec: policy.Decision{Allowed: true}}
	audFail := &stubAuditor{err: errors.New("disk full")}
	hAudFail := RequestIDMiddleware(AuthMiddleware(verifier, AuthorizeMiddleware(authzAllow, policy.ActionReadSecret, policy.EntityRef{Type: policy.ResourceSecret, ID: "s1"}, audFail, okHandler)))
	rec3 := httptest.NewRecorder()
	hAudFail.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/protected", nil))
	if rec3.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on audit failure, got %d", rec3.Code)
	}
}

func TestConcurrentRequestsAndGracefulShutdown(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer("127.0.0.1:0", logger, nil)

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("expected 200, got %d", rec.Code)
			}
		}()
	}
	wg.Wait()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestNamespaceMiddlewareAndCedarBoundary(t *testing.T) {
	var seenNS string
	h := RequestIDMiddleware(NamespaceMiddleware(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenNS = NamespaceFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})))

	// Default namespace is "root".
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || seenNS != "root" {
		t.Fatalf("expected root namespace, got %q (code=%d)", seenNS, rec.Code)
	}

	// Explicit X-Aether-Namespace header propagates.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Aether-Namespace", "tenant-a")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK || seenNS != "tenant-a" {
		t.Fatalf("expected tenant-a namespace, got %q (code=%d)", seenNS, rec2.Code)
	}
}
