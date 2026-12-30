package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/astrabound/aether/internal/vault"
)

type stubVault struct {
	status vault.Status
	err    error
}

func (s *stubVault) Status() vault.Status   { return s.status }
func (s *stubVault) RequireUnsealed() error { return s.err }

func TestHealthEndpoint(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer("127.0.0.1:0", logger, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()

	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var got HealthResponse
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if got.Status != "development" || got.Initialized != false || got.Sealed != true {
		t.Fatalf("unexpected health response: %+v", got)
	}
}

func TestSealedMiddleware(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	sv := &stubVault{
		status: vault.Status{State: vault.StateSealed, Initialized: true, Sealed: true},
		err:    vault.ErrSealed,
	}
	srv := NewServer("127.0.0.1:0", logger, sv)

	// Protected route must be rejected when sealed.
	req := httptest.NewRequest(http.MethodGet, "/v1/secret/data/foo", nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when sealed, got %d", rec.Code)
	}

	// Health endpoint must still be allowed when sealed.
	hReq := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	hRec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for health when sealed, got %d", hRec.Code)
	}
}
