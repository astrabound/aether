package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthEndpoint(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer("127.0.0.1:0", logger)

	req := httptest.NewRequest(http.MethodGet, "/v1/sys/health", nil)
	rec := httptest.NewRecorder()

	srv.Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected Content-Type application/json, got %q", ct)
	}

	var got HealthResponse
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if got.Status != "development" {
		t.Errorf("expected status %q, got %q", "development", got.Status)
	}
	if got.Initialized != false {
		t.Errorf("expected initialized=false, got %v", got.Initialized)
	}
	if got.Sealed != true {
		t.Errorf("expected sealed=true, got %v", got.Sealed)
	}
}
