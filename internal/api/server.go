package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/astrabound/aether/internal/vault"
)

// StatusProvider supplies the current vault lifecycle status.
type StatusProvider interface {
	Status() vault.Status
	RequireUnsealed() error
}

// HealthResponse represents the response from GET /v1/sys/health.
type HealthResponse struct {
	Status      string `json:"status"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
}

// NewServer constructs an *http.Server with safe timeouts, sealed-state
// enforcement, and registered routes.
func NewServer(addr string, logger *slog.Logger, v StatusProvider) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/health", handleHealth(logger, v))

	return &http.Server{
		Addr:              addr,
		Handler:           SealedMiddleware(v, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// SealedMiddleware enforces default-deny when the vault is sealed,
// explicitly allowing only health/status endpoints.
func SealedMiddleware(v StatusProvider, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/sys/health" {
			next.ServeHTTP(w, r)
			return
		}

		if v == nil || v.RequireUnsealed() != nil {
			http.Error(w, "vault is sealed", http.StatusServiceUnavailable)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func handleHealth(logger *slog.Logger, v StatusProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := vault.Status{
			State:       vault.StateUninitialized,
			Initialized: false,
			Sealed:      true,
		}
		if v != nil {
			st = v.Status()
		}

		resp := HealthResponse{
			Status:      "development",
			Initialized: st.Initialized,
			Sealed:      st.Sealed,
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			logger.Error("failed to encode health response", slog.String("error", err.Error()))
		}
	}
}
