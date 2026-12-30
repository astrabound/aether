package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// HealthResponse represents the response from GET /v1/sys/health.
//
// NOTE: These values are temporary placeholders for Phase 0 Milestone 0.1.
// Actual vault lifecycle state (initialization and seal status) will be
// implemented in Phase 1.
type HealthResponse struct {
	Status      string `json:"status"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
}

// NewServer constructs an *http.Server with safe timeouts and registered routes.
func NewServer(addr string, logger *slog.Logger) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/health", handleHealth(logger))

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func handleHealth(logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		resp := HealthResponse{
			Status:      "development",
			Initialized: false,
			Sealed:      true,
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			logger.Error("failed to encode health response", slog.String("error", err.Error()))
		}
	}
}
