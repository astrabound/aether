package api

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/astrabound/aether/internal/auth"
	"github.com/astrabound/aether/internal/core/namespace"
	"github.com/astrabound/aether/internal/kv"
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

// TLSConfig loads a TLS certificate/key pair and enforces TLS 1.2+ (preferring TLS 1.3).
func TLSConfig(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("api: both TLS cert and key files are required")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("api: load TLS key pair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// ServerOptions configures optional security middleware on the HTTP server.
type ServerOptions struct {
	TLSConfig   *tls.Config
	RateLimiter *RateLimiter
	OIDC        *auth.OIDCProvider
	KV          *kv.Service
	Namespaces  *namespace.Manager
}

// NewServer constructs a hardened *http.Server with timeouts, header limits,
// request IDs, security headers, rate limiting, and sealed-state enforcement.
func NewServer(addr string, logger *slog.Logger, v StatusProvider, opts ...ServerOptions) *http.Server {
	var opt ServerOptions
	if len(opts) > 0 {
		opt = opts[0]
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/health", handleHealth(logger, v))

	if opt.OIDC != nil {
		mux.HandleFunc("GET /v1/auth/oidc/login", handleOIDCLogin(opt.OIDC))
		mux.HandleFunc("GET /v1/auth/oidc/callback", handleOIDCCallback(opt.OIDC, opt.TLSConfig != nil))
		mux.HandleFunc("POST /v1/auth/logout", handleLogout(opt.OIDC))
	}

	if opt.KV != nil && opt.OIDC != nil {
		mux.Handle("GET /v1/kv/data/{path...}", AuthMiddleware(opt.OIDC, handleKVGet(opt.KV)))
		mux.Handle("PUT /v1/kv/data/{path...}", AuthMiddleware(opt.OIDC, MaxBodySizeMiddleware(1<<20, handleKVPut(opt.KV))))
	}

	var handler http.Handler = SealedMiddleware(v, mux)
	handler = NamespaceMiddleware(opt.Namespaces, handler)
	if opt.RateLimiter != nil {
		handler = opt.RateLimiter.Middleware(handler)
	}
	handler = SecurityHeadersMiddleware(opt.TLSConfig != nil, handler)
	handler = RequestIDMiddleware(handler)

	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         opt.TLSConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10, // 64 KiB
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
			WriteError(w, r, http.StatusServiceUnavailable, "vault_sealed", "Vault is sealed")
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
			logger.Error("failed to encode health response",
				slog.String("request_id", RequestIDFromContext(r.Context())),
				slog.String("error", err.Error()),
			)
		}
	}
}

func handleOIDCLogin(p *auth.OIDCProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authURL, state, err := p.StartLogin()
		if err != nil {
			WriteError(w, r, http.StatusInternalServerError, "oidc_error", "Failed to start OIDC login")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"auth_url": authURL, "state": state})
	}
}

func handleOIDCCallback(p *auth.OIDCProvider, isTLS bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := p.HandleCallback(r.Context(), r.URL.Query().Get("state"), r.URL.Query().Get("code"))
		if err != nil {
			WriteError(w, r, http.StatusUnauthorized, "oidc_failed", "OIDC authentication failed")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "aether_session",
			Value:    sess.ID,
			Path:     "/",
			HttpOnly: true,
			Secure:   isTLS,
			SameSite: http.SameSiteLaxMode,
			Expires:  sess.ExpiresAt,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id": sess.ID,
			"expires_at": sess.ExpiresAt,
		})
	}
}

func handleLogout(p *auth.OIDCProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.Logout(r)
		http.SetCookie(w, &http.Cookie{
			Name:     "aether_session",
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
		})
		w.WriteHeader(http.StatusNoContent)
	}
}

func handleKVGet(svc *kv.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, _ := IdentityFromContext(r.Context())
		var ver uint64
		if vStr := r.URL.Query().Get("version"); vStr != "" {
			v, err := strconv.ParseUint(vStr, 10, 64)
			if err != nil {
				WriteError(w, r, http.StatusBadRequest, "invalid_version", "Invalid version parameter")
				return
			}
			ver = v
		}
		sec, err := svc.Get(r.Context(), principal, r.PathValue("path"), ver)
		if err != nil {
			WriteError(w, r, http.StatusForbidden, "kv_error", "Unable to read secret")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":     sec.Path,
			"version":  sec.Version,
			"data":     sec.Data,
			"metadata": sec.Metadata,
		})
	}
}

func handleKVPut(svc *kv.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, _ := IdentityFromContext(r.Context())
		var body struct {
			Data []byte  `json:"data"`
			CAS  *uint64 `json:"cas,omitempty"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			WriteError(w, r, http.StatusBadRequest, "invalid_request", "Invalid JSON body")
			return
		}
		meta, err := svc.Put(r.Context(), principal, r.PathValue("path"), body.Data, body.CAS, nil)
		if err != nil {
			WriteError(w, r, http.StatusForbidden, "kv_error", "Unable to write secret")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meta)
	}
}
