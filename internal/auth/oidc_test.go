package auth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/astrabound/aether/internal/auth"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type mockOIDCServer struct {
	srv     *httptest.Server
	privKey *rsa.PrivateKey
	kid     string
	nonce   string
	aud     string
	exp     time.Time
}

func newMockOIDCServer(t *testing.T) *mockOIDCServer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	m := &mockOIDCServer{
		privKey: priv,
		kid:     "test-kid-1",
		aud:     "aether-client",
		exp:     time.Now().Add(time.Hour),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 m.srv.URL,
			"authorization_endpoint": m.srv.URL + "/authorize",
			"token_endpoint":         m.srv.URL + "/token",
			"jwks_uri":               m.srv.URL + "/jwks",
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		jwk := jose.JSONWebKey{Key: &m.privKey.PublicKey, KeyID: m.kid, Algorithm: string(jose.RS256), Use: "sig"}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: m.privKey}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", m.kid))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		claims := map[string]any{
			"iss":   m.srv.URL,
			"sub":   "user-123",
			"aud":   m.aud,
			"exp":   m.exp.Unix(),
			"iat":   time.Now().Unix(),
			"nonce": m.nonce,
		}
		rawJWT, _ := jwt.Signed(sig).Claims(claims).Serialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access",
			"token_type":   "Bearer",
			"id_token":     rawJWT,
		})
	})

	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func TestOIDCConfigValidation(t *testing.T) {
	bad := auth.OIDCConfig{
		IssuerURL:       "http://example.com",
		ClientID:        "c1",
		RedirectURL:     "https://127.0.0.1/cb",
		SessionDuration: time.Minute,
	}
	if err := bad.Validate(); !errors.Is(err, auth.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for non-HTTPS non-loopback issuer, got %v", err)
	}
}

func TestOIDCLoginSessionAndErrors(t *testing.T) {
	ctx := context.Background()
	mock := newMockOIDCServer(t)

	p, err := auth.NewOIDCProvider(ctx, auth.OIDCConfig{
		IssuerURL:       mock.srv.URL,
		ClientID:        "aether-client",
		RedirectURL:     "http://127.0.0.1:8200/v1/auth/oidc/callback",
		SessionDuration: 5 * time.Minute,
	}, nil, nil)
	if err != nil {
		t.Fatalf("NewOIDCProvider: %v", err)
	}

	// Invalid state rejected.
	if _, err := p.HandleCallback(ctx, "wrong-state", "code"); !errors.Is(err, auth.ErrInvalidState) {
		t.Fatalf("expected ErrInvalidState, got %v", err)
	}

	// Start login and extract nonce from authURL.
	authURL, state, err := p.StartLogin()
	if err != nil || authURL == "" {
		t.Fatalf("StartLogin: %v", err)
	}
	// Parse nonce from URL query.
	u, _ := http.NewRequest(http.MethodGet, authURL, nil)
	mock.nonce = u.URL.Query().Get("nonce")

	sess, err := p.HandleCallback(ctx, state, "valid-code")
	if err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if sess.Principal.ID != mock.srv.URL+"|user-123" {
		t.Fatalf("unexpected principal ID: %s", sess.Principal.ID)
	}

	// Verify session via Bearer header.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+sess.ID)
	gotID, err := p.Verify(req)
	if err != nil || gotID.ID != sess.Principal.ID {
		t.Fatalf("Verify: got=%+v err=%v", gotID, err)
	}

	// Logout invalidates session.
	p.Logout(req)
	if _, err := p.Verify(req); !errors.Is(err, auth.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after logout, got %v", err)
	}
}
