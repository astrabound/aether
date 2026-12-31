package auth_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/astrabound/aether/internal/auth"
)

func TestK8sAuthenticator(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Spec struct {
				Token string `json:"token"`
			} `json:"spec"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		w.Header().Set("Content-Type", "application/json")
		if req.Spec.Token == "valid-jwt" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": map[string]any{
					"authenticated": true,
					"user":          map[string]any{"username": "system:serviceaccount:prod:api-svc"},
					"audiences":     []string{"aether"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": map[string]any{"authenticated": false},
		})
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	k8s, err := auth.NewK8sAuthenticator(auth.K8sConfig{
		TokenReviewURL:         srv.URL,
		CABundlePEM:            caPEM,
		AllowedAudiences:       []string{"aether"},
		AllowedNamespaces:      []string{"prod"},
		AllowedServiceAccounts: []string{"api-svc"},
		SessionDuration:        5 * time.Minute,
	}, nil, nil)
	if err != nil {
		t.Fatalf("NewK8sAuthenticator: %v", err)
	}

	ctx := context.Background()
	sess, err := k8s.Login(ctx, "valid-jwt")
	if err != nil {
		t.Fatalf("Login valid-jwt: %v", err)
	}
	if sess.Principal.ID != "prod/api-svc" {
		t.Fatalf("unexpected principal: %+v", sess.Principal)
	}

	if _, err := k8s.Login(ctx, "invalid-jwt"); !errors.Is(err, auth.ErrTokenVerification) {
		t.Fatalf("expected ErrTokenVerification, got %v", err)
	}
}
