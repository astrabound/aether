package auth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/astrabound/aether/internal/audit"
	"github.com/astrabound/aether/internal/policy"
)

// K8sConfig configures Kubernetes ServiceAccount JWT authentication.
type K8sConfig struct {
	TokenReviewURL         string
	ReviewerToken          string
	CABundlePEM            []byte
	AllowedAudiences       []string
	AllowedNamespaces      []string
	AllowedServiceAccounts []string
	SessionDuration        time.Duration
}

// K8sAuthenticator verifies Kubernetes ServiceAccount JWTs via TokenReview.
type K8sAuthenticator struct {
	cfg        K8sConfig
	httpClient *http.Client
	sessions   *SessionStore
	auditor    audit.Service
}

// NewK8sAuthenticator constructs a K8sAuthenticator.
func NewK8sAuthenticator(cfg K8sConfig, sessions *SessionStore, auditor audit.Service) (*K8sAuthenticator, error) {
	if cfg.TokenReviewURL == "" || cfg.SessionDuration <= 0 {
		return nil, ErrInvalidConfig
	}
	if sessions == nil {
		sessions = NewSessionStore()
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(cfg.CABundlePEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(cfg.CABundlePEM) {
			return nil, ErrInvalidConfig
		}
		tlsCfg.RootCAs = pool
	}

	return &K8sAuthenticator{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sessions: sessions,
		auditor:  auditor,
	}, nil
}

type tokenReviewRequest struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		Token     string   `json:"token"`
		Audiences []string `json:"audiences,omitempty"`
	} `json:"spec"`
}

type tokenReviewResponse struct {
	Status struct {
		Authenticated bool `json:"authenticated"`
		User          struct {
			Username string `json:"username"`
		} `json:"user"`
		Audiences []string `json:"audiences"`
	} `json:"status"`
}

// Login validates a Kubernetes ServiceAccount JWT via TokenReview and issues a Session.
func (k *K8sAuthenticator) Login(ctx context.Context, jwt string) (Session, error) {
	if strings.TrimSpace(jwt) == "" {
		return Session{}, ErrTokenVerification
	}

	var reqBody tokenReviewRequest
	reqBody.APIVersion = "authentication.k8s.io/v1"
	reqBody.Kind = "TokenReview"
	reqBody.Spec.Token = jwt
	reqBody.Spec.Audiences = k.cfg.AllowedAudiences

	raw, err := json.Marshal(reqBody)
	if err != nil {
		return Session{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.cfg.TokenReviewURL, bytes.NewReader(raw))
	if err != nil {
		return Session{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if k.cfg.ReviewerToken != "" {
		req.Header.Set("Authorization", "Bearer "+k.cfg.ReviewerToken)
	}

	resp, err := k.httpClient.Do(req)
	if err != nil {
		k.recordAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, fmt.Errorf("auth: k8s tokenreview: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		k.recordAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Session{}, err
	}

	var tr tokenReviewResponse
	if err := json.Unmarshal(body, &tr); err != nil || !tr.Status.Authenticated {
		k.recordAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	ns, sa, err := parseServiceAccountUsername(tr.Status.User.Username)
	if err != nil {
		k.recordAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	if len(k.cfg.AllowedNamespaces) > 0 && !slices.Contains(k.cfg.AllowedNamespaces, ns) {
		k.recordAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}
	if len(k.cfg.AllowedServiceAccounts) > 0 && !slices.Contains(k.cfg.AllowedServiceAccounts, sa) {
		k.recordAudit(ctx, "", audit.OutcomeFailure)
		return Session{}, ErrTokenVerification
	}

	principal := policy.EntityRef{
		Type: policy.PrincipalWorkload,
		ID:   ns + "/" + sa,
	}

	sess, err := k.sessions.Create(principal, k.cfg.SessionDuration)
	if err != nil {
		return Session{}, err
	}
	k.recordAudit(ctx, principal.Type+":"+principal.ID, audit.OutcomeSuccess)
	return sess, nil
}

// Verify implements api.IdentityVerifier for Kubernetes-authenticated sessions.
func (k *K8sAuthenticator) Verify(r *http.Request) (policy.EntityRef, error) {
	id := extractSessionID(r)
	if id == "" {
		return policy.EntityRef{}, ErrSessionNotFound
	}
	sess, err := k.sessions.Get(id)
	if err != nil {
		return policy.EntityRef{}, err
	}
	return sess.Principal, nil
}

func parseServiceAccountUsername(username string) (string, string, error) {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(username, prefix) {
		return "", "", errors.New("not a serviceaccount")
	}
	parts := strings.Split(strings.TrimPrefix(username, prefix), ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid serviceaccount format")
	}
	return parts[0], parts[1], nil
}

func (k *K8sAuthenticator) recordAudit(ctx context.Context, principalID, outcome string) {
	if k.auditor == nil {
		return
	}
	evType := audit.EventAuthSuccess
	if outcome != audit.OutcomeSuccess {
		evType = audit.EventAuthFailure
	}
	_ = k.auditor.Record(ctx, audit.Event{
		EventType:   evType,
		PrincipalID: principalID,
		Action:      "k8s_login",
		Resource:    "vault:auth",
		Outcome:     outcome,
	})
}
