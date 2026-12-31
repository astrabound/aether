package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const DefaultMaxBodyBytes int64 = 1 << 20 // 1 MiB

// HealthResponse mirrors GET /v1/sys/health.
type HealthResponse struct {
	Status      string `json:"status"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
}

// Config configures the Aether HTTP client.
type Config struct {
	Address      string
	CACertPath   string
	BearerToken  string
	Timeout      time.Duration
	MaxBodyBytes int64
}

// Client is a secure, context-aware HTTP client for Aether Vault.
type Client struct {
	baseURL      string
	bearerToken  string
	httpClient   *http.Client
	maxBodyBytes int64
}

// New constructs a Client, validating the target URL, timeout, and optional CA cert.
// TLS certificate verification is always enabled.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Address))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("client: invalid server address")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("client: address scheme must be http or https")
	}

	if cfg.Timeout <= 0 {
		return nil, errors.New("client: timeout must be positive")
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if cfg.CACertPath != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("client: read CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("client: invalid CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}

	tr := &http.Transport{
		TLSClientConfig: tlsCfg,
	}

	return &Client{
		baseURL:      strings.TrimRight(u.String(), "/"),
		bearerToken:  cfg.BearerToken,
		maxBodyBytes: maxBody,
		httpClient: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// Health queries GET /v1/sys/health and returns the decoded response and X-Request-ID.
func (c *Client) Health(ctx context.Context) (HealthResponse, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/sys/health", nil)
	if err != nil {
		return HealthResponse{}, "", fmt.Errorf("client: build request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return HealthResponse{}, "", fmt.Errorf("client: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	reqID := resp.Header.Get("X-Request-ID")

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes+1))
	if err != nil {
		return HealthResponse{}, reqID, fmt.Errorf("client: read response: %w", err)
	}
	if int64(len(body)) > c.maxBodyBytes {
		return HealthResponse{}, reqID, errors.New("client: response body exceeds size limit")
	}

	if resp.StatusCode != http.StatusOK {
		return HealthResponse{}, reqID, fmt.Errorf("client: unexpected status %d", resp.StatusCode)
	}

	var out HealthResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return HealthResponse{}, reqID, fmt.Errorf("client: decode health response: %w", err)
	}
	return out, reqID, nil
}

// KVGetResponse represents the JSON payload returned by GET /v1/kv/data/{path}.
type KVGetResponse struct {
	Path    string `json:"path"`
	Version uint64 `json:"version"`
	Data    []byte `json:"data"`
}

// KVGet fetches a secret from GET /v1/kv/data/{path}.
func (c *Client) KVGet(ctx context.Context, secretPath string, version uint64) (KVGetResponse, error) {
	u := c.baseURL + "/v1/kv/data/" + strings.TrimLeft(secretPath, "/")
	if version > 0 {
		u += fmt.Sprintf("?version=%d", version)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return KVGetResponse{}, fmt.Errorf("client: build request: %w", err)
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return KVGetResponse{}, fmt.Errorf("client: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes+1))
	if err != nil {
		return KVGetResponse{}, fmt.Errorf("client: read response: %w", err)
	}
	if int64(len(body)) > c.maxBodyBytes {
		return KVGetResponse{}, errors.New("client: response body exceeds size limit")
	}
	if resp.StatusCode != http.StatusOK {
		return KVGetResponse{}, fmt.Errorf("client: unexpected status %d", resp.StatusCode)
	}

	var out KVGetResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return KVGetResponse{}, fmt.Errorf("client: decode kv response: %w", err)
	}
	return out, nil
}
