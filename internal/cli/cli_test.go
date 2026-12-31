package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/astrabound/aether/pkg/client"
)

func TestHelpAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"help"}, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "Usage: aetherctl") {
		t.Fatalf("help: code=%d out=%q", code, out.String())
	}

	out.Reset()
	code = Run(context.Background(), []string{"version"}, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "aetherctl") {
		t.Fatalf("version: code=%d out=%q", code, out.String())
	}

	out.Reset()
	code = Run(context.Background(), []string{"--output", "json", "version"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("version json: code=%d", code)
	}
	var vi versionInfo
	if err := json.Unmarshal(out.Bytes(), &vi); err != nil {
		t.Fatalf("unmarshal version json: %v", err)
	}
}

func TestStatusAndHealthCommands(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", "req-123")
		_, _ = w.Write([]byte(`{"status":"development","initialized":false,"sealed":true}`))
	}))
	defer srv.Close()

	// Table output.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--addr", srv.URL, "status"}, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "Sealed:      true") {
		t.Fatalf("status table: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// JSON output.
	out.Reset()
	code = Run(context.Background(), []string{"--addr", srv.URL, "--output", "json", "health"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("health json: code=%d err=%q", code, errBuf.String())
	}
	var h client.HealthResponse
	if err := json.Unmarshal(out.Bytes(), &h); err != nil {
		t.Fatalf("decode health json: %v", err)
	}
	if h.Status != "development" || !h.Sealed {
		t.Fatalf("unexpected health: %+v", h)
	}
}

func TestValidationAndErrorExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer

	// Invalid output format.
	if code := Run(context.Background(), []string{"--output", "yaml", "version"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for invalid output, got %d", code)
	}

	// Invalid timeout.
	if code := Run(context.Background(), []string{"--timeout", "-1s", "version"}, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for negative timeout, got %d", code)
	}

	// Invalid address.
	if code := Run(context.Background(), []string{"--addr", "not-a-url", "status"}, &out, &errBuf); code != ExitError {
		t.Fatalf("expected ExitError for invalid addr, got %d", code)
	}

	// Unreachable server on health -> ExitUnhealthy.
	if code := Run(context.Background(), []string{"--addr", "http://127.0.0.1:1", "--timeout", "100ms", "health"}, &out, &errBuf); code != ExitUnhealthy {
		t.Fatalf("expected ExitUnhealthy for unreachable server, got %d", code)
	}
}

func TestTLSAndCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"development","initialized":true,"sealed":true}`))
	}))
	defer srv.Close()

	// Without custom CA, TLS verification must fail.
	var out, errBuf bytes.Buffer
	if code := Run(context.Background(), []string{"--addr", srv.URL, "status"}, &out, &errBuf); code != ExitError {
		t.Fatalf("expected TLS verification failure without CA, got code=%d", code)
	}

	// Write httptest server's leaf/CA cert to temp file.
	certPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"--addr", srv.URL, "--cacert", certPath, "status"}, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK with custom CA, got code=%d err=%q", code, errBuf.String())
	}
}

func TestResponseSizeLimitAndCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
	}))
	defer srv.Close()

	c, err := client.New(client.Config{
		Address:      srv.URL,
		Timeout:      5 * time.Second,
		MaxBodyBytes: 512,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	if _, _, err := c.Health(context.Background()); err == nil {
		t.Fatal("expected error when response exceeds MaxBodyBytes")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := c.Health(ctx); err == nil {
		t.Fatal("expected error on canceled context")
	}
}

func TestRunInjection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/kv/data/app/env" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.KVGetResponse{
			Path:    "app/env",
			Version: 1,
			Data:    []byte(`{"API_KEY":"injected-val"}`),
		})
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"--addr", srv.URL, "run", "--path", "app/env", "--", "go", "version"}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("expected ExitOK from run, got %d (err=%q)", code, errBuf.String())
	}
}
