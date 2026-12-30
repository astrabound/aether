package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{Address: "ftp://127.0.0.1:8200", Timeout: time.Second}); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	if _, err := New(Config{Address: "http://127.0.0.1:8200", Timeout: 0}); err == nil {
		t.Fatal("expected error for zero timeout")
	}

	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatalf("write bad.pem: %v", err)
	}
	if _, err := New(Config{Address: "https://127.0.0.1:8200", CACertPath: badCA, Timeout: time.Second}); err == nil {
		t.Fatal("expected error for invalid CA PEM")
	}
}

func TestHealthRequestIDAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-ID", "req-abc")
		if r.URL.Query().Get("fail") == "1" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"status":"development","initialized":true,"sealed":false}`))
	}))
	defer srv.Close()

	c, err := New(Config{Address: srv.URL, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	h, reqID, err := c.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if reqID != "req-abc" || !h.Initialized || h.Sealed {
		t.Fatalf("unexpected result: h=%+v reqID=%q", h, reqID)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/evil", http.StatusFound)
	}))
	defer srv.Close()

	c, err := New(Config{Address: srv.URL, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := c.Health(context.Background()); err == nil {
		t.Fatal("expected error on 302 redirect instead of following it")
	}
}
