package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	cfg := LoadFrom(func(string) (string, bool) {
		return "", false
	})

	if cfg.Address != DefaultAddress {
		t.Fatalf("expected default address %q, got %q", DefaultAddress, cfg.Address)
	}
	if cfg.DBPath != DefaultDBPath {
		t.Fatalf("expected default db path %q, got %q", DefaultDBPath, cfg.DBPath)
	}
}

func TestLoadOverrides(t *testing.T) {
	env := map[string]string{
		"AETHER_ADDRESS": "127.0.0.1:9000",
		"AETHER_DB_PATH": "/tmp/custom.db",
	}

	cfg := LoadFrom(func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	})

	if cfg.Address != "127.0.0.1:9000" {
		t.Fatalf("expected overridden address %q, got %q", "127.0.0.1:9000", cfg.Address)
	}
	if cfg.DBPath != "/tmp/custom.db" {
		t.Fatalf("expected overridden db path %q, got %q", "/tmp/custom.db", cfg.DBPath)
	}
}

func TestLoadBlankOverridesFallBackToDefaults(t *testing.T) {
	env := map[string]string{
		"AETHER_ADDRESS": "   ",
		"AETHER_DB_PATH": "",
	}

	cfg := LoadFrom(func(key string) (string, bool) {
		v, ok := env[key]
		return v, ok
	})

	if cfg.Address != DefaultAddress {
		t.Fatalf("expected default address %q, got %q", DefaultAddress, cfg.Address)
	}
	if cfg.DBPath != DefaultDBPath {
		t.Fatalf("expected default db path %q, got %q", DefaultDBPath, cfg.DBPath)
	}
}
