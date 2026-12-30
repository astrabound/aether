package config

import (
	"os"
	"strings"
)

const (
	DefaultAddress = "127.0.0.1:14009"
	DefaultDBPath  = "aether.db"
)

// Config holds runtime configuration for the Aether server.
type Config struct {
	Address string
	DBPath  string
}

// Load reads configuration from environment variables with safe defaults.
func Load() Config {
	return LoadFrom(os.LookupEnv)
}

// LoadFrom reads configuration using the provided lookup function,
// making environment-based configuration deterministic to test.
func LoadFrom(lookup func(string) (string, bool)) Config {
	cfg := Config{
		Address: DefaultAddress,
		DBPath:  DefaultDBPath,
	}

	if v, ok := lookup("AETHER_ADDRESS"); ok {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cfg.Address = trimmed
		}
	}

	if v, ok := lookup("AETHER_DB_PATH"); ok {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cfg.DBPath = trimmed
		}
	}

	return cfg
}
