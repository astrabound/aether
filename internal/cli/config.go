package cli

import (
	"errors"
	"flag"
	"os"
	"strings"
	"time"
)

const (
	DefaultAddr    = "http://127.0.0.1:8200"
	DefaultTimeout = 10 * time.Second
	DefaultOutput  = "table"
)

// Config holds CLI configuration resolved from environment variables and flags.
type Config struct {
	Addr    string
	CACert  string
	Timeout time.Duration
	Output  string
}

func loadEnvConfig() (Config, error) {
	cfg := Config{
		Addr:    DefaultAddr,
		Timeout: DefaultTimeout,
		Output:  DefaultOutput,
	}

	if v := strings.TrimSpace(os.Getenv("AETHER_ADDR")); v != "" {
		cfg.Addr = v
	}
	if v := strings.TrimSpace(os.Getenv("AETHER_CACERT")); v != "" {
		cfg.CACert = v
	}
	if v := strings.TrimSpace(os.Getenv("AETHER_TIMEOUT")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, errors.New("invalid AETHER_TIMEOUT")
		}
		cfg.Timeout = d
	}
	if v := strings.TrimSpace(os.Getenv("AETHER_OUTPUT")); v != "" {
		cfg.Output = v
	}

	return cfg, nil
}

func (c Config) validate() error {
	if c.Output != "table" && c.Output != "json" {
		return errors.New("output format must be 'table' or 'json'")
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	return nil
}

func bindFlags(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.Addr, "addr", cfg.Addr, "Aether server address (env: AETHER_ADDR)")
	fs.StringVar(&cfg.CACert, "cacert", cfg.CACert, "Path to custom CA certificate (env: AETHER_CACERT)")
	fs.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "HTTP request timeout (env: AETHER_TIMEOUT)")
	fs.StringVar(&cfg.Output, "output", cfg.Output, "Output format: table or json (env: AETHER_OUTPUT)")
}
