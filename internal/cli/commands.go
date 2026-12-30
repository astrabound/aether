package cli

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"github.com/astrabound/aether/pkg/client"
)

// Version can be overridden at build time via -ldflags.
var Version = "dev"

type versionInfo struct {
	Version   string `json:"version"`
	GoVersion string `json:"go_version"`
	Revision  string `json:"revision,omitempty"`
}

func runVersion(cfg Config, stdout io.Writer) int {
	info := versionInfo{
		Version:   Version,
		GoVersion: runtime.Version(),
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				info.Revision = s.Value[:7]
				break
			}
		}
	}

	if cfg.Output == "json" {
		_ = writeJSON(stdout, info)
		return ExitOK
	}

	fmt.Fprintf(stdout, "aetherctl %s (%s)\n", info.Version, info.GoVersion)
	return ExitOK
}

func runStatus(ctx context.Context, cfg Config, stdout, stderr io.Writer) int {
	c, err := client.New(client.Config{
		Address:    cfg.Addr,
		CACertPath: cfg.CACert,
		Timeout:    cfg.Timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}

	h, _, err := c.Health(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}

	if cfg.Output == "json" {
		_ = writeJSON(stdout, h)
		return ExitOK
	}

	writeStatusTable(stdout, h)
	return ExitOK
}

func runHealth(ctx context.Context, cfg Config, stdout, stderr io.Writer) int {
	c, err := client.New(client.Config{
		Address:    cfg.Addr,
		CACertPath: cfg.CACert,
		Timeout:    cfg.Timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUnhealthy
	}

	h, _, err := c.Health(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUnhealthy
	}

	if cfg.Output == "json" {
		_ = writeJSON(stdout, h)
		return ExitOK
	}

	writeStatusTable(stdout, h)
	return ExitOK
}
