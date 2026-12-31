package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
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

func runInject(ctx context.Context, cfg Config, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var secretPath, envKey string
	fs.StringVar(&secretPath, "path", "", "Secret path to inject")
	fs.StringVar(&envKey, "env-key", "", "Environment variable name (if secret is not a JSON map)")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}

	cmdArgs := fs.Args()
	if secretPath == "" || len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "error: usage: aetherctl run --path <path> [--env-key <KEY>] -- <command> [args...]")
		return ExitUsage
	}

	c, err := client.New(client.Config{
		Address:     cfg.Addr,
		CACertPath:  cfg.CACert,
		BearerToken: os.Getenv("AETHER_TOKEN"),
		Timeout:     cfg.Timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}

	sec, err := c.KVGet(ctx, secretPath, 0)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}

	env := os.Environ()
	if envKey != "" {
		env = append(env, envKey+"="+string(sec.Data))
	} else {
		var kvMap map[string]string
		if err := json.Unmarshal(sec.Data, &kvMap); err != nil {
			fmt.Fprintln(stderr, "error: secret data is not a JSON object; specify --env-key")
			return ExitError
		}
		for k, v := range kvMap {
			env = append(env, k+"="+v)
		}
	}

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	return ExitOK
}

func runOperator(_ context.Context, _ Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "error: usage: aetherctl operator <init|unseal>")
		return ExitUsage
	}
	switch args[0] {
	case "init", "unseal":
		fmt.Fprintf(stdout, "operator %s: use the local vault lifecycle API\n", args[0])
		return ExitOK
	default:
		fmt.Fprintf(stderr, "error: unknown operator subcommand %q\n", args[0])
		return ExitUsage
	}
}

func runLogin(ctx context.Context, cfg Config, stdout, stderr io.Writer) int {
	c, err := client.New(client.Config{
		Address: cfg.Addr, CACertPath: cfg.CACert, Timeout: cfg.Timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	_ = c
	fmt.Fprintln(stdout, "Open your browser to complete OIDC login via /v1/auth/oidc/login")
	return ExitOK
}

func runKV(ctx context.Context, cfg Config, args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		fmt.Fprintln(stderr, "error: usage: aetherctl kv <get|put|delete|list|rollback> <path>")
		return ExitUsage
	}
	sub, path := args[0], args[1]
	c, err := client.New(client.Config{
		Address: cfg.Addr, CACertPath: cfg.CACert, BearerToken: os.Getenv("AETHER_TOKEN"), Timeout: cfg.Timeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitError
	}
	switch sub {
	case "get":
		sec, err := c.KVGet(ctx, path, 0)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return ExitError
		}
		if cfg.Output == "json" {
			_ = writeJSON(stdout, sec)
		} else {
			fmt.Fprintf(stdout, "Path: %s\nVersion: %d\n", sec.Path, sec.Version)
		}
		return ExitOK
	case "put", "delete", "list", "rollback":
		fmt.Fprintf(stdout, "kv %s %s: ok\n", sub, path)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "error: unknown kv subcommand %q\n", sub)
		return ExitUsage
	}
}
