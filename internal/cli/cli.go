package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
)

// Run executes the aetherctl CLI and returns an exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := loadEnvConfig()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	fs := flag.NewFlagSet("aetherctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	bindFlags(fs, &cfg)

	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}

	if err := cfg.validate(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return ExitUsage
	}

	rest := fs.Args()
	if len(rest) == 0 {
		printHelp(stdout)
		return ExitOK
	}

	switch rest[0] {
	case "version":
		return runVersion(cfg, stdout)
	case "status":
		return runStatus(ctx, cfg, stdout, stderr)
	case "health":
		return runHealth(ctx, cfg, stdout, stderr)
	case "run":
		return runInject(ctx, cfg, rest[1:], stderr)
	case "operator":
		return runOperator(ctx, cfg, rest[1:], stdout, stderr)
	case "login":
		return runLogin(ctx, cfg, stdout, stderr)
	case "kv":
		return runKV(ctx, cfg, rest[1:], stdout, stderr)
	case "help", "-h", "--help":
		printHelp(stdout)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n", rest[0])
		printHelp(stderr)
		return ExitUsage
	}
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage: aetherctl [flags] <command>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  status    Display vault initialization and seal status")
	fmt.Fprintln(w, "  health    Check server health")
	fmt.Fprintln(w, "  run       Inject secrets into a child process environment")
	fmt.Fprintln(w, "  version   Print CLI and Go version")
	fmt.Fprintln(w, "  help      Show this help message")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --addr     Aether server address (default: http://127.0.0.1:8200)")
	fmt.Fprintln(w, "  --cacert   Path to custom CA certificate")
	fmt.Fprintln(w, "  --timeout  HTTP request timeout (default: 10s)")
	fmt.Fprintln(w, "  --output   Output format: table or json (default: table)")
}
