package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type config struct {
	proxy   string
	caCert  string
	noProxy string
}

func main() {
	if err := run(os.Args); err != nil {
		fmt.Fprintf(os.Stderr, "pfshim: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, childArgv, err := parseArgs(args)
	if err != nil {
		return err
	}

	// Build child environment
	env, stripped := buildEnv(os.Environ(), cfg.proxy, cfg.caCert, cfg.noProxy)
	if len(stripped) > 0 {
		fmt.Fprintf(os.Stderr, "pfshim: stripped %d NO_PROXY entr(y/ies) that would disable interception: %s\n",
			len(stripped), strings.Join(stripped, ","))
	}

	// Execute child
	return execChild(childArgv, env)
}

// parseArgs parses command-line arguments and returns config and child argv.
func parseArgs(args []string) (*config, []string, error) {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s [options] -- <command> [args...]\n", args[0])
		fmt.Fprintf(fs.Output(), "\nOptions:\n")
		fs.PrintDefaults()
	}

	cfg := &config{}
	fs.StringVar(&cfg.proxy, "proxy", "127.0.0.1:8080", "proxy address (host:port)")
	fs.StringVar(&cfg.caCert, "ca-cert", "", "CA certificate path (default: OS-specific)")
	fs.StringVar(&cfg.noProxy, "no-proxy", "", "comma-separated list of hosts to bypass proxy")

	// Parse flags up to "--"
	var childArgv []string
	for i := 1; i < len(args); i++ {
		if args[i] == "--" {
			childArgv = args[i+1:]
			if err := fs.Parse(args[1:i]); err != nil {
				return nil, nil, err
			}
			break
		}
	}

	if childArgv == nil {
		return nil, nil, errors.New("missing '--' separator before command")
	}

	if len(childArgv) == 0 {
		return nil, nil, errors.New("no command specified after '--'")
	}

	// Set default caCert if not provided
	if cfg.caCert == "" {
		cfg.caCert = filepath.Join(defaultCADir(), "ca-cert.pem")
	}

	return cfg, childArgv, nil
}
