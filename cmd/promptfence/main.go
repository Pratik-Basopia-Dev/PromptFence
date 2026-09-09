// Command promptfence runs the S0 loopback gateway (Phase 1). It loads config,
// builds the in-process engine + transport + gateway, and serves on the
// configured loopback address.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/transport"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// run builds the server from args and serves until ListenAndServe returns.
func run(args []string) error {
	srv, cfg, err := buildServer(args)
	if err != nil {
		return err
	}
	log.Printf("PromptFence S0 gateway listening on %s -> %s (transport: %s)",
		cfg.Gateway.Listen, cfg.Gateway.Upstream, cfg.Transport.Mode)
	return srv.ListenAndServe()
}

// buildServer parses flags, loads config, and wires engine -> transport ->
// gateway into an http.Server. It does not start listening.
func buildServer(args []string) (*http.Server, config.Config, error) {
	fs := flag.NewFlagSet("promptfence", flag.ContinueOnError)
	configPath := fs.String("config", "promptfence.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return nil, config.Config{}, err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return nil, config.Config{}, fmt.Errorf("config: %w", err)
	}

	v, err := transport.New(cfg, engine.NewStub())
	if err != nil {
		return nil, config.Config{}, err
	}

	gw, err := gateway.New(cfg.Gateway, v)
	if err != nil {
		return nil, config.Config{}, err
	}

	srv := &http.Server{
		Addr:              cfg.Gateway.Listen,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv, cfg, nil
}
