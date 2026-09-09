// Command promptfence runs the S0 loopback gateway (Phase 1). It loads config,
// builds the in-process engine + transport + gateway, and serves on the
// configured loopback address.
package main

import (
	"flag"
	"log"
	"net/http"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/engine"
	"github.com/promptfence/s0/gateway"
	"github.com/promptfence/s0/transport"
)

func main() {
	configPath := flag.String("config", "promptfence.yaml", "path to config file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	v, err := transport.New(cfg, engine.NewStub())
	if err != nil {
		log.Fatalf("transport: %v", err)
	}

	gw, err := gateway.New(cfg.Gateway, v)
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}

	srv := &http.Server{
		Addr:              cfg.Gateway.Listen,
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("PromptFence S0 gateway listening on %s -> %s (transport: %s)",
		cfg.Gateway.Listen, cfg.Gateway.Upstream, cfg.Transport.Mode)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
