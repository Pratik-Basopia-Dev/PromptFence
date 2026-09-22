// Package transport carries the S0<->S1 seam: an S0-side Client that satisfies
// the gateway's Verdicter, and an S1-side Server that hosts an Evaluator.
// Transport is shared memory over a Unix control socket.
package transport

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// ErrEvaluate is the content-free error the gateway maps to a 502. Concrete
// carriers wrap their low-level failures so no prompt/token bytes ever leak.
var ErrEvaluate = errors.New("transport: evaluate failed")

// Evaluator is the S1-side seam. engine.Stub satisfies it.
type Evaluator interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// Client is the S0-side handle. Its Evaluate signature matches gateway.Verdicter,
// so it is passed straight to gateway.New without transport importing gateway.
type Client interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
	io.Closer
}

// Server is a running S1 host.
type Server interface {
	io.Closer
}

// NewClient dials the S1 host.
func NewClient(cfg config.TransportConfig) (Client, error) {
	if cfg.Mode != config.ModeSharedMemory {
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Mode)
	}
	return newSHMClient(cfg.SharedMemory)
}

// Serve hosts e for S0 clients. maxBody is the largest request body the surfaces
// will forward (gateway.max_body_bytes); the transport uses it to validate the
// arena geometry at startup.
func Serve(cfg config.TransportConfig, maxBody int64, e Evaluator) (Server, error) {
	if e == nil {
		return nil, fmt.Errorf("transport: nil evaluator")
	}
	if cfg.Mode != config.ModeSharedMemory {
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Mode)
	}
	return serveSHM(cfg.SharedMemory, e)
}
