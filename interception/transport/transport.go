// Package transport carries the S0<->S1 seam: an S0-side Client that satisfies
// the gateway's Verdicter, and an S1-side Server that hosts an Evaluator. Two
// carriers are selectable by config: shared_memory (default) and grpc.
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

// NewClient dials the S1 host per cfg.Mode.
func NewClient(cfg config.TransportConfig) (Client, error) {
	switch cfg.Mode {
	case config.ModeSharedMemory:
		return newSHMClient(cfg.SharedMemory)
	case config.ModeGRPC:
		return newGRPCClient(cfg.GRPC)
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Mode)
	}
}

// Serve hosts e for S0 clients per cfg.Mode. maxBody is the largest request
// body the surfaces will forward (gateway.max_body_bytes); the gRPC carrier
// sizes its receive limit from it so switching transports does not silently
// reject bodies the HTTP surfaces accept.
func Serve(cfg config.TransportConfig, maxBody int64, e Evaluator) (Server, error) {
	if e == nil {
		return nil, fmt.Errorf("transport: nil evaluator")
	}
	switch cfg.Mode {
	case config.ModeSharedMemory:
		return serveSHM(cfg.SharedMemory, e)
	case config.ModeGRPC:
		return serveGRPC(cfg.GRPC, maxBody, e)
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Mode)
	}
}
