// Package transport hides where S1 lives behind one interface. Phase 1 supports
// only the local (in-process) transport; grpc is config-selectable but wired in
// Phase 3. S0 code above this interface is transport-agnostic.
package transport

import (
	"context"
	"fmt"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
)

// Verdicter is the S0->S1 seam: send an InterceptRequest, get a Verdict.
type Verdicter interface {
	Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error)
}

// New selects the transport from config. In Phase 1, local mode returns the
// provided in-process engine directly; grpc mode is not yet implemented.
func New(cfg config.Config, local Verdicter) (Verdicter, error) {
	switch cfg.Transport.Mode {
	case config.ModeLocal:
		if local == nil {
			return nil, fmt.Errorf("transport: local mode requires an in-process engine")
		}
		return local, nil
	case config.ModeGRPC:
		return nil, fmt.Errorf("transport: grpc mode not implemented in this build (Phase 3)")
	default:
		return nil, fmt.Errorf("transport: unknown mode %q", cfg.Transport.Mode)
	}
}
