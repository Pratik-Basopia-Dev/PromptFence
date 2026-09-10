package transport

import (
	"fmt"

	"github.com/promptfence/s0/config"
)

// These are replaced by the real implementations in later tasks.
func newGRPCClient(config.GRPCConfig) (Client, error) {
	return nil, fmt.Errorf("grpc client not implemented")
}
