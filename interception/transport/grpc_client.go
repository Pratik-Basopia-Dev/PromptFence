package transport

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/promptfence/s0/config"
	"github.com/promptfence/s0/model"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

type grpcClient struct {
	conn        *grpc.ClientConn
	stub        pb.S1Client
	token       string
	callTimeout time.Duration
}

func newGRPCClient(cfg config.GRPCConfig) (Client, error) {
	network, address, err := config.ParseAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	var opts []grpc.DialOption
	if cfg.TLS.Enabled {
		creds, err := clientCreds(cfg.TLS)
		if err != nil {
			return nil, err
		}
		opts = append(opts, grpc.WithTransportCredentials(creds))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	if network == "unix" {
		opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", addr)
		}))
	}
	if cfg.Keepalive() > 0 {
		opts = append(opts, grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: cfg.Keepalive(), PermitWithoutStream: true}))
	}
	// grpc.NewClient replaces the deprecated DialContext/WithBlock pair. It never
	// blocks, so the "passthrough" resolver keeps address handling identical to
	// DialContext's and waitReady below restores the semantics callers depend on:
	// NewClient must FAIL when S1 is not up yet, because pfcapture's dialS1 retry
	// loop (start in any order) is driven entirely by that error.
	conn, err := grpc.NewClient("passthrough:///"+address, opts...)
	if err != nil {
		return nil, fmt.Errorf("grpc: dial: %w", err)
	}
	if err := waitReady(conn, cfg.DialTimeout()); err != nil {
		conn.Close()
		return nil, err
	}
	token := ""
	if cfg.AuthTokenEnv != "" {
		token = getenv(cfg.AuthTokenEnv)
	}
	return &grpcClient{conn: conn, stub: pb.NewS1Client(conn), token: token, callTimeout: cfg.CallTimeout()}, nil
}

// waitReady drives conn to Ready within timeout, mirroring what WithBlock did.
// It returns an error rather than leaving a half-connected client, so a caller
// that retries (pfcapture's dialS1) still observes "S1 is not up yet".
func waitReady(conn *grpc.ClientConn, timeout time.Duration) error {
	if timeout <= 0 {
		conn.Connect()
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn.Connect()
	for {
		s := conn.GetState()
		if s == connectivity.Ready {
			return nil
		}
		if s == connectivity.Shutdown {
			return fmt.Errorf("grpc: dial: connection shut down")
		}
		// Idle/Connecting/TransientFailure: wait for a state change. Re-arm the
		// attempt after a failure so a server that comes up mid-wait is picked up.
		if s == connectivity.Idle || s == connectivity.TransientFailure {
			conn.Connect()
		}
		if !conn.WaitForStateChange(ctx, s) {
			return fmt.Errorf("grpc: dial: %w", ctx.Err())
		}
	}
}

func (c *grpcClient) Evaluate(ctx context.Context, ir model.InterceptRequest) (model.Verdict, error) {
	if c.callTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.callTimeout)
		defer cancel()
	}
	if c.token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", c.token)
	}
	pv, err := c.stub.Evaluate(ctx, reqToProto(ir))
	if err != nil {
		return model.Verdict{}, ErrEvaluate
	}
	return verdictFromProto(pv), nil
}

func (c *grpcClient) Close() error { return c.conn.Close() }
