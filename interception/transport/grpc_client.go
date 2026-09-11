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
	ctx, cancel := context.WithTimeout(context.Background(), cfg.DialTimeout())
	defer cancel()
	conn, err := grpc.DialContext(ctx, address, append(opts, grpc.WithBlock())...)
	if err != nil {
		return nil, fmt.Errorf("grpc: dial: %w", err)
	}
	token := ""
	if cfg.AuthTokenEnv != "" {
		token = getenv(cfg.AuthTokenEnv)
	}
	return &grpcClient{conn: conn, stub: pb.NewS1Client(conn), token: token, callTimeout: cfg.CallTimeout()}, nil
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
