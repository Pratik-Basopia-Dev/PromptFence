package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/promptfence/s0/config"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// grpcShutdownTimeout bounds GracefulStop; past it we force-close so a stuck
// evaluator cannot wedge shutdown forever.
const grpcShutdownTimeout = 5 * time.Second

// grpcEnvelopeHeadroom is added to the body limit for the gRPC receive cap to
// cover protobuf framing/metadata around the request body.
const grpcEnvelopeHeadroom = 1 << 20 // 1 MiB

// grpcMaxConcurrentStreams bounds concurrent in-flight RPCs per connection.
// Unbounded (the default) means one misbehaving client can open thousands of
// simultaneous Evaluate calls, each holding a full request body plus an
// evaluator goroutine — the memory the surfaces carefully bound on their side
// would then be unbounded on this one. 64 comfortably exceeds the slot counts
// the shm transport uses while keeping the worst case bounded.
const grpcMaxConcurrentStreams = 64

type grpcServer struct {
	pb.UnimplementedS1Server
	eval  Evaluator
	token string
	gs    *grpc.Server
}

func serveGRPC(cfg config.GRPCConfig, maxBody int64, e Evaluator) (Server, error) {
	network, address, err := config.ParseAddress(cfg.Address)
	if err != nil {
		return nil, err
	}
	if network == "unix" {
		_ = os.Remove(address)
	}
	ln, err := net.Listen(network, address)
	if err != nil {
		return nil, fmt.Errorf("grpc: listen: %w", err)
	}
	if network == "unix" {
		// Requests carry prompt content, so the socket must not be reachable by
		// every local account. The token is optional and TLS is not used over a
		// UDS, making the filesystem mode the actual access control here.
		if err := os.Chmod(address, 0o600); err != nil {
			ln.Close()
			return nil, fmt.Errorf("grpc: chmod socket: %w", err)
		}
	}
	srv := &grpcServer{eval: e, token: os.Getenv(cfg.AuthTokenEnv)}
	var opts []grpc.ServerOption
	opts = append(opts, grpc.UnaryInterceptor(srv.authInterceptor))
	opts = append(opts, grpc.MaxConcurrentStreams(grpcMaxConcurrentStreams))
	// Align the receive limit with the body the surfaces accept (plus framing),
	// so switching from shm to gRPC does not silently 502 large-but-valid
	// requests at the gRPC default (4 MiB).
	if maxBody > 0 {
		opts = append(opts, grpc.MaxRecvMsgSize(int(maxBody+grpcEnvelopeHeadroom)))
	}
	if cfg.TLS.Enabled {
		creds, err := serverTLS(cfg.TLS)
		if err != nil {
			ln.Close()
			return nil, err
		}
		opts = append(opts, grpc.Creds(creds))
	}
	srv.gs = grpc.NewServer(opts...)
	pb.RegisterS1Server(srv.gs, srv)
	go func() { _ = srv.gs.Serve(ln) }()
	return srv, nil
}

func (s *grpcServer) authInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	if s.token == "" {
		return handler(ctx, req)
	}
	md, _ := metadata.FromIncomingContext(ctx)
	got := ""
	if vals := md.Get("authorization"); len(vals) > 0 {
		got = vals[0]
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
		return nil, status.Error(codes.Unauthenticated, "unauthorized")
	}
	return handler(ctx, req)
}

func (s *grpcServer) Evaluate(ctx context.Context, p *pb.InterceptRequest) (*pb.Verdict, error) {
	v, err := s.eval.Evaluate(ctx, reqFromProto(p))
	if err != nil {
		return nil, status.Error(codes.Internal, "evaluate failed")
	}
	return verdictToProto(v), nil
}

func (s *grpcServer) Close() error {
	done := make(chan struct{})
	go func() {
		s.gs.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(grpcShutdownTimeout):
		// A pending RPC (e.g. a stuck evaluator) is holding GracefulStop open.
		// Force it: cancels in-flight RPCs and closes connections.
		s.gs.Stop()
		<-done
	}
	return nil
}

func serverTLS(c config.TLSConfig) (credentials.TransportCredentials, error) {
	cert, err := tlsLoadKeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	return newServerCreds(cert, c.CAFile)
}
