package transport

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net"
	"os"

	"github.com/promptfence/s0/config"
	pb "github.com/promptfence/s0/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type grpcServer struct {
	pb.UnimplementedS1Server
	eval  Evaluator
	token string
	gs    *grpc.Server
	ln    net.Listener
}

func serveGRPC(cfg config.GRPCConfig, e Evaluator) (Server, error) {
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
	srv := &grpcServer{eval: e, token: os.Getenv(cfg.AuthTokenEnv), ln: ln}
	var opts []grpc.ServerOption
	opts = append(opts, grpc.UnaryInterceptor(srv.authInterceptor))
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
	s.gs.GracefulStop()
	return nil
}

func serverTLS(c config.TLSConfig) (credentials.TransportCredentials, error) {
	cert, err := tlsLoadKeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, err
	}
	return newServerCreds(cert, c.CAFile)
}
