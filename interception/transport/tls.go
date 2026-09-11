package transport

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/promptfence/s0/config"
	"google.golang.org/grpc/credentials"
)

func tlsLoadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, fmt.Errorf("grpc: server tls requires cert_file and key_file")
	}
	return tls.LoadX509KeyPair(certFile, keyFile)
}

// newServerCreds builds server TLS credentials. When caFile is non-empty it is
// interpreted as the CA that signed permitted CLIENT certs: the server then
// REQUIRES and VERIFIES a client cert (mutual TLS). With an empty caFile the
// server offers server-auth only (client verification comes from a token).
func newServerCreds(cert tls.Certificate, caFile string) (credentials.TransportCredentials, error) {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("grpc: bad client CA file %q", caFile)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return credentials.NewTLS(cfg), nil
}

func clientCreds(c config.TLSConfig) (credentials.TransportCredentials, error) {
	cfg := &tls.Config{ServerName: c.ServerName, InsecureSkipVerify: c.InsecureSkipVerify, MinVersion: tls.VersionTLS12}
	if ca := c.CAFile; ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("grpc: bad CA file %q", ca)
		}
		cfg.RootCAs = pool
	}
	if c.CertFile != "" {
		cert, err := tlsLoadKeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(cfg), nil
}
