// Package ca provides Root CA generation, persistence, and leaf certificate minting for TLS MITM.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CA holds a persisted root CA and an in-memory leaf-cert cache.
type CA struct {
	root  tls.Certificate        // root key+cert with parsed Leaf
	mu    sync.RWMutex            // guards cache
	cache map[string]*tls.Certificate // leaf certs by normalized host
}

// randReader is the entropy source for key/serial/certificate generation. It
// is a package var (not rand.Reader directly) so tests can substitute a failing
// reader to exercise the otherwise-unreachable crypto error paths.
var randReader io.Reader = rand.Reader

// CertPath returns the path to the root CA certificate PEM file.
func CertPath(dir string) string {
	return filepath.Join(dir, "ca-cert.pem")
}

// KeyPath returns the path to the root CA private key PEM file.
func KeyPath(dir string) string {
	return filepath.Join(dir, "ca-key.pem")
}

// Load loads the root CA from dir, or generates and persists a new one.
// The directory is created with mode 0700 if absent. Idempotent.
func Load(dir string) (*CA, error) {
	certPath := CertPath(dir)
	keyPath := KeyPath(dir)

	// Ensure directory exists with proper permissions. MkdirAll only applies the
	// mode to directories it creates (and even then it is masked by umask), so an
	// explicit Chmod tightens both a freshly created dir and a pre-existing one
	// that was left group/other-accessible.
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("mkdir ca dir: %w", err)
	}
	if err := tightenDir(dir); err != nil {
		return nil, err
	}

	// Try loading existing CA
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)

	var root tls.Certificate
	var err error

	if certErr == nil && keyErr == nil {
		// Both files exist; refuse to trust a signing key any other local user
		// can read before loading it.
		if err := enforceKeyPerms(keyPath); err != nil {
			return nil, err
		}
		// Both files exist; load them
		root, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load CA keypair: %w", err)
		}

		// Parse the certificate
		if len(root.Certificate) == 0 {
			return nil, errors.New("loaded CA has no certificate")
		}
		root.Leaf, err = x509.ParseCertificate(root.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse loaded CA cert: %w", err)
		}
	} else {
		// Generate new CA
		root, err = generateRootCA()
		if err != nil {
			return nil, fmt.Errorf("generate CA: %w", err)
		}

		// Persist cert (0644) and key (0600)
		if err := persistCert(certPath, root.Certificate[0], 0644); err != nil {
			return nil, err
		}
		if err := persistKey(keyPath, root.PrivateKey, 0600); err != nil {
			return nil, err
		}
	}

	return &CA{
		root:  root,
		cache: make(map[string]*tls.Certificate),
	}, nil
}

// generateRootCA creates a new ECDSA P-256 root CA certificate.
func generateRootCA() (tls.Certificate, error) {
	// Generate ECDSA P-256 private key
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), randReader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate key: %w", err)
	}

	// Random serial
	serial, err := rand.Int(randReader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "PromptFence Local Root CA",
			Organization: []string{"PromptFence"},
		},
		NotBefore:             now.Add(-5 * time.Minute), // clock skew tolerance
		NotAfter:              now.AddDate(10, 0, 0),     // ~10 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	// Self-sign
	certDER, err := x509.CreateCertificate(randReader, &template, &template, &privKey.PublicKey, privKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}

	// Parse the generated cert
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse generated cert: %w", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  privKey,
		Leaf:        leaf,
	}, nil
}

// persistCert writes a PEM-encoded certificate to path with the given mode.
func persistCert(path string, certDER []byte, mode os.FileMode) error {
	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	}
	data := pem.EncodeToMemory(block)
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("write cert %s: %w", path, err)
	}
	return nil
}

// persistKey writes a PEM-encoded PKCS8 private key to path with the given mode.
func persistKey(path string, key any, mode os.FileMode) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}
	block := &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	}
	data := pem.EncodeToMemory(block)
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("write key %s: %w", path, err)
	}
	// WriteFile's mode applies only on create and is masked by umask; Chmod
	// guarantees the private key lands at exactly the intended (restrictive) mode
	// even if the file already existed or umask cleared bits.
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("chmod key %s: %w", path, err)
	}
	return nil
}

// tightenDir clears any group/other permission bits on the CA directory so a
// pre-existing dir left group/other-accessible cannot expose the signing key.
// It only clears bits (never grants them), so a deliberately owner-restricted
// dir (e.g. no owner-write) keeps its owner bits.
func tightenDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat ca dir: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0077 != 0 {
		if err := os.Chmod(dir, perm&^0077); err != nil {
			return fmt.Errorf("chmod ca dir: %w", err)
		}
	}
	return nil
}

// enforceKeyPerms refuses to load a CA private key readable by group or others.
// A group/world-readable signing key lets any local user mint leaf certs the
// system trusts, defeating the MITM CA's isolation.
func enforceKeyPerms(keyPath string) error {
	info, err := os.Stat(keyPath)
	if err != nil {
		return fmt.Errorf("stat ca key %s: %w", keyPath, err)
	}
	if perm := info.Mode().Perm(); perm&0077 != 0 {
		return fmt.Errorf("ca key %s has insecure permissions %#o: must not be readable by group or others (chmod 600)", keyPath, perm)
	}
	return nil
}

// LeafFor returns a leaf certificate valid for host, signed by the root.
// Certificates are cached by normalized host. Thread-safe.
func (c *CA) LeafFor(host string) (*tls.Certificate, error) {
	// Normalize: strip port, lowercase
	normalized := normalizeHost(host)

	// Double-checked locking: read lock first
	c.mu.RLock()
	if cert, ok := c.cache[normalized]; ok {
		c.mu.RUnlock()
		return cert, nil
	}
	c.mu.RUnlock()

	// Write lock to mint and cache
	c.mu.Lock()
	defer c.mu.Unlock()

	// Check again (another goroutine may have created it)
	if cert, ok := c.cache[normalized]; ok {
		return cert, nil
	}

	// Mint new leaf
	cert, err := c.mintLeaf(normalized)
	if err != nil {
		return nil, err
	}

	c.cache[normalized] = cert
	return cert, nil
}

// normalizeHost strips the port and lowercases the host.
func normalizeHost(host string) string {
	// Attempt to strip port
	h, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h
	}
	return strings.ToLower(host)
}

// mintLeaf creates a new leaf certificate for the given normalized host.
func (c *CA) mintLeaf(host string) (*tls.Certificate, error) {
	// Generate ECDSA P-256 key for leaf
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), randReader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}

	// Random serial
	serial, err := rand.Int(randReader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate leaf serial: %w", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:   now.Add(-5 * time.Minute), // clock skew
		NotAfter:    now.AddDate(0, 0, 397),    // ~397 days (CA/B max)
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	// Add SAN: DNS or IP
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	// Sign with root CA
	certDER, err := x509.CreateCertificate(randReader, &template, c.root.Leaf, &privKey.PublicKey, c.root.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("create leaf cert: %w", err)
	}

	// Parse the leaf
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parse leaf cert: %w", err)
	}

	return &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  privKey,
		Leaf:        leaf,
	}, nil
}

// RootPEM returns the PEM-encoded root certificate (no private key).
func (c *CA) RootPEM() []byte {
	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: c.root.Certificate[0],
	}
	return pem.EncodeToMemory(block)
}
