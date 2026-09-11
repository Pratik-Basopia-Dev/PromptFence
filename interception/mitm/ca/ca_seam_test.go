package ca

import (
	"errors"
	"path/filepath"
	"testing"
)

// failReader is an io.Reader that always fails, used to drive the crypto
// error paths (key generation, serial generation) that are otherwise
// unreachable with a healthy system RNG.
type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// withRandReader swaps the package entropy source for the duration of a test.
func withRandReader(t *testing.T, r interface{ Read([]byte) (int, error) }) {
	t.Helper()
	orig := randReader
	randReader = r
	t.Cleanup(func() { randReader = orig })
}

// TestLoadGenerateEntropyFailure covers the generateRootCA error path (and its
// propagation through Load) when the RNG cannot produce a key.
func TestLoadGenerateEntropyFailure(t *testing.T) {
	withRandReader(t, failReader{})
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("expected Load to fail when root CA generation has no entropy")
	}
}

// TestLeafForEntropyFailure covers mintLeaf's key-generation error path and its
// propagation through LeafFor, using a CA that was created with a healthy RNG.
func TestLeafForEntropyFailure(t *testing.T) {
	c, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	withRandReader(t, failReader{})
	if _, err := c.LeafFor("api.openai.com"); err == nil {
		t.Fatal("expected LeafFor to fail when leaf key generation has no entropy")
	}
}

// TestLeafForSigningFailure covers mintLeaf's CreateCertificate error path by
// removing the signer private key after the CA is loaded.
func TestLeafForSigningFailure(t *testing.T) {
	c, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	c.root.PrivateKey = nil // break signing without touching entropy or serials
	if _, err := c.LeafFor("api.anthropic.com"); err == nil {
		t.Fatal("expected LeafFor to fail when the CA signer key is missing")
	}
}

// TestPersistKeyMarshalError covers persistKey's marshal error branch by
// passing a value that is not a supported private key type.
func TestPersistKeyMarshalError(t *testing.T) {
	err := persistKey(filepath.Join(t.TempDir(), "k.pem"), "not-a-key", 0o600)
	if err == nil {
		t.Fatal("expected persistKey to fail marshaling a non-key value")
	}
}

// TestPersistKeyWriteError covers persistKey's write error branch by targeting
// a path whose parent directory does not exist.
func TestPersistKeyWriteError(t *testing.T) {
	c, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "does-not-exist", "k.pem")
	if err := persistKey(bad, c.root.PrivateKey, 0o600); err == nil {
		t.Fatal("expected persistKey to fail writing under a missing directory")
	}
}
