package ca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestLoad_GenerateAndReload(t *testing.T) {
	dir := t.TempDir()

	// First load: generate
	ca1, err := Load(dir)
	if err != nil {
		t.Fatalf("Load (generate): %v", err)
	}

	// Verify files exist
	certPath := CertPath(dir)
	keyPath := KeyPath(dir)
	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("cert file missing: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("key file missing: %v", err)
	}

	// Read original cert bytes
	origCertBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}

	// Second load: reload
	ca2, err := Load(dir)
	if err != nil {
		t.Fatalf("Load (reload): %v", err)
	}

	// Verify cert bytes unchanged (idempotent)
	reloadCertBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert after reload: %v", err)
	}
	if string(origCertBytes) != string(reloadCertBytes) {
		t.Errorf("reload changed cert bytes")
	}

	// Verify both CAs have same root serial
	if ca1.root.Leaf.SerialNumber.Cmp(ca2.root.Leaf.SerialNumber) != 0 {
		t.Errorf("reload changed root serial")
	}
}

func TestLoad_FilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skipping file mode test on Windows")
	}

	parent := t.TempDir()
	dir := filepath.Join(parent, "ca")

	ca, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// Check dir mode
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Errorf("dir mode = %o, want 0700", dirInfo.Mode().Perm())
	}

	// Check cert mode (0644)
	certInfo, err := os.Stat(CertPath(dir))
	if err != nil {
		t.Fatalf("stat cert: %v", err)
	}
	if certInfo.Mode().Perm() != 0644 {
		t.Errorf("cert mode = %o, want 0644", certInfo.Mode().Perm())
	}

	// Check key mode (0600)
	keyInfo, err := os.Stat(KeyPath(dir))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Errorf("key mode = %o, want 0600", keyInfo.Mode().Perm())
	}

	_ = ca // unused
}

// TestLoad_RejectsGroupReadableKey proves Load refuses a CA whose private key
// is readable by group/others — a signing key any local user could read.
func TestLoad_RejectsGroupReadableKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission semantics")
	}
	dir := t.TempDir()
	if _, err := Load(dir); err != nil {
		t.Fatalf("initial Load: %v", err)
	}
	// Loosen the key so any group member could read it, then reload.
	if err := os.Chmod(KeyPath(dir), 0640); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("expected Load to reject a group-readable CA key")
	}
}

// TestLoad_TightensPreexistingLooseDir proves Load chmods an existing CA dir
// that was left group/other-accessible down to 0700.
func TestLoad_TightensPreexistingLooseDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission semantics")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "ca")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("mkdir loose: %v", err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatalf("Load: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0700 {
		t.Errorf("dir mode = %o, want 0700 after Load tightened it", info.Mode().Perm())
	}
}

func TestLeafFor_VerifiesAgainstRoot(t *testing.T) {
	ca := mustLoadCA(t)

	leaf, err := ca.LeafFor("example.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	// Build a cert pool with the root
	pool := x509.NewCertPool()
	pool.AddCert(ca.root.Leaf)

	// Verify the leaf
	opts := x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "example.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if _, err := leaf.Leaf.Verify(opts); err != nil {
		t.Errorf("leaf failed verification: %v", err)
	}
}

func TestLeafFor_DNSSAN(t *testing.T) {
	ca := mustLoadCA(t)

	leaf, err := ca.LeafFor("api.openai.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	if len(leaf.Leaf.DNSNames) != 1 || leaf.Leaf.DNSNames[0] != "api.openai.com" {
		t.Errorf("DNSNames = %v, want [api.openai.com]", leaf.Leaf.DNSNames)
	}
	if len(leaf.Leaf.IPAddresses) != 0 {
		t.Errorf("IPAddresses should be empty for DNS name")
	}
}

func TestLeafFor_IPSAN(t *testing.T) {
	ca := mustLoadCA(t)

	leaf, err := ca.LeafFor("127.0.0.1")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	if len(leaf.Leaf.IPAddresses) != 1 || leaf.Leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Errorf("IPAddresses = %v, want [127.0.0.1]", leaf.Leaf.IPAddresses)
	}
	if len(leaf.Leaf.DNSNames) != 0 {
		t.Errorf("DNSNames should be empty for IP")
	}
}

func TestLeafFor_HostPortNormalization(t *testing.T) {
	ca := mustLoadCA(t)

	// With port
	leaf1, err := ca.LeafFor("example.com:443")
	if err != nil {
		t.Fatalf("LeafFor with port: %v", err)
	}

	// Without port
	leaf2, err := ca.LeafFor("example.com")
	if err != nil {
		t.Fatalf("LeafFor without port: %v", err)
	}

	// Should be the same cached cert (identical pointer)
	if leaf1 != leaf2 {
		t.Errorf("LeafFor('example.com:443') and LeafFor('example.com') returned different certs")
	}
}

func TestLeafFor_CaseNormalization(t *testing.T) {
	ca := mustLoadCA(t)

	leaf1, err := ca.LeafFor("Example.COM")
	if err != nil {
		t.Fatalf("LeafFor upper: %v", err)
	}

	leaf2, err := ca.LeafFor("example.com")
	if err != nil {
		t.Fatalf("LeafFor lower: %v", err)
	}

	// Should be the same cached cert
	if leaf1 != leaf2 {
		t.Errorf("LeafFor case insensitive failed")
	}
}

func TestLeafFor_CacheIdenticalPointer(t *testing.T) {
	ca := mustLoadCA(t)

	leaf1, err := ca.LeafFor("test.example.com")
	if err != nil {
		t.Fatalf("LeafFor first call: %v", err)
	}

	leaf2, err := ca.LeafFor("test.example.com")
	if err != nil {
		t.Fatalf("LeafFor second call: %v", err)
	}

	// Should be the exact same pointer
	if leaf1 != leaf2 {
		t.Errorf("cache did not return identical pointer")
	}
}

func TestLeafFor_ConcurrentRace(t *testing.T) {
	ca := mustLoadCA(t)

	const numGoroutines = 100
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// All goroutines request the same host
	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			leaf, err := ca.LeafFor("concurrent.test")
			if err != nil {
				t.Errorf("LeafFor: %v", err)
				return
			}
			if leaf == nil || leaf.Leaf == nil {
				t.Error("LeafFor returned nil cert")
			}
		}()
	}

	wg.Wait()

	// Verify cache has exactly one entry
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	if len(ca.cache) != 1 {
		t.Errorf("cache len = %d, want 1", len(ca.cache))
	}
}

func TestLeafFor_MultipleConcurrentHosts(t *testing.T) {
	ca := mustLoadCA(t)

	hosts := []string{
		"host1.test", "host2.test", "host3.test", "host4.test", "host5.test",
		"host6.test", "host7.test", "host8.test", "host9.test", "host10.test",
	}

	const goroutinesPerHost = 10
	var wg sync.WaitGroup
	wg.Add(len(hosts) * goroutinesPerHost)

	for _, host := range hosts {
		for i := 0; i < goroutinesPerHost; i++ {
			h := host // capture
			go func() {
				defer wg.Done()
				leaf, err := ca.LeafFor(h)
				if err != nil {
					t.Errorf("LeafFor(%s): %v", h, err)
					return
				}
				// Verify it
				pool := x509.NewCertPool()
				pool.AddCert(ca.root.Leaf)
				opts := x509.VerifyOptions{
					Roots:     pool,
					DNSName:   h,
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				if _, err := leaf.Leaf.Verify(opts); err != nil {
					t.Errorf("verify %s: %v", h, err)
				}
			}()
		}
	}

	wg.Wait()

	// Verify cache has all hosts
	ca.mu.RLock()
	defer ca.mu.RUnlock()
	if len(ca.cache) != len(hosts) {
		t.Errorf("cache len = %d, want %d", len(ca.cache), len(hosts))
	}
}

func TestRootPEM_NoPrivateKey(t *testing.T) {
	ca := mustLoadCA(t)

	pemData := ca.RootPEM()
	if len(pemData) == 0 {
		t.Fatal("RootPEM returned empty data")
	}

	// Decode all PEM blocks
	var certCount, keyCount int
	rest := pemData
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			certCount++
			// Parse to verify it's the root
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Errorf("parse cert from RootPEM: %v", err)
			}
			if !cert.IsCA {
				t.Error("cert is not a CA")
			}
		} else if block.Type == "PRIVATE KEY" || block.Type == "RSA PRIVATE KEY" || block.Type == "EC PRIVATE KEY" {
			keyCount++
		}
		rest = remaining
	}

	if certCount != 1 {
		t.Errorf("RootPEM has %d certs, want 1", certCount)
	}
	if keyCount != 0 {
		t.Errorf("RootPEM has %d keys, want 0", keyCount)
	}
}

func TestLoad_ErrorDirIsFile(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "not-a-dir")

	// Create a file at the "dir" path
	if err := os.WriteFile(filePath, []byte("test"), 0644); err != nil {
		t.Fatalf("setup: %v", err)
	}

	_, err := Load(filePath)
	if err == nil {
		t.Error("Load should fail when dir is a file")
	}
}

func TestLoad_ErrorCorruptCertPEM(t *testing.T) {
	dir := t.TempDir()

	// Generate a valid CA to get valid key
	validDir := t.TempDir()
	validCA, err := Load(validDir)
	if err != nil {
		t.Fatalf("generate valid CA: %v", err)
	}
	_ = validCA

	// Write corrupt cert
	if err := os.WriteFile(CertPath(dir), []byte("not a PEM"), 0644); err != nil {
		t.Fatalf("write corrupt cert: %v", err)
	}

	// Write the valid key (to ensure both exist)
	keyData, err := os.ReadFile(KeyPath(validDir))
	if err != nil {
		t.Fatalf("read valid key: %v", err)
	}
	if err := os.WriteFile(KeyPath(dir), keyData, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	_, err = Load(dir)
	if err == nil {
		t.Error("Load should fail with corrupt cert PEM")
	}
}

func TestLoad_ErrorCorruptKeyPEM(t *testing.T) {
	dir := t.TempDir()

	// Generate a valid CA to get valid cert
	validDir := t.TempDir()
	validCA, err := Load(validDir)
	if err != nil {
		t.Fatalf("generate valid CA: %v", err)
	}
	_ = validCA

	// Write valid cert
	certData, err := os.ReadFile(CertPath(validDir))
	if err != nil {
		t.Fatalf("read valid cert: %v", err)
	}
	if err := os.WriteFile(CertPath(dir), certData, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	// Write corrupt key
	if err := os.WriteFile(KeyPath(dir), []byte("not a PEM"), 0600); err != nil {
		t.Fatalf("write corrupt key: %v", err)
	}

	_, err = Load(dir)
	if err == nil {
		t.Error("Load should fail with corrupt key PEM")
	}
}

func TestLoad_ErrorMismatchedKeyPair(t *testing.T) {
	dir := t.TempDir()

	// Generate two separate CAs
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	ca1, err := Load(dir1)
	if err != nil {
		t.Fatalf("generate CA 1: %v", err)
	}
	ca2, err := Load(dir2)
	if err != nil {
		t.Fatalf("generate CA 2: %v", err)
	}

	// Use cert from ca1 and key from ca2 (mismatched)
	cert1, err := os.ReadFile(CertPath(dir1))
	if err != nil {
		t.Fatalf("read cert1: %v", err)
	}
	key2Data, err := os.ReadFile(KeyPath(dir2))
	if err != nil {
		t.Fatalf("read key2: %v", err)
	}

	if err := os.WriteFile(CertPath(dir), cert1, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(KeyPath(dir), key2Data, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	_ = ca1
	_ = ca2

	_, err = Load(dir)
	if err == nil {
		t.Error("Load should fail with mismatched key pair")
	}
}

func TestCertPath(t *testing.T) {
	want := filepath.Join("/test/dir", "ca-cert.pem")
	if got := CertPath("/test/dir"); got != want {
		t.Errorf("CertPath = %q, want %q", got, want)
	}
}

func TestKeyPath(t *testing.T) {
	want := filepath.Join("/test/dir", "ca-key.pem")
	if got := KeyPath("/test/dir"); got != want {
		t.Errorf("KeyPath = %q, want %q", got, want)
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"Example.COM", "example.com"},
		{"example.com:443", "example.com"},
		{"EXAMPLE.COM:8443", "example.com"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]:443", "::1"},
		{"[2001:db8::1]:443", "2001:db8::1"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := normalizeHost(tt.input)
			if got != tt.want {
				t.Errorf("normalizeHost(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestLoad_WritePermissionError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Skipping write permission test on Windows")
	}

	parent := t.TempDir()
	dir := filepath.Join(parent, "readonly")

	// Create directory
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Make it read-only
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	defer os.Chmod(dir, 0700) // restore for cleanup

	_, err := Load(dir)
	if err == nil {
		t.Error("Load should fail when directory is read-only")
	}
}

func TestLoad_CertPathIsDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "ca")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// Create a directory where the cert file should be
	certPath := CertPath(dir)
	if err := os.MkdirAll(certPath, 0700); err != nil {
		t.Fatalf("mkdir cert: %v", err)
	}

	_, err := Load(dir)
	if err == nil {
		t.Error("Load should fail when cert path is a directory")
	}
}

func TestLoad_KeyPathIsDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "ca")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	// First generate a valid CA to get a cert
	validDir := t.TempDir()
	validCA, err := Load(validDir)
	if err != nil {
		t.Fatalf("generate valid CA: %v", err)
	}

	// Copy the cert
	certData, err := os.ReadFile(CertPath(validDir))
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if err := os.WriteFile(CertPath(dir), certData, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	// Create a directory where the key file should be
	keyPath := KeyPath(dir)
	if err := os.MkdirAll(keyPath, 0700); err != nil {
		t.Fatalf("mkdir key: %v", err)
	}

	_ = validCA

	_, err = Load(dir)
	if err == nil {
		t.Error("Load should fail when key path is a directory")
	}
}

func TestLeafFor_ManyUniqueDomains(t *testing.T) {
	ca := mustLoadCA(t)

	// Generate leaves for many different domains
	domains := make([]string, 50)
	for i := 0; i < 50; i++ {
		domains[i] = fmt.Sprintf("test%d.example.com", i)
	}

	for _, domain := range domains {
		leaf, err := ca.LeafFor(domain)
		if err != nil {
			t.Fatalf("LeafFor(%s): %v", domain, err)
		}
		if leaf.Leaf.DNSNames[0] != domain {
			t.Errorf("leaf for %s has wrong DNS name", domain)
		}
	}

	// Verify cache size
	ca.mu.RLock()
	cacheSize := len(ca.cache)
	ca.mu.RUnlock()

	if cacheSize != 50 {
		t.Errorf("cache size = %d, want 50", cacheSize)
	}
}

func TestLeafFor_IPv6(t *testing.T) {
	ca := mustLoadCA(t)

	// Test IPv6 address
	leaf, err := ca.LeafFor("::1")
	if err != nil {
		t.Fatalf("LeafFor IPv6: %v", err)
	}

	if len(leaf.Leaf.IPAddresses) != 1 || leaf.Leaf.IPAddresses[0].String() != "::1" {
		t.Errorf("IPAddresses = %v, want [::1]", leaf.Leaf.IPAddresses)
	}
	if len(leaf.Leaf.DNSNames) != 0 {
		t.Errorf("DNSNames should be empty for IPv6")
	}
}

func TestLeafFor_ValidityPeriod(t *testing.T) {
	ca := mustLoadCA(t)

	leaf, err := ca.LeafFor("validity.test")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	now := time.Now()

	// NotBefore should be ~5 minutes in the past
	if leaf.Leaf.NotBefore.After(now) {
		t.Error("NotBefore should be in the past")
	}
	if now.Sub(leaf.Leaf.NotBefore) > 10*time.Minute {
		t.Error("NotBefore backdating too aggressive")
	}

	// NotAfter should be ~397 days in the future
	expectedAfter := now.AddDate(0, 0, 397)
	diff := leaf.Leaf.NotAfter.Sub(expectedAfter)
	if diff < -24*time.Hour || diff > 24*time.Hour {
		t.Errorf("NotAfter differs from expected by %v", diff)
	}
}

func TestLeafFor_ExtKeyUsage(t *testing.T) {
	ca := mustLoadCA(t)

	leaf, err := ca.LeafFor("extkey.test")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	// Should have ExtKeyUsageServerAuth
	found := false
	for _, usage := range leaf.Leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			found = true
			break
		}
	}
	if !found {
		t.Error("leaf missing ExtKeyUsageServerAuth")
	}
}

func TestRootCA_Properties(t *testing.T) {
	ca := mustLoadCA(t)

	root := ca.root.Leaf

	// Should be a CA
	if !root.IsCA {
		t.Error("root IsCA should be true")
	}

	// Should have cert sign capability
	if root.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("root missing KeyUsageCertSign")
	}
	if root.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Error("root missing KeyUsageCRLSign")
	}

	// Should be self-signed (issuer == subject)
	if root.Issuer.CommonName != root.Subject.CommonName {
		t.Error("root should be self-signed")
	}
}

func TestLoad_PreservesExistingCA(t *testing.T) {
	dir := t.TempDir()

	// First load
	ca1, err := Load(dir)
	if err != nil {
		t.Fatalf("first Load: %v", err)
	}

	// Get original serial and fingerprint
	origSerial := ca1.root.Leaf.SerialNumber
	origFingerprint := ca1.root.Leaf.SubjectKeyId

	// Second load
	ca2, err := Load(dir)
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}

	// Should have same serial
	if origSerial.Cmp(ca2.root.Leaf.SerialNumber) != 0 {
		t.Error("reload changed serial number")
	}

	// Fingerprints should match (same key)
	if string(origFingerprint) != string(ca2.root.Leaf.SubjectKeyId) {
		t.Error("reload changed subject key ID")
	}
}

func TestLoad_DirectoryCreation(t *testing.T) {
	parent := t.TempDir()
	// Use a nested path that doesn't exist
	dir := filepath.Join(parent, "sub1", "sub2", "ca")

	ca, err := Load(dir)
	if err != nil {
		t.Fatalf("Load with nested dir: %v", err)
	}

	// Verify directory was created
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("directory not created: %v", err)
	}

	_ = ca
}

func TestLeafFor_MultipleHosts(t *testing.T) {
	ca := mustLoadCA(t)

	hosts := []struct {
		host    string
		wantDNS []string
		wantIP  []string
	}{
		{"example.com", []string{"example.com"}, nil},
		{"127.0.0.1", nil, []string{"127.0.0.1"}},
		{"::1", nil, []string{"::1"}},
		{"2001:db8::1", nil, []string{"2001:db8::1"}},
		{"sub.example.com", []string{"sub.example.com"}, nil},
	}

	for _, tt := range hosts {
		t.Run(tt.host, func(t *testing.T) {
			leaf, err := ca.LeafFor(tt.host)
			if err != nil {
				t.Fatalf("LeafFor(%s): %v", tt.host, err)
			}

			if tt.wantDNS != nil {
				if len(leaf.Leaf.DNSNames) != len(tt.wantDNS) {
					t.Errorf("DNSNames count = %d, want %d", len(leaf.Leaf.DNSNames), len(tt.wantDNS))
				}
				for i, dns := range tt.wantDNS {
					if leaf.Leaf.DNSNames[i] != dns {
						t.Errorf("DNSNames[%d] = %s, want %s", i, leaf.Leaf.DNSNames[i], dns)
					}
				}
			}

			if tt.wantIP != nil {
				if len(leaf.Leaf.IPAddresses) != len(tt.wantIP) {
					t.Errorf("IPAddresses count = %d, want %d", len(leaf.Leaf.IPAddresses), len(tt.wantIP))
				}
				for i, ip := range tt.wantIP {
					if leaf.Leaf.IPAddresses[i].String() != ip {
						t.Errorf("IPAddresses[%d] = %s, want %s", i, leaf.Leaf.IPAddresses[i], ip)
					}
				}
			}

			// Verify signature and chain
			pool := x509.NewCertPool()
			pool.AddCert(ca.root.Leaf)

			var opts x509.VerifyOptions
			if tt.wantDNS != nil {
				opts = x509.VerifyOptions{
					Roots:     pool,
					DNSName:   tt.host,
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
			} else {
				opts = x509.VerifyOptions{
					Roots:     pool,
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
			}

			if _, err := leaf.Leaf.Verify(opts); err != nil {
				t.Errorf("verification failed: %v", err)
			}
		})
	}
}

func TestConcurrentCacheAccess(t *testing.T) {
	ca := mustLoadCA(t)

	// Mix of reads and writes
	const iterations = 100
	var wg sync.WaitGroup

	// Goroutine 1: repeatedly request host1
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			_, err := ca.LeafFor("host1.test")
			if err != nil {
				t.Errorf("host1: %v", err)
			}
		}
	}()

	// Goroutine 2: repeatedly request host2
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			_, err := ca.LeafFor("host2.test")
			if err != nil {
				t.Errorf("host2: %v", err)
			}
		}
	}()

	// Goroutine 3: request many different hosts
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			host := fmt.Sprintf("host%d.test", i%10)
			_, err := ca.LeafFor(host)
			if err != nil {
				t.Errorf("%s: %v", host, err)
			}
		}
	}()

	wg.Wait()
}

func TestLeafFor_KeyProperties(t *testing.T) {
	ca := mustLoadCA(t)

	leaf, err := ca.LeafFor("keytest.example.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}

	// Verify the leaf has a parsed Leaf field
	if leaf.Leaf == nil {
		t.Fatal("tls.Certificate.Leaf is nil")
	}

	// Verify private key exists
	if leaf.PrivateKey == nil {
		t.Fatal("leaf PrivateKey is nil")
	}

	// Verify certificate bytes exist
	if len(leaf.Certificate) == 0 {
		t.Fatal("leaf Certificate is empty")
	}
}

func TestLoad_OnlyKeyExists(t *testing.T) {
	dir := t.TempDir()

	// Generate a CA to get a valid key
	validDir := t.TempDir()
	validCA, err := Load(validDir)
	if err != nil {
		t.Fatalf("generate valid CA: %v", err)
	}

	// Copy only the key to the new dir (no cert)
	keyData, err := os.ReadFile(KeyPath(validDir))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if err := os.WriteFile(KeyPath(dir), keyData, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	_ = validCA

	// Half a keypair must be refused, not silently completed: generating here
	// would overwrite the surviving half.
	if _, err := Load(dir); err == nil {
		t.Fatal("Load with only a key should fail, not generate over it")
	}

	// No cert may be created, and the existing key must be untouched.
	if _, err := os.Stat(CertPath(dir)); !os.IsNotExist(err) {
		t.Error("no cert should have been generated for an incomplete store")
	}
	got, err := os.ReadFile(KeyPath(dir))
	if err != nil {
		t.Fatalf("read key back: %v", err)
	}
	if !bytes.Equal(got, keyData) {
		t.Error("existing key was modified")
	}
}

func TestLoad_OnlyCertExists(t *testing.T) {
	dir := t.TempDir()

	// Generate a CA to get a valid cert
	validDir := t.TempDir()
	validCA, err := Load(validDir)
	if err != nil {
		t.Fatalf("generate valid CA: %v", err)
	}

	// Copy only the cert to the new dir (no key)
	certData, err := os.ReadFile(CertPath(validDir))
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if err := os.WriteFile(CertPath(dir), certData, 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}

	_ = validCA

	// This is the dangerous direction: generating here would replace the CA the
	// user already installed in their trust store, breaking every MITM'd request
	// with an opaque TLS error. Load must refuse.
	if _, err := Load(dir); err == nil {
		t.Fatal("Load with only a cert should fail, not overwrite the trusted cert")
	}

	if _, err := os.Stat(KeyPath(dir)); !os.IsNotExist(err) {
		t.Error("no key should have been generated for an incomplete store")
	}
	got, err := os.ReadFile(CertPath(dir))
	if err != nil {
		t.Fatalf("read cert back: %v", err)
	}
	if !bytes.Equal(got, certData) {
		t.Error("existing trusted cert was overwritten")
	}
}

func TestLoad_RejectsExpiredRoot(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Re-sign the root with a validity window entirely in the past, keeping the
	// same key, and write it back over the stored cert.
	tmpl := *c.root.Leaf
	tmpl.NotBefore = time.Now().AddDate(-2, 0, 0)
	tmpl.NotAfter = time.Now().AddDate(-1, 0, 0)
	key := c.root.PrivateKey.(crypto.Signer)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("re-sign root: %v", err)
	}
	if err := persistCert(CertPath(dir), der, 0644); err != nil {
		t.Fatalf("persist expired cert: %v", err)
	}
	// An expired root signs leaves that no client will accept; loading it would
	// defer the failure to an opaque TLS error in the user's AI client.
	if _, err := Load(dir); err == nil {
		t.Fatal("Load should refuse an expired root CA")
	}
}

func TestLoad_RejectsNonCARoot(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// A leaf (CA=false) planted where the root belongs cannot sign anything.
	leaf, err := c.LeafFor("api.openai.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	if err := persistCert(CertPath(dir), leaf.Certificate[0], 0644); err != nil {
		t.Fatalf("persist leaf as root: %v", err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("Load should refuse a non-CA certificate as the root")
	}
}

func TestLeafFor_RemintsExpiringCachedLeaf(t *testing.T) {
	c := mustLoadCA(t)
	first, err := c.LeafFor("api.openai.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	// Simulate a process that has been running long enough for the cached leaf to
	// reach the end of its validity window. Without re-minting, this stale cert is
	// served forever and every client rejects the handshake.
	stale := *first
	staleLeaf := *first.Leaf
	staleLeaf.NotAfter = time.Now().Add(time.Minute) // inside leafRenewBefore
	stale.Leaf = &staleLeaf
	c.mu.Lock()
	c.cache["api.openai.com"] = &stale
	c.mu.Unlock()

	second, err := c.LeafFor("api.openai.com")
	if err != nil {
		t.Fatalf("LeafFor (re-mint): %v", err)
	}
	if second == &stale {
		t.Fatal("expiring cached leaf was served instead of re-minted")
	}
	if !second.Leaf.NotAfter.After(time.Now().Add(leafRenewBefore)) {
		t.Error("re-minted leaf is still inside the renewal window")
	}
}

func TestMintLeaf_SetsBasicConstraints(t *testing.T) {
	c := mustLoadCA(t)
	leaf, err := c.LeafFor("api.anthropic.com")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	if !leaf.Leaf.BasicConstraintsValid {
		t.Error("leaf must carry basicConstraints (CA=false), not omit the extension")
	}
	if leaf.Leaf.IsCA {
		t.Error("leaf must not be a CA")
	}
	if leaf.Leaf.NotAfter.After(c.root.Leaf.NotAfter) {
		t.Error("leaf must not outlive the root that signed it")
	}
}

// mustLoadCA is a test helper that loads or generates a CA in a temp dir.
func mustLoadCA(t *testing.T) *CA {
	t.Helper()
	ca, err := Load(t.TempDir())
	if err != nil {
		t.Fatalf("Load CA: %v", err)
	}
	return ca
}
