// interception/integration/e2e_test.go
//
// End-to-end integration test: S0 writes to pf_data, S2 (pfextractd) reads it,
// extracts text via Xberg, writes output to disk, and posts a completion to the
// status ring that we poll from Go.

//go:build !windows

package integration

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/promptfence/s0/pfdata"
	"github.com/promptfence/s0/pfstatus"
)

// repoRoot walks up from the working directory looking for go.mod to find the
// repository root.  Returns "" if not found.
func repoRoot() string {
	dir, err := os.Getwd()
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// pfextractdBin returns the absolute path to the pfextractd binary built at
// build-rev, or "" if it is not available.
func pfextractdBin() string {
	root := repoRoot()
	if root == "" {
		return ""
	}
	p := filepath.Join(root, "..", "Text-extraction", "s2", "build-rev", "pfextractd")
	abs, err := filepath.Abs(p)
	if err != nil {
		return ""
	}
	if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
		return abs
	}
	return ""
}

// xbergLibDir returns the directory containing the Xberg shared library,
// or "" if not found.
func xbergLibDir() string {
	dir := "/opt/PromptFence-3p/xberg/xberg-ffi-linux-x86_64/lib"
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		return dir
	}
	return ""
}

func TestE2EFileExtraction(t *testing.T) {
	bin := pfextractdBin()
	if bin == "" {
		t.Skip("pfextractd binary not found; skipping e2e test")
	}

	libDir := xbergLibDir()
	if libDir == "" {
		t.Skip("xberg shared library not found; skipping e2e test")
	}

	tmp := t.TempDir()
	dataPath := filepath.Join(tmp, "pf-data")
	statusPath := filepath.Join(tmp, "pf-status")
	outputDir := filepath.Join(tmp, "output")

	if err := os.MkdirAll(outputDir, 0755); err != nil {
		t.Fatalf("create output dir: %v", err)
	}

	// --- 1. Create pf_data (the input ring S0 writes into) ------------------
	ring, err := pfdata.OpenOrCreate(dataPath, 16<<20) // 16 MiB
	if err != nil {
		t.Fatalf("pfdata.OpenOrCreate: %v", err)
	}
	defer ring.Close()

	// --- 2. Write S2 config -------------------------------------------------
	s2cfg := filepath.Join(tmp, "s2.yaml")
	cfgYAML := fmt.Sprintf(`server:
  workers: 1
queue:
  capacity: 64
limits:
  max_input_bytes: 16777216
input:
  shared_memory:
    name: %s
    size: 16777216
status:
  shared_memory:
    name: %s
    size: 4096
output:
  mode: disk
  disk:
    directory: %s
logging:
  level: debug
`, dataPath, statusPath, outputDir)

	if err := os.WriteFile(s2cfg, []byte(cfgYAML), 0600); err != nil {
		t.Fatalf("write s2 config: %v", err)
	}

	// --- 3. Start pfextractd ------------------------------------------------
	cmd := exec.Command(bin, s2cfg)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// Xberg needs its shared library on LD_LIBRARY_PATH.
	cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+libDir)

	if err := cmd.Start(); err != nil {
		t.Fatalf("start pfextractd: %v", err)
	}

	// Ensure we always clean up the subprocess.
	s2Done := make(chan error, 1)
	go func() { s2Done <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGINT)
		select {
		case <-s2Done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-s2Done
		}
	}()

	// --- 4. Wait for S2 to initialise the status region ---------------------
	//
	// S2 creates the status file via open_or_create, writes the ring header
	// (capacity != 0), and then starts workers and the reader. We poll until
	// pfstatus.Open succeeds, which means the header is written.
	var sr *pfstatus.StatusReader
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		// Check if S2 crashed during startup.
		select {
		case err := <-s2Done:
			t.Fatalf("pfextractd exited during startup: %v", err)
		default:
		}

		sr, err = pfstatus.Open(statusPath)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if sr == nil {
		t.Fatalf("pfstatus.Open never succeeded within 10s (last err: %v)", err)
	}
	defer sr.Close()

	// Give S2 a moment to finish starting the reader/workers after the status
	// region is created. The status_writer is constructed before the workers and
	// reader start, so a short pause is enough.
	time.Sleep(200 * time.Millisecond)

	// --- 5. Submit a text/plain request -------------------------------------
	content := []byte("The quick brown fox jumps over the lazy dog.\n")
	reqID := uint64(1)
	if err := ring.Submit(reqID, content, []byte("text/plain"), []byte("test.txt")); err != nil {
		t.Fatalf("ring.Submit: %v", err)
	}
	t.Logf("submitted request %d (%d bytes, text/plain, test.txt)", reqID, len(content))

	// --- 6. Poll status for completion --------------------------------------
	deadline = time.Now().Add(15 * time.Second)
	var completion pfstatus.Completion
	found := false
	for time.Now().Before(deadline) {
		select {
		case err := <-s2Done:
			t.Fatalf("pfextractd exited while waiting for completion: %v", err)
		default:
		}

		completions, pollErr := sr.Poll()
		if pollErr != nil {
			t.Fatalf("sr.Poll: %v", pollErr)
		}
		for _, c := range completions {
			if c.RequestID == reqID {
				completion = c
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !found {
		t.Fatal("timed out waiting for completion status from S2")
	}

	t.Logf("completion: request_id=%d status=%d error_code=%d output_size=%d",
		completion.RequestID, completion.Status, completion.ErrorCode, completion.OutputSize)

	if completion.Status != pfstatus.StatusPassed {
		t.Fatalf("extraction failed: status=%d error_code=%d", completion.Status, completion.ErrorCode)
	}

	// --- 7. Verify the output file ------------------------------------------
	outFile := filepath.Join(outputDir, fmt.Sprintf("%d.txt", reqID))
	out, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output file %s: %v", outFile, err)
	}
	if len(out) == 0 {
		t.Fatal("output file is empty")
	}

	// For text/plain, Xberg should return the text content (possibly with minor
	// normalisation). Verify the extracted text contains the input.
	extracted := string(out)
	t.Logf("extracted %d bytes: %q", len(out), truncate(extracted, 200))

	if !strings.Contains(extracted, "quick brown fox") {
		t.Errorf("extracted text does not contain expected content:\n  got: %q", truncate(extracted, 200))
	}

	// --- 8. Verify status region header is sensible -------------------------
	// Read capacity from the status file to confirm S2 wrote a valid header.
	statusBytes, err := os.ReadFile(statusPath)
	if err != nil {
		t.Logf("warning: could not re-read status file: %v", err)
	} else if len(statusBytes) >= 136 {
		cap := binary.LittleEndian.Uint64(statusBytes[128:136])
		t.Logf("status ring capacity: %d", cap)
		if cap == 0 {
			t.Error("status ring capacity is 0 after S2 ran")
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
