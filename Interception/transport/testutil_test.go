package transport

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
)

// shortTempDir returns a temp directory short enough for Unix socket paths.
// macOS limits bind() to 104 bytes; t.TempDir() on macOS produces paths like
// /var/folders/.../TestSHMClientHandshakeRejectedVersionMismatch.../001/
// which easily exceed that. This helper uses /tmp/s0t_<pid>_<seq>/ instead.
var testSeq atomic.Uint64

func shortTempDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return t.TempDir()
	}
	seq := testSeq.Add(1)
	dir := filepath.Join("/tmp", "s0t_"+strconv.Itoa(os.Getpid())+"_"+strconv.FormatUint(seq, 10))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// testControlSocket returns a control socket address suitable for the current
// platform:
//   - Linux/macOS: unix://<shortTempDir>/ctl.sock
//   - Windows:     pipe://./pipe/s0t_<pid>_<seq>
func testControlSocket(t *testing.T, dir string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		seq := testSeq.Add(1)
		// Use forward slashes in the URL — ParseAddress converts to backslashes.
		return fmt.Sprintf("pipe://./pipe/s0t_%d_%d", os.Getpid(), seq)
	}
	return "unix://" + filepath.Join(dir, "ctl.sock")
}
