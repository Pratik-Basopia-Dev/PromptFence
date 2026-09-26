package transport

import (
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

// skipIfNoUnixSocket skips the test on platforms without Unix domain socket
// support.  Windows uses named pipes, not Unix sockets — the "unix://" URL
// scheme produces invalid paths (C:\ is parsed as a port).
func skipIfNoUnixSocket(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain sockets not supported on Windows")
	}
}
