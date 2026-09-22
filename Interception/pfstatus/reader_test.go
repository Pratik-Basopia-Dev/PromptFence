// interception/pfstatus/reader_test.go
package pfstatus

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

const (
	headerSize     = 192
	statusSize     = 64
	testSlots      = 8
	testRegionSize = headerSize + testSlots*statusSize
)

// writeStatusRegion creates a status ring file with specific completions.
func writeStatusRegion(t *testing.T, completions []Completion) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pf_status")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(testRegionSize); err != nil {
		t.Fatal(err)
	}
	f.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, testRegionSize)
	copy(buf, raw)
	le := binary.LittleEndian

	// Header
	le.PutUint64(buf[0:], uint64(len(completions))) // write_pos
	le.PutUint64(buf[64:], 0)                        // read_pos
	le.PutUint64(buf[128:], testSlots)                // capacity

	// Write completion records
	for i, c := range completions {
		off := headerSize + i*statusSize
		le.PutUint64(buf[off+0:], c.RequestID)
		le.PutUint32(buf[off+8:], c.Status)
		le.PutUint32(buf[off+12:], uint32(c.ErrorCode))
		le.PutUint64(buf[off+16:], c.OutputOffset)
		le.PutUint64(buf[off+24:], c.OutputSize)
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPollReadsCompletions(t *testing.T) {
	path := writeStatusRegion(t, []Completion{
		{RequestID: 1, Status: StatusPassed, OutputSize: 100},
		{RequestID: 2, Status: 4, ErrorCode: 1010}, // extract_failed
	})
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	got, err := r.Poll()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d completions, want 2", len(got))
	}
	if got[0].RequestID != 1 || got[0].Status != StatusPassed {
		t.Fatalf("completion 0: %+v", got[0])
	}
	if got[1].RequestID != 2 || got[1].Status != 4 {
		t.Fatalf("completion 1: %+v", got[1])
	}

	// Second poll should return nothing (read_pos advanced).
	got2, _ := r.Poll()
	if len(got2) != 0 {
		t.Fatalf("second poll got %d, want 0", len(got2))
	}
}

func TestPollReturnsEmptyWhenNothingNew(t *testing.T) {
	path := writeStatusRegion(t, nil)
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, _ := r.Poll()
	if len(got) != 0 {
		t.Fatalf("got %d, want 0", len(got))
	}
}
