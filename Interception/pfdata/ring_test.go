// interception/pfdata/ring_test.go
package pfdata

import (
	"path/filepath"
	"testing"
)

func tempPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "pf_data")
}

func TestCreateSetsHeaderAndGeometry(t *testing.T) {
	r, err := OpenOrCreate(tempPath(t), 1<<20) // 1 MiB
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if r.Capacity() == 0 {
		t.Fatal("capacity must be > 0")
	}
	if r.DataFloor() != RingHeaderSize+r.Capacity()*DescriptorSize {
		t.Fatalf("data floor %d != header+slots", r.DataFloor())
	}
	// write_pos and read_pos start at 0
	if r.WritePos() != 0 || r.ReadPos() != 0 {
		t.Fatalf("initial positions not zero: wp=%d rp=%d", r.WritePos(), r.ReadPos())
	}
}

func TestCreateRejectsTooSmallRegion(t *testing.T) {
	_, err := OpenOrCreate(tempPath(t), 256) // smaller than header + 1 descriptor + 1 byte
	if err == nil {
		t.Fatal("expected error for region too small")
	}
}

func TestReopenMatchesOriginal(t *testing.T) {
	path := tempPath(t)
	r1, err := OpenOrCreate(path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	cap1 := r1.Capacity()
	r1.Close()

	r2, err := OpenOrCreate(path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	if r2.Capacity() != cap1 {
		t.Fatalf("reopened capacity %d != %d", r2.Capacity(), cap1)
	}
}

func TestSubmitWritesBytesAndDescriptor(t *testing.T) {
	r, err := OpenOrCreate(tempPath(t), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	data := []byte("hello world PDF content")
	mime := []byte("application/pdf")
	fname := []byte("report.pdf")

	if err := r.Submit(42, data, mime, fname); err != nil {
		t.Fatal(err)
	}
	if r.WritePos() != 1 {
		t.Fatalf("write_pos = %d, want 1", r.WritePos())
	}

	// Read the descriptor back and verify offsets point at the correct bytes.
	desc := r.readDescriptor(0)
	if desc.RequestID != 42 {
		t.Fatalf("request_id = %d, want 42", desc.RequestID)
	}
	if desc.DataSize != uint64(len(data)) {
		t.Fatalf("data_size = %d, want %d", desc.DataSize, len(data))
	}
	// The data region starts at data_floor, so the offsets must be >= data_floor.
	if desc.DataOffset < r.DataFloor() {
		t.Fatalf("data_offset %d below data_floor %d", desc.DataOffset, r.DataFloor())
	}
	// Verify the actual bytes in the region match what was submitted.
	got := string(r.buf[desc.DataOffset : desc.DataOffset+desc.DataSize])
	if got != string(data) {
		t.Fatalf("data = %q, want %q", got, string(data))
	}
	gotMIME := string(r.buf[uint64(desc.MIMEOffset) : uint64(desc.MIMEOffset)+uint64(desc.MIMELen)])
	if gotMIME != string(mime) {
		t.Fatalf("mime = %q, want %q", gotMIME, string(mime))
	}
}

func TestSubmitRejectsWhenRegionFull(t *testing.T) {
	// Tiny region — should fill quickly.
	r, err := OpenOrCreate(tempPath(t), 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	big := make([]byte, 3000)
	if err := r.Submit(1, big, []byte("text/plain"), nil); err != nil {
		t.Fatal(err)
	}
	// Second should fail — not enough data space.
	if err := r.Submit(2, big, []byte("text/plain"), nil); err == nil {
		t.Fatal("expected error when region is full")
	}
}

func TestSubmitWithNoFilename(t *testing.T) {
	r, err := OpenOrCreate(tempPath(t), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if err := r.Submit(1, []byte("x"), []byte("text/plain"), nil); err != nil {
		t.Fatal(err)
	}
	desc := r.readDescriptor(0)
	if desc.FilenameLen != 0 || desc.FilenameOffset != 0 {
		t.Fatalf("expected zero filename fields, got offset=%d len=%d",
			desc.FilenameOffset, desc.FilenameLen)
	}
}
