# S0→S1→S2 Shared Data Region — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the protobuf-over-arena S0↔S1 transport with a zero-copy shared data region (`pf_data`) that S0 writes raw bytes into and S2 reads directly, with S1 as a control-only orchestrator that never touches payload bytes.

**Architecture:**
S0 writes raw attachment bytes + a `request_descriptor` into `pf_data` (a ring-buffered shared memory region using S2's existing layout). S2 reads descriptors from the ring, extracts text via Xberg, writes output files to disk, and posts `completion_status` records into a separate `pf_status` ring. S1 watches the status ring, correlates completions with pending requests, and returns verdicts to S0 over the existing UDS control socket. S1 never maps `pf_data`.

**Tech Stack:** Go 1.21+ (S0/S1), C++20 (S2), `golang.org/x/sys/unix` for mmap, `sync/atomic` for lock-free ring access, Boost.Interprocess (S2 side, already in use).

## Global Constraints

- Go minimum: whatever `interception/go.mod` declares (currently 1.23)
- C++ standard: C++20, compilers GCC 11+ / Clang 14+ / MSVC 19.29+
- S2's ring protocol (`ring_header`, `request_descriptor`, `completion_status`) is the source of truth — Go code must match its byte layout exactly
- `pf_data` must be created with mode 0600 (owner-only), matching S2's `shared_memory.cpp` permissions
- No protobuf in the data path — raw bytes only
- Attachment bytes cross zero memcpy calls between S0 and S2 (one Xberg FFI copy is unavoidable)
- All lock-free atomics must be naturally aligned and use explicit memory ordering
- Platform: Linux x86_64/ARM64 primary; macOS/Windows where Boost supports it

---

### Task 1: `pfdata` — Go package for writing into the S2 ring layout

This task creates the Go package that writes the exact binary layout S2's `shm_reader.cpp` expects. It is the foundation everything else depends on.

**Files:**
- Create: `interception/pfdata/ring.go`
- Create: `interception/pfdata/ring_unix.go`
- Create: `interception/pfdata/ring_test.go`
- Reference: `Text-extraction/s2/include/s2/request.h` (struct layouts)
- Reference: `Text-extraction/s2/src/shm_reader.cpp` (validation logic)

**Interfaces:**
- Consumes: nothing (foundational package)
- Produces:
  - `func OpenOrCreate(path string, size int64) (*Ring, error)` — mmaps a file-backed region
  - `func (r *Ring) Submit(id uint64, data, mime, filename []byte) error` — writes bytes + descriptor atomically
  - `func (r *Ring) Close() error` — munmaps
  - Constants: `RingHeaderSize = 192`, `DescriptorSize = 64`

**Layout this package implements (must match `request.h` exactly):**

```
Offset 0:     ring_header (192 bytes)
                [0:8]   write_pos  (uint64 LE, atomic)
                [8:64]  pad
                [64:72] read_pos   (uint64 LE, atomic)
                [72:128] pad
                [128:136] capacity (uint64 LE)
                [136:192] pad

Offset 192:   descriptor slots [0..capacity-1], each 64 bytes:
                [0:8]   request_id   (uint64 LE)
                [8:16]  data_offset  (uint64 LE, from region base)
                [16:24] data_size    (uint64 LE)
                [24:28] flags        (uint32 LE, 0)
                [28:32] mime_offset  (uint32 LE, from region base)
                [32:36] mime_len     (uint32 LE)
                [36:40] filename_offset (uint32 LE)
                [40:44] filename_len    (uint32 LE)
                [44:48] _pad           (uint32 LE, 0)

Offset 192 + capacity*64:  data region (raw bytes)
```

- [ ] **Step 1: Write the test for ring creation and geometry**

```go
// interception/pfdata/ring_test.go
package pfdata

import (
	"os"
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd interception && go test ./pfdata/ -run TestCreate -v`
Expected: compilation error — package does not exist

- [ ] **Step 3: Implement ring creation and mmap**

```go
// interception/pfdata/ring.go
package pfdata

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
)

const (
	RingHeaderSize = 192
	DescriptorSize = 64
	// Capacity is computed to fill the region: (size - header) / (descriptor + avgPayload).
	// We use a fixed ratio: one descriptor slot per 64 KiB of data space.
	slotDataBudget = 64 * 1024
)

type Ring struct {
	buf      []byte
	closer   func() error
	size     int64
	capacity uint64
	dataFloor uint64
	// Bump allocator for the data region. Only the producer (S0) writes this.
	dataOffset uint64
}

func OpenOrCreate(path string, size int64) (*Ring, error) {
	minSize := int64(RingHeaderSize + DescriptorSize + 1)
	if size < minSize {
		return nil, fmt.Errorf("pfdata: region size %d too small (min %d)", size, minSize)
	}

	existed := true
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if os.IsNotExist(err) {
		existed = false
		f, err = os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, fmt.Errorf("pfdata: create %s: %w", path, err)
		}
		if err := f.Truncate(size); err != nil {
			f.Close()
			os.Remove(path)
			return nil, fmt.Errorf("pfdata: truncate %s: %w", path, err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("pfdata: open %s: %w", path, err)
	}
	defer f.Close()

	buf, closer, err := mmapFile(f, int(size))
	if err != nil {
		return nil, err
	}

	r := &Ring{buf: buf, closer: closer, size: size}

	if !existed {
		// Compute capacity: fill the region with descriptors, leaving the rest
		// for the data region. Each slot needs 64 bytes of descriptor space.
		// Use at most 1 slot per slotDataBudget of remaining space.
		avail := uint64(size) - RingHeaderSize
		// slots = avail / (DescriptorSize + slotDataBudget), at least 1
		cap := avail / (DescriptorSize + slotDataBudget)
		if cap == 0 {
			cap = 1
		}
		// But also don't let descriptors consume more than half the region.
		maxByDesc := avail / (2 * DescriptorSize)
		if maxByDesc == 0 {
			maxByDesc = 1
		}
		if cap > maxByDesc {
			cap = maxByDesc
		}

		r.capacity = cap
		r.dataFloor = RingHeaderSize + cap*DescriptorSize

		// Write the ring header.
		binary.LittleEndian.PutUint64(buf[0:8], 0)     // write_pos
		binary.LittleEndian.PutUint64(buf[64:72], 0)    // read_pos
		binary.LittleEndian.PutUint64(buf[128:136], cap) // capacity
	} else {
		// Read existing header.
		r.capacity = binary.LittleEndian.Uint64(buf[128:136])
		if r.capacity == 0 {
			closer()
			return nil, fmt.Errorf("pfdata: existing region has capacity 0")
		}
		r.dataFloor = RingHeaderSize + r.capacity*DescriptorSize
		if r.dataFloor >= uint64(size) {
			closer()
			return nil, fmt.Errorf("pfdata: existing region geometry exceeds file size")
		}
	}

	r.dataOffset = r.dataFloor
	return r, nil
}

func (r *Ring) Capacity() uint64  { return r.capacity }
func (r *Ring) DataFloor() uint64 { return r.dataFloor }

func (r *Ring) WritePos() uint64 {
	return atomic.LoadUint64((*uint64)(ptrAt(r.buf, 0)))
}

func (r *Ring) ReadPos() uint64 {
	return atomic.LoadUint64((*uint64)(ptrAt(r.buf, 64)))
}

func (r *Ring) Close() error {
	if r.closer != nil {
		return r.closer()
	}
	return nil
}
```

```go
// interception/pfdata/ring_unix.go
//go:build !windows

package pfdata

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func mmapFile(f *os.File, size int) ([]byte, func() error, error) {
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("pfdata: mmap: %w", err)
	}
	return b, func() error { return unix.Munmap(b) }, nil
}

func ptrAt(buf []byte, off int) unsafe.Pointer {
	return unsafe.Pointer(&buf[off])
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd interception && go test ./pfdata/ -v`
Expected: all 3 tests PASS

- [ ] **Step 5: Write the test for Submit**

```go
// append to interception/pfdata/ring_test.go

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
	gotMIME := string(r.buf[desc.MIMEOffset : desc.MIMEOffset+uint64(desc.MIMELen)])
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
```

- [ ] **Step 6: Implement Submit and the descriptor helper**

```go
// append to interception/pfdata/ring.go

import "errors"

var ErrRegionFull = errors.New("pfdata: data region full")

type descriptor struct {
	RequestID      uint64
	DataOffset     uint64
	DataSize       uint64
	Flags          uint32
	MIMEOffset     uint32
	MIMELen        uint32
	FilenameOffset uint32
	FilenameLen    uint32
}

// Submit writes raw bytes into the data region and publishes a descriptor.
// This is the producer side — only S0 calls it. Not thread-safe: S0 has one
// writer goroutine per request slot (serialized by the pool).
func (r *Ring) Submit(id uint64, data, mime, filename []byte) error {
	// Allocate space in the data region for all three payloads.
	need := uint64(len(data) + len(mime) + len(filename))
	if r.dataOffset+need > uint64(r.size) {
		return ErrRegionFull
	}

	allocate := func(b []byte) uint64 {
		if len(b) == 0 {
			return 0
		}
		off := r.dataOffset
		copy(r.buf[off:off+uint64(len(b))], b)
		r.dataOffset += uint64(len(b))
		return off
	}

	dataOff := allocate(data)
	mimeOff := allocate(mime)
	fnameOff := allocate(filename)

	// Check ring is not full (producer must not lap the consumer).
	wp := r.WritePos()
	rp := r.ReadPos()
	if wp-rp >= r.capacity {
		return fmt.Errorf("pfdata: ring full (wp=%d rp=%d cap=%d)", wp, rp, r.capacity)
	}

	// Write the descriptor into the slot.
	slot := wp % r.capacity
	off := RingHeaderSize + slot*DescriptorSize
	le := binary.LittleEndian
	le.PutUint64(r.buf[off+0:], id)
	le.PutUint64(r.buf[off+8:], dataOff)
	le.PutUint64(r.buf[off+16:], uint64(len(data)))
	le.PutUint32(r.buf[off+24:], 0) // flags
	le.PutUint32(r.buf[off+28:], uint32(mimeOff))
	le.PutUint32(r.buf[off+32:], uint32(len(mime)))
	if len(filename) > 0 {
		le.PutUint32(r.buf[off+36:], uint32(fnameOff))
		le.PutUint32(r.buf[off+40:], uint32(len(filename)))
	} else {
		le.PutUint32(r.buf[off+36:], 0)
		le.PutUint32(r.buf[off+40:], 0)
	}
	le.PutUint32(r.buf[off+44:], 0) // _pad

	// Publish: store-release so the descriptor contents are visible before
	// the index that advertises them. Matches S2's load-acquire of write_pos.
	atomic.StoreUint64((*uint64)(ptrAt(r.buf, 0)), wp+1)
	return nil
}

// readDescriptor is a test helper — reads the descriptor at a given write index.
func (r *Ring) readDescriptor(index uint64) descriptor {
	slot := index % r.capacity
	off := RingHeaderSize + slot*DescriptorSize
	le := binary.LittleEndian
	return descriptor{
		RequestID:      le.Uint64(r.buf[off+0:]),
		DataOffset:     le.Uint64(r.buf[off+8:]),
		DataSize:       le.Uint64(r.buf[off+16:]),
		Flags:          le.Uint32(r.buf[off+24:]),
		MIMEOffset:     le.Uint32(r.buf[off+28:]),
		MIMELen:        le.Uint32(r.buf[off+32:]),
		FilenameOffset: le.Uint32(r.buf[off+36:]),
		FilenameLen:    le.Uint32(r.buf[off+40:]),
	}
}
```

- [ ] **Step 7: Run all tests**

Run: `cd interception && go test ./pfdata/ -v -count=1`
Expected: all 6 tests PASS

- [ ] **Step 8: Commit**

```bash
git add interception/pfdata/
git commit -m "feat(pfdata): Go package for writing into S2's shared-memory ring layout"
```

---

### Task 2: `pfstatus` — Go package for reading the S2 completion ring

This is S1's only connection to S2: it reads `completion_status` records from `pf_status`. S1 never maps `pf_data`.

**Files:**
- Create: `interception/pfstatus/reader.go`
- Create: `interception/pfstatus/reader_unix.go`
- Create: `interception/pfstatus/reader_test.go`
- Reference: `Text-extraction/s2/include/s2/request.h` (completion_status layout)

**Interfaces:**
- Consumes: reuses `pfdata.mmapFile` pattern (or duplicates — it's 10 lines)
- Produces:
  - `func Open(path string) (*StatusReader, error)`
  - `func (s *StatusReader) Poll() ([]Completion, error)` — returns all available completions
  - `type Completion struct { RequestID uint64; Status uint32; ErrorCode int32; OutputOffset uint64; OutputSize uint64 }`
  - `const StatusPassed = 0` (matches `te_status::passed`)

- [ ] **Step 1: Write the test for status reading**

```go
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

func createTestStatus(t *testing.T) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pf_status")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(testRegionSize); err != nil {
		t.Fatal(err)
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// We need mmap to write, so create via mmap
	f.Close()
	// Just use the reader to open it, then write the header manually
	return path, nil
}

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
```

- [ ] **Step 2: Implement the status reader**

```go
// interception/pfstatus/reader.go
package pfstatus

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ringHeaderSize = 192
	completionSize = 64

	StatusPassed          = 0
	StatusInvalidDesc     = 1
	StatusTooLarge        = 2
	StatusUnsupported     = 3
	StatusExtractFailed   = 4
	StatusTimeout         = 5
	StatusLimitExceeded   = 6
	StatusOutputFailed    = 7
	StatusShutdown        = 8
	StatusInternalError   = 9
)

type Completion struct {
	RequestID    uint64
	Status       uint32
	ErrorCode    int32
	OutputOffset uint64
	OutputSize   uint64
}

type StatusReader struct {
	buf      []byte
	closer   func() error
	capacity uint64
}

func Open(path string) (*StatusReader, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("pfstatus: open %s: %w", path, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("pfstatus: stat %s: %w", path, err)
	}
	size := int(fi.Size())
	if size < ringHeaderSize+completionSize {
		return nil, fmt.Errorf("pfstatus: region too small (%d bytes)", size)
	}

	buf, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("pfstatus: mmap: %w", err)
	}

	cap := binary.LittleEndian.Uint64(buf[128:136])
	if cap == 0 {
		unix.Munmap(buf)
		return nil, fmt.Errorf("pfstatus: capacity is 0")
	}

	return &StatusReader{
		buf:      buf,
		closer:   func() error { return unix.Munmap(buf) },
		capacity: cap,
	}, nil
}

func (s *StatusReader) Poll() ([]Completion, error) {
	wp := atomic.LoadUint64((*uint64)(unsafe.Pointer(&s.buf[0])))
	rp := atomic.LoadUint64((*uint64)(unsafe.Pointer(&s.buf[64])))

	if rp >= wp {
		return nil, nil
	}

	var out []Completion
	le := binary.LittleEndian
	for rp < wp {
		slot := rp % s.capacity
		off := ringHeaderSize + slot*completionSize
		c := Completion{
			RequestID:    le.Uint64(s.buf[off+0:]),
			Status:       le.Uint32(s.buf[off+8:]),
			ErrorCode:    int32(le.Uint32(s.buf[off+12:])),
			OutputOffset: le.Uint64(s.buf[off+16:]),
			OutputSize:   le.Uint64(s.buf[off+24:]),
		}
		out = append(out, c)
		rp++
	}

	// Advance read_pos with release semantics so S2 sees the freed slots.
	atomic.StoreUint64((*uint64)(unsafe.Pointer(&s.buf[64])), rp)
	return out, nil
}

func (s *StatusReader) Close() error {
	if s.closer != nil {
		return s.closer()
	}
	return nil
}
```

- [ ] **Step 3: Run tests**

Run: `cd interception && go test ./pfstatus/ -v -count=1`
Expected: all 3 tests PASS

- [ ] **Step 4: Commit**

```bash
git add interception/pfstatus/
git commit -m "feat(pfstatus): Go reader for S2's completion status ring"
```

---

### Task 3: Replace S0→S1 transport — S0 writes `pf_data` directly, UDS carries control only

This is the big change. The protobuf-over-arena slot mechanism is replaced with: S0 writes raw bytes into `pf_data` (via `pfdata.Ring.Submit`), then sends a lightweight control message over the UDS telling S1 the request_id. S1 replies with a verdict over the same UDS. The arena (slot-based protobuf) is deleted.

**Files:**
- Modify: `interception/transport/shm_client.go` — replace `roundTrip` to use `pfdata.Ring` instead of arena
- Modify: `interception/transport/shm_server.go` — replace `handle` loop to receive control messages instead of reading protobuf from arena
- Modify: `interception/transport/control.go` — add `writeControlSubmit`/`readControlSubmit` and `writeControlVerdict`/`readControlVerdict` messages
- Modify: `interception/config/config.go` — replace `ArenaPath`/`Slots`/`SlotBytes` with `DataPath`/`DataSize`
- Modify: `interception/promptfence.yaml` — update config
- Delete: `interception/transport/arena.go` — the slot-based protobuf arena
- Delete: `interception/transport/arena_unix.go` — mmap helper (moved to pfdata)
- Delete: `interception/transport/convert.go` — protobuf conversion (no longer needed in transport)
- Modify: `interception/transport/corner_test.go` — update tests for new transport
- Create: `interception/transport/shm_integration_test.go` — end-to-end test through new transport

**Interfaces:**
- Consumes: `pfdata.Ring.Submit` (Task 1), `pfstatus.StatusReader.Poll` (Task 2)
- Produces: same `Client` and `Server` interfaces as before — `Evaluate(ctx, ir) (Verdict, error)` and `io.Closer`

This task is large but atomic: the old transport and the new transport cannot coexist (they use incompatible wire formats). It must be done as one switchover.

- [ ] **Step 1: Update the control protocol with new message types**

Add to `interception/transport/control.go`:

```go
// New control messages for the pf_data architecture.
// The UDS now carries only metadata, never payload bytes.

// writeSubmit sends: [1 byte: msgSubmit][8 bytes BE: request_id]
func writeSubmit(w io.Writer, requestID uint64) error {
	var buf [9]byte
	buf[0] = msgSubmit
	binary.BigEndian.PutUint64(buf[1:], requestID)
	_, err := w.Write(buf[:])
	return err
}

// readSubmit reads a submit message. Returns the request_id.
func readSubmit(r io.Reader) (uint64, error) {
	var buf [9]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return 0, err
	}
	if buf[0] != msgSubmit {
		return 0, fmt.Errorf("expected msgSubmit (%d), got %d", msgSubmit, buf[0])
	}
	return binary.BigEndian.Uint64(buf[1:]), nil
}

// writeVerdict sends: [1 byte: msgVerdict][1 byte: action len][action string][2 bytes BE: reason len][reason string]
func writeControlVerdict(w io.Writer, action, reason string) error {
	if err := writeByte(w, msgVerdict); err != nil {
		return err
	}
	if err := writeStr(w, action); err != nil {
		return err
	}
	return writeStr(w, reason)
}

// readControlVerdict reads a verdict message.
func readControlVerdict(r io.Reader) (action, reason string, err error) {
	b, err := readByte(r)
	if err != nil {
		return "", "", err
	}
	if b != msgVerdict {
		return "", "", fmt.Errorf("expected msgVerdict (%d), got %d", msgVerdict, b)
	}
	action, err = readStr(r)
	if err != nil {
		return "", "", err
	}
	reason, err = readStr(r)
	return action, reason, err
}

const (
	msgSubmit  = 2
	msgVerdict = 3
)

func writeByte(w io.Writer, b byte) error {
	_, err := w.Write([]byte{b})
	return err
}

func readByte(r io.Reader) (byte, error) {
	var buf [1]byte
	_, err := io.ReadFull(r, buf[:])
	return buf[0], err
}
```

- [ ] **Step 2: Update config — replace arena fields with data region fields**

In `interception/config/config.go`, replace:

```go
type SharedMemoryConfig struct {
	ControlSocket string `yaml:"control_socket"`
	DataPath      string `yaml:"data_path"`
	DataSize      int64  `yaml:"data_size"`
	StatusPath    string `yaml:"status_path"`
	AuthTokenEnv  string `yaml:"auth_token_env"`
	DialTimeoutMS int    `yaml:"dial_timeout_ms"`
	CallTimeoutMS int    `yaml:"call_timeout_ms"`
}
```

Update defaults:
```go
defaultDataPath   = "/run/promptfence/pf-data"
defaultDataSize   = 256 << 20  // 256 MiB
defaultStatusPath = "/run/promptfence/pf-status"
```

Update validation: remove `Slots`/`SlotBytes` ceiling checks, add `DataSize` minimum check (must hold header + 1 descriptor + 1 byte payload).

- [ ] **Step 3: Rewrite shm_client.go — Submit to pf_data, send control, receive verdict**

The new `roundTrip`:
1. `r.ring.Submit(requestID, attachmentBytes, mime, filename)` — zero-copy write into `pf_data`
2. `writeSubmit(conn, requestID)` — 9 bytes over UDS
3. `readControlVerdict(conn)` — small message back
4. Convert action/reason to `model.Verdict`

No `proto.Marshal`, no `arena.writeSlot`, no `arena.readSlot`, no `proto.Unmarshal`.

- [ ] **Step 4: Rewrite shm_server.go — receive control, poll status, return verdict**

The new `handle` loop:
1. Hello/ack handshake (kept, minus the slot assignment)
2. `readSubmit(conn)` — gets request_id
3. Poll `pfstatus.StatusReader` for a `Completion` with matching request_id
4. If `StatusPassed`: read output file, run `s.eval.Evaluate()`, build verdict
5. If failed: return `ActionBlock` with reason from error code
6. `writeControlVerdict(conn, verdict.Action, verdict.Reason)`

- [ ] **Step 5: Delete arena.go, arena_unix.go, convert.go**

```bash
rm interception/transport/arena.go interception/transport/arena_unix.go interception/transport/convert.go
```

- [ ] **Step 6: Update promptfence.yaml**

```yaml
transport:
  mode: shared_memory
  shared_memory:
    control_socket: "unix:///tmp/pf-demo/s1-control.sock"
    data_path: "/tmp/pf-demo/pf-data"
    data_size: 268435456          # 256 MiB
    status_path: "/tmp/pf-demo/pf-status"
    auth_token_env: ""
    dial_timeout_ms: 2000
    call_timeout_ms: 30000        # includes S2 extraction time
```

- [ ] **Step 7: Update corner_test.go — remove arena tests, add new transport tests**

Remove all `TestArena*` tests (they test the deleted arena.go). Add tests for the new control messages (`writeSubmit`/`readSubmit`, `writeControlVerdict`/`readControlVerdict`). Update `shmTestConfig` helper to use new config fields.

- [ ] **Step 8: Write integration test**

```go
// interception/transport/shm_integration_test.go

func TestSHMEndToEnd(t *testing.T) {
	// 1. Create pf_data region
	// 2. Create pf_status region (pre-write a completion for request_id=1)
	// 3. Start shm server with a stub evaluator
	// 4. Connect client, call Evaluate with an attachment
	// 5. Verify: bytes appear in pf_data at the right offset
	// 6. Verify: verdict comes back
}
```

- [ ] **Step 9: Run all tests**

Run: `cd interception && go test ./... -count=1`
Expected: all packages PASS

- [ ] **Step 10: Commit**

```bash
git add -A interception/
git commit -m "feat(transport): replace protobuf arena with zero-copy pf_data shared region

S0 writes raw attachment bytes directly into pf_data (the ring S2 reads).
S1 is control-only: it watches the status ring and returns verdicts over UDS.
No protobuf in the data path. Zero memcpy between S0 and S2."
```

---

### Task 4: Point S2 at `pf_data` instead of its own input region

S2 already reads from a ring with exactly this layout. The only change is the region name in the config and switching from `open_or_create` to `open_existing` for the input (since S0 now creates it).

**Files:**
- Modify: `Text-extraction/s2/config/s2.yaml` — change `input.shared_memory.name` to `pf_data` path, add note
- Modify: `Text-extraction/s2/src/server.cpp` — open input shm with `open_existing` mode (S0 creates it)
- Modify: `Text-extraction/s2/tests/test_s2.cpp` — update test arena names if needed

**Interfaces:**
- Consumes: `pf_data` region (created by S0 via Task 1)
- Produces: extracted text files in the output directory, completion records in `pf_status`

- [ ] **Step 1: Update s2.yaml**

```yaml
input:
  shared_memory:
    name: pf-data              # created by S0; S2 opens existing
    size: 268435456            # must match S0's data_size
```

- [ ] **Step 2: Change server.cpp to open_existing for input**

In `server.cpp`, change:
```cpp
input_shm_ = std::make_unique<shared_memory_region>(
    cfg_.input_shm.name, cfg_.input_shm.size,
    shared_memory_region::open_mode::open_existing);  // was open_or_create
```

This enforces that S0 starts first and creates the region. S2 starting before S0 is a clear error ("shared memory not found") rather than a silent creation of an empty region S0 doesn't know about.

- [ ] **Step 3: Run S2 tests**

Run: `cd Text-extraction/s2 && cmake --build build-rev -j8 && cd build-rev && LD_LIBRARY_PATH=/opt/PromptFence-3p/xberg/xberg-ffi-linux-x86_64/lib ./s2_tests`
Expected: tests still pass (test helpers create their own regions)

- [ ] **Step 4: Commit**

```bash
git add Text-extraction/s2/
git commit -m "feat(s2): open pf_data from S0 instead of creating own input region"
```

---

### Task 5: End-to-end integration test — S0 → pf_data → S2 → pf_status → S1 → verdict

This test proves the whole pipeline works with real bytes crossing the shared memory boundary.

**Files:**
- Create: `interception/integration/e2e_test.go` — Go test that:
  1. Creates `pf_data` region via `pfdata.OpenOrCreate`
  2. Starts `pfextractd` as a subprocess pointing at `pf_data`
  3. Starts an S1 shm server that polls `pf_status`
  4. Connects an S0 client, submits a text file attachment
  5. Waits for the verdict
  6. Verifies the output file contains the extracted text
  7. Shuts down S2

**Interfaces:**
- Consumes: everything from Tasks 1-4
- Produces: proof that the zero-copy pipeline works end-to-end

- [ ] **Step 1: Write the e2e test**

```go
// interception/integration/e2e_test.go
package integration

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/promptfence/s0/model"
	"github.com/promptfence/s0/pfdata"
	"github.com/promptfence/s0/pfstatus"
)

func TestE2EFileExtraction(t *testing.T) {
	if _, err := exec.LookPath("pfextractd"); err != nil {
		t.Skip("pfextractd not in PATH")
	}

	tmp := t.TempDir()
	dataPath := filepath.Join(tmp, "pf-data")
	statusPath := filepath.Join(tmp, "pf-status")
	outputDir := filepath.Join(tmp, "output")
	os.MkdirAll(outputDir, 0755)

	// 1. Create pf_data
	ring, err := pfdata.OpenOrCreate(dataPath, 16<<20) // 16 MiB
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()

	// 2. Write s2 config
	s2cfg := filepath.Join(tmp, "s2.yaml")
	os.WriteFile(s2cfg, []byte(`
server:
  workers: 1
input:
  shared_memory:
    name: `+dataPath+`
    size: 16777216
status:
  shared_memory:
    name: `+statusPath+`
    size: 4096
output:
  mode: disk
  disk:
    directory: `+outputDir+`
`), 0600)

	// 3. Start pfextractd
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s2 := exec.CommandContext(ctx, "pfextractd", s2cfg)
	s2.Stdout = os.Stdout
	s2.Stderr = os.Stderr
	if err := s2.Start(); err != nil {
		t.Fatal(err)
	}
	defer s2.Process.Signal(os.Interrupt)

	time.Sleep(500 * time.Millisecond) // let S2 start

	// 4. Submit a request
	content := []byte("The quick brown fox jumps over the lazy dog.\n")
	if err := ring.Submit(1, content, []byte("text/plain"), []byte("test.txt")); err != nil {
		t.Fatal(err)
	}

	// 5. Poll status
	sr, err := pfstatus.Open(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sr.Close()

	deadline := time.Now().Add(10 * time.Second)
	var completion pfstatus.Completion
	for time.Now().Before(deadline) {
		completions, _ := sr.Poll()
		for _, c := range completions {
			if c.RequestID == 1 {
				completion = c
				goto found
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out waiting for completion")

found:
	if completion.Status != pfstatus.StatusPassed {
		t.Fatalf("extraction failed: status=%d error=%d", completion.Status, completion.ErrorCode)
	}

	// 6. Verify output file
	out, err := os.ReadFile(filepath.Join(outputDir, "1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("output file is empty")
	}
	t.Logf("extracted %d bytes: %q", len(out), string(out[:min(len(out), 80)]))
}

func min(a, b int) int {
	if a < b { return a }
	return b
}
```

- [ ] **Step 2: Run the test**

Run: `cd interception && PATH=$PATH:../Text-extraction/s2/build-rev go test ./integration/ -v -count=1 -timeout 60s`
Expected: PASS — the text file goes through shared memory, Xberg extracts it, output appears on disk

- [ ] **Step 3: Commit**

```bash
git add interception/integration/
git commit -m "test: end-to-end S0→pf_data→S2→pf_status pipeline test"
```

---

### Task 6: Clean up — remove protobuf from the data path

With the new transport working, remove the protobuf dependency from the wire path. Keep `proto/` for model type definitions (they're still used for type safety in the codebase), but remove the marshal/unmarshal from transport.

**Files:**
- Delete: `interception/transport/convert.go` (if not already deleted in Task 3)
- Modify: `interception/transport/shm_client.go` — remove `proto` import if still present
- Modify: `interception/transport/shm_server.go` — remove `proto` import if still present
- Run: `go mod tidy`

- [ ] **Step 1: Verify no protobuf marshal/unmarshal remains in transport/**

```bash
grep -rn 'proto.Marshal\|proto.Unmarshal\|reqToProto\|verdictToProto\|reqFromProto\|verdictFromProto' interception/transport/
```

Expected: no matches

- [ ] **Step 2: go mod tidy and test**

```bash
cd interception && go mod tidy && go test ./... -count=1
```

- [ ] **Step 3: Commit**

```bash
git commit -am "chore: remove protobuf from transport data path"
```

---

## Summary

| Task | What | Lines (est.) |
|------|------|-------------|
| 1 | `pfdata` — Go ring writer matching S2 layout | ~200 new |
| 2 | `pfstatus` — Go completion reader | ~150 new |
| 3 | Replace S0↔S1 transport (the big one) | ~400 new, ~600 deleted |
| 4 | Point S2 at `pf_data` | ~10 changed |
| 5 | End-to-end integration test | ~100 new |
| 6 | Clean up protobuf from data path | net negative |

**Total: ~850 new, ~600 deleted. Net: ~250 lines added.**

After all 6 tasks:
- S0 writes raw bytes into `pf_data` → S2 reads in place (zero copy)
- S1 watches `pf_status` for completions (control only, never touches bytes)
- No protobuf in the data path
- The existing S2 ring protocol is unchanged
- UDS carries only request_id and verdict (< 100 bytes per request)
