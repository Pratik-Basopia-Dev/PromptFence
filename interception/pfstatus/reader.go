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
