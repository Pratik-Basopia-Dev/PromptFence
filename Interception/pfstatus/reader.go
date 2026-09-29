// interception/pfstatus/reader.go
package pfstatus

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
	"unsafe"
)

const (
	ringHeaderSize = 192
	completionSize = 64

	StatusPassed        = 0
	StatusInvalidDesc   = 1
	StatusTooLarge      = 2
	StatusUnsupported   = 3
	StatusExtractFailed = 4
	StatusTimeout       = 5
	StatusLimitExceeded = 6
	StatusOutputFailed  = 7
	StatusShutdown      = 8
	StatusInternalError = 9
)

// FlagStopTE is bit 0 of Completion.Flags: S2 set it because the extracted
// content was truncated mid-write, so the output file holds partial data.
const FlagStopTE uint32 = 1 << 0

// Completion mirrors s2::completion_status (64 bytes, see
// Text-extraction/s2/include/s2/request.h). Field offsets:
//
//	request_id  @  0 (8)
//	status      @  8 (4)
//	error_code  @ 12 (4)
//	output_size @ 16 (8)
//	flags       @ 24 (4)
//	_pad[9]     @ 28 (36)
type Completion struct {
	RequestID  uint64
	Status     uint32
	ErrorCode  int32
	OutputSize uint64
	Flags      uint32
}

// StopTE reports whether S2 truncated the extracted content for this request.
func (c Completion) StopTE() bool { return c.Flags&FlagStopTE != 0 }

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

	buf, closer, err := mmapFile(f, size)
	if err != nil {
		return nil, err
	}

	cap := binary.LittleEndian.Uint64(buf[128:136])
	if cap == 0 {
		closer()
		return nil, fmt.Errorf("pfstatus: capacity is 0")
	}

	return &StatusReader{
		buf:      buf,
		closer:   closer,
		capacity: cap,
	}, nil
}

func (s *StatusReader) Poll() ([]Completion, error) {
	wp := atomic.LoadUint64((*uint64)(unsafe.Pointer(&s.buf[0])))
	rp := atomic.LoadUint64((*uint64)(unsafe.Pointer(&s.buf[64])))

	if rp >= wp {
		return nil, nil
	}

	// The number of unread slots is known before the first record is decoded, so
	// the slice is sized once instead of being grown ~12 times on a full-ring
	// burst. The hint is clamped to the ring's own capacity because wp and rp are
	// read from shared memory: a header that claims more unread slots than the
	// ring holds is corrupt, and must not be able to drive the allocation.
	hint := wp - rp
	if hint > s.capacity {
		hint = s.capacity
	}
	out := make([]Completion, 0, hint)
	le := binary.LittleEndian
	for rp < wp {
		slot := rp % s.capacity
		off := ringHeaderSize + slot*completionSize
		c := Completion{
			RequestID:  le.Uint64(s.buf[off+0:]),
			Status:     le.Uint32(s.buf[off+8:]),
			ErrorCode:  int32(le.Uint32(s.buf[off+12:])),
			OutputSize: le.Uint64(s.buf[off+16:]),
			Flags:      le.Uint32(s.buf[off+24:]),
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
