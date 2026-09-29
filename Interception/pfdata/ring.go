// interception/pfdata/ring.go
package pfdata

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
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

var ErrRegionFull = errors.New("pfdata: data region full")

type Ring struct {
	buf       []byte
	closer    func() error
	size      int64
	capacity  uint64
	dataFloor uint64
	// Write cursor for the data region. Only the producer (S0) writes this. It
	// runs forward and wraps back to dataFloor, bounded by the consumer's
	// reclaim cursor — see reserve.
	dataOffset uint64
	// starts records where each submitted payload run began, indexed the same way
	// as the descriptor ring. The consumer publishes how many requests it has
	// finished with as a count, not an offset, because an offset would be
	// ambiguous at the wrap; this is what turns that count back into the barrier.
	starts []uint64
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
		binary.LittleEndian.PutUint64(buf[0:8], 0)       // write_pos
		binary.LittleEndian.PutUint64(buf[64:72], 0)     // read_pos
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
	r.starts = make([]uint64, r.capacity)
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

// ReclaimPos and ReclaimOffset are the consumer's payload-reclamation signal;
// see the ring_header comment in Text-extraction/s2/include/s2/request.h for the
// contract. ReadPos cannot be used for this: S2 advances it as soon as a
// descriptor is queued, then goes on reading the payload in place for the whole
// extraction, so reclaiming against ReadPos would overwrite bytes still in use.
func (r *Ring) ReclaimPos() uint64 {
	return atomic.LoadUint64((*uint64)(ptrAt(r.buf, 136)))
}

func (r *Ring) Close() error {
	if r.closer != nil {
		return r.closer()
	}
	return nil
}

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
	// Check ring is not full (producer must not lap the consumer).
	wp := r.WritePos()
	rp := r.ReadPos()
	if wp-rp >= r.capacity {
		return fmt.Errorf("pfdata: ring full (wp=%d rp=%d cap=%d)", wp, rp, r.capacity)
	}

	// Reserve one contiguous run for all three payloads. Contiguous because S2
	// addresses each by absolute offset and length, so none of them may straddle
	// the wrap.
	need := uint64(len(data) + len(mime) + len(filename))
	start, err := r.reserve(need, wp)
	if err != nil {
		return err
	}

	// Guard the uint32 offset fields before committing anything: the old order
	// checked this after the copies had already advanced the cursor, which leaked
	// region space on the error path.
	if start+need > math.MaxUint32 {
		return fmt.Errorf("pfdata: offset exceeds uint32 range")
	}

	// Remember where this run began; the consumer reports progress as a request
	// count and this is what turns that count back into a byte offset.
	r.starts[wp%r.capacity] = start

	r.dataOffset = start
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

// reserve returns the offset of a contiguous run of `need` bytes in the data
// region, advancing the write cursor past it, or ErrRegionFull if the space is
// not available yet.
//
// The region is circular, bounded by S2's reclaim barrier. Before that barrier
// existed this was a one-shot bump allocator: the cursor only ever moved forward
// and nothing reclaimed behind it, so after a cumulative region-size worth of
// traffic — about 31 maximum-size uploads on the shipped 256 MiB region — every
// submit failed permanently and S0 fail-closed every request until restart. The
// cursor now wraps, and the barrier is what keeps it from overwriting bytes a
// worker is still extracting from.
func (r *Ring) reserve(need uint64, wp uint64) (uint64, error) {
	if need == 0 {
		return r.dataOffset, nil
	}
	usable := uint64(r.size) - r.dataFloor
	if need > usable {
		// No amount of reclamation will ever make this fit.
		return 0, fmt.Errorf("%w: payload %d exceeds the %d-byte data region",
			ErrRegionFull, need, usable)
	}

	reclaimPos := r.ReclaimPos()

	// Nothing outstanding: every payload ever written is dead, so start over at
	// the floor. This is also the cold-start case (both counters zero).
	if reclaimPos == wp {
		if r.dataFloor+need <= uint64(r.size) {
			start := r.dataFloor
			r.dataOffset = start + need
			return start, nil
		}
		return 0, ErrRegionFull
	}

	// Zero means nothing has been reclaimed yet — which is also what an S2
	// predating reclaim_pos leaves behind. Either way there is nothing to reuse,
	// so fall back to running forward only. That is the old behaviour: safe, just
	// limited. It self-corrects the moment the consumer publishes a real count.
	if reclaimPos == 0 {
		if r.dataOffset+need <= uint64(r.size) {
			start := r.dataOffset
			r.dataOffset = start + need
			return start, nil
		}
		return 0, ErrRegionFull
	}

	// The consumer indexes its liveness table the same way as the descriptor ring,
	// so lapping a slot whose payload it has not released would both destroy our
	// own start record and corrupt its table. The existing wp-rp guard is not
	// enough: read_pos runs ahead of reclaim_pos by whatever is queued or
	// extracting. Transient — it clears as workers finish.
	if wp-reclaimPos >= r.capacity {
		return 0, ErrRegionFull
	}

	// The oldest request still in use began here, so this is the first byte that
	// must survive.
	reclaimOff := r.starts[reclaimPos%r.capacity]

	// Keep the cursor strictly short of the barrier so a full region can never be
	// mistaken for an empty one.
	if r.dataOffset >= reclaimOff {
		// Free space is [cursor, size) and then [floor, barrier).
		if r.dataOffset+need <= uint64(r.size) {
			start := r.dataOffset
			r.dataOffset = start + need
			return start, nil
		}
		if r.dataFloor+need < reclaimOff {
			start := r.dataFloor
			r.dataOffset = start + need
			return start, nil
		}
		return 0, ErrRegionFull
	}

	// Cursor has already wrapped behind the barrier: free space is [cursor, barrier).
	if r.dataOffset+need < reclaimOff {
		start := r.dataOffset
		r.dataOffset = start + need
		return start, nil
	}
	return 0, ErrRegionFull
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
