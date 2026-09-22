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

	// Guard against uint32 overflow for offsets.
	if mimeOff > math.MaxUint32 || fnameOff > math.MaxUint32 {
		return fmt.Errorf("pfdata: offset exceeds uint32 range")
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
