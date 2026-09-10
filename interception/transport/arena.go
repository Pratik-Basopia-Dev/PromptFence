package transport

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

const (
	arenaMagic      = "PFSM"
	arenaVersion    = 1
	arenaHeaderSize = 32 // magic(4) + version(4) + slots(4) + pad(4) + slotBytes(8) + reserved(8)
)

func slotStride(slotBytes int64) int64 { return 4 + slotBytes }
func arenaSize(slots int, slotBytes int64) int64 {
	return arenaHeaderSize + int64(slots)*slotStride(slotBytes)
}

type arena struct {
	buf       []byte
	closer    io.Closer
	slots     int
	slotBytes int64
}

func createArena(path string, slots int, slotBytes int64) (*arena, error) {
	if slots <= 0 || slotBytes <= 0 {
		return nil, fmt.Errorf("arena: bad geometry slots=%d slotBytes=%d", slots, slotBytes)
	}
	size := arenaSize(slots, slotBytes)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("arena: open: %w", err)
	}
	defer f.Close()
	if err := f.Truncate(size); err != nil {
		return nil, fmt.Errorf("arena: truncate: %w", err)
	}
	buf, closer, err := mmapFile(f, int(size))
	if err != nil {
		return nil, err
	}
	a := &arena{buf: buf, closer: closer, slots: slots, slotBytes: slotBytes}
	copy(a.buf[0:4], arenaMagic)
	binary.LittleEndian.PutUint32(a.buf[4:8], arenaVersion)
	binary.LittleEndian.PutUint32(a.buf[8:12], uint32(slots))
	binary.LittleEndian.PutUint64(a.buf[16:24], uint64(slotBytes))
	return a, nil
}

func openArena(path string, slots int, slotBytes int64) (*arena, error) {
	size := arenaSize(slots, slotBytes)
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("arena: open: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("arena: stat: %w", err)
	}
	if info.Size() < size {
		return nil, fmt.Errorf("arena: file too small: %d < %d", info.Size(), size)
	}
	buf, closer, err := mmapFile(f, int(size))
	if err != nil {
		return nil, err
	}
	a := &arena{buf: buf, closer: closer, slots: slots, slotBytes: slotBytes}
	if string(a.buf[0:4]) != arenaMagic {
		a.Close()
		return nil, fmt.Errorf("arena: bad magic")
	}
	if v := binary.LittleEndian.Uint32(a.buf[4:8]); v != arenaVersion {
		a.Close()
		return nil, fmt.Errorf("arena: version %d unsupported", v)
	}
	if s := binary.LittleEndian.Uint32(a.buf[8:12]); int(s) != slots {
		a.Close()
		return nil, fmt.Errorf("arena: slot count mismatch %d != %d", s, slots)
	}
	if sb := binary.LittleEndian.Uint64(a.buf[16:24]); int64(sb) != slotBytes {
		a.Close()
		return nil, fmt.Errorf("arena: slot size mismatch %d != %d", sb, slotBytes)
	}
	return a, nil
}

func (a *arena) slotOffset(i int) (int64, error) {
	if i < 0 || i >= a.slots {
		return 0, fmt.Errorf("arena: slot index %d out of range [0,%d)", i, a.slots)
	}
	return arenaHeaderSize + int64(i)*slotStride(a.slotBytes), nil
}

func (a *arena) writeSlot(i int, payload []byte) error {
	if int64(len(payload)) > a.slotBytes {
		return fmt.Errorf("arena: payload %d exceeds slot_bytes %d", len(payload), a.slotBytes)
	}
	off, err := a.slotOffset(i)
	if err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(a.buf[off:off+4], uint32(len(payload)))
	copy(a.buf[off+4:off+4+int64(len(payload))], payload)
	return nil
}

func (a *arena) readSlot(i int) ([]byte, error) {
	off, err := a.slotOffset(i)
	if err != nil {
		return nil, err
	}
	n := int64(binary.LittleEndian.Uint32(a.buf[off : off+4]))
	if n > a.slotBytes {
		return nil, fmt.Errorf("arena: slot %d declares len %d > slot_bytes %d", i, n, a.slotBytes)
	}
	out := make([]byte, n) // copy out of shared memory
	copy(out, a.buf[off+4:off+4+n])
	return out, nil
}

func (a *arena) Close() error {
	if a.closer != nil {
		return a.closer.Close()
	}
	return nil
}
