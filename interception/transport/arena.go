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

	// maxArenaBytes caps the total mapping. config validates its own (tighter)
	// ceilings, but this is the last line of defense for any other caller: the
	// whole arena is mapped for the process lifetime, so an oversized geometry is
	// a permanent RSS/address-space commitment on a small laptop, and unchecked
	// slots*slotBytes can overflow int64 into a negative (or int-truncated) size
	// that reaches mmap.
	maxArenaBytes = 1 << 30 // 1 GiB
)

func slotStride(slotBytes int64) int64 { return 4 + slotBytes }

// arenaSize returns the total mapping size for the geometry, rejecting anything
// non-positive, oversized, or large enough to overflow the multiplication. The
// division form of the overflow check runs before the multiply, so it cannot
// itself overflow.
func arenaSize(slots int, slotBytes int64) (int64, error) {
	if slots <= 0 || slotBytes <= 0 {
		return 0, fmt.Errorf("arena: bad geometry slots=%d slotBytes=%d", slots, slotBytes)
	}
	stride := slotStride(slotBytes)
	if int64(slots) > (maxArenaBytes-arenaHeaderSize)/stride {
		return 0, fmt.Errorf("arena: geometry slots=%d slotBytes=%d exceeds %d bytes", slots, slotBytes, maxArenaBytes)
	}
	return arenaHeaderSize + int64(slots)*stride, nil
}

type arena struct {
	buf       []byte
	closer    io.Closer
	slots     int
	slotBytes int64
	// info identifies the mapped file (openArena only). A mapping outlives an
	// unlink, so this is the only way a client can tell that the arena it holds is
	// no longer the arena the server is using. See sameFileAs.
	info os.FileInfo
}

// sameFileAs reports whether path still names the file this arena maps. serveSHM
// unlinks the arena when S1 stops and creates a fresh one when it starts, so after
// an S1 restart a client's mapping refers to an unlinked inode nobody reads or
// writes. Round-tripping against that inode would produce a plausible-looking
// answer from stale bytes instead of a refusal, so callers must detect it.
func (a *arena) sameFileAs(path string) bool {
	if a.info == nil {
		return true // created, not opened: we own the file, nothing to compare
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return os.SameFile(a.info, info)
}

func createArena(path string, slots int, slotBytes int64) (*arena, error) {
	size, err := arenaSize(slots, slotBytes)
	if err != nil {
		return nil, err
	}
	// O_NOFOLLOW: the arena path is commonly a shared directory (/run, /tmp), so
	// a pre-planted symlink would otherwise redirect our create+truncate onto a
	// file of the attacker's choosing and let them read every request body out of
	// the mapping. Refuse to follow instead.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC|noFollow, 0o600)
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
	size, err := arenaSize(slots, slotBytes)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|noFollow, 0o600)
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
	a := &arena{buf: buf, closer: closer, slots: slots, slotBytes: slotBytes, info: info}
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
