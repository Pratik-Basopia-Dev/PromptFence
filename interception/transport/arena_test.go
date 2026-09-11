package transport

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestArenaCreateOpenRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	srv, err := createArena(path, 4, 1024)
	if err != nil {
		t.Fatalf("createArena: %v", err)
	}
	defer srv.Close()

	cli, err := openArena(path, 4, 1024)
	if err != nil {
		t.Fatalf("openArena: %v", err)
	}
	defer cli.Close()

	msg := []byte("hello arena")
	if err := srv.writeSlot(2, msg); err != nil {
		t.Fatalf("writeSlot: %v", err)
	}
	got, err := cli.readSlot(2)
	if err != nil {
		t.Fatalf("readSlot: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("slot 2 = %q, want %q", got, msg)
	}
}

func TestArenaWriteRejectsOversized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.writeSlot(0, make([]byte, 9)); err == nil {
		t.Fatal("expected error writing payload larger than slot_bytes")
	}
}

func TestArenaReadRejectsCorruptLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 1, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	// Corrupt the slot length prefix to exceed slotBytes.
	off := arenaHeaderSize
	a.buf[off] = 0xFF
	a.buf[off+1] = 0xFF
	a.buf[off+2] = 0xFF
	a.buf[off+3] = 0xFF
	if _, err := a.readSlot(0); err == nil {
		t.Fatal("expected error reading corrupt (oversized) slot length")
	}
}

func TestArenaOpenRejectsGeometryMismatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 4, 1024)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	if _, err := openArena(path, 8, 1024); err == nil {
		t.Fatal("expected error: slot count mismatch vs header")
	}
}

func TestArenaSlotIndexBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "arena")
	a, err := createArena(path, 2, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.writeSlot(2, []byte("x")); err == nil {
		t.Fatal("expected error: slot index out of range")
	}
	if _, err := a.readSlot(-1); err == nil {
		t.Fatal("expected error: negative slot index")
	}
}

// TestArenaCloseNilCloser covers the closer==nil branch of arena.Close: a
// zero-value arena (no mmap) closes cleanly with a nil error. This branch is
// reachable (not Windows-dead) and must not panic.
func TestArenaCloseNilCloser(t *testing.T) {
	if err := (&arena{}).Close(); err != nil {
		t.Fatalf("nil-closer Close: %v", err)
	}
}
