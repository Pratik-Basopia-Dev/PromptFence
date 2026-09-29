//go:build windows

package transport

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// mmapTestFile maps an already-sized file for reading and writing.
//
// Test-only, and deliberately a copy of pfstatus's private helper rather than an
// export of it: pf_status has exactly one real producer, S2, and a Go writer
// living in pfstatus would imply that S0 or S1 writes the ring. Keeping it in a
// _test.go file means it is never compiled into any shipped binary.
//
// The file must already be its final size. Windows refuses to resize a file with
// an active mapped section, which is the whole reason the fake writes through a
// mapping here instead of reopening the file and calling WriteAt: mixing file I/O
// with mapped I/O on one file has no coherence guarantee on Windows, and Linux
// only tolerates it because its page cache is unified.
func mmapTestFile(f *os.File, size int) ([]byte, func() error, error) {
	h, err := windows.CreateFileMapping(
		windows.Handle(f.Fd()), nil,
		windows.PAGE_READWRITE,
		uint32(uint64(size)>>32), uint32(size),
		nil)
	if err != nil {
		return nil, nil, fmt.Errorf("mmapTestFile: CreateFileMapping: %w", err)
	}

	addr, err := windows.MapViewOfFile(h,
		windows.FILE_MAP_READ|windows.FILE_MAP_WRITE,
		0, 0, uintptr(size))
	if err != nil {
		windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("mmapTestFile: MapViewOfFile: %w", err)
	}

	buf := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	return buf, func() error {
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(h)
		return nil
	}, nil
}
