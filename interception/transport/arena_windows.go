//go:build windows

package transport

import (
	"fmt"
	"io"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// noFollow has no Windows equivalent in the os package's flag set; symlink
// creation there requires privilege by default, so the open flags are unchanged.
const noFollow = 0

type winMapping struct {
	addr   uintptr
	handle windows.Handle
}

func (m *winMapping) Close() error {
	_ = windows.UnmapViewOfFile(m.addr)
	return windows.CloseHandle(m.handle)
}

func mmapFile(f *os.File, size int) ([]byte, io.Closer, error) {
	h, err := windows.CreateFileMapping(windows.Handle(f.Fd()), nil, windows.PAGE_READWRITE, 0, uint32(size), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("arena: CreateFileMapping: %w", err)
	}
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_READ|windows.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("arena: MapViewOfFile: %w", err)
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	return buf, &winMapping{addr: addr, handle: h}, nil
}
