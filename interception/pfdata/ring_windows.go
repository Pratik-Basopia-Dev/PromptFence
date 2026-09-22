//go:build windows

package pfdata

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func mmapFile(f *os.File, size int) ([]byte, func() error, error) {
	h, err := windows.CreateFileMapping(
		windows.Handle(f.Fd()), nil,
		windows.PAGE_READWRITE,
		uint32(uint64(size)>>32), uint32(size),
		nil)
	if err != nil {
		return nil, nil, fmt.Errorf("pfdata: CreateFileMapping: %w", err)
	}

	addr, err := windows.MapViewOfFile(h,
		windows.FILE_MAP_READ|windows.FILE_MAP_WRITE,
		0, 0, uintptr(size))
	if err != nil {
		windows.CloseHandle(h)
		return nil, nil, fmt.Errorf("pfdata: MapViewOfFile: %w", err)
	}

	buf := unsafe.Slice((*byte)(unsafe.Pointer(addr)), size)
	return buf, func() error {
		windows.UnmapViewOfFile(addr)
		windows.CloseHandle(h)
		return nil
	}, nil
}

func ptrAt(buf []byte, off int) unsafe.Pointer {
	return unsafe.Pointer(&buf[off])
}
