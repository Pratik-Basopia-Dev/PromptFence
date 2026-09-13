//go:build !windows

package transport

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// noFollow makes an open refuse a symlink at the final path element, so an arena
// path in a shared directory cannot be redirected by a pre-planted symlink.
const noFollow = unix.O_NOFOLLOW

type unixMapping []byte

func (m unixMapping) Close() error { return unix.Munmap([]byte(m)) }

func mmapFile(f *os.File, size int) ([]byte, io.Closer, error) {
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("arena: mmap: %w", err)
	}
	return b, unixMapping(b), nil
}
