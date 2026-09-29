//go:build !windows

package transport

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// mmapTestFile maps an already-sized file for reading and writing.
//
// Test-only, and deliberately a copy of pfstatus's private helper rather than an
// export of it: pf_status has exactly one real producer, S2, and a Go writer
// living in pfstatus would imply that S0 or S1 writes the ring. Keeping it in a
// _test.go file means it is never compiled into any shipped binary.
func mmapTestFile(f *os.File, size int) ([]byte, func() error, error) {
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, nil, fmt.Errorf("mmapTestFile: %w", err)
	}
	return b, func() error { return unix.Munmap(b) }, nil
}
