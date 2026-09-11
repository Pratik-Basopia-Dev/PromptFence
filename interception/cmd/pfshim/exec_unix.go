//go:build !windows

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

// execChild replaces the current process with the child command on Unix using
// syscall.Exec, which gives the child clean signal and TTY ownership. It does
// not return on success.
//
// Coverage note: the syscall.Exec call cannot be covered by unit tests because
// it replaces the current process and never returns on success. The path
// resolution error path and env-building logic are covered; only the final
// exec call itself remains uncovered.
func execChild(argv []string, env []string) error {
	if len(argv) == 0 {
		return errors.New("empty argv")
	}

	// exec.LookPath resolves bare names via PATH (checking the executable bit)
	// and uses names containing a separator (absolute or relative like ./cmd)
	// directly, matching normal shell command resolution. Reusing it avoids a
	// hand-rolled, per-platform lookup.
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}

	// Replace the current process with the child.
	return syscall.Exec(path, argv, env)
}
