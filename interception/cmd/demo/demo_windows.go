//go:build windows

package main

import "os/exec"

// setProcAttr is a no-op on Windows: there is no POSIX process group to set up.
// cmd.WaitDelay (set by the caller) still bounds any lingering pipe I/O.
func setProcAttr(cmd *exec.Cmd) {}

// signalStop kills the process on Windows. Process-group semantics differ from
// POSIX; a plain Kill plus the caller's WaitDelay is sufficient for this dev
// helper (the demo is not shipped and is exercised on unix in CI).
func signalStop(cmd *exec.Cmd) {
	_ = cmd.Process.Kill()
}
