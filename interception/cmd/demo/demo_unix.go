//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// setProcAttr puts `go run` and its compiled grandchild in a new process group
// so signalStop can reap the whole tree with one negative-pid signal.
func setProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// signalStop sends SIGTERM to the entire process group (negative pid), reaping
// both `go run` and the s1 grandchild it spawned so no orphaned pipe lingers.
func signalStop(cmd *exec.Cmd) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
}
