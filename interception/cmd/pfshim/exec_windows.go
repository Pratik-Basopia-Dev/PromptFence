//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// execChild runs the child command on Windows, inheriting stdio and propagating exit code.
// Unlike Unix, this does not replace the current process.
//
// Coverage note: The os.Exit calls cannot be covered by unit tests because
// they terminate the process. The function is verified by cross-compilation
// (GOOS=windows go build) rather than runtime testing on non-Windows systems.
func execChild(argv []string, env []string) error {
	if len(argv) == 0 {
		return errors.New("empty argv")
	}

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// Set up signal relay for Ctrl-C
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		if cmd.Process != nil {
			cmd.Process.Signal(os.Interrupt)
		}
	}()

	// Run the command
	err := cmd.Run()
	if err != nil {
		// If it's an ExitError, exit with the same code
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		// Other errors (e.g., command not found)
		return err
	}

	// Success - exit with code 0
	os.Exit(0)
	return nil // unreachable
}
