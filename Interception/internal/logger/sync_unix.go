//go:build !windows

package logger

import (
	"errors"
	"syscall"
)

// isBenignSyncError reports whether a Sync() error is the harmless "this file
// descriptor can't be fsync'd" case that occurs when logs go to a console/pipe
// (stderr/stdout) instead of a regular file. On Linux this surfaces as EINVAL,
// on macOS/BSD as ENOTTY, and a closed/odd fd as EBADF. None of these indicate
// lost log data, so shutdown code can safely ignore them.
func isBenignSyncError(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == syscall.EINVAL || errno == syscall.ENOTTY || errno == syscall.EBADF
	}
	return false
}
