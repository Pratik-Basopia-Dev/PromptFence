//go:build windows

package logger

import (
	"errors"
	"syscall"
)

// isBenignSyncError reports whether a Sync() error is the harmless "this handle
// can't be flushed" case that occurs when logs go to a console/pipe (stderr/
// stdout) instead of a regular file. On Windows FlushFileBuffers on a console
// handle fails with ERROR_INVALID_HANDLE (EBADF via Go's mapping) or EINVAL.
// Neither indicates lost log data, so shutdown code can safely ignore them.
func isBenignSyncError(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == syscall.EINVAL || errno == syscall.EBADF
	}
	return false
}
