//go:build darwin || ios

package runner

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// shouldSkipPoll returns whether poll can't be used to wait for the data of a file, as it
// wouldn't notice the end of the input: see pollMissesHangup. Anonymous pipes are not
// affected, but they can only be told apart from the named ones by not being part of a
// filesystem.
func shouldSkipPoll(conn syscall.RawConn) bool {
	skip := true
	if err := conn.Control(func(fd uintptr) { skip = isNamedPipe(int(fd)) }); err != nil {
		return true
	}
	return skip
}

// isNamedPipe checks if a file is a named pipe, assuming that it is if there is no way to
// know what it is.
func isNamedPipe(fd int) bool {
	fifo, err := isFIFO(fd)
	if err != nil {
		return true
	}
	if !fifo {
		return false
	}

	var stat unix.Statfs_t
	for {
		// it fails with EINVAL if the file is not backed by a vnode
		if err := unix.Fstatfs(fd, &stat); err != unix.EINTR {
			return err == nil
		}
	}
}
