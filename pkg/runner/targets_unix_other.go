//go:build !windows && !darwin && !ios

package runner

import "syscall"

// shouldSkipPoll returns whether poll can't be used to wait for the data of a file: it
// always can, as it notices the end of the input no matter what the file is.
func shouldSkipPoll(syscall.RawConn) bool { return false }
