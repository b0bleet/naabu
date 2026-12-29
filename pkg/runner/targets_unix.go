//go:build !windows

package runner

import (
	"context"
	"os"
	"syscall"
	"time"
)

const (
	// pipeWakeInterval is the time between two attempts to unblock openNamedPipe
	pipeWakeInterval = time.Millisecond
	// pipeWakeTimeout is how long they go on for
	pipeWakeTimeout = time.Second
)

// openNamedPipe opens a named pipe for reading, which blocks until somebody opens it
// for writing. It gives up as soon as ctx is done, returning the reason.
func openNamedPipe(ctx context.Context, path string) (*os.File, error) {
	type result struct {
		file *os.File
		err  error
	}
	opened := make(chan result, 1)
	go func() {
		file, err := os.Open(path)
		opened <- result{file: file, err: err}
	}()

	select {
	case res := <-opened:
		return res.file, res.err
	case <-ctx.Done():
	}

	// The call in progress can't be interrupted. If it was left behind it would be the
	// reader of the next writer, whose data would be lost: act as the writer it's
	// waiting for instead. That fails, without blocking, if it's not waiting yet.
	ticker := time.NewTicker(pipeWakeInterval)
	defer ticker.Stop()
	timeout := time.NewTimer(pipeWakeTimeout)
	defer timeout.Stop()
	for {
		if writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = writer.Close()
		}

		select {
		case res := <-opened:
			if res.err == nil {
				_ = res.file.Close()
			}
			return nil, ctx.Err()
		case <-ticker.C:
		case <-timeout.C:
			// it can't be unblocked, e.g. it's not writable or it was removed
			go func() {
				if res := <-opened; res.err == nil {
					_ = res.file.Close()
				}
			}()
			return nil, ctx.Err()
		}
	}
}
