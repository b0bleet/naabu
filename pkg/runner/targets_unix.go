//go:build !windows

package runner

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"runtime"
	"syscall"
	"time"

	readerutil "github.com/projectdiscovery/utils/reader"
	"golang.org/x/sys/unix"
)

// pollMissesHangup is whether poll doesn't notice that the last writer of a named pipe
// closed it, as it only takes into account the data available. The same applies to
// deadlines, see https://github.com/golang/go/issues/24164.
const pollMissesHangup = runtime.GOOS == "darwin" || runtime.GOOS == "ios"

// errPollUnsupported is returned when there is no way to wait for a file to be ready,
// e.g. poll doesn't support terminals on some systems. Nothing was read from it.
var errPollUnsupported = errors.New("the file can't be polled")

// openNamedPipe opens a named pipe for reading and waits for somebody to write to it.
// It gives up as soon as ctx is done, returning the reason.
//
// The path is only opened once, for reading and without blocking: giving up affects
// neither the other readers nor whatever the path refers to by then.
func openNamedPipe(ctx context.Context, path string) (*os.File, error) {
	var (
		fd  int
		err error
	)
	for {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	// it might have been replaced in the meantime
	fifo, err := isFIFO(fd)
	if err == nil && fifo {
		// reading before there is a writer would be mistaken for the end of the input
		err = pollFdContext(ctx, fd, 0)
	}
	if err == nil && (!fifo || pollMissesHangup) {
		// without deadlines, it's up to copyBlockingInput to find an alternative
		err = unix.SetNonblock(fd, false)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// isFIFO checks if a file is a pipe, either named or not
func isFIFO(fd int) (bool, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return false, os.NewSyscallError("fstat", err)
	}
	return stat.Mode&unix.S_IFMT == unix.S_IFIFO, nil
}

// copyPlatformBlockingInput is copyBlockingInput for files that don't support deadlines,
// such as the standard input inherited from another process, whose mode can't be changed
// as it's shared with it. They are only read once that doesn't block: nothing is left
// running once it returns, thus src can be safely used by somebody else.
//
// If handled is false src has to be copied, starting from its current position, in
// another way.
func copyPlatformBlockingInput(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration) (handled bool, err error) {
	file, ok := src.(*os.File)
	if !ok {
		return false, nil
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return false, nil
	}

	if pollMissesHangup {
		// the end of the input would never be reached
		fifo := true
		if err := conn.Control(func(fd uintptr) { fifo, _ = isFIFO(int(fd)) }); err != nil || fifo {
			return false, nil
		}
	}

	err = copyInput(ctx, dst, pollReader{ctx: ctx, src: file, conn: conn, timeout: idleTimeout})
	if errors.Is(err, errPollUnsupported) {
		return false, nil
	}
	return true, err
}

// pollReader is a reader that waits for src to be ready before reading it. It fails if
// ctx is done, or with readerutil.ErrTimeout if it takes longer than timeout, unless
// it's not positive.
type pollReader struct {
	ctx     context.Context
	src     *os.File
	conn    syscall.RawConn // of src
	timeout time.Duration
}

func (r pollReader) Read(p []byte) (int, error) {
	for {
		var pollErr error
		// unlike Fd, it doesn't change the mode of the file
		if err := r.conn.Control(func(fd uintptr) {
			pollErr = pollFdContext(r.ctx, int(fd), r.timeout)
		}); err != nil {
			return 0, err
		}
		if pollErr != nil {
			return 0, pollErr
		}

		n, err := r.src.Read(p)
		// the file is shared: somebody else read it earlier, after making it non-blocking
		if n <= 0 && errors.Is(err, unix.EAGAIN) {
			continue
		}
		return n, err
	}
}

// pollFdContext waits until reading fd doesn't block, either because there is data or
// because there won't be any. It gives up as soon as ctx is done, returning the reason,
// or with readerutil.ErrTimeout after idleTimeout, unless it's not positive.
func pollFdContext(ctx context.Context, fd int, idleTimeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// usually there is no need to wait, unless the input is slower than us
	ready := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(ready, 0); err == nil && n > 0 {
		return pollResult(ready[0])
	}

	// poll knows nothing about ctx, it's told through a pipe
	wakeReader, wakeWriter, err := os.Pipe()
	if err != nil {
		return err
	}
	finished, watcherDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watcherDone)

		select {
		case <-ctx.Done():
			_, _ = wakeWriter.Write([]byte{0})
		case <-finished:
		}
	}()
	defer func() {
		close(finished)
		<-watcherDone
		_ = wakeWriter.Close()
		_ = wakeReader.Close()
	}()

	wakeConn, err := wakeReader.SyscallConn()
	if err != nil {
		return err
	}
	var pollErr error
	if err := wakeConn.Control(func(wakeFd uintptr) {
		pollErr = pollUntilReady(ctx, fd, int(wakeFd), idleTimeout)
	}); err != nil {
		return err
	}
	return pollErr
}

// pollUntilReady is pollFdContext, given a file that becomes ready once ctx is done
func pollUntilReady(ctx context.Context, fd, wakeFd int, idleTimeout time.Duration) error {
	fds := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},
		{Fd: int32(wakeFd), Events: unix.POLLIN},
	}
	deadline := time.Now().Add(idleTimeout)
	for {
		timeout := -1 // forever
		if idleTimeout > 0 {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return readerutil.ErrTimeout
			}
			// rounded up, it would spin during the last millisecond otherwise
			timeout = int(min((remaining+time.Millisecond-1)/time.Millisecond, math.MaxInt32))
		}

		_, err := unix.Poll(fds, timeout)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return os.NewSyscallError("poll", err)
		}
		if fds[0].Revents != 0 {
			return pollResult(fds[0])
		}
	}
}

// pollResult returns nil if a file for which poll reported something can be read
func pollResult(fd unix.PollFd) error {
	if fd.Revents&unix.POLLNVAL != 0 {
		return errPollUnsupported
	}
	// errors are reported by the read
	return nil
}
