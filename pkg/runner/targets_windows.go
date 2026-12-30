//go:build windows

package runner

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"time"
	"unsafe"

	readerutil "github.com/projectdiscovery/utils/reader"
	"golang.org/x/sys/windows"
)

// pipePollInterval is how often a pipe without data is checked, there is no way to be
// notified once there is some.
const pipePollInterval = 5 * time.Millisecond

var procPeekNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")

// openNamedPipe opens a named pipe for reading. Unlike on the other systems it never
// blocks, it fails if there is nobody on the other side.
func openNamedPipe(_ context.Context, path string) (*os.File, error) {
	return os.Open(path)
}

// copyPlatformBlockingInput is copyBlockingInput for pipes, either named or not, that don't
// support deadlines, such as the standard input inherited from another process. They are
// only read once that doesn't block: nothing is left running once it returns, thus src can
// be safely used by somebody else.
//
// If handled is false src has to be copied, starting from its current position, in
// another way: there is none to wait for the data of any other file without reading it.
func copyPlatformBlockingInput(ctx context.Context, dst io.Writer, src io.Reader, idleTimeout time.Duration) (handled bool, err error) {
	file, ok := src.(*os.File)
	if !ok {
		return false, nil
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return false, nil
	}

	isPipe := false
	if err := conn.Control(func(fd uintptr) {
		fileType, err := windows.GetFileType(windows.Handle(fd))
		isPipe = err == nil && fileType == windows.FILE_TYPE_PIPE
	}); err != nil || !isPipe {
		return false, nil
	}

	err = copyInput(ctx, dst, windowsPipeReader{ctx: ctx, src: file, conn: conn, timeout: idleTimeout})
	if errors.Is(err, errPollUnsupported) {
		return false, nil
	}
	return true, err
}

// windowsPipeReader is a reader that waits for src, a pipe, to have data before reading it.
// It fails if ctx is done, or with readerutil.ErrTimeout if it takes longer than timeout,
// unless it's not positive.
type windowsPipeReader struct {
	ctx     context.Context
	src     *os.File
	conn    syscall.RawConn // of src
	timeout time.Duration
}

func (r windowsPipeReader) Read(p []byte) (int, error) {
	if err := r.waitForData(); err != nil {
		return 0, err
	}
	// the data might have been written after the cancellation, hence meant for somebody else
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(p)
}

// waitForData waits until reading src doesn't block. It returns io.EOF if there is nothing
// left to read, as the other side was closed.
func (r windowsPipeReader) waitForData() error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	// usually there is no need to wait, unless the input is slower than us
	if ready, err := r.hasData(); ready || err != nil {
		return err
	}

	var idle <-chan time.Time // blocks forever without a timeout
	if r.timeout > 0 {
		timer := time.NewTimer(r.timeout)
		defer timer.Stop()
		idle = timer.C
	}
	ticker := time.NewTicker(pipePollInterval)
	defer ticker.Stop()
	for {
		timedOut := false
		select {
		case <-r.ctx.Done():
		case <-idle:
			timedOut = true
		case <-ticker.C:
		}

		// select picks randomly when more than one case is ready: what is written from now
		// on is meant for somebody else
		if err := r.ctx.Err(); err != nil {
			return err
		}
		// the data might have been written since the last time, even if it's too late
		if ready, err := r.hasData(); ready || err != nil {
			return err
		}
		if timedOut {
			return readerutil.ErrTimeout
		}
	}
}

// hasData returns whether there is data to read, without reading it. It fails with io.EOF
// if there will never be any, or with errPollUnsupported if it's not possible to tell.
func (r windowsPipeReader) hasData() (bool, error) {
	var (
		available uint32
		peekErr   error
	)
	// unlike Fd, it doesn't change the mode of the file
	if err := r.conn.Control(func(fd uintptr) {
		ok, _, err := procPeekNamedPipe.Call(fd, 0, 0, 0, uintptr(unsafe.Pointer(&available)), 0)
		if ok == 0 {
			peekErr = err
		}
	}); err != nil {
		return false, err
	}

	switch {
	case peekErr == nil:
		return available > 0, nil
	case errors.Is(peekErr, windows.ERROR_BROKEN_PIPE), errors.Is(peekErr, windows.ERROR_PIPE_NOT_CONNECTED):
		return false, io.EOF
	default:
		return false, errPollUnsupported
	}
}
