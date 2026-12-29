//go:build windows

package runner

import (
	"context"
	"io"
	"os"
	"time"
)

// openNamedPipe opens a named pipe for reading. Unlike on the other systems it never
// blocks, it fails if there is nobody on the other side.
func openNamedPipe(_ context.Context, path string) (*os.File, error) {
	return os.Open(path)
}

// copyPlatformBlockingInput never handles the input: there is no way to wait for the
// data of an arbitrary file without reading it.
func copyPlatformBlockingInput(context.Context, io.Writer, io.Reader, time.Duration) (handled bool, err error) {
	return false, nil
}
