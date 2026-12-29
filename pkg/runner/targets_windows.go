//go:build windows

package runner

import (
	"context"
	"os"
)

// openNamedPipe opens a named pipe for reading. Unlike on the other systems it never
// blocks, it fails if there is nobody on the other side.
func openNamedPipe(_ context.Context, path string) (*os.File, error) {
	return os.Open(path)
}
