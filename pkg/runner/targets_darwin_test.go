//go:build darwin || ios

package runner

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestShouldSkipPollDarwin checks which files are not waited for with poll: only the named
// pipes, for which it doesn't notice that the last writer closed them.
func TestShouldSkipPollDarwin(t *testing.T) {
	shouldSkip := func(t *testing.T, file *os.File) bool {
		t.Helper()

		conn, err := file.SyscallConn()
		require.NoError(t, err)
		return shouldSkipPoll(conn)
	}

	t.Run("anonymous_pipe", func(t *testing.T) {
		reader, writer, err := os.Pipe()
		require.NoError(t, err)
		defer func() {
			_ = reader.Close()
			_ = writer.Close()
		}()

		assert.False(t, shouldSkip(t, reader), "reading it in background steals what follows a cancellation")
	})

	t.Run("named_pipe", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fifo")
		require.NoError(t, unix.Mkfifo(path, 0o600))
		// opening it would wait for a writer otherwise
		reader, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		require.NoError(t, err)
		defer func() { _ = reader.Close() }()

		assert.True(t, shouldSkip(t, reader), "the end of the input would never be reached")
	})

	t.Run("regular_file", func(t *testing.T) {
		file, err := os.Create(filepath.Join(t.TempDir(), "targets"))
		require.NoError(t, err)
		defer func() { _ = file.Close() }()

		assert.False(t, shouldSkip(t, file), "only pipes are affected")
	})
}
