//go:build !windows

package runner

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// oNoFollow is the flag that prevents a link from being opened
const oNoFollow = syscall.O_NOFOLLOW

// countLinks returns how many hard links there are to a file
func countLinks(file *os.File) (uint64, error) {
	stat, err := statFile(file)
	if err != nil {
		return 0, err
	}
	//nolint:unconvert // the type depends on the system
	return uint64(stat.Nlink), nil
}

// copyOwner changes the user and the group of dst to the ones of src, if they're not the
// same. The ones of a new file don't only depend on the user but also on its folder.
func copyOwner(dst, src *os.File) error {
	want, err := statFile(src)
	if err != nil {
		return err
	}
	got, err := statFile(dst)
	if err != nil {
		return err
	}
	if got.Uid == want.Uid && got.Gid == want.Gid {
		return nil
	}
	return dst.Chown(int(want.Uid), int(want.Gid))
}

func statFile(file *os.File) (*unix.Stat_t, error) {
	conn, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		stat    unix.Stat_t
		statErr error
	)
	if err := conn.Control(func(fd uintptr) { statErr = unix.Fstat(int(fd), &stat) }); err != nil {
		return nil, err
	}
	if statErr != nil {
		return nil, os.NewSyscallError("fstat", statErr)
	}
	return &stat, nil
}
