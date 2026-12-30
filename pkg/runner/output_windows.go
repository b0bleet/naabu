//go:build windows

package runner

import (
	"os"

	"golang.org/x/sys/windows"
)

// oNoFollow is not supported
const oNoFollow = 0

// countLinks returns how many hard links there are to a file
func countLinks(file *os.File) (uint64, error) {
	conn, err := file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var (
		info    windows.ByHandleFileInformation
		infoErr error
	)
	if err := conn.Control(func(fd uintptr) {
		infoErr = windows.GetFileInformationByHandle(windows.Handle(fd), &info)
	}); err != nil {
		return 0, err
	}
	return uint64(info.NumberOfLinks), infoErr
}

// copyOwner does nothing, the owner of a file doesn't determine who can access it
func copyOwner(_, _ *os.File) error {
	return nil
}
