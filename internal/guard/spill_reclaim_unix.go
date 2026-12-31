//go:build unix

package guard

import (
	"os"
	"syscall"
)

// Spill reaping relies on flock as the creator-death proof; darwin and
// linux both provide it via the standard library.
const spillReclaimSupported = true

func tryLockSpillFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func unlockSpillFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
}
