//go:build !unix

package guard

import (
	"errors"
	"os"
)

// Non-unix platforms have no flock death proof, so spill reaping (and
// marker creation) is a no-op, matching owner_other.go's posture: never
// delete a directory we cannot prove is ours and dead.
const spillReclaimSupported = false

var errSpillLockUnsupported = errors.New("spill owner locking unsupported on this platform")

func tryLockSpillFile(_ *os.File) error {
	return errSpillLockUnsupported
}

func unlockSpillFile(_ *os.File) error {
	return nil
}

func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag, perm)
}
