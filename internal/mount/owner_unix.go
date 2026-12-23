//go:build unix

package mount

import (
	"fmt"
	"os"
	"syscall"
)

func verifyMountDirOwner(dir string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("refusing to mount onto directory %s owned by uid %d (expected %d)", dir, st.Uid, os.Geteuid())
	}
	return nil
}
