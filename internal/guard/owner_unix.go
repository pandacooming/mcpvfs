//go:build unix

package guard

import (
	"fmt"
	"os"
	"syscall"
)

func verifySpillDirOwner(dir string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("refusing to use --spill-dir %s owned by uid %d (expected %d)", dir, st.Uid, os.Geteuid())
	}
	return nil
}
