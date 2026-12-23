//go:build unix

package rpc

import (
	"fmt"
	"os"
	"syscall"
)

func verifyDirOwner(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("socket dir %s is owned by uid %d (expected %d)", path, st.Uid, os.Getuid())
	}
	return nil
}
