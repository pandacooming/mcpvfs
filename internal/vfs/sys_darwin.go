//go:build darwin

package vfs

import (
	"os"
	"syscall"
)

var (
	errReadOnly error = syscall.EROFS
	errIsDir    error = syscall.EISDIR
	errNotDir   error = syscall.ENOTDIR
	errInvalid  error = syscall.EINVAL
)

func sysStat(ino uint64, isDir bool) any {
	st := &syscall.Stat_t{
		Ino: ino,
		Uid: uint32(os.Getuid()),
		Gid: uint32(os.Getgid()),
	}
	if isDir {
		st.Nlink = 2
	} else {
		st.Nlink = 1
	}
	return st
}
