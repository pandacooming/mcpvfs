//go:build !darwin && !linux

package vfs

import (
	"errors"
	"os"
)

var (
	errReadOnly = os.ErrPermission
	errIsDir    = errors.New("is a directory")
	errNotDir   = errors.New("not a directory")
	errInvalid  = os.ErrInvalid
)

func sysStat(_ uint64, _ bool) any {
	return nil
}
