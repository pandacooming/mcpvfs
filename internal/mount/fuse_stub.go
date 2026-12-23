//go:build !linux

package mount

import (
	"context"
	"fmt"
	"runtime"

	"github.com/go-git/go-billy/v5"
)

// StartFUSE is only implemented on Linux.
func StartFUSE(_ context.Context, _ billy.Filesystem, _ string) (*Mount, error) {
	return nil, fmt.Errorf("native FUSE backend is only available on Linux (current OS: %s; use --backend nfs on macOS or --backend dir)", runtime.GOOS)
}
