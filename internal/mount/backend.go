package mount

import (
	"context"
	"fmt"
	"runtime"
	"strings"

	"github.com/go-git/go-billy/v5"
)

// Backend selects how mcpvfs exposes the virtual filesystem.
type Backend string

const (
	BackendAuto Backend = "auto"
	BackendNFS  Backend = "nfs"
	BackendFUSE Backend = "fuse"
	BackendDir  Backend = "dir"
)

// ParseBackend validates a --backend flag value.
func ParseBackend(raw string) (Backend, error) {
	switch Backend(strings.TrimSpace(strings.ToLower(raw))) {
	case "", BackendAuto:
		return BackendAuto, nil
	case BackendNFS:
		return BackendNFS, nil
	case BackendFUSE:
		return BackendFUSE, nil
	case BackendDir:
		return BackendDir, nil
	default:
		return "", fmt.Errorf("unknown --backend %q (valid: auto, nfs, fuse, dir)", raw)
	}
}

// ResolveBackend maps BackendAuto to the best native driverless/kernel backend for the current OS.
func ResolveBackend(b Backend) Backend {
	if b != "" && b != BackendAuto {
		return b
	}
	switch runtime.GOOS {
	case "darwin":
		return BackendNFS
	case "linux":
		return BackendFUSE
	default:
		return BackendDir
	}
}

// Start mounts fs onto mountpoint using the requested (or auto-selected) backend.
func Start(ctx context.Context, fs billy.Filesystem, mountpoint string, backend Backend) (*Mount, error) {
	switch ResolveBackend(backend) {
	case BackendNFS:
		return StartNFS(ctx, fs, mountpoint)
	case BackendFUSE:
		return StartFUSE(ctx, fs, mountpoint)
	case BackendDir:
		return StartDirMode(fs, mountpoint)
	default:
		return nil, fmt.Errorf("unsupported backend %q", backend)
	}
}
