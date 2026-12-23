package mount

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-git/go-billy/v5"
	nfs "github.com/willscott/go-nfs"
	nfshelper "github.com/willscott/go-nfs/helpers"
)

// MaterializeOpener is optionally implemented by VFS so --dir-mode startup materialization
// reads resources without recording fake agent-initiated "allow" audit entries.
type MaterializeOpener interface {
	OpenForMaterialize(filename string) (billy.File, error)
}

func safeSystemEnv() []string {
	keys := []string{"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE"}
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// Mount represents a live mounted filesystem instance.
type Mount struct {
	Mountpoint string
	Port       int
	DirMode    bool
	Label      string

	listener   net.Listener
	createdDir bool
	serveErr   chan error
	closeFn    func() error
}

// StartNFS starts a local loopback NFSv3 server on 127.0.0.1:0 and mounts it onto mountpoint.
// Works without kernel extensions, macFUSE, or root privileges on macOS.
func StartNFS(ctx context.Context, fs billy.Filesystem, mountpoint string) (*Mount, error) {
	absMount, err := filepath.Abs(mountpoint)
	if err != nil {
		return nil, fmt.Errorf("resolve mountpoint: %w", err)
	}
	createdDir := false
	if fi, err := os.Lstat(absMount); os.IsNotExist(err) {
		if err := os.MkdirAll(absMount, 0o700); err != nil {
			return nil, fmt.Errorf("create mountpoint %s: %w", absMount, err)
		}
		createdDir = true
	} else if err != nil {
		return nil, fmt.Errorf("stat mountpoint %s: %w", absMount, err)
	} else {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("refusing to mount onto symlink or non-directory %s", absMount)
		}
		if err := verifyMountDirOwner(absMount, fi); err != nil {
			return nil, err
		}
		entries, rerr := os.ReadDir(absMount)
		if rerr != nil {
			return nil, fmt.Errorf("read mountpoint %s: %w", absMount, rerr)
		}
		if len(entries) > 0 {
			return nil, fmt.Errorf("refusing to mount onto non-empty directory %s", absMount)
		}
		if err := os.Chmod(absMount, 0o700); err != nil {
			return nil, fmt.Errorf("chmod mountpoint %s: %w", absMount, err)
		}
	}

	if os.Getenv("MCPVFS_DEBUG") == "" {
		nfs.Log.SetLevel(nfs.ErrorLevel)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if createdDir {
			_ = os.Remove(absMount)
		}
		return nil, fmt.Errorf("listen loopback nfs: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	handler := nfshelper.NewCachingHandler(nfshelper.NewNullAuthHandler(fs), 65536)
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- nfs.Serve(ln, handler)
	}()

	if err := runSystemNFSMount(ctx, port, absMount); err != nil {
		_ = ln.Close()
		if createdDir {
			_ = os.Remove(absMount)
		}
		return nil, err
	}

	return &Mount{
		Mountpoint: absMount,
		Port:       port,
		Label:      fmt.Sprintf("NFSv3 loopback (127.0.0.1:%d, read-only)", port),
		listener:   ln,
		createdDir: createdDir,
		serveErr:   serveErr,
	}, nil
}

// ServeErr returns a channel that receives an error if the underlying NFS server exits unexpectedly.
func (m *Mount) ServeErr() <-chan error {
	if m == nil {
		return nil
	}
	return m.serveErr
}

func runSystemNFSMount(ctx context.Context, port int, mountpoint string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		// Use soft+intr+deadtimeout=5 so a SIGKILL'd daemon never hangs Finder or user shells forever.
		opts := fmt.Sprintf("nolocks,vers=3,tcp,ro,soft,intr,deadtimeout=5,rsize=65536,actimeo=0,port=%d,mountport=%d", port, port)
		cmd = exec.CommandContext(ctx, "/sbin/mount_nfs", "-o", opts, "127.0.0.1:/", mountpoint)
	case "linux":
		opts := fmt.Sprintf("nolock,vers=3,tcp,ro,soft,timeo=30,retrans=2,rsize=65536,actimeo=0,port=%d,mountport=%d", port, port)
		cmd = exec.CommandContext(ctx, "mount", "-t", "nfs", "-o", opts, "127.0.0.1:/", mountpoint)
	default:
		return fmt.Errorf("NFS mount not supported on %s (use --dir-mode instead)", runtime.GOOS)
	}
	var stderr bytes.Buffer
	cmd.Env = safeSystemEnv()
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("mount_nfs failed: %w: %s", err, msg)
		}
		return fmt.Errorf("mount_nfs failed: %w", err)
	}
	return nil
}

const dirModeMarker = ".mcpvfs-dir-mode"

// StartDirMode materializes the VFS tree as real files inside mountpoint (no mount syscall required).
// Refuses to touch any pre-existing non-empty directory that does not carry our .mcpvfs-dir-mode marker.
func StartDirMode(fs billy.Filesystem, mountpoint string) (*Mount, error) {
	absMount, err := filepath.Abs(mountpoint)
	if err != nil {
		return nil, err
	}
	createdDir := false
	if fi, err := os.Lstat(absMount); os.IsNotExist(err) {
		if err := os.MkdirAll(absMount, 0o700); err != nil {
			return nil, err
		}
		createdDir = true
	} else if err != nil {
		return nil, err
	} else {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("refusing to use symlink or non-directory %s for --dir-mode", absMount)
		}
		if err := verifyMountDirOwner(absMount, fi); err != nil {
			return nil, err
		}
		entries, rerr := os.ReadDir(absMount)
		if rerr != nil {
			return nil, fmt.Errorf("read target dir %s: %w", absMount, rerr)
		}
		if len(entries) > 0 {
			markerPath := filepath.Join(absMount, dirModeMarker)
			if _, merr := os.Lstat(markerPath); merr != nil {
				return nil, fmt.Errorf("refusing to mount --dir-mode into non-empty directory %s (missing %s marker)", absMount, dirModeMarker)
			}
			cleanDirEntries(absMount)
		}
		if err := os.Chmod(absMount, 0o700); err != nil {
			return nil, fmt.Errorf("chmod target dir %s: %w", absMount, err)
		}
	}
	if err := os.WriteFile(filepath.Join(absMount, dirModeMarker), []byte("mcpvfs dir-mode mount\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write dir-mode marker: %w", err)
	}
	if err := materializeTree(fs, "/", absMount); err != nil {
		cleanDirEntries(absMount)
		if createdDir {
			_ = os.Remove(absMount)
		}
		return nil, err
	}
	// Make materialized directory tree read-only (0500) bottom-up so agents cannot overwrite tool scripts.
	lockDirReadOnly(absMount)
	return &Mount{
		Mountpoint: absMount,
		DirMode:    true,
		Label:      "dir-mode (no OS mount)",
		createdDir: createdDir,
		serveErr:   make(chan error, 1),
		closeFn: func() error {
			cleanDirEntries(absMount)
			if createdDir {
				return os.Remove(absMount)
			}
			return nil
		},
	}, nil
}

func lockDirReadOnly(root string) {
	var dirs []string
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chmod(dirs[i], 0o500)
	}
}

func cleanDirEntries(root string) {
	_ = os.Chmod(root, 0o700)
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == root {
			return nil
		}
		// Never follow or chmod symlinks.
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(root, e.Name()))
	}
}

// CleanDirMode cleans up a materialized --dir-mode mountpoint if it carries the .mcpvfs-dir-mode marker.
// Returns true if the directory was recognized as a dir-mode mount and cleaned.
func CleanDirMode(mountpoint string) bool {
	absMount, err := filepath.Abs(mountpoint)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(absMount)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return false
	}
	if _, err := os.Lstat(filepath.Join(absMount, dirModeMarker)); err != nil {
		return false
	}
	cleanDirEntries(absMount)
	return true
}

func materializeTree(fs billy.Filesystem, vfsPath, hostDir string) error {
	entries, err := fs.ReadDir(vfsPath)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		childVFS := fs.Join(vfsPath, entry.Name())
		childHost := filepath.Join(hostDir, entry.Name())
		if entry.IsDir() {
			if err := os.MkdirAll(childHost, 0o700); err != nil {
				return err
			}
			if err := materializeTree(fs, childVFS, childHost); err != nil {
				return err
			}
			continue
		}
		var f billy.File
		if mo, ok := fs.(MaterializeOpener); ok {
			f, err = mo.OpenForMaterialize(childVFS)
		} else {
			f, err = fs.Open(childVFS)
		}
		if err != nil {
			// Skip individual failing/oversized resources or skills instead of aborting the entire dir-mode mount.
			if strings.HasPrefix(childVFS, "/resources/") || strings.Contains(childVFS, "/resources/") ||
				strings.HasPrefix(childVFS, "/skills/") || strings.Contains(childVFS, "/skills/") {
				fmt.Fprintf(os.Stderr, "mcpvfs: dir-mode skipping resource %s: %v\n", childVFS, err)
				continue
			}
			return err
		}
		var buf bytes.Buffer
		_, copyErr := buf.ReadFrom(f)
		_ = f.Close()
		if copyErr != nil {
			return copyErr
		}
		perm := entry.Mode().Perm()
		if perm == 0 {
			perm = 0o400
		}
		// Ensure owner-only permissions for materialized files.
		perm &= 0o700
		if err := os.WriteFile(childHost, buf.Bytes(), perm|0o200); err != nil {
			return err
		}
		_ = os.Chmod(childHost, perm)
	}
	return nil
}

// Close unmounts the filesystem and stops the loopback NFS server.
func (m *Mount) Close() error {
	if m == nil {
		return nil
	}
	if m.closeFn != nil {
		return m.closeFn()
	}
	if m.DirMode {
		return nil
	}
	unmountErr := Unmount(m.Mountpoint)
	if m.listener != nil {
		_ = m.listener.Close()
	}
	if m.createdDir {
		_ = os.Remove(m.Mountpoint)
	}
	return unmountErr
}

// Unmount detaches a mounted mcpvfs directory.
func Unmount(mountpoint string) error {
	absMount, err := filepath.Abs(mountpoint)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/sbin/umount", absMount)
		cmd.Env = safeSystemEnv()
	case "linux":
		var lastErr error
		var lastOut string
		for _, tool := range [][]string{
			{"fusermount3", "-u", absMount},
			{"fusermount", "-u", absMount},
			{"umount", absMount},
			// Lazy-detach fallbacks when a shell/process still holds a cwd inside absMount (EBUSY).
			{"fusermount3", "-uz", absMount},
			{"fusermount", "-uz", absMount},
			{"umount", "-l", absMount},
		} {
			if _, err := exec.LookPath(tool[0]); err != nil {
				continue
			}
			tctx, tcancel := context.WithTimeout(context.Background(), 5*time.Second)
			tcmd := exec.CommandContext(tctx, tool[0], tool[1:]...)
			tcmd.Env = safeSystemEnv()
			out, err := tcmd.CombinedOutput()
			tcancel()
			if err == nil {
				return nil
			}
			lastErr = err
			lastOut = strings.TrimSpace(string(out))
		}
		if lastErr != nil {
			return fmt.Errorf("umount %s failed: %v (%s)", absMount, lastErr, lastOut)
		}
		return fmt.Errorf("no unmount utility found on linux for %s", absMount)
	default:
		cmd = exec.CommandContext(ctx, "umount", absMount)
		cmd.Env = safeSystemEnv()
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		if runtime.GOOS == "darwin" {
			// Use a fresh timeout context so force unmount still executes if the first umount timed out.
			fctx, fcancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer fcancel()
			fcmd := exec.CommandContext(fctx, "/sbin/umount", "-f", absMount)
			fcmd.Env = safeSystemEnv()
			if fout, ferr := fcmd.CombinedOutput(); ferr != nil {
				return fmt.Errorf("umount %s failed: %v (%s / %s)", absMount, ferr, strings.TrimSpace(string(out)), strings.TrimSpace(string(fout)))
			}
			return nil
		}
		return fmt.Errorf("umount %s failed: %v (%s)", absMount, err, strings.TrimSpace(string(out)))
	}
	return nil
}
