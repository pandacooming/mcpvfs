//go:build linux

package mount

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"syscall"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

// StartFUSE mounts the read-only VFS natively via Linux /dev/fuse (pure Go, zero CGO).
func StartFUSE(_ context.Context, bfs billy.Filesystem, mountpoint string) (*Mount, error) {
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

	zero := time.Duration(0)
	root := &fuseNode{bfs: bfs, relPath: "/"}
	opts := &fs.Options{
		EntryTimeout: &zero,
		AttrTimeout:  &zero,
		MountOptions: fuse.MountOptions{
			Name:             "mcpvfs",
			FsName:           "mcpvfs",
			DirectMount:      true,
			DirectMountFlags: syscall.MS_RDONLY | syscall.MS_NOSUID | syscall.MS_NODEV,
			Options:          []string{"ro"},
		},
	}
	srv, err := fs.Mount(absMount, root, opts)
	if err != nil {
		if createdDir {
			_ = os.Remove(absMount)
		}
		return nil, fmt.Errorf("linux FUSE mount %s failed: %w (hint: install fuse3 for unprivileged mounts, run with CAP_SYS_ADMIN/sudo, or use --backend dir)", absMount, err)
	}

	serveErr := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		srv.Wait()
		close(done)
		serveErr <- nil
	}()

	return &Mount{
		Mountpoint: absMount,
		Label:      "Linux FUSE (read-only)",
		createdDir: createdDir,
		serveErr:   serveErr,
		closeFn: func() error {
			err := srv.Unmount()
			if err != nil {
				if uerr := Unmount(absMount); uerr == nil {
					err = nil
				} else if serr := syscall.Unmount(absMount, syscall.MNT_DETACH); serr == nil {
					err = nil
				}
			}
			// Bound wait on srv.Wait() so EBUSY mountpoints never deadlock shutdown or block spill wipe.
			select {
			case <-done:
			case <-time.After(3 * time.Second):
			}
			if createdDir {
				_ = os.Remove(absMount)
			}
			return err
		},
	}, nil
}

type fuseNode struct {
	fs.Inode
	bfs     billy.Filesystem
	relPath string
}

var (
	_ fs.NodeLookuper  = (*fuseNode)(nil)
	_ fs.NodeReaddirer = (*fuseNode)(nil)
	_ fs.NodeGetattrer = (*fuseNode)(nil)
	_ fs.NodeOpener    = (*fuseNode)(nil)
)

func fillAttr(fi os.FileInfo, out *fuse.Attr) {
	out.Size = uint64(fi.Size())
	out.Mtime = uint64(fi.ModTime().Unix())
	out.Atime = out.Mtime
	out.Ctime = out.Mtime
	out.Uid = uint32(os.Getuid())
	out.Gid = uint32(os.Getgid())
	if fi.IsDir() {
		out.Mode = fuse.S_IFDIR | uint32(fi.Mode().Perm())
		out.Nlink = 2
	} else {
		out.Mode = fuse.S_IFREG | uint32(fi.Mode().Perm())
		out.Nlink = 1
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Ino != 0 {
		out.Ino = st.Ino
	}
}

func (n *fuseNode) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	fi, err := n.bfs.Stat(n.relPath)
	if err != nil {
		return fs.ToErrno(err)
	}
	fillAttr(fi, &out.Attr)
	return 0
}

func (n *fuseNode) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	childPath := path.Join(n.relPath, name)
	fi, err := n.bfs.Stat(childPath)
	if err != nil {
		return nil, fs.ToErrno(err)
	}
	fillAttr(fi, &out.Attr)
	stable := fs.StableAttr{
		Mode: out.Attr.Mode,
		Ino:  out.Attr.Ino,
	}
	child := &fuseNode{bfs: n.bfs, relPath: childPath}
	return n.NewInode(ctx, child, stable), 0
}

func (n *fuseNode) Readdir(_ context.Context) (fs.DirStream, syscall.Errno) {
	entries, err := n.bfs.ReadDir(n.relPath)
	if err != nil {
		return nil, fs.ToErrno(err)
	}
	list := make([]fuse.DirEntry, 0, len(entries))
	for _, fi := range entries {
		mode := uint32(fuse.S_IFREG)
		if fi.IsDir() {
			mode = fuse.S_IFDIR
		}
		var ino uint64
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			ino = st.Ino
		}
		list = append(list, fuse.DirEntry{
			Name: fi.Name(),
			Mode: mode,
			Ino:  ino,
		})
	}
	return fs.NewListDirStream(list), 0
}

func (n *fuseNode) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR|syscall.O_CREAT|syscall.O_TRUNC|syscall.O_APPEND) != 0 {
		return nil, 0, syscall.EROFS
	}
	f, err := n.bfs.Open(n.relPath)
	if err != nil {
		return nil, 0, fs.ToErrno(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, 0, fs.ToErrno(err)
	}
	return &fuseHandle{data: data}, fuse.FOPEN_DIRECT_IO, 0
}

type fuseHandle struct {
	data []byte
}

var _ fs.FileReader = (*fuseHandle)(nil)

func (h *fuseHandle) Read(_ context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if off < 0 || int(off) >= len(h.data) {
		return fuse.ReadResultData(nil), 0
	}
	end := int(off) + len(dest)
	if end > len(h.data) {
		end = len(h.data)
	}
	return fuse.ReadResultData(h.data[off:end]), 0
}
