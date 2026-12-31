package guard

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Ownership marker / lock files placed inside a managed spill directory.
//
// Creation order is load-bearing (see the P4 brief): the lock file is
// created and flock'ed first, and only then is the marker written. The
// reaper deletes only directories that carry a valid marker AND whose
// lock can be acquired, so it can never delete a directory that was just
// created but not yet locked (no marker yet), nor one owned by a live
// instance (lock held). The kernel releases the flock on SIGKILL/crash,
// which makes the lock a death proof that is immune to PID reuse; the
// PID in the marker is diagnostic only.
const (
	spillOwnerLockName   = ".mcpvfs-owner.lock"
	spillOwnerMarkerName = ".mcpvfs-owner.json"
	managedSpillPrefix   = "mcpvfs-data-"
	reapingSpillPrefix   = "mcpvfs-data-reaping-"
	spillMarkerVersion   = 1
	maxSpillMarkerBytes  = 4096
)

type spillOwnerMarker struct {
	Version     int    `json:"version"`
	PID         int    `json:"pid"`
	CreatedUnix int64  `json:"created_unix"`
	KeepSpill   bool   `json:"keep_spill"`
	Nonce       string `json:"nonce"`
}

// createSpillOwnerMark locks dir's owner lock file and then writes the
// ownership marker, returning the open lock file whose flock proves this
// process is alive. The caller owns the returned file and must keep it
// open until Close. On non-unix platforms it is a no-op returning
// (nil, nil), matching the reaper being a no-op there. Custom
// --spill-dir directories never get a marker or lock.
func createSpillOwnerMark(dir string, keepSpill bool) (*os.File, error) {
	if !spillReclaimSupported {
		return nil, nil
	}
	lockFile, err := os.OpenFile(filepath.Join(dir, spillOwnerLockName), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create spill owner lock: %w", err)
	}
	cleanup := func(err error) (*os.File, error) {
		_ = unlockSpillFile(lockFile)
		_ = lockFile.Close()
		return nil, err
	}
	if err := lockFile.Chmod(0o600); err != nil {
		return cleanup(fmt.Errorf("chmod spill owner lock: %w", err))
	}
	// Lock first, marker second: a directory without a marker is never
	// reaped, so this order closes the create-vs-reap race.
	if err := tryLockSpillFile(lockFile); err != nil {
		return cleanup(fmt.Errorf("lock spill owner lock: %w", err))
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return cleanup(fmt.Errorf("generate spill owner nonce: %w", err))
	}
	marker := spillOwnerMarker{
		Version:     spillMarkerVersion,
		PID:         os.Getpid(),
		CreatedUnix: time.Now().Unix(),
		KeepSpill:   keepSpill,
		Nonce:       hex.EncodeToString(nonceBytes[:]),
	}
	raw, err := json.Marshal(marker)
	if err != nil {
		return cleanup(fmt.Errorf("encode spill owner marker: %w", err))
	}
	markerFile, err := os.OpenFile(filepath.Join(dir, spillOwnerMarkerName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return cleanup(fmt.Errorf("create spill owner marker: %w", err))
	}
	if err := markerFile.Chmod(0o600); err != nil {
		_ = markerFile.Close()
		return cleanup(fmt.Errorf("chmod spill owner marker: %w", err))
	}
	if _, err := markerFile.Write(raw); err != nil {
		_ = markerFile.Close()
		return cleanup(fmt.Errorf("write spill owner marker: %w", err))
	}
	if err := markerFile.Close(); err != nil {
		return cleanup(fmt.Errorf("close spill owner marker: %w", err))
	}
	return lockFile, nil
}

// ReapStaleSpillDirs removes managed spill directories directly under
// parent (os.TempDir() in production; empty means os.TempDir()) that were
// left behind by a crashed or SIGKILL'ed mcpvfs. A directory is deleted
// only when every check passes: name prefix, not a symlink, mode exactly
// 0700, owned by the current euid, a valid ownership marker with
// keep_spill=false, and an owner lock that can be flock'ed (proving the
// creator is dead), re-verified after locking. Anything else is skipped
// untouched — in particular directories without a marker (pre-P4
// leftovers, user-created dirs) and --keep-spill directories are never
// deleted. Deletion renames the directory to a unique quarantine name in
// the same parent first, then RemoveAll's it without following symlinks.
//
// It never fails the caller: scan/rename/remove problems are counted in
// failed and, when log is non-nil, summarized in one line that contains
// counts only, never file names or contents from inside a spill dir.
// On non-unix platforms it is a no-op.
func ReapStaleSpillDirs(parent string, log io.Writer) (reaped, skipped, failed int) {
	if !spillReclaimSupported {
		return 0, 0, 0
	}
	if parent == "" {
		parent = os.TempDir()
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		if log != nil {
			fmt.Fprintf(log, "mcpvfs: warning: could not scan for stale spill dirs: %v\n", err)
		}
		return 0, 0, 1
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, managedSpillPrefix) || len(name) == len(managedSpillPrefix) {
			continue
		}
		switch reapOneSpillDir(parent, name) {
		case reapDeleted:
			reaped++
		case reapFailed:
			failed++
		default:
			skipped++
		}
	}
	if log != nil && reaped > 0 {
		fmt.Fprintf(log, "mcpvfs: reaped %d stale spill dir(s)\n", reaped)
	}
	if log != nil && failed > 0 {
		fmt.Fprintf(log, "mcpvfs: warning: failed to reap %d stale spill dir(s)\n", failed)
	}
	return reaped, skipped, failed
}

type reapOutcome int

const (
	reapSkipped reapOutcome = iota
	reapDeleted
	reapFailed
)

func reapOneSpillDir(parent, name string) reapOutcome {
	dir := filepath.Join(parent, name)

	dirInfo, err := os.Lstat(dir)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() ||
		dirInfo.Mode().Perm() != 0o700 || verifySpillDirOwner(dir, dirInfo) != nil {
		return reapSkipped
	}

	markerPath := filepath.Join(dir, spillOwnerMarkerName)
	markerInfo, markerRaw, marker, ok := readSpillOwnerMarker(markerPath)
	if !ok || marker.KeepSpill {
		return reapSkipped
	}

	lockPath := filepath.Join(dir, spillOwnerLockName)
	lockInfo, err := os.Lstat(lockPath)
	if err != nil || lockInfo.Mode()&os.ModeSymlink != 0 || !lockInfo.Mode().IsRegular() ||
		verifySpillDirOwner(lockPath, lockInfo) != nil {
		return reapSkipped
	}
	lockFile, err := openNoFollow(lockPath, os.O_RDWR, 0)
	if err != nil {
		return reapSkipped
	}
	// The flock is the death proof: success means no live instance holds
	// it. Failure (live owner, or a concurrent reaper) means skip.
	if err := tryLockSpillFile(lockFile); err != nil {
		_ = lockFile.Close()
		return reapSkipped
	}
	release := func() {
		_ = unlockSpillFile(lockFile)
		_ = lockFile.Close()
	}

	// Re-verify under the lock that the path still names the same
	// directory and marker we validated, and that the lock path still
	// names the file we locked.
	if openedInfo, err := lockFile.Stat(); err != nil || !os.SameFile(lockInfo, openedInfo) {
		release()
		return reapSkipped
	}
	dirInfo2, err := os.Lstat(dir)
	if err != nil || !os.SameFile(dirInfo, dirInfo2) ||
		dirInfo2.Mode()&os.ModeSymlink != 0 || !dirInfo2.IsDir() ||
		dirInfo2.Mode().Perm() != 0o700 || verifySpillDirOwner(dir, dirInfo2) != nil {
		release()
		return reapSkipped
	}
	markerInfo2, markerRaw2, _, ok := readSpillOwnerMarker(markerPath)
	if !ok || !os.SameFile(markerInfo, markerInfo2) || !bytes.Equal(markerRaw, markerRaw2) {
		release()
		return reapSkipped
	}
	lockInfo2, err := os.Lstat(lockPath)
	if err != nil || !os.SameFile(lockInfo, lockInfo2) {
		release()
		return reapSkipped
	}

	// Quarantine by atomic rename within the same parent before deleting,
	// so the path we validated cannot be swapped under RemoveAll. The
	// nonce was validated as hex, so it is safe as a name component; the
	// random suffix makes the target unique.
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		release()
		return reapFailed
	}
	quarantine := filepath.Join(parent, reapingSpillPrefix+marker.Nonce+"-"+hex.EncodeToString(suffix[:]))
	if _, err := os.Lstat(quarantine); !os.IsNotExist(err) {
		release()
		return reapFailed
	}
	if err := os.Rename(dir, quarantine); err != nil {
		release()
		return reapFailed
	}
	// RemoveAll does not follow symlinks: links inside are unlinked and
	// their targets are never touched. The lock stays held until the
	// directory is gone so a concurrent reaper skips the quarantine dir.
	err = os.RemoveAll(quarantine)
	release()
	if err != nil {
		return reapFailed
	}
	return reapDeleted
}

// readSpillOwnerMarker validates and reads a marker file: regular file,
// not a symlink, mode exactly 0600, owned by the current euid, parseable
// strict JSON, version 1, non-empty hex nonce. keep_spill is reported to
// the caller, which decides. Any anomaly returns ok=false.
func readSpillOwnerMarker(markerPath string) (os.FileInfo, []byte, spillOwnerMarker, bool) {
	var marker spillOwnerMarker
	info, err := os.Lstat(markerPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0o600 || verifySpillDirOwner(markerPath, info) != nil {
		return nil, nil, marker, false
	}
	f, err := openNoFollow(markerPath, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, marker, false
	}
	defer f.Close()
	if openedInfo, err := f.Stat(); err != nil || !os.SameFile(info, openedInfo) {
		return nil, nil, marker, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSpillMarkerBytes+1))
	if err != nil || len(raw) > maxSpillMarkerBytes {
		return nil, nil, marker, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&marker); err != nil {
		return nil, nil, marker, false
	}
	if rest := bytes.TrimSpace(raw[dec.InputOffset():]); len(rest) > 0 {
		return nil, nil, marker, false
	}
	if marker.Version != spillMarkerVersion || !isHexNonce(marker.Nonce) {
		return nil, nil, marker, false
	}
	return info, raw, marker, true
}

func isHexNonce(nonce string) bool {
	if len(nonce) < 16 || len(nonce) > 64 || len(nonce)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(nonce)
	return err == nil
}
