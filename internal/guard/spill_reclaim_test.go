package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// All reclaim tests scan a t.TempDir() parent, never the real os.TempDir().

var staleNonceCounter int

func writeOwnerMarker(t *testing.T, dir string, keepSpill bool) {
	t.Helper()
	staleNonceCounter++
	marker := spillOwnerMarker{
		Version:     spillMarkerVersion,
		PID:         424242,
		CreatedUnix: 1700000000,
		KeepSpill:   keepSpill,
		Nonce:       fmt.Sprintf("%032x", staleNonceCounter),
	}
	raw, err := json.Marshal(marker)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, spillOwnerMarkerName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// makeStaleSpillDir builds a directory that looks like a managed spill dir
// whose owner died: 0700, owner lock file present but unlocked, valid
// marker, plus a fake spilled payload.
func makeStaleSpillDir(t *testing.T, parent string, keepSpill bool) string {
	t.Helper()
	dir, err := os.MkdirTemp(parent, managedSpillPrefix+"*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, spillOwnerLockName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	writeOwnerMarker(t, dir, keepSpill)
	if err := os.WriteFile(filepath.Join(dir, "tool-deadbeef.json"), []byte(`{"fake":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func assertExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("expected %s to exist: %v", path, err)
	}
}

func assertGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("expected %s to be gone, Lstat err=%v", path, err)
	}
}

func TestReapStaleSpillDirDeleted(t *testing.T) {
	parent := t.TempDir()
	dir := makeStaleSpillDir(t, parent, false)
	var log bytes.Buffer
	reaped, skipped, failed := ReapStaleSpillDirs(parent, &log)
	if reaped != 1 || skipped != 0 || failed != 0 {
		t.Fatalf("reaped=%d skipped=%d failed=%d, want 1/0/0", reaped, skipped, failed)
	}
	assertGone(t, dir)
	if !strings.Contains(log.String(), "reaped 1 stale spill dir") {
		t.Errorf("expected reap summary in log, got %q", log.String())
	}
	if strings.Contains(log.String(), "tool-deadbeef") {
		t.Errorf("log must not contain spill file names: %q", log.String())
	}
	// No quarantine leftovers.
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("expected empty parent after reap, got %v", entries)
	}
}

func TestReapLiveLockedSpillDirNotDeleted(t *testing.T) {
	parent := t.TempDir()
	dir := makeStaleSpillDir(t, parent, false)
	// Hold the owner lock the way a live instance does.
	lockFile, err := os.OpenFile(filepath.Join(dir, spillOwnerLockName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lockFile.Close()
	if err := tryLockSpillFile(lockFile); err != nil {
		t.Fatal(err)
	}
	defer unlockSpillFile(lockFile)

	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, filepath.Join(dir, "tool-deadbeef.json"))
}

func TestReapKeepSpillDirNotDeleted(t *testing.T) {
	parent := t.TempDir()
	dir := makeStaleSpillDir(t, parent, true)
	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, dir)
}

func TestReapUnmarkedDirNotDeleted(t *testing.T) {
	parent := t.TempDir()
	// Pre-P4 leftover / user-created dir: right name and mode, no marker.
	dir, err := os.MkdirTemp(parent, managedSpillPrefix+"*")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, filepath.Join(dir, "data.json"))
}

func TestReapSymlinkDirNotDeleted(t *testing.T) {
	parent := t.TempDir()
	// Real stale-looking dir nested so it is not itself a scan candidate;
	// a symlink with a managed name points at it.
	nested := filepath.Join(parent, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	target := makeStaleSpillDir(t, nested, false)
	link := filepath.Join(parent, managedSpillPrefix+"link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, link)
	assertExists(t, filepath.Join(target, "tool-deadbeef.json"))
}

func TestReapDirWithInnerSymlinkKeepsTarget(t *testing.T) {
	parent := t.TempDir()
	external := filepath.Join(parent, "external.txt")
	if err := os.WriteFile(external, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := makeStaleSpillDir(t, parent, false)
	if err := os.Symlink(external, filepath.Join(dir, "link-out")); err != nil {
		t.Fatal(err)
	}
	reaped, _, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 1 || failed != 0 {
		t.Fatalf("reaped=%d failed=%d, want 1/0", reaped, failed)
	}
	assertGone(t, dir)
	raw, err := os.ReadFile(external)
	if err != nil || string(raw) != "keep me" {
		t.Errorf("external symlink target must be intact, got %q err=%v", raw, err)
	}
}

func TestReapAnomalousDirsNotDeleted(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"dir perm not 0700": func(t *testing.T, dir string) {
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"marker corrupt": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, spillOwnerMarkerName), []byte("not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"marker wrong version": func(t *testing.T, dir string) {
			raw := []byte(`{"version":2,"pid":1,"created_unix":1,"keep_spill":false,"nonce":"0123456789abcdef0123456789abcdef"}`)
			if err := os.WriteFile(filepath.Join(dir, spillOwnerMarkerName), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"marker nonce not hex": func(t *testing.T, dir string) {
			raw := []byte(`{"version":1,"pid":1,"created_unix":1,"keep_spill":false,"nonce":"../../escape"}`)
			if err := os.WriteFile(filepath.Join(dir, spillOwnerMarkerName), raw, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"marker perm not 0600": func(t *testing.T, dir string) {
			if err := os.Chmod(filepath.Join(dir, spillOwnerMarkerName), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"marker is symlink": func(t *testing.T, dir string) {
			real := filepath.Join(dir, "real-marker.json")
			if err := os.Rename(filepath.Join(dir, spillOwnerMarkerName), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(dir, spillOwnerMarkerName)); err != nil {
				t.Fatal(err)
			}
		},
		"lock missing": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, spillOwnerLockName)); err != nil {
				t.Fatal(err)
			}
		},
		"lock is symlink": func(t *testing.T, dir string) {
			real := filepath.Join(dir, "real.lock")
			if err := os.Rename(filepath.Join(dir, spillOwnerLockName), real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(dir, spillOwnerLockName)); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			dir := makeStaleSpillDir(t, parent, false)
			mutate(t, dir)
			reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
			if reaped != 0 || skipped != 1 || failed != 0 {
				t.Fatalf("reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
			}
			assertExists(t, dir)
		})
	}
}

func TestSpillReclaimCustomSpillDirNotTouched(t *testing.T) {
	parent := t.TempDir()
	// Even a custom dir whose name matches the managed prefix must never
	// be marked or reaped.
	custom := filepath.Join(parent, managedSpillPrefix+"custom")
	g, err := New(Config{MaxInlineBytes: 10, SpillDir: custom})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Spill("default", "tool", []byte(strings.Repeat("x", 100)), false); err != nil {
		t.Fatal(err)
	}
	assertGone(t, filepath.Join(custom, spillOwnerMarkerName))
	assertGone(t, filepath.Join(custom, spillOwnerLockName))
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	assertExists(t, custom)
	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, custom)
}

func TestReapConcurrentReapersDeleteOnce(t *testing.T) {
	parent := t.TempDir()
	const n = 8
	dirs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		dirs = append(dirs, makeStaleSpillDir(t, parent, false))
	}
	var wg sync.WaitGroup
	results := make([][3]int, 2)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, s, f := ReapStaleSpillDirs(parent, nil)
			results[i] = [3]int{r, s, f}
		}(i)
	}
	wg.Wait()
	totalReaped := results[0][0] + results[1][0]
	totalFailed := results[0][2] + results[1][2]
	if totalReaped != n || totalFailed != 0 {
		t.Fatalf("total reaped=%d failed=%d, want %d/0 (results=%v)", totalReaped, totalFailed, n, results)
	}
	for _, dir := range dirs {
		assertGone(t, dir)
	}
}

func TestSpillReclaimManagedDirMarkedAndClosedClean(t *testing.T) {
	g, err := New(Config{MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	dir := g.SpillDir()
	if dir == "" {
		t.Fatal("expected managed spill dir")
	}
	// Marker and lock exist with the right modes and content while live.
	for _, name := range []string{spillOwnerLockName, spillOwnerMarkerName} {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("expected %s in managed dir: %v", name, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s perm=%o, want 600", name, fi.Mode().Perm())
		}
	}
	_, _, marker, ok := readSpillOwnerMarker(filepath.Join(dir, spillOwnerMarkerName))
	if !ok {
		t.Fatal("managed marker must validate")
	}
	if marker.KeepSpill || marker.PID != os.Getpid() || marker.Nonce == "" {
		t.Errorf("unexpected marker: %+v", marker)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	// Whole dir, lock file included, is gone after a normal Close.
	assertGone(t, dir)
}

func TestSpillReclaimLiveGuardDirNotReaped(t *testing.T) {
	parent := t.TempDir()
	g, err := New(Config{MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	dir := g.SpillDir()
	// Move our own live managed dir under the scan parent (same temp
	// tree) so the reaper sees it without scanning the real TempDir.
	moved := filepath.Join(parent, filepath.Base(dir))
	if err := os.Rename(dir, moved); err != nil {
		_ = g.Close()
		t.Fatalf("rename live managed dir into scan parent: %v", err)
	}
	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Errorf("live guard dir: reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, moved)
	// Move it back so Close removes it via its original path.
	if err := os.Rename(moved, dir); err != nil {
		t.Fatalf("rename live managed dir back: %v", err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	assertGone(t, dir)
}

func TestSpillReclaimKeepSpillGuardDirSurvivesReap(t *testing.T) {
	parent := t.TempDir()
	g, err := New(Config{MaxInlineBytes: 10, KeepSpillOnExit: true})
	if err != nil {
		t.Fatal(err)
	}
	dir := g.SpillDir()
	if _, err := g.Spill("default", "tool", []byte(strings.Repeat("y", 100)), false); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	// Dir and keep_spill marker survive Close.
	assertExists(t, dir)
	_, _, marker, ok := readSpillOwnerMarker(filepath.Join(dir, spillOwnerMarkerName))
	if !ok || !marker.KeepSpill {
		t.Fatalf("expected keep_spill marker after Close, ok=%v marker=%+v", ok, marker)
	}
	// A later reap scan over it must skip it.
	moved := filepath.Join(parent, filepath.Base(dir))
	if err := os.Rename(dir, moved); err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("rename kept spill dir into scan parent: %v", err)
	}
	defer os.RemoveAll(moved)
	reaped, skipped, failed := ReapStaleSpillDirs(parent, nil)
	if reaped != 0 || skipped != 1 || failed != 0 {
		t.Fatalf("kept spill dir: reaped=%d skipped=%d failed=%d, want 0/1/0", reaped, skipped, failed)
	}
	assertExists(t, moved)
}
