package mount

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParseAndResolveBackend(t *testing.T) {
	for _, valid := range []string{"", "auto", "nfs", "fuse", "dir"} {
		if _, err := ParseBackend(valid); err != nil {
			t.Errorf("ParseBackend(%q) unexpected error: %v", valid, err)
		}
	}
	if _, err := ParseBackend("invalid"); err == nil {
		t.Errorf("expected error for invalid backend")
	}

	resolved := ResolveBackend(BackendAuto)
	switch runtime.GOOS {
	case "darwin":
		if resolved != BackendNFS {
			t.Errorf("expected auto->nfs on darwin, got %q", resolved)
		}
	case "linux":
		if resolved != BackendFUSE {
			t.Errorf("expected auto->fuse on linux, got %q", resolved)
		}
	default:
		if resolved != BackendDir {
			t.Errorf("expected auto->dir on %s, got %q", runtime.GOOS, resolved)
		}
	}
}

func TestStartDirModeRefusesNonEmptyUserDirectory(t *testing.T) {
	userDir := t.TempDir()
	keepFile := filepath.Join(userDir, "important.txt")
	if err := os.WriteFile(keepFile, []byte("do not delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StartDirMode(nil, userDir); err == nil {
		t.Fatalf("expected StartDirMode to refuse non-empty directory without %s marker", dirModeMarker)
	}
	// Verify user's file is completely untouched!
	got, err := os.ReadFile(keepFile)
	if err != nil || string(got) != "do not delete" {
		t.Fatalf("user file was unexpectedly modified or deleted: err=%v content=%q", err, string(got))
	}

	// H-4: StartNFS must also refuse mounting onto a non-empty user directory.
	if _, err := StartNFS(context.Background(), nil, userDir); err == nil {
		t.Fatalf("expected StartNFS to refuse non-empty directory")
	}
}

func TestCleanDirModeHonorsMarkerOnly(t *testing.T) {
	// Normal user directory without marker must NOT be touched.
	userDir := t.TempDir()
	keep := filepath.Join(userDir, "keep.txt")
	if err := os.WriteFile(keep, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if CleanDirMode(userDir) {
		t.Fatalf("CleanDirMode should return false for directory without %s", dirModeMarker)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("user file was unexpectedly removed: %v", err)
	}

	// Dir-mode directory with marker must be cleaned cleanly.
	dirModeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirModeDir, dirModeMarker), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirModeDir, "README.md"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !CleanDirMode(dirModeDir) {
		t.Fatalf("CleanDirMode should return true for marked directory")
	}
	entries, err := os.ReadDir(dirModeDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("expected marked dir-mode directory to be emptied, got %d entries", len(entries))
	}
}
