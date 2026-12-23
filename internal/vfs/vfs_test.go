package vfs

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
	"github.com/pandacooming/mcpvfs/internal/policy"
	"github.com/pandacooming/mcpvfs/internal/rpc"
)

func mockServerSpec(t *testing.T, name string) mcpclient.ServerSpec {
	t.Helper()
	mockPath, err := filepath.Abs(filepath.Join("..", "..", "testdata", "mock_mcp.py"))
	if err != nil {
		t.Fatal(err)
	}
	return mcpclient.ServerSpec{
		Name:    name,
		URI:     "stdio://",
		Command: []string{"python3", mockPath},
	}
}

func TestVFSReadOnlyAndHotReload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pol, err := policy.New(policy.Config{DenyPatterns: []string{"delete_*"}})
	if err != nil {
		t.Fatal(err)
	}
	defer pol.Close()

	v, err := New(ctx, []mcpclient.ServerSpec{mockServerSpec(t, "default")}, Options{
		HelperBin:  "/usr/local/bin/mcpvfs",
		SocketPath: "/tmp/unused.sock",
		Policy:     pol,
	})
	if err != nil {
		t.Fatalf("vfs.New: %v", err)
	}
	defer v.Close()

	// Verify read-only rejection.
	if _, err := v.Create("/nope"); err != errReadOnly {
		t.Errorf("expected errReadOnly on Create, got %v", err)
	}

	// Verify delete_order was hidden by deny policy and dynamic_ping does not exist yet.
	if _, err := v.Stat("/tools/delete_order"); err == nil {
		t.Errorf("expected delete_order to be hidden by deny policy")
	}
	if _, err := v.Stat("/tools/dynamic_ping"); err == nil {
		t.Errorf("expected dynamic_ping to be absent before hot reload")
	}

	// Verify non-zero inodes on root entries (required for macOS NFS readdir).
	entries, err := v.ReadDir("/")
	if err != nil {
		t.Fatalf("ReadDir(/): %v", err)
	}
	if len(entries) < 4 {
		t.Fatalf("expected at least 4 root entries, got %d", len(entries))
	}
	for _, e := range entries {
		fi, ok := e.(fileInfo)
		if !ok || fi.ino == 0 {
			t.Errorf("entry %q missing non-zero inode: %#v", e.Name(), e)
		}
	}

	// Read initial overview resource to populate cache.
	readFile := func(p string) string {
		t.Helper()
		f, err := v.Open(p)
		if err != nil {
			t.Fatalf("Open(%q): %v", p, err)
		}
		defer f.Close()
		b, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("ReadAll(%q): %v", p, err)
		}
		return string(b)
	}
	before := readFile("/resources/docs/guide/overview.md")
	if !strings.Contains(before, "Order Service Guide") {
		t.Fatalf("unexpected initial resource: %q", before)
	}

	// Invoke enable_dynamic_tool -> triggers notifications/tools/list_changed & resources/updated!
	resp := v.Invoke(ctx, rpc.InvokeRequest{
		Server: "default",
		Tool:   "enable_dynamic_tool",
	})
	if resp.Status != "json" {
		t.Fatalf("enable_dynamic_tool failed: %+v", resp)
	}

	// Poll briefly for asynchronous hot-refresh notification to rebuild the VFS tree.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := v.Stat("/tools/dynamic_ping"); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := v.Stat("/tools/dynamic_ping"); err != nil {
		t.Fatalf("expected /tools/dynamic_ping to appear via live list_changed hot reload: %v", err)
	}

	// Verify /search index also picked up dynamic_ping automatically.
	searchContent := readFile("/search")
	if !strings.Contains(searchContent, "tools/dynamic_ping") {
		t.Errorf("expected /search catalog to contain tools/dynamic_ping after hot reload")
	}

	// Verify dynamic_ping is immediately callable.
	pingResp := v.Invoke(ctx, rpc.InvokeRequest{
		Server:    "default",
		Tool:      "dynamic_ping",
		Arguments: map[string]any{"msg": "hello-hot-reload"},
	})
	if pingResp.Status != "text" || pingResp.Text != "dynamic:hello-hot-reload\n" {
		t.Fatalf("unexpected dynamic_ping response: %+v", pingResp)
	}

	// Verify resource cache was invalidated and updated bytes are returned.
	after := readFile("/resources/docs/guide/overview.md")
	if !strings.Contains(after, "(v2)") {
		t.Errorf("expected updated overview resource (v2), got: %q", after)
	}
}

func TestVFSMultiServerCollisionAndPartialMount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	specs := []mcpclient.ServerSpec{
		mockServerSpec(t, "alpha"),
		mockServerSpec(t, "beta"),
		{
			Name:    "broken",
			URI:     "stdio://",
			Command: []string{"/nonexistent-binary-for-partial-mount-test"},
		},
	}

	v, err := New(ctx, specs, Options{
		HelperBin:         "/usr/local/bin/mcpvfs",
		SocketPath:        "/tmp/unused.sock",
		AllowPartialMount: true,
	})
	if err != nil {
		t.Fatalf("vfs.New with partial mount: %v", err)
	}
	defer v.Close()

	servers, _, _ := v.Summary()
	if servers != 2 {
		t.Fatalf("expected 2 connected servers after skipping broken one, got %d", servers)
	}

	// Colliding tool names must be disambiguated in merged /tools/ AND preserved under per-server dirs.
	for _, p := range []string{
		"/alpha/tools/list_orders",
		"/beta/tools/list_orders",
		"/tools/alpha:list_orders",
		"/tools/beta:list_orders",
	} {
		if _, err := v.Stat(p); err != nil {
			t.Errorf("expected %s to exist: %v", p, err)
		}
	}

	// Duplicate server names must be rejected cleanly.
	if _, err := New(ctx, []mcpclient.ServerSpec{
		mockServerSpec(t, "dup"),
		mockServerSpec(t, "dup"),
	}, Options{HelperBin: "/usr/local/bin/mcpvfs", SocketPath: "/tmp/unused.sock"}); err == nil {
		t.Errorf("expected duplicate server names to be rejected")
	}
}

func TestVFSStatPropagatesOversizedResourceDenyAndAudit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	pol, err := policy.New(policy.Config{
		AuditLogPath: auditPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pol.Close()

	v, err := New(ctx, []mcpclient.ServerSpec{mockServerSpec(t, "default")}, Options{
		HelperBin:        "/usr/local/bin/mcpvfs",
		SocketPath:       "/tmp/unused.sock",
		Policy:           pol,
		MaxResourceBytes: 8, // smaller than docs://guide/overview.md
	})
	if err != nil {
		t.Fatalf("vfs.New: %v", err)
	}
	defer v.Close()

	// H-1: Stat on oversized resource must return permission error instead of masking as size=0.
	fi, err := v.Stat("/resources/docs/guide/overview.md")
	if err == nil {
		t.Fatalf("expected Stat on oversized resource to fail, got size=%d", fi.Size())
	}
	if !os.IsPermission(err) {
		t.Errorf("expected os.IsPermission error on oversized resource Stat, got: %v", err)
	}

	// Verify deny audit entry was recorded for the oversized resource.
	if err := pol.Close(); err != nil {
		t.Fatal(err)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditBytes), `"decision":"deny"`) || !strings.Contains(string(auditBytes), `max-resource-bytes`) {
		t.Errorf("expected deny audit entry for max-resource-bytes, got:\n%s", string(auditBytes))
	}
}
