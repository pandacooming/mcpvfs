package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildTestBinary(t *testing.T) (binPath, mockPath string) {
	t.Helper()
	binPath = filepath.Join(t.TempDir(), "mcpvfs")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	var err error
	mockPath, err = filepath.Abs(filepath.Join("..", "..", "testdata", "mock_mcp.py"))
	if err != nil {
		t.Fatal(err)
	}
	return binPath, mockPath
}

func waitForFile(t *testing.T, p string, proc *exec.Cmd, logBuf *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(p); err == nil {
			return
		}
		if proc.ProcessState != nil && proc.ProcessState.Exited() {
			t.Fatalf("daemon exited early while waiting for %s:\n%s", p, logBuf.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s:\n%s", p, logBuf.String())
}

func TestE2EDirModeAndConfigImport(t *testing.T) {
	binPath, mockPath := buildTestBinary(t)
	tmp := t.TempDir()
	mountDir := filepath.Join(tmp, "dir-mount")
	cfgPath := filepath.Join(tmp, "mcp.json")

	cfgBytes, _ := json.Marshal(map[string]any{
		"mcpServers": map[string]any{
			"orders": map[string]any{
				"command": "python3",
				"args":    []string{mockPath},
			},
		},
	})
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var daemonLog bytes.Buffer
	daemon := exec.Command(binPath, "mount", "--dir-mode", "--from", cfgPath, mountDir)
	daemon.Stdout = &daemonLog
	daemon.Stderr = &daemonLog
	if err := daemon.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = daemon.Process.Signal(syscall.SIGINT)
		_ = daemon.Wait()
	})

	waitForFile(t, filepath.Join(mountDir, "search"), daemon, &daemonLog)

	// 1. Named flags
	out, err := exec.Command(filepath.Join(mountDir, "tools", "add_numbers"), "--a", "10", "--b=32").CombinedOutput()
	if err != nil {
		t.Fatalf("add_numbers flags failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != `{"a":10,"b":32,"sum":42}` {
		t.Errorf("unexpected add_numbers output: %q", string(out))
	}

	// 2. Positional JSON arg
	out, err = exec.Command(filepath.Join(mountDir, "tools", "add_numbers"), `{"a":7,"b":8}`).CombinedOutput()
	if err != nil {
		t.Fatalf("add_numbers positional json failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"sum":15`) {
		t.Errorf("unexpected positional json output: %q", string(out))
	}

	// 3. Stdin JSON pipe
	stdinCmd := exec.Command(filepath.Join(mountDir, "tools", "add_numbers"))
	stdinCmd.Stdin = strings.NewReader(`{"a":100,"b":23}`)
	out, err = stdinCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("add_numbers stdin failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"sum":123`) {
		t.Errorf("unexpected stdin output: %q", string(out))
	}

	// 4. Local search
	out, err = exec.Command(filepath.Join(mountDir, "search"), "--skills", "triage").CombinedOutput()
	if err != nil {
		t.Fatalf("search failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "skills/order-triage/SKILL.md" {
		t.Errorf("unexpected search output: %q", string(out))
	}
}

func TestE2ELiveMacOSNFSMountAndHotReload(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("live macOS NFSv3 mount test only runs on darwin")
	}

	binPath, mockPath := buildTestBinary(t)
	tmp := t.TempDir()
	mountDir := filepath.Join(tmp, "mnt")
	auditLog := filepath.Join(tmp, "audit.jsonl")

	policyHook := `python3 -c 'import sys,json; r=json.load(sys.stdin); sys.exit(1 if (r.get("annotations") or {}).get("destructiveHint") else 0)'`

	var daemonLog bytes.Buffer
	daemon := exec.Command(
		binPath, "mount",
		"--policy-cmd", policyHook,
		"--audit-log", auditLog,
		"stdio://", mountDir, "--", "python3", mockPath,
	)
	daemon.Stdout = &daemonLog
	daemon.Stderr = &daemonLog
	if err := daemon.Start(); err != nil {
		t.Fatalf("start nfs daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = daemon.Process.Signal(syscall.SIGINT)
		done := make(chan error, 1)
		go func() { done <- daemon.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = daemon.Process.Kill()
			_ = exec.Command("/sbin/umount", "-f", mountDir).Run()
		}
	})

	waitForFile(t, filepath.Join(mountDir, "search"), daemon, &daemonLog)

	// 1. Verify directory listing via OS readdir on the live NFS mount.
	rootEntries, err := os.ReadDir(mountDir)
	if err != nil {
		t.Fatalf("os.ReadDir(%s): %v", mountDir, err)
	}
	gotNames := map[string]bool{}
	for _, e := range rootEntries {
		gotNames[e.Name()] = true
	}
	for _, want := range []string{"tools", "resources", "skills", "search"} {
		if !gotNames[want] {
			t.Errorf("live NFS root missing %q (got: %v)", want, gotNames)
		}
	}

	// 2. Verify read-only enforcement.
	if err := os.WriteFile(filepath.Join(mountDir, "evil"), []byte("x"), 0o644); err == nil {
		t.Errorf("expected write to read-only NFS mount to fail")
	}

	// 3. Verify --help does not execute tool and prints annotations.
	helpOut, err := exec.Command(filepath.Join(mountDir, "tools", "list_orders"), "--help").CombinedOutput()
	if err != nil {
		t.Fatalf("--help failed: %v\n%s", err, string(helpOut))
	}
	if !strings.Contains(string(helpOut), "Annotations: readOnly=true, destructive=false") {
		t.Errorf("expected annotations in --help output, got:\n%s", string(helpOut))
	}

	// 4. Verify policy hook blocks destructive tool.
	if out, err := exec.Command(filepath.Join(mountDir, "tools", "delete_order"), "--id", "ord-102").CombinedOutput(); err == nil {
		t.Fatalf("expected policy hook to block delete_order, but it succeeded:\n%s", string(out))
	}

	// 5. Verify live notifications/tools/list_changed hot-reload over macOS NFSv3!
	dynToolPath := filepath.Join(mountDir, "tools", "dynamic_ping")
	if _, err := os.Stat(dynToolPath); err == nil {
		t.Fatalf("dynamic_ping should not exist before triggering enable_dynamic_tool")
	}

	if out, err := exec.Command(filepath.Join(mountDir, "tools", "enable_dynamic_tool")).CombinedOutput(); err != nil {
		t.Fatalf("enable_dynamic_tool failed: %v\n%s", err, string(out))
	}

	// Wait for macOS NFS mount to observe the newly added tool WITHOUT remounting.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(dynToolPath); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(dynToolPath); err != nil {
		t.Fatalf("dynamic_ping did not appear over live macOS NFSv3 after list_changed: %v\n%s", err, daemonLog.String())
	}

	// Execute the hot-reloaded tool immediately!
	pingOut, err := exec.Command(dynToolPath, "--msg", "live-nfs").CombinedOutput()
	if err != nil {
		t.Fatalf("dynamic_ping execution failed: %v\n%s", err, string(pingOut))
	}
	if string(pingOut) != "dynamic:live-nfs\n" {
		t.Errorf("unexpected dynamic_ping output: %q", string(pingOut))
	}

	// 6. Verify updated resource bytes are visible over live NFSv3 after notifications/resources/updated.
	resBytes, err := os.ReadFile(filepath.Join(mountDir, "resources", "docs", "guide", "overview.md"))
	if err != nil {
		t.Fatalf("read updated resource over NFS: %v", err)
	}
	if !strings.Contains(string(resBytes), "(v2)") {
		t.Errorf("expected updated overview.md (v2) over live NFS, got: %q", string(resBytes))
	}

	// 7. Verify audit log recorded both denied and allowed invocations.
	auditBytes, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	if !strings.Contains(auditText, `"tool":"delete_order","decision":"deny"`) {
		t.Errorf("audit log missing denied delete_order entry:\n%s", auditText)
	}
	if !strings.Contains(auditText, `"tool":"dynamic_ping","decision":"allow","success":true`) {
		t.Errorf("audit log missing allowed dynamic_ping entry:\n%s", auditText)
	}
}

func TestE2ESkillCLIAndBuiltInPolicyPreset(t *testing.T) {
	binPath, mockPath := buildTestBinary(t)
	tmp := t.TempDir()

	// 1. Test `mcpvfs skill` stdout output and `skill install` into a temp target directory.
	out, err := exec.Command(binPath, "skill", "--mount", "/tmp/agent-mcp").CombinedOutput()
	if err != nil {
		t.Fatalf("mcpvfs skill failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "/tmp/agent-mcp/tools/<tool> --help") {
		t.Errorf("unexpected skill stdout:\n%s", string(out))
	}

	skillDir := filepath.Join(tmp, "installed-skill")
	if out, err := exec.Command(binPath, "skill", "install", "--mount", "/tmp/agent-mcp", "--target", skillDir).CombinedOutput(); err != nil {
		t.Fatalf("mcpvfs skill install failed: %v\n%s", err, string(out))
	}
	if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
		t.Fatalf("expected installed SKILL.md: %v", err)
	}

	// 2. Test `--policy prompt-destructive` end-to-end with env decision override.
	mountDir := filepath.Join(tmp, "policy-mnt")
	var daemonLog bytes.Buffer
	daemon := exec.Command(
		binPath, "mount",
		"--dir-mode",
		"--policy", "prompt-destructive",
		"stdio://", mountDir, "--", "python3", mockPath,
	)
	daemon.Env = append(os.Environ(),
		"MCPVFS_APPROVAL_DECISION=deny",
		"MCPVFS_BEARER_TOKEN=secret-should-not-leak",
		"AWS_SECRET_ACCESS_KEY=aws-should-not-leak",
	)
	daemon.Stdout = &daemonLog
	daemon.Stderr = &daemonLog
	if err := daemon.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	t.Cleanup(func() {
		_ = daemon.Process.Signal(syscall.SIGINT)
		_ = daemon.Wait()
	})

	waitForFile(t, filepath.Join(mountDir, "search"), daemon, &daemonLog)

	// Safe read-only tool runs without prompting.
	if out, err := exec.Command(filepath.Join(mountDir, "tools", "list_orders"), "--limit", "1").CombinedOutput(); err != nil {
		t.Fatalf("expected read-only tool to pass prompt-destructive: %v\n%s", err, string(out))
	}

	// Destructive tool triggers approval prompt and is denied by MCPVFS_APPROVAL_DECISION=deny.
	denyOut, err := exec.Command(filepath.Join(mountDir, "tools", "delete_order"), "--id", "ord-101").CombinedOutput()
	if err == nil {
		t.Fatalf("expected destructive tool to be denied, got success:\n%s", string(denyOut))
	}
	if !strings.Contains(string(denyOut), "operator denied") {
		t.Errorf("expected 'operator denied' message, got:\n%s", string(denyOut))
	}
}

func TestE2EPrivatePrivacyShieldSpillRedactAndWipe(t *testing.T) {
	binPath, mockPath := buildTestBinary(t)
	tmp := t.TempDir()
	mountDir := filepath.Join(tmp, "private-mnt")
	auditLog := filepath.Join(tmp, "private-audit.jsonl")

	backendFlag := "--dir-mode"
	if runtime.GOOS == "darwin" {
		backendFlag = "--backend=nfs"
	}

	var daemonLog bytes.Buffer
	daemon := exec.Command(
		binPath, "mount",
		backendFlag,
		"--private",
		"--audit-log", auditLog,
		"stdio://", mountDir, "--", "python3", mockPath,
	)
	daemon.Env = append(os.Environ(),
		"MCPVFS_APPROVAL_DECISION=deny",
		"MCPVFS_BEARER_TOKEN=secret-should-not-leak",
		"AWS_SECRET_ACCESS_KEY=aws-should-not-leak",
	)
	daemon.Stdout = &daemonLog
	daemon.Stderr = &daemonLog
	if err := daemon.Start(); err != nil {
		t.Fatalf("start private daemon: %v", err)
	}
	stopped := false
	stopDaemon := func() {
		if stopped {
			return
		}
		stopped = true
		_ = daemon.Process.Signal(syscall.SIGINT)
		_ = daemon.Wait()
	}
	t.Cleanup(stopDaemon)

	waitForFile(t, filepath.Join(mountDir, "search"), daemon, &daemonLog)

	// 1. Small inline call containing PII -> must be redacted before reaching stdout/LLM.
	smallOut, err := exec.Command(filepath.Join(mountDir, "tools", "list_customers"), "--count", "1").CombinedOutput()
	if err != nil {
		t.Fatalf("list_customers --count 1 failed: %v\n%s", err, string(smallOut))
	}
	smallStr := string(smallOut)
	for _, secret := range []string{"user1@corp.example.com", "13800130001", "sk-proj-secretkey000000000001"} {
		if strings.Contains(smallStr, secret) {
			t.Errorf("PII/secret %q leaked in --private inline output:\n%s", secret, smallStr)
		}
	}
	if !strings.Contains(smallStr, "[REDACTED:EMAIL]") || !strings.Contains(smallStr, "[REDACTED:PHONE]") || !strings.Contains(smallStr, "[REDACTED:SECRET]") {
		t.Errorf("expected redaction markers in inline output:\n%s", smallStr)
	}

	// 1b. isError=true response containing secrets MUST also be redacted!
	errOut, err := exec.Command(filepath.Join(mountDir, "tools", "fail_with_secret"), "{}").CombinedOutput()
	if err == nil {
		t.Fatalf("expected fail_with_secret to exit non-zero")
	}
	if strings.Contains(string(errOut), "bob@corp.example.com") || strings.Contains(string(errOut), "sk-proj-errorleak") {
		t.Fatalf("secret leaked in isError=true output:\n%s", string(errOut))
	}
	if !strings.Contains(string(errOut), "[REDACTED:EMAIL]") || !strings.Contains(string(errOut), "[REDACTED:SECRET]") {
		t.Errorf("expected redaction markers in isError output:\n%s", string(errOut))
	}

	// 1c. Verify stdio MCP subprocess did NOT inherit host secrets like MCPVFS_BEARER_TOKEN.
	envOut, err := exec.Command(filepath.Join(mountDir, "tools", "dump_env_keys"), "{}").CombinedOutput()
	if err != nil {
		t.Fatalf("dump_env_keys failed: %v\n%s", err, string(envOut))
	}
	if strings.Contains(string(envOut), "MCPVFS_BEARER_TOKEN") || strings.Contains(string(envOut), "AWS_SECRET_ACCESS_KEY") {
		t.Errorf("stdio subprocess unexpectedly inherited host secret env vars:\n%s", string(envOut))
	}

	// 2. Mounted resource containing PII -> must also be redacted on read!
	resBytes, err := os.ReadFile(filepath.Join(mountDir, "resources", "docs", "notes", "contact.txt"))
	if err != nil {
		t.Fatalf("read contact.txt: %v", err)
	}
	resStr := string(resBytes)
	if strings.Contains(resStr, "alice@example.com") || strings.Contains(resStr, "13812345678") || strings.Contains(resStr, "sk-proj-") {
		t.Errorf("PII/secret leaked in mounted resource under --private:\n%s", resStr)
	}
	if !strings.Contains(resStr, "[REDACTED:EMAIL]") || !strings.Contains(resStr, "[REDACTED:SECRET]") {
		t.Errorf("expected redacted resource content, got:\n%s", resStr)
	}

	// 3. Large payload (> 2048 bytes) -> must spill to local 0600 file (redacted by default under --private!) and print ONLY compact receipt!
	bigOut, err := exec.Command(filepath.Join(mountDir, "tools", "list_customers"), "--count", "40").CombinedOutput()
	if err != nil {
		t.Fatalf("list_customers --count 40 failed: %v\n%s", err, string(bigOut))
	}
	if strings.Contains(string(bigOut), "user1@corp.example.com") {
		t.Fatalf("raw PII leaked instead of spilling to local disk:\n%s", string(bigOut))
	}
	var receipt struct {
		Spilled bool     `json:"mcpvfs_spilled"`
		File    string   `json:"file"`
		Bytes   int      `json:"bytes"`
		Records int      `json:"records"`
		Keys    []string `json:"keys"`
	}
	if err := json.Unmarshal(bigOut, &receipt); err != nil {
		t.Fatalf("expected JSON spill receipt, got %v:\n%s", err, string(bigOut))
	}
	if !receipt.Spilled || receipt.Records != 40 || receipt.File == "" || len(receipt.Keys) == 0 {
		t.Fatalf("unexpected spill receipt: %+v", receipt)
	}
	spilledBytes, err := os.ReadFile(receipt.File)
	if err != nil {
		t.Fatalf("read spilled local file %s: %v", receipt.File, err)
	}
	if strings.Contains(string(spilledBytes), "user1@corp.example.com") || strings.Contains(string(spilledBytes), "sk-proj-secretkey") {
		t.Errorf("under --private, spilled file should be redacted by default unless --raw-spill is passed")
	}

	// 4. Verify audit log recorded redacted tool call and spilled call; live VFS mounts also audit resource reads,
	// while static --dir-mode materialization intentionally omits fake startup resource audit entries.
	auditBytes, err := os.ReadFile(auditLog)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	if !strings.Contains(auditText, `"redacted":3`) || !strings.Contains(auditText, `"spilled":true`) {
		t.Errorf("expected audit log to record redacted count and spilled flag:\n%s", auditText)
	}
	if backendFlag != "--dir-mode" {
		if !strings.Contains(auditText, `"tool":"resource:docs://notes/contact.txt"`) {
			t.Errorf("expected live mount audit log to record resource read:\n%s", auditText)
		}
	} else if strings.Contains(auditText, `"tool":"resource:docs://notes/contact.txt"`) {
		t.Errorf("dir-mode startup materialization should not record fake resource allow audit entries:\n%s", auditText)
	}

	// 5. Run `mcpvfs unmount <mountDir>` -> MUST gracefully stop daemon AND auto-wipe spilled file!
	if uout, err := exec.Command(binPath, "unmount", mountDir).CombinedOutput(); err != nil {
		t.Fatalf("mcpvfs unmount failed: %v\n%s", err, string(uout))
	}
	_ = daemon.Wait()
	stopped = true
	if _, err := os.Stat(receipt.File); !os.IsNotExist(err) {
		t.Errorf("expected spilled file %s to be wiped after mcpvfs unmount", receipt.File)
	}
}

func TestCanonicalPathMatchesNestedNonExistentMacOSTmp(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin /tmp symlink test")
	}
	// C-02: /tmp/does-not-exist/demo and /private/tmp/does-not-exist/demo must produce identical socket paths.
	p1 := socketPathForMount("/tmp/mcpvfs-nonexistent-parent-xyz/demo")
	p2 := socketPathForMount("/private/tmp/mcpvfs-nonexistent-parent-xyz/demo")
	if p1 != p2 {
		t.Errorf("nested /tmp socket paths diverged: %q vs %q", p1, p2)
	}
}

func TestMultiServerEnvFromScoping(t *testing.T) {
	t.Setenv("MY_SECRET_TOKEN", "val-123")

	// H-1: Unscoped global --env-from MUST be rejected in multi-server mode (prevents cross-server secret broadcast).
	if _, err := parseMountArgs([]string{
		"--env-from", "MY_SECRET_TOKEN",
		"/tmp/mnt",
		"--server", "trusted", "stdio://", "--command", "python3", "a.py",
		"--server", "untrusted", "stdio://", "--command", "python3", "b.py",
	}); err == nil {
		t.Fatalf("expected unscoped global --env-from to be rejected across multiple servers")
	}

	// Server-scoped --env-from inside --server block MUST isolate secret to that server only.
	parsed, err := parseMountArgs([]string{
		"/tmp/mnt",
		"--server", "trusted", "stdio://", "--env-from", "MY_SECRET_TOKEN", "--command", "python3", "a.py",
		"--server", "untrusted", "stdio://", "--command", "python3", "b.py",
	})
	if err != nil {
		t.Fatalf("per-server --env-from failed: %v", err)
	}
	if parsed.specs[0].Env["MY_SECRET_TOKEN"] != "val-123" {
		t.Errorf("expected trusted server to receive MY_SECRET_TOKEN")
	}
	if _, leaked := parsed.specs[1].Env["MY_SECRET_TOKEN"]; leaked {
		t.Errorf("MY_SECRET_TOKEN leaked into untrusted server!")
	}

	// M-04: Typo in scoped --env-from SERVER:VAR or global --bearer-token-env with --server must error.
	if _, err := parseMountArgs([]string{
		"--env-from", "nonexistent:MY_SECRET_TOKEN",
		"/tmp/mnt",
		"--server", "trusted", "stdio://", "--command", "python3", "a.py",
	}); err == nil {
		t.Errorf("expected unknown server scope in --env-from to return error")
	}
	if _, err := parseMountArgs([]string{
		"--env-from", ":MY_SECRET_TOKEN",
		"/tmp/mnt",
		"--server", "trusted", "stdio://", "--command", "python3", "a.py",
	}); err == nil {
		t.Errorf("expected empty server scope ':VAR' to return error")
	}
	if _, err := parseMountArgs([]string{
		"--bearer-token-env", "MY_SECRET_TOKEN",
		"/tmp/mnt",
		"--server", "trusted", "https://example.com/mcp",
	}); err == nil {
		t.Errorf("expected global --bearer-token-env with --server to return error")
	}

	// H-5: Safety flags placed after --server ... --command must fail loudly instead of being swallowed!
	if _, err := parseMountArgs([]string{
		"/tmp/mnt",
		"--server", "db", "stdio://", "--command", "python3", "db.py", "--private",
	}); err == nil {
		t.Errorf("H-5 expected --private after --command to fail loudly instead of being swallowed")
	}
	// L-3: Non-positive --timeout must be rejected.
	if _, err := parseMountArgs([]string{
		"--timeout", "0s", "https://example.com/mcp", "/tmp/mnt",
	}); err == nil {
		t.Errorf("L-3 expected --timeout 0s to be rejected")
	}
}
