package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	content := `{
		"mcpServers": {
			"docs": {
				"url": "https://developers.openai.com/mcp",
				"headers": {"X-Custom": "1"}
			},
			"local": {
				"command": "python3",
				"args": ["server.py", "--verbose"],
				"env": {"API_MODE": "test"}
			},
			"skipped": {
				"command": "python3",
				"args": ["disabled.py"],
				"disabled": true
			}
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	specs, err := LoadFromFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 servers, got %d", len(specs))
	}
	// Sorted alphabetically: docs, local.
	if specs[0].Name != "docs" || specs[0].URI != "https://developers.openai.com/mcp" || specs[0].Headers["X-Custom"] != "1" {
		t.Errorf("unexpected specs[0]: %+v", specs[0])
	}
	if specs[1].Name != "local" || specs[1].URI != "stdio://" || len(specs[1].Command) != 3 || specs[1].Env["API_MODE"] != "test" {
		t.Errorf("unexpected specs[1]: %+v", specs[1])
	}
}
