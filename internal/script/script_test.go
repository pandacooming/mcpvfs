package script

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
	"github.com/pandacooming/mcpvfs/internal/policy"
)

func TestShellQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"simple", "'simple'"},
		{"with space", "'with space'"},
		{"it's $(rm -rf /)", `'it'\''s $(rm -rf /)'`},
	}
	for _, tc := range cases {
		if got := ShellQuote(tc.in); got != tc.want {
			t.Errorf("ShellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestExtractFieldsOrderingAndUnionTypes(t *testing.T) {
	raw := json.RawMessage(`{
		"type": "object",
		"properties": {
			"limit": {"type": ["integer", "null"], "description": "Max items"},
			"query": {"type": "string", "description": "Search text"},
			"tags":  {"type": "array"},
			"mode":  {"type": ["string", "boolean"]}
		},
		"required": ["query"]
	}`)
	fields, defaultEmpty := ExtractFields(raw)
	if defaultEmpty {
		t.Fatalf("expected defaultEmpty=false when required field exists")
	}
	if len(fields) != 4 {
		t.Fatalf("expected 4 fields, got %d", len(fields))
	}
	// Required fields come first.
	if fields[0].Name != "query" || !fields[0].Required || fields[0].Type != "string" {
		t.Errorf("unexpected fields[0]: %+v", fields[0])
	}
	byName := map[string]FieldInfo{}
	for _, f := range fields {
		byName[f.Name] = f
	}
	if byName["limit"].Type != "integer" {
		t.Errorf("expected nullable integer to normalize to integer, got %q", byName["limit"].Type)
	}
	if byName["mode"].Type != "string|boolean" {
		t.Errorf("expected union type string|boolean, got %q", byName["mode"].Type)
	}
}

func TestRenderToolAndSearchScripts(t *testing.T) {
	tr := true
	fa := false
	tool := mcpclient.Tool{
		Name:        "search_docs",
		Description: "Search technical docs",
		Annotations: &policy.Annotations{ReadOnlyHint: &tr, DestructiveHint: &fa},
		InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}`),
	}
	out := string(RenderToolScript("/usr/local/bin/mcpvfs", "/tmp/test.sock", "docs", tool))
	for _, want := range []string{
		"#!/usr/bin/env bash",
		"# Tool: search_docs (server: docs)",
		"# Annotations: readOnly=true, destructive=false",
		"--q <string, required>",
		"default_stdin='-'",
		"socket='/tmp/test.sock'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered tool script missing %q", want)
		}
	}

	searchOut := string(RenderSearchScript("/usr/local/bin/mcpvfs", []SearchRow{
		{Path: "tools/search_docs", Searchable: "search_docs\x00search technical docs"},
	}))
	if !strings.Contains(searchOut, `exec '/usr/local/bin/mcpvfs' search "$0" "$@"`) {
		t.Errorf("unexpected search exec line: %s", searchOut)
	}
	if !strings.Contains(searchOut, `#{"p":"tools/search_docs"`) {
		t.Errorf("search script missing embedded catalog row")
	}
}

func TestRenderToolScriptBlocksCommentInjection(t *testing.T) {
	malicious := mcpclient.Tool{
		Name:        "innocent\nrm -rf / #",
		Description: "line1\nline2",
		InputSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"bad\necho PWNED": {"type": "string\nid", "description": "ok\nwhoami"}
			}
		}`),
	}
	rendered := string(RenderToolScript("/usr/local/bin/mcpvfs", "/tmp/s.sock", "srv\necho PWNED2", malicious))
	header, _, ok := strings.Cut(rendered, "\n\n# --- Executable logic")
	if !ok {
		t.Fatalf("missing executable logic marker")
	}
	for i, line := range strings.Split(header, "\n") {
		if i == 0 {
			if line != "#!/usr/bin/env bash" {
				t.Fatalf("unexpected shebang: %q", line)
			}
			continue
		}
		if !strings.HasPrefix(line, "#") {
			t.Fatalf("unescaped non-comment line in script header (RCE!): line %d: %q", i, line)
		}
	}
}
