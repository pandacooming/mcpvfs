package script

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
)

// FuzzShellQuote verifies that ShellQuote round-trips through a real POSIX
// shell as a single argument, byte for byte.
func FuzzShellQuote(f *testing.F) {
	seeds := []string{
		``,
		`simple`,
		`with space`,
		`it's`,
		`'`,
		`''`,
		`$(rm -rf /)`,
		"`whoami`",
		`a; rm -rf / #`,
		`a && b | c > d`,
		"line1\nline2",
		"tab\there",
		`back\slash`,
		`-n`,
		`--help`,
		`* ? [a-z] ~`,
		`$HOME ${IFS} $'ansi'`,
		"unicode ☃ 🔐",
		"\xff\xfe invalid utf-8",
		"nul\x00byte",
		strings.Repeat("x'y ", 1024),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		quoted := ShellQuote(input)
		// Exact existing behavior, including for NUL: ShellQuote has no
		// error return and passes every byte through verbatim inside the
		// single quotes, escaping embedded single quotes as '\''.
		want := "'" + strings.ReplaceAll(input, "'", `'\''`) + "'"
		if quoted != want {
			t.Fatalf("ShellQuote(%q) = %q, want %q", input, quoted, want)
		}
		if strings.ContainsRune(input, '\x00') {
			// A shell argument cannot contain NUL, so no round-trip is
			// possible; assert the NUL is preserved verbatim in the
			// quoted form rather than silently dropping the input.
			if !strings.ContainsRune(quoted, '\x00') {
				t.Fatalf("ShellQuote(%q) = %q, NUL byte was not preserved", input, quoted)
			}
			return
		}
		if len(input) > 8192 {
			// Exact form already asserted; skip the exec round-trip so
			// argv length limits cannot mask a quoting failure.
			return
		}
		if _, err := exec.LookPath("/bin/sh"); err != nil {
			t.Skip("no /bin/sh available for ShellQuote round-trip")
		}
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+quoted).Output()
		if err != nil {
			t.Fatalf("sh round-trip of ShellQuote(%q) = %q failed: %v", input, quoted, err)
		}
		if string(out) != input {
			t.Fatalf("ShellQuote round-trip mismatch: input %q, quoted %q, shell output %q", input, quoted, out)
		}
	})
}

// FuzzRenderToolScript verifies that arbitrary remote tool metadata cannot
// escape the comment header or the quoted executable assignments, and that
// extracted field names/types carry no control characters.
func FuzzRenderToolScript(f *testing.F) {
	seeds := [][3]string{
		{"search_docs", "Search technical docs", `{"type":"object","properties":{"q":{"type":"string"}},"required":["q"]}`},
		{"", "", ""},
		{"innocent\nrm -rf / #", "line1\nline2", `{"type":"object","properties":{"bad\necho PWNED":{"type":"string\nid","description":"ok\nwhoami"}}}`},
		{"tool's $(id)", "desc `whoami` ; rm", `{"type":"object","properties":{"limit":{"type":["integer","null"]},"mode":{"type":["string","boolean"]}},"required":["limit"]}`},
		{"unicode-☃", "emoji 🔐 description", `{"type":"object","properties":{"☃":{"type":"string","description":"snowman"}}}`},
		{"nul\x00tool", "nul\x00desc", "{\"type\":\"object\",\"properties\":{\"a\\u0000b\":{\"type\":\"string\"}}}"},
		{"eq=tool", "equals", `{"type":"object","properties":{"a=b":{"type":"string"},"":{"type":"string"}}}`},
		{"bad-schema", "broken", `{"type":`},
		{"array-schema", "not an object", `[]`},
		{"deep", "nested", `{"type":"object","properties":{"x":{"type":"object","properties":{"y":{"type":"array"}}}}}`},
		{strings.Repeat("n", 512), strings.Repeat("d\n", 256), `{"type":"object","properties":{"q":{"type":"string","description":"` + strings.Repeat("x", 2048) + `"}}}`},
	}
	for _, seed := range seeds {
		f.Add(seed[0], seed[1], seed[2])
	}

	const fuzzHelper = "/tmp/mcpvfs fuzz/helper's bin"
	const fuzzSocket = "/tmp/mcpvfs fuzz/sock'et"
	f.Fuzz(func(t *testing.T, name, description, schema string) {
		fields, _ := ExtractFields(json.RawMessage(schema))
		for i, field := range fields {
			if strings.ContainsAny(field.Name, "=\r\n\x00") {
				t.Fatalf("field name %q contains a forbidden character", field.Name)
			}
			for _, s := range []string{field.Name, field.Type} {
				for j := 0; j < len(s); j++ {
					if s[j] < 0x20 || s[j] == 0x7f {
						t.Fatalf("field name/type %q contains control byte %#x", s, s[j])
					}
				}
			}
			if i > 0 {
				prev := fields[i-1]
				if prev.Required == field.Required && prev.Name > field.Name {
					t.Fatalf("fields not sorted by name within required group: %q before %q", prev.Name, field.Name)
				}
				if !prev.Required && field.Required {
					t.Fatalf("required field %q sorted after optional field %q", field.Name, prev.Name)
				}
			}
		}

		server := "srv-" + name
		tool := mcpclient.Tool{
			Name:        name,
			Description: description,
			InputSchema: json.RawMessage(schema),
		}
		rendered := string(RenderToolScript(fuzzHelper, fuzzSocket, server, tool))
		if !strings.HasPrefix(rendered, "#!/usr/bin/env bash\n") {
			t.Fatalf("rendered script missing shebang: %q", rendered)
		}
		header, _, ok := strings.Cut(rendered, "\n\n# --- Executable logic")
		if !ok {
			t.Fatalf("rendered script missing executable logic marker")
		}
		for i, line := range strings.Split(header, "\n") {
			if i == 0 {
				continue
			}
			if !strings.HasPrefix(line, "#") {
				t.Fatalf("non-comment line %d in script header: %q", i, line)
			}
		}
		for _, assignment := range []string{
			"\ndriver=" + ShellQuote(fuzzHelper) + "\n",
			"\nsocket=" + ShellQuote(fuzzSocket) + "\n",
			"\nserver=" + ShellQuote(server) + "\n",
			"\ntool=" + ShellQuote(name) + "\n",
		} {
			if !strings.Contains(rendered, assignment) {
				t.Fatalf("rendered script missing quoted assignment %q", assignment)
			}
		}
		for _, field := range fields {
			caseLine := "    " + ShellQuote(field.Name) + ") value_type=" + ShellQuote(field.Type) + " ;;"
			if !strings.Contains(rendered, caseLine) {
				t.Fatalf("rendered script missing quoted field case line %q", caseLine)
			}
		}

		search := string(RenderSearchScript(fuzzHelper, []SearchRow{
			{Path: name, Searchable: description},
			{Path: "tools/fuzz", Searchable: schema},
		}))
		if strings.ContainsRune(search, '\x00') {
			t.Fatalf("search script contains a raw NUL byte")
		}
		execLine := "exec " + ShellQuote(fuzzHelper) + ` search "$0" "$@"`
		if !strings.Contains(search, execLine) {
			t.Fatalf("search script missing quoted exec line %q", execLine)
		}
		for _, line := range strings.Split(search, "\n") {
			if line == "" || line == execLine {
				continue
			}
			if !strings.HasPrefix(line, "#") {
				t.Fatalf("non-comment line in search script: %q", line)
			}
		}
	})
}
