package config

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// FuzzLoadFromFile verifies that arbitrary config bytes either fail with an
// explicit error or parse into sorted, well-formed server specs, and that a
// successfully parsed config re-serializes to valid JSON that re-parses to
// the same value.
func FuzzLoadFromFile(f *testing.F) {
	seeds := []string{
		``,
		`{}`,
		`null`,
		`{"mcpServers":{}}`,
		`{"mcpServers":null}`,
		`{"mcpServers":{"docs":{"url":"https://example.invalid/mcp","headers":{"X-Fuzz":"1"}}}}`,
		`{"mcpServers":{"local":{"command":"python3","args":["server.py","--verbose"],"env":{"API_MODE":"test"}}}}`,
		`{"mcpServers":{"off":{"command":"python3","disabled":true},"on":{"command":"node"}}}`,
		`{"mcpServers":{"both":{"command":"node","url":"https://example.invalid/mcp"}}}`,
		`{"mcpServers":{"empty":{},"blank":{"command":"","url":""}}}`,
		`{"mcpServers":{"":{"command":"node"}}}`,
		`{"mcpServers":{"dup":{"command":"first"},"dup":{"command":"second"}}}`,
		`{"MCPSERVERS":{"case":{"command":"node"}}}`,
		`{"mcpServers":{"quotes":{"command":"it's a \"tool\"","args":["$(id)","line1\nline2","☃"]}}}`,
		`{"mcpServers":{"wrong":{"command":123,"args":"not-an-array","disabled":"yes"}}}`,
		`{"mcpServers":[]}`,
		`[]`,
		`"just a string"`,
		`{"mcpServers":{"deep":{"command":[[[[[[[[[["x"]]]]]]]]]]}}}`,
		`{"mcpServers":{"long":{"command":"` + strings.Repeat("x", 4096) + `"}}}`,
		"{\"mcpServers\":{\"ctrl\":{\"command\":\"a\\u0000b\"}}}",
		`{"unknownTopLevel":true,"mcpServers":{"a":{"command":"node","unknownField":{"nested":[1,2,3]}}}}`,
		// Expansion/type seeds use :-default and escape forms only, so
		// they stay deterministic regardless of the host environment.
		`{"mcpServers":{"docs":{"type":"http","url":"https://${MCPVFS_FUZZ_HOST:-example.invalid}/mcp","headers":{"Authorization":"Bearer $${TOKEN}"}}}}`,
		`{"mcpServers":{"local":{"type":"stdio","command":"${MCPVFS_FUZZ_CMD:-node}","env":{"MODE":"${MCPVFS_FUZZ_MODE:-test}"}}}}`,
		`{"mcpServers":{"esc":{"command":"node","args":["$${VAR}","$VAR","$$"]}}}`,
		`{"mcpServers":{"sse":{"type":"sse","url":"https://example.invalid/mcp"}}}`,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Add(strings.Repeat(`{"mcpServers":{"x":{"command":`, 32) + `"node"` + strings.Repeat(`}}}`, 32))

	file, err := os.CreateTemp("", "mcpvfs-fuzz-config-*.json")
	if err != nil {
		f.Fatalf("create temp config: %v", err)
	}
	path := file.Name()
	f.Cleanup(func() {
		_ = file.Close()
		_ = os.Remove(path)
	})

	f.Fuzz(func(t *testing.T, input string) {
		if err := file.Truncate(0); err != nil {
			t.Fatalf("truncate temp config: %v", err)
		}
		if _, err := file.Seek(0, 0); err != nil {
			t.Fatalf("seek temp config: %v", err)
		}
		if _, err := file.WriteString(input); err != nil {
			t.Fatalf("write temp config: %v", err)
		}

		specs, err := LoadFromFile(path)
		if err != nil {
			// Bad input must fail explicitly, never panic or half-parse.
			return
		}
		for i, spec := range specs {
			if i > 0 && specs[i-1].Name >= spec.Name {
				t.Fatalf("specs not sorted by name: %q before %q", specs[i-1].Name, spec.Name)
			}
			if len(spec.Command) > 0 {
				if spec.URI != "stdio://" || spec.Command[0] == "" {
					t.Fatalf("malformed stdio spec: %+v", spec)
				}
			} else if spec.URI == "" {
				t.Fatalf("spec with neither command nor URL: %+v", spec)
			}
		}

		var cfg MCPConfigFile
		if err := json.Unmarshal([]byte(input), &cfg); err != nil {
			t.Fatalf("LoadFromFile succeeded but direct unmarshal failed: %v", err)
		}
		encoded, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal parsed config: %v", err)
		}
		if !json.Valid(encoded) {
			t.Fatalf("re-serialized config is not valid JSON: %q", encoded)
		}
		var roundTripped MCPConfigFile
		if err := json.Unmarshal(encoded, &roundTripped); err != nil {
			t.Fatalf("re-parse re-serialized config: %v", err)
		}
		// Compare serialized forms: omitempty intentionally drops empty
		// slices/maps, so nil-vs-empty is not a semantic difference.
		reEncoded, err := json.Marshal(roundTripped)
		if err != nil {
			t.Fatalf("re-marshal round-tripped config: %v", err)
		}
		if !bytes.Equal(encoded, reEncoded) {
			t.Fatalf("config round-trip mismatch\nfirst:  %s\nsecond: %s", encoded, reEncoded)
		}
	})
}
