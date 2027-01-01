package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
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

// writeTestConfig writes content to a temp mcp.json and returns its path.
func writeTestConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func findSpec(t *testing.T, specs []mcpclient.ServerSpec, name string) mcpclient.ServerSpec {
	t.Helper()
	for _, spec := range specs {
		if spec.Name == name {
			return spec
		}
	}
	t.Fatalf("no spec named %q in %+v", name, specs)
	return mcpclient.ServerSpec{}
}

// TestExpandValue covers the fixed expansion semantics with an injected
// fake environment: ${VAR}, ${VAR:-default}, $${VAR} escape, bare $VAR
// left alone, malformed placeholders, and no secondary expansion.
func TestExpandValue(t *testing.T) {
	env := map[string]string{
		"TOKEN":  "tok-123",
		"EMPTY":  "",
		"HOST":   "example.invalid",
		"NESTED": "${TOKEN}",
		"_A1":    "underscore",
	}
	lookup := func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	}
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr string // substring; empty means success
	}{
		{name: "hit", input: "${TOKEN}", want: "tok-123"},
		{name: "defined empty", input: "a${EMPTY}b", want: "ab"},
		{name: "undefined", input: "${MISSING}", wantErr: `environment variable "MISSING" is not set`},
		{name: "default when set", input: "${TOKEN:-fallback}", want: "tok-123"},
		{name: "default when empty", input: "${EMPTY:-fallback}", want: "fallback"},
		{name: "default when unset", input: "${MISSING:-fallback}", want: "fallback"},
		{name: "empty default unset", input: "a${MISSING:-}b", want: "ab"},
		{name: "empty default empty var", input: "a${EMPTY:-}b", want: "ab"},
		{name: "default is literal", input: "${MISSING:-$TOKEN}", want: "$TOKEN"},
		{name: "default ends at first brace", input: "${MISSING:-a}b}", want: "ab}"},
		{name: "default with placeholder text", input: "${MISSING:-${TOKEN}}", want: "${TOKEN}"},
		{name: "escape", input: "$${TOKEN}", want: "${TOKEN}"},
		{name: "escape unset", input: "$${MISSING}", want: "${MISSING}"},
		{name: "escape with default", input: "$${MISSING:-fallback}", want: "${MISSING:-fallback}"},
		{name: "escape mixed with expansion", input: "$${TOKEN} ${TOKEN}", want: "${TOKEN} tok-123"},
		{name: "bare dollar var", input: "$TOKEN", want: "$TOKEN"},
		{name: "lone dollar", input: "cost is $", want: "cost is $"},
		{name: "other double dollar", input: "$$TOKEN $$", want: "$$TOKEN $$"},
		{name: "triple dollar escape", input: "$$${TOKEN}", want: "$${TOKEN}"},
		{name: "bearer mix", input: "Bearer ${TOKEN}", want: "Bearer tok-123"},
		{name: "url mix", input: "https://${HOST}/mcp", want: "https://example.invalid/mcp"},
		{name: "multiple placeholders", input: "${TOKEN}-${HOST}-${TOKEN}", want: "tok-123-example.invalid-tok-123"},
		{name: "no secondary expansion", input: "${NESTED}", want: "${TOKEN}"},
		{name: "underscore name", input: "${_A1}", want: "underscore"},
		{name: "unicode literal", input: "☃ ${TOKEN} ☃", want: "☃ tok-123 ☃"},
		{name: "plain literal", input: "no placeholders here", want: "no placeholders here"},
		{name: "empty input", input: "", want: ""},
		{name: "extra closing brace", input: "${TOKEN}}", want: "tok-123}"},
		{name: "malformed unclosed", input: "${TOKEN", wantErr: `malformed environment variable placeholder (variable "TOKEN")`},
		{name: "malformed bare open", input: "${", wantErr: "malformed environment variable placeholder"},
		{name: "malformed empty", input: "${}", wantErr: "malformed environment variable placeholder"},
		{name: "malformed leading digit", input: "${1X}", wantErr: `malformed environment variable placeholder (variable "1X")`},
		{name: "malformed colon only", input: "${TOKEN:}", wantErr: `malformed environment variable placeholder (variable "TOKEN")`},
		{name: "malformed dash without colon", input: "${TOKEN-fallback}", wantErr: `malformed environment variable placeholder (variable "TOKEN")`},
		{name: "malformed question form", input: "${TOKEN:?err}", wantErr: `malformed environment variable placeholder (variable "TOKEN")`},
		{name: "malformed escaped empty", input: "$${}", wantErr: "malformed environment variable placeholder"},
		{name: "malformed escaped unclosed", input: "$${TOKEN", wantErr: `malformed environment variable placeholder (variable "TOKEN")`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := expandValue(tc.input, lookup)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expandValue(%q) = %q, want error containing %q", tc.input, got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expandValue(%q) error = %q, want substring %q", tc.input, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("expandValue(%q): %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("expandValue(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

// TestExpandErrorsNeverContainSecrets asserts that neither the original
// field value nor a literal default leaks into expansion errors.
func TestExpandErrorsNeverContainSecrets(t *testing.T) {
	const marker = "SECRET-MARKER-9f3k"
	lookup := func(string) (string, bool) { return "", false }
	inputs := []string{
		marker + " ${MISSING}",
		marker + " ${}",
		"${1X:-" + marker + "}",
		"${MISSING",
	}
	for _, input := range inputs {
		_, err := expandValue(input, lookup)
		if err == nil {
			t.Errorf("expandValue(%q): expected error", input)
			continue
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("expandValue(%q) error leaks secret marker: %q", input, err)
		}
	}
}

// TestExpandLoadFromFileFields checks expansion of command, args, env
// values, url, and headers values, and that server names, env/headers keys,
// and unknown fields are not expanded.
func TestExpandLoadFromFileFields(t *testing.T) {
	t.Setenv("MCPVFS_TEST_TOKEN", "tok-abc")
	t.Setenv("MCPVFS_TEST_HOST", "example.invalid")
	t.Setenv("MCPVFS_TEST_CMD", "python3")

	path := writeTestConfig(t, `{
		"mcpServers": {
			"docs": {
				"type": "http",
				"url": "https://${MCPVFS_TEST_HOST}/mcp",
				"headers": {
					"Authorization": "Bearer ${MCPVFS_TEST_TOKEN}",
					"${MCPVFS_TEST_TOKEN}": "literal-key"
				},
				"unknownField": "${MCPVFS_TEST_UNDEFINED_9F3K}"
			},
			"local": {
				"type": "stdio",
				"command": "${MCPVFS_TEST_CMD}",
				"args": ["server.py", "--token=${MCPVFS_TEST_TOKEN}", "${MCPVFS_TEST_ARG:-default-arg}"],
				"env": {
					"API_TOKEN": "${MCPVFS_TEST_TOKEN}",
					"${MCPVFS_TEST_TOKEN}": "literal-key"
				}
			},
			"${MCPVFS_TEST_TOKEN}": {
				"command": "node"
			}
		}
	}`)
	specs, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if len(specs) != 3 {
		t.Fatalf("expected 3 servers, got %d: %+v", len(specs), specs)
	}
	docs := findSpec(t, specs, "docs")
	if docs.URI != "https://example.invalid/mcp" {
		t.Errorf("docs URI = %q", docs.URI)
	}
	if docs.Headers["Authorization"] != "Bearer tok-abc" {
		t.Errorf("docs Authorization = %q", docs.Headers["Authorization"])
	}
	if docs.Headers["${MCPVFS_TEST_TOKEN}"] != "literal-key" {
		t.Errorf("header key was expanded or dropped: %+v", docs.Headers)
	}
	local := findSpec(t, specs, "local")
	wantCmd := []string{"python3", "server.py", "--token=tok-abc", "default-arg"}
	if strings.Join(local.Command, " ") != strings.Join(wantCmd, " ") {
		t.Errorf("local command = %v, want %v", local.Command, wantCmd)
	}
	if local.Env["API_TOKEN"] != "tok-abc" {
		t.Errorf("local env API_TOKEN = %q", local.Env["API_TOKEN"])
	}
	if local.Env["${MCPVFS_TEST_TOKEN}"] != "literal-key" {
		t.Errorf("env key was expanded or dropped: %+v", local.Env)
	}
	// Server name is not expanded.
	findSpec(t, specs, "${MCPVFS_TEST_TOKEN}")
}

// TestExpandUndefinedVariableError checks the undefined-variable error
// shape: server, field path, and variable name, with no field value.
func TestExpandUndefinedVariableError(t *testing.T) {
	const marker = "SECRET-MARKER-9f3k"
	path := writeTestConfig(t, `{
		"mcpServers": {
			"docs": {
				"url": "https://example.invalid/mcp",
				"headers": {"Authorization": "`+marker+` ${MCPVFS_TEST_UNDEFINED_9F3K}"}
			}
		}
	}`)
	_, err := LoadFromFile(path)
	if err == nil {
		t.Fatal("expected undefined variable error")
	}
	for _, want := range []string{`server "docs"`, "headers.Authorization", `environment variable "MCPVFS_TEST_UNDEFINED_9F3K" is not set`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
	if strings.Contains(err.Error(), marker) {
		t.Errorf("error leaks secret marker: %q", err)
	}
}

// TestExpandDisabledSkipsValidationAndExpansion checks that a disabled
// server with an unsupported type and unexpandable fields does not block
// other servers.
func TestExpandDisabledSkipsValidationAndExpansion(t *testing.T) {
	path := writeTestConfig(t, `{
		"mcpServers": {
			"off": {
				"type": "sse",
				"url": "https://example.invalid/mcp",
				"headers": {"Authorization": "${MCPVFS_TEST_UNDEFINED_9F3K}"},
				"disabled": true
			},
			"on": {"command": "node"}
		}
	}`)
	specs, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if len(specs) != 1 || specs[0].Name != "on" {
		t.Fatalf("expected only the enabled server, got %+v", specs)
	}
}

// TestExpandPostExpansionValidation covers the empty-command rule, the
// url scheme rule (without echoing the URL), and empty-url handling.
func TestExpandPostExpansionValidation(t *testing.T) {
	const marker = "SECRET-MARKER-9f3k"
	t.Setenv("MCPVFS_TEST_EMPTY", "")
	t.Setenv("MCPVFS_TEST_BAD_URL", "ftp://"+marker)

	t.Run("command expands to empty", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"local":{"command":"${MCPVFS_TEST_EMPTY}"}}}`)
		_, err := LoadFromFile(path)
		if err == nil {
			t.Fatal("expected empty command error")
		}
		for _, want := range []string{`server "local"`, "command", `"MCPVFS_TEST_EMPTY"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
	})

	t.Run("url scheme rejected without echo", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"docs":{"url":"${MCPVFS_TEST_BAD_URL}"}}}`)
		_, err := LoadFromFile(path)
		if err == nil {
			t.Fatal("expected url scheme error")
		}
		if !strings.Contains(err.Error(), `server "docs"`) || !strings.Contains(err.Error(), "url") {
			t.Errorf("error %q missing server/field", err)
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "ftp://") {
			t.Errorf("error echoes expanded url: %q", err)
		}
	})

	t.Run("literal bad url scheme rejected", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"docs":{"url":"ftp://example.invalid/mcp"}}}`)
		if _, err := LoadFromFile(path); err == nil {
			t.Fatal("expected url scheme error")
		}
	})

	t.Run("http url expands to empty", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"docs":{"type":"http","url":"${MCPVFS_TEST_EMPTY}"}}}`)
		_, err := LoadFromFile(path)
		if err == nil {
			t.Fatal("expected empty url error")
		}
		for _, want := range []string{`server "docs"`, "url", `"MCPVFS_TEST_EMPTY"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
	})

	t.Run("empty url falls back to command without type", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"local":{"url":"${MCPVFS_TEST_EMPTY}","command":"node"}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "stdio://" {
			t.Fatalf("expected stdio fallback, got %+v", specs)
		}
	})
}

// TestTypeValidation covers the full type table: inference, stdio, http,
// streamable-http, unsupported transports, unknown values, and
// case/whitespace normalization. The type field itself is not expanded.
func TestTypeValidation(t *testing.T) {
	t.Setenv("MCPVFS_TEST_TYPE", "http")
	tests := []struct {
		name    string
		server  string
		wantURI string // empty with wantErr empty means the server is skipped
		wantErr string
	}{
		{name: "no type url", server: `{"url":"https://example.invalid/mcp"}`, wantURI: "https://example.invalid/mcp"},
		{name: "no type command", server: `{"command":"node"}`, wantURI: "stdio://"},
		{name: "no type both url wins", server: `{"command":"node","url":"https://example.invalid/mcp"}`, wantURI: "https://example.invalid/mcp"},
		{name: "no type neither skipped", server: `{"headers":{"X":"1"}}`},
		{name: "stdio ok", server: `{"type":"stdio","command":"node"}`, wantURI: "stdio://"},
		{name: "stdio missing command", server: `{"type":"stdio"}`, wantErr: `type "stdio" requires command`},
		{name: "stdio url only", server: `{"type":"stdio","url":"https://example.invalid/mcp"}`, wantErr: `type "stdio" requires command`},
		{name: "stdio with url", server: `{"type":"stdio","command":"node","url":"https://example.invalid/mcp"}`, wantErr: `type "stdio" requires url to be empty`},
		{name: "http ok", server: `{"type":"http","url":"https://example.invalid/mcp"}`, wantURI: "https://example.invalid/mcp"},
		{name: "streamable-http ok", server: `{"type":"streamable-http","url":"https://example.invalid/mcp"}`, wantURI: "https://example.invalid/mcp"},
		{name: "http missing url", server: `{"type":"http"}`, wantErr: `type "http" requires url`},
		{name: "http command only", server: `{"type":"http","command":"node"}`, wantErr: `type "http" requires url`},
		{name: "http with command", server: `{"type":"http","command":"node","url":"https://example.invalid/mcp"}`, wantErr: `type "http" requires command to be empty`},
		{name: "sse unsupported", server: `{"type":"sse","url":"https://example.invalid/mcp"}`, wantErr: `type "sse" is not supported`},
		{name: "ws unsupported", server: `{"type":"ws","url":"https://example.invalid/mcp"}`, wantErr: `type "ws" is not supported`},
		{name: "websocket unsupported", server: `{"type":"websocket","url":"https://example.invalid/mcp"}`, wantErr: `type "websocket" is not supported`},
		{name: "unknown type", server: `{"type":"grpc","command":"node"}`, wantErr: `unknown type "grpc"`},
		{name: "case normalized http", server: `{"type":"Http","url":"https://example.invalid/mcp"}`, wantURI: "https://example.invalid/mcp"},
		{name: "whitespace normalized stdio", server: `{"type":" STDIO ","command":"node"}`, wantURI: "stdio://"},
		{name: "case normalized sse", server: `{"type":" SSE ","url":"https://example.invalid/mcp"}`, wantErr: `type "sse" is not supported`},
		{name: "type not expanded", server: `{"type":"${MCPVFS_TEST_TYPE}","url":"https://example.invalid/mcp"}`, wantErr: "unknown type"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTestConfig(t, `{"mcpServers":{"srv":`+tc.server+`}}`)
			specs, err := LoadFromFile(path)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got specs %+v", tc.wantErr, specs)
				}
				if !strings.Contains(err.Error(), `server "srv"`) {
					t.Errorf("error %q missing server name", err)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error %q missing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadFromFile: %v", err)
			}
			if tc.wantURI == "" {
				if len(specs) != 0 {
					t.Fatalf("expected server to be skipped, got %+v", specs)
				}
				return
			}
			if len(specs) != 1 || specs[0].URI != tc.wantURI {
				t.Fatalf("specs = %+v, want one with URI %q", specs, tc.wantURI)
			}
		})
	}

	// Unsupported and unknown errors must point at the allowed types.
	path := writeTestConfig(t, `{"mcpServers":{"srv":{"type":"sse","url":"https://example.invalid/mcp"}}}`)
	_, err := LoadFromFile(path)
	if err == nil || !strings.Contains(err.Error(), `Streamable HTTP (type: "http") or stdio`) {
		t.Errorf("sse error should suggest http/stdio, got %v", err)
	}
	path = writeTestConfig(t, `{"mcpServers":{"srv":{"type":"grpc","command":"node"}}}`)
	_, err = LoadFromFile(path)
	if err == nil || !strings.Contains(err.Error(), `"stdio", "http", "streamable-http"`) {
		t.Errorf("unknown type error should list allowed types, got %v", err)
	}
}

// TestExpandOnlySelectedTransportFields checks that only the selected
// transport's fields are expanded: placeholders in the unselected
// transport (undefined or malformed) cannot fail the load, while
// placeholders in the selected transport still fail loudly. It also
// covers the empty-url stdio fallback, where headers must stay
// unexpanded and the stdio fields are expanded instead.
func TestExpandOnlySelectedTransportFields(t *testing.T) {
	t.Setenv("MCPVFS_TEST_EMPTY", "")
	t.Setenv("MCPVFS_TEST_CMD", "node")
	t.Setenv("MCPVFS_TEST_TOKEN", "tok-abc")

	t.Run("dual write command undefined url wins", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"command":"${MCPVFS_TEST_UNDEFINED_9F3K}",
			"args":["${MCPVFS_TEST_UNDEFINED_9F3K}"],
			"env":{"K":"${MCPVFS_TEST_UNDEFINED_9F3K}"},
			"url":"https://example.invalid/mcp",
			"headers":{"Authorization":"Bearer ${MCPVFS_TEST_TOKEN}"}
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "https://example.invalid/mcp" {
			t.Fatalf("expected HTTP spec, got %+v", specs)
		}
		if specs[0].Headers["Authorization"] != "Bearer tok-abc" {
			t.Errorf("headers not expanded: %+v", specs[0].Headers)
		}
	})

	t.Run("dual write malformed command url wins", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"command":"${",
			"url":"https://example.invalid/mcp"
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "https://example.invalid/mcp" {
			t.Fatalf("expected HTTP spec, got %+v", specs)
		}
	})

	t.Run("headers undefined command only stdio", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"command":"node",
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "stdio://" || len(specs[0].Command) != 1 || specs[0].Command[0] != "node" {
			t.Fatalf("expected stdio spec, got %+v", specs)
		}
	})

	t.Run("headers malformed command only stdio", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"command":"node",
			"headers":{"Authorization":"${}"}
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "stdio://" {
			t.Fatalf("expected stdio spec, got %+v", specs)
		}
	})

	t.Run("explicit stdio headers undefined", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"type":"stdio",
			"command":"node",
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "stdio://" {
			t.Fatalf("expected stdio spec, got %+v", specs)
		}
	})

	t.Run("explicit http args and env undefined", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"type":"http",
			"url":"https://example.invalid/mcp",
			"args":["${MCPVFS_TEST_UNDEFINED_9F3K}"],
			"env":{"K":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "https://example.invalid/mcp" {
			t.Fatalf("expected HTTP spec, got %+v", specs)
		}
	})

	t.Run("selected headers undefined still errors", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"command":"node",
			"url":"https://example.invalid/mcp",
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		_, err := LoadFromFile(path)
		if err == nil {
			t.Fatal("expected undefined variable error")
		}
		for _, want := range []string{`server "srv"`, "headers.Authorization", `environment variable "MCPVFS_TEST_UNDEFINED_9F3K" is not set`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
	})

	t.Run("selected env undefined still errors", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"command":"node",
			"env":{"K":"${MCPVFS_TEST_UNDEFINED_9F3K}"},
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		_, err := LoadFromFile(path)
		if err == nil {
			t.Fatal("expected undefined variable error")
		}
		if !strings.Contains(err.Error(), "env.K") {
			t.Errorf("error %q missing env.K", err)
		}
	})

	t.Run("empty url falls back to stdio without expanding headers", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"url":"${MCPVFS_TEST_EMPTY}",
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"},
			"command":"${MCPVFS_TEST_CMD}",
			"args":["--token=${MCPVFS_TEST_TOKEN}"]
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 1 || specs[0].URI != "stdio://" {
			t.Fatalf("expected stdio fallback, got %+v", specs)
		}
		if got := strings.Join(specs[0].Command, " "); got != "node --token=tok-abc" {
			t.Errorf("fallback command = %q, want expanded stdio fields", got)
		}
	})

	t.Run("empty url without command errors naming variable", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"url":"${MCPVFS_TEST_EMPTY}",
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		_, err := LoadFromFile(path)
		if err == nil {
			t.Fatal("expected empty url error")
		}
		for _, want := range []string{`server "srv"`, "url", `"MCPVFS_TEST_EMPTY"`} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
	})

	t.Run("neither command nor url skipped without expansion", func(t *testing.T) {
		path := writeTestConfig(t, `{"mcpServers":{"srv":{
			"args":["${MCPVFS_TEST_UNDEFINED_9F3K}"],
			"env":{"K":"${MCPVFS_TEST_UNDEFINED_9F3K}"},
			"headers":{"Authorization":"${MCPVFS_TEST_UNDEFINED_9F3K}"}
		}}}`)
		specs, err := LoadFromFile(path)
		if err != nil {
			t.Fatalf("LoadFromFile: %v", err)
		}
		if len(specs) != 0 {
			t.Fatalf("expected server to be skipped, got %+v", specs)
		}
	})
}
