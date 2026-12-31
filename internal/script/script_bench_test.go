package script

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
)

// Benchmark fixtures are deterministic and fictitious. Baselines are for
// same-machine before/after comparison only and must not be used as a CI gate.

var benchScriptBytesSink []byte

// benchToolManyParams builds a tool with 24 schema properties of mixed types,
// half of them required, each with a description.
func benchToolManyParams() mcpclient.Tool {
	types := []string{"string", "integer", "number", "boolean", "array", "object"}
	var props strings.Builder
	var required []string
	for i := 0; i < 24; i++ {
		if i > 0 {
			props.WriteByte(',')
		}
		name := fmt.Sprintf("param_%02d", i)
		fmt.Fprintf(&props, `%q:{"type":%q,"description":"Fixture parameter %d used for benchmark rendering"}`,
			name, types[i%len(types)], i)
		if i%2 == 0 {
			required = append(required, fmt.Sprintf("%q", name))
		}
	}
	schema := fmt.Sprintf(`{"type":"object","properties":{%s},"required":[%s]}`,
		props.String(), strings.Join(required, ","))
	return mcpclient.Tool{
		Name:        "fixture_query_records",
		Description: "Query fixture records.\nSupports filtering, sorting and pagination over deterministic benchmark data.",
		InputSchema: json.RawMessage(schema),
	}
}

// BenchmarkRenderToolScriptManyParams24 measures tool script rendering for a
// tool with 24 parameters (12 required) including schema pretty-printing.
func BenchmarkRenderToolScriptManyParams24(b *testing.B) {
	tool := benchToolManyParams()
	if out := RenderToolScript("/usr/local/bin/mcpvfs", "/tmp/mcpvfs-fixture.sock", "fixture-server", tool); len(out) == 0 {
		b.Fatal("fixture must render a non-empty script")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchScriptBytesSink = RenderToolScript("/usr/local/bin/mcpvfs", "/tmp/mcpvfs-fixture.sock", "fixture-server", tool)
	}
}

// BenchmarkRenderToolScriptQuotingHeavy measures rendering when the helper
// path, socket path, server and tool names all need shell quoting (spaces,
// single quotes, $, backticks and command-substitution lookalikes).
func BenchmarkRenderToolScriptQuotingHeavy(b *testing.B) {
	tool := benchToolManyParams()
	tool.Name = "fixture tool's $(echo nope) `whoami`"
	tool.Description = "Fixture description with 'quotes', $HOME and $(command) lookalikes."
	helperBin := "/opt/fixture dir/mcpvfs helper's bin"
	socketPath := "/tmp/fixture dir/it's a socket $x.sock"
	server := "fixture server's $(echo nope)"
	if out := RenderToolScript(helperBin, socketPath, server, tool); len(out) == 0 {
		b.Fatal("fixture must render a non-empty script")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchScriptBytesSink = RenderToolScript(helperBin, socketPath, server, tool)
	}
}
