package vfs

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pandacooming/mcpvfs/internal/guard"
	"github.com/pandacooming/mcpvfs/internal/mcpclient"
	"github.com/pandacooming/mcpvfs/internal/script"
)

// Benchmark fixtures are deterministic and fictitious: 3 servers, 20 tools
// and 10 resources per server (one of them a skill). Baselines are for
// same-machine before/after comparison only and must not be used as a CI gate.
//
// Note on search: the query scan itself lives in cmd/mcpvfs (cmdSearch),
// outside this package. These benchmarks cover the vfs-side costs that feed
// it: rendering the embedded search index, and tree lookup hit/miss.

var (
	benchVFSBytesSink []byte
	benchVFSNodeSink  *node
)

const (
	benchServers            = 3
	benchToolsPerServer     = 20
	benchResourcesPerServer = 10
)

func benchNewVFS(b *testing.B, redact bool) *VFS {
	b.Helper()
	g, err := guard.New(guard.Config{Redact: redact})
	if err != nil {
		b.Fatalf("guard.New: %v", err)
	}
	b.Cleanup(func() { _ = g.Close() })

	v := &VFS{
		helperBin:  "/usr/local/bin/mcpvfs",
		socketPath: "/tmp/mcpvfs-fixture.sock",
		guard:      g,
		servers:    make(map[string]*serverState, benchServers),
	}
	for s := 0; s < benchServers; s++ {
		sname := fmt.Sprintf("fixture-server-%d", s)
		st := &serverState{
			name:  sname,
			tools: make(map[string]mcpclient.Tool, benchToolsPerServer),
		}
		for t := 0; t < benchToolsPerServer; t++ {
			tname := fmt.Sprintf("tool_s%d_%02d", s, t)
			st.tools[tname] = mcpclient.Tool{
				Name:        tname,
				Description: fmt.Sprintf("Fixture tool %d on server %d. Queries deterministic benchmark records with filtering and pagination.", t, s),
				InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"Search text"},"limit":{"type":"integer","description":"Max items"},"offset":{"type":"integer"}},"required":["query"]}`),
			}
		}
		for r := 0; r < benchResourcesPerServer-1; r++ {
			st.resources = append(st.resources, mcpclient.Resource{
				URI:         fmt.Sprintf("fixture://server-%d/docs/section-%d/item-%02d.md", s, r%3, r),
				Name:        fmt.Sprintf("Fixture document %d-%d", s, r),
				Description: "Deterministic benchmark resource document.",
				MimeType:    "text/markdown",
			})
		}
		st.resources = append(st.resources, mcpclient.Resource{
			URI:         fmt.Sprintf("skill://fixture-skill-%d/SKILL.md", s),
			Name:        fmt.Sprintf("Fixture skill %d", s),
			Description: "Deterministic benchmark skill.",
			MimeType:    "text/markdown",
		})
		v.servers[sname] = st
		v.order = append(v.order, sname)
	}
	return v
}

// BenchmarkRebuildTreeMultiServer3x20Tools10Resources measures a full tree
// rebuild (the list_changed hot path) for 3 servers x 20 tools x 10
// resources, with redaction off and on. Rebuild includes rendering every
// tool script and the search index.
func BenchmarkRebuildTreeMultiServer3x20Tools10Resources(b *testing.B) {
	for _, tc := range []struct {
		name   string
		redact bool
	}{
		{"RedactOff", false},
		{"RedactOn", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			v := benchNewVFS(b, tc.redact)
			v.mu.Lock()
			v.rebuildTreeLocked()
			v.mu.Unlock()
			if v.root == nil || lookupNode(v.root, "search") == nil {
				b.Fatal("fixture rebuild must produce a tree with a search index")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				v.mu.Lock()
				v.rebuildTreeLocked()
				v.mu.Unlock()
			}
			benchVFSNodeSink = v.root
		})
	}
}

// benchSearchRows builds 300 search index rows shaped like the ones
// rebuildTreeLocked emits for tools and resources.
func benchSearchRows() []script.SearchRow {
	rows := make([]script.SearchRow, 0, 300)
	for i := 0; i < 300; i++ {
		var path string
		if i%3 == 2 {
			path = fmt.Sprintf("resources/fixture/server-%d/docs/section-%d/item-%02d.md", i%benchServers, i%3, i)
		} else {
			path = fmt.Sprintf("tools/tool_s%d_%02d", i%benchServers, i)
		}
		rows = append(rows, script.SearchRow{
			Path:       path,
			Searchable: strings.ToLower(path + "\x00fixture entry " + fmt.Sprint(i) + "\x00deterministic benchmark searchable description text"),
		})
	}
	return rows
}

// BenchmarkRenderSearchIndex300Rows measures rendering the embedded search
// catalog script for 300 rows.
func BenchmarkRenderSearchIndex300Rows(b *testing.B) {
	rows := benchSearchRows()
	if out := script.RenderSearchScript("/usr/local/bin/mcpvfs", rows); len(out) == 0 {
		b.Fatal("fixture must render a non-empty search script")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchVFSBytesSink = script.RenderSearchScript("/usr/local/bin/mcpvfs", rows)
	}
}

// BenchmarkLookupNodeHitMiss measures tree path lookup for an existing tool
// path (hit) and a nonexistent one (miss) on the 3-server fixture tree.
func BenchmarkLookupNodeHitMiss(b *testing.B) {
	v := benchNewVFS(b, false)
	v.mu.Lock()
	v.rebuildTreeLocked()
	v.mu.Unlock()
	cases := []struct {
		name string
		path string
		hit  bool
	}{
		{"Hit", "tools/tool_s1_07", true},
		{"Miss", "tools/no_such_tool", false},
	}
	for _, tc := range cases {
		if got := lookupNode(v.root, tc.path); (got != nil) != tc.hit {
			b.Fatalf("lookupNode(%q) hit=%v, want hit=%v", tc.path, got != nil, tc.hit)
		}
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchVFSNodeSink = lookupNode(v.root, tc.path)
			}
		})
	}
}
