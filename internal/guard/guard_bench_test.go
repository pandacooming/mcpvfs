package guard

import (
	"fmt"
	"strings"
	"testing"
)

// Benchmark fixtures are deterministic and use obviously fictitious placeholder
// values only; no real secrets or user data. Baselines are for same-machine
// before/after comparison only and must not be used as a CI gate.

var (
	benchGuardBytesSink []byte
	benchGuardIntSink   int
	benchGuardBoolSink  bool
)

func benchNewGuard(b *testing.B, cfg Config) *Guard {
	b.Helper()
	g, err := New(cfg)
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	b.Cleanup(func() { _ = g.Close() })
	return g
}

// benchLargeJSON builds a nested JSON payload with 128 records. Each record
// carries sensitive-looking fields (api_key, password, access_token, email,
// phone) alongside ordinary nested data, mirroring a large tool response.
func benchLargeJSON() []byte {
	var sb strings.Builder
	sb.WriteString(`{"records":[`)
	for i := 0; i < 128; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"id":%d,"name":"fixture-user-%d","profile":{"display_name":"Fixture User %d","bio":"deterministic benchmark fixture record with ordinary prose content","tags":["alpha","beta","gamma"],"settings":{"theme":"dark","notifications":true,"limits":{"daily":1000,"burst":50}}},"credentials":{"api_key":"sk-test-fixture000000000000%04d","password":"fixture-password-%d","access_token":"fixture-token-%d"},"contact":{"email":"fixture.user.%d@example.invalid","phone":"+1-415-555-%04d"},"history":[{"action":"login","status":"ok"},{"action":"export","status":"ok"},{"action":"update","status":"ok"}]}`,
			i, i, i, i, i, i, i, i%10000)
	}
	sb.WriteString(`],"total":128}`)
	return []byte(sb.String())
}

// BenchmarkRedactJSONLargeNested128Records measures structured JSON redaction
// over the 128-record nested payload from benchLargeJSON.
func BenchmarkRedactJSONLargeNested128Records(b *testing.B) {
	g := benchNewGuard(b, Config{Redact: true})
	payload := benchLargeJSON()
	if out, n, ok := g.RedactJSON(payload); !ok || n == 0 || len(out) == 0 {
		b.Fatalf("fixture must redact successfully: ok=%v redactions=%d out=%d bytes", ok, n, len(out))
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, n, _ := g.RedactJSON(payload)
		benchGuardBytesSink = out
		benchGuardIntSink = n
	}
}

// benchPlainText builds 200 log-style lines containing fictitious
// token/email/phone/password patterns plus ordinary prose.
func benchPlainText() []byte {
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "2026-01-01T00:00:%02dZ INFO worker=%d request completed user=fixture.user.%d@example.invalid api_key=sk-test-fixture000000000000%04d password=fixture-password-%d phone=+1-415-555-%04d status=ok duration_ms=%d\n",
			i%60, i%8, i, i, i, i%10000, i)
	}
	return []byte(sb.String())
}

// BenchmarkRedactBytesPlainText200Lines measures plain-text redaction over
// 200 log lines with fictitious secret/PII patterns.
func BenchmarkRedactBytesPlainText200Lines(b *testing.B) {
	g := benchNewGuard(b, Config{Redact: true})
	payload := benchPlainText()
	if out, n := g.RedactBytes(payload); n == 0 || len(out) == 0 {
		b.Fatalf("fixture must redact successfully: redactions=%d out=%d bytes", n, len(out))
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, n := g.RedactBytes(payload)
		benchGuardBytesSink = out
		benchGuardIntSink = n
	}
}

// BenchmarkShouldSpillThreshold measures the spill decision just below and
// just above MaxInlineBytes, plus the spill-always glob path. The threshold
// is 8192 bytes; payloads at the threshold do not spill, one byte over does.
func BenchmarkShouldSpillThreshold(b *testing.B) {
	const threshold = 8192
	g := benchNewGuard(b, Config{
		MaxInlineBytes: threshold,
		SpillDir:       b.TempDir(),
		SpillAlways:    []string{"export_*"},
	})
	cases := []struct {
		name       string
		server     string
		tool       string
		payloadLen int
		want       bool
	}{
		{"AtThreshold8192B", "fixture-server", "list_records", threshold, false},
		{"AboveThreshold8193B", "fixture-server", "list_records", threshold + 1, true},
		{"SpillAlwaysGlobHit", "fixture-server", "export_records", 128, true},
	}
	for _, tc := range cases {
		if got := g.ShouldSpill(tc.server, tc.tool, tc.payloadLen); got != tc.want {
			b.Fatalf("ShouldSpill(%q, %q, %d) = %v, want %v", tc.server, tc.tool, tc.payloadLen, got, tc.want)
		}
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchGuardBoolSink = g.ShouldSpill(tc.server, tc.tool, tc.payloadLen)
			}
		})
	}
}
