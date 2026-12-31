package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// fuzzSecretMarker is a fictional marker planted in secret-shaped positions;
// it must never survive redaction. It is not a real credential.
const fuzzSecretMarker = "MCPVFS_FUZZ_SECRET_MARKER_9f27"

// fuzzPlantedMarker derives the planted marker from the fuzz input so the
// input itself cannot already contain the exact marker in a non-secret
// position (which would be a false positive, not a leak).
func fuzzPlantedMarker(input string) string {
	sum := sha256.Sum256([]byte(input))
	return fuzzSecretMarker + "_" + hex.EncodeToString(sum[:8])
}

func fuzzNewGuard(f *testing.F) *Guard {
	f.Helper()
	g, err := New(Config{Redact: true})
	if err != nil {
		f.Fatalf("New guard: %v", err)
	}
	return g
}

// FuzzRedactJSON verifies the structured-JSON redaction invariants: valid
// JSON stays valid JSON, redaction is idempotent, and a fictional secret
// marker planted under sensitive keys never appears in the output.
func FuzzRedactJSON(f *testing.F) {
	seeds := []string{
		``,
		`{}`,
		`[]`,
		`null`,
		`true`,
		`12345`,
		`"plain string"`,
		`{"name":"docs","count":3}`,
		`{"password":"` + fuzzSecretMarker + `"}`,
		`{"api_key":"sk-fuzzfictional0000000000","nested":{"access_token":"` + fuzzSecretMarker + `"}}`,
		`{"users":[{"email":"fuzz.user@example.invalid","phone":"+1 415-555-0132"}]}`,
		`{"card_number":"4111 1111 1111 1111","note":"fictional test card"}`,
		`{"max_tokens":4096,"prompt_tokens":12}`,
		`{"password_updated_at":"2026-12-31","secret_name":"not-a-secret"}`,
		`{"a":"it's a \"quoted\" \\ value\nwith lines","b":"unicode ☃ \u2028"}`,
		`{"dup":"first","dup":"second"}`,
		`{"blob":"aGVsbG8gd29ybGQ=","mimeType":"text/plain","type":"text"}`,
		`{"deep":{"deeper":{"authorization":"Bearer fuzzfictionaltoken0000"}}}`,
		` { "spaced" : [ 1 , 2 , { "secret" : "fictional" } ] } `,
		`{"broken":`,
		`not json at all`,
		"{\"control\":\"line1\\nline2\\t\\u0001\"}",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	// Deeply nested object and a base64 blob carrying a fictional secret.
	f.Add(strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 64))
	f.Add(`{"type":"text","mimeType":"text/plain","blob":"` +
		base64.StdEncoding.EncodeToString([]byte("password="+fuzzSecretMarker)) + `"}`)
	f.Add(`{"long":"` + strings.Repeat("x", 4096) + `"}`)

	g := fuzzNewGuard(f)
	f.Fuzz(func(t *testing.T, input string) {
		in := []byte(input)
		out, _ := g.RedactPayload(in, true)
		if json.Valid(in) && !json.Valid(out) {
			t.Fatalf("valid JSON became invalid after redaction\ninput:  %q\noutput: %q", in, out)
		}
		out2, _ := g.RedactPayload(out, true)
		if !bytes.Equal(out, out2) {
			t.Fatalf("JSON redaction is not idempotent\ninput:  %q\nfirst:  %q\nsecond: %q", in, out, out2)
		}

		// Plant the fictional marker under sensitive keys, with the fuzz
		// input appended to the secret values; it must be redacted away.
		marker := fuzzPlantedMarker(input)
		planted, err := json.Marshal(map[string]any{
			"password": marker + input,
			"nested":   map[string]any{"api_key": marker + input},
		})
		if err != nil {
			t.Fatalf("marshal planted payload: %v", err)
		}
		redacted, _ := g.RedactPayload(planted, true)
		if bytes.Contains(redacted, []byte(marker)) {
			t.Fatalf("secret marker survived JSON redaction\ninput:  %q\noutput: %q", input, redacted)
		}
		if !json.Valid(redacted) {
			t.Fatalf("planted payload redaction produced invalid JSON: %q", redacted)
		}
	})
}

// FuzzRedactBytes verifies the plain-text redaction invariants: no panic on
// arbitrary bytes, idempotence, and a fictional secret marker planted in a
// key=value secret position never appears in the output.
func FuzzRedactBytes(f *testing.F) {
	seeds := []string{
		``,
		`hello world`,
		`password=` + fuzzSecretMarker,
		`api_key: sk-fuzzfictional0000000000`,
		`Authorization: Bearer fuzzfictionaltoken0000`,
		`Cookie: session=fuzzfictional0000; theme=dark`,
		`contact fuzz.user@example.invalid or +1 415-555-0132`,
		`card 4111 1111 1111 1111 (fictional)`,
		"-----BEGIN PRIVATE KEY-----\nRlpaWkZJQ1RJT05BTA==\n-----END PRIVATE KEY-----",
		`{"password":"` + fuzzSecretMarker + `"}`,
		"INFO request failed {\"api_token\":\"fuzzfictional0000\"} retrying",
		"line one\n{\"secret\":\"fuzzfictional\"}\nline three",
		`it's a "quoted" \ path with $(subshell) and ` + "`backticks`",
		"unicode ☃ snowman and emoji 🔐",
		"tabs\tand\r\nCRLF line endings",
		"\xff\xfe invalid utf-8 \x80 bytes",
		`postgres://fuzzuser:fuzzfictionalpass@example.invalid/db`,
		strings.Repeat("a", 4096),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	g := fuzzNewGuard(f)
	f.Fuzz(func(t *testing.T, input string) {
		out, _ := g.RedactBytes([]byte(input))
		out2, _ := g.RedactBytes(out)
		if !bytes.Equal(out, out2) {
			t.Fatalf("byte redaction is not idempotent\ninput:  %q\nfirst:  %q\nsecond: %q", input, out, out2)
		}

		marker := fuzzPlantedMarker(input)
		planted := "password=" + marker + input
		redacted, _ := g.RedactBytes([]byte(planted))
		if bytes.Contains(redacted, []byte(marker)) {
			t.Fatalf("secret marker survived byte redaction\ninput:  %q\noutput: %q", input, redacted)
		}
	})
}
