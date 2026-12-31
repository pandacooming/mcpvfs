package guard

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

func TestRedactSecretsPIIAndCustomPatterns(t *testing.T) {
	custom, err := ParsePattern("EMP_ID=EMP-[0-9]{6}")
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{
		Redact:         true,
		CustomPatterns: []PatternRule{custom},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// Contains valid Luhn test card (4111-1111-1111-1111), non-Luhn 14-digit timestamp/ID (should NOT be redacted),
	// email, China mobile, SSN, OpenAI key, GitHub PAT, Bearer token, and custom EMP_ID.
	input := strings.Join([]string{
		"email=alice@example.com",
		"phone=13812345678",
		"ssn=123-45-6789",
		"card=4111-1111-1111-1111",
		"order_ts=17349412345671",
		"openai=sk-proj-abcdef1234567890abcd",
		"gh=ghp_1234567890abcdefghij1234567890",
		"auth=Bearer supersecrettokenvalue123456",
		"emp=EMP-987654",
	}, "\n")

	out, count := g.RedactBytes([]byte(input))
	got := string(out)
	if count < 8 {
		t.Fatalf("expected at least 8 redactions, got %d:\n%s", count, got)
	}
	for _, secret := range []string{
		"alice@example.com",
		"13812345678",
		"123-45-6789",
		"4111-1111-1111-1111",
		"sk-proj-abcdef1234567890abcd",
		"ghp_1234567890abcdefghij1234567890",
		"supersecrettokenvalue123456",
		"EMP-987654",
	} {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q leaked after redaction:\n%s", secret, got)
		}
	}
	// Non-Luhn ID must NOT be false-positived as a credit card.
	if !strings.Contains(got, "order_ts=17349412345671") {
		t.Errorf("non-Luhn numeric ID was falsely redacted:\n%s", got)
	}
	if !strings.Contains(got, "[REDACTED:EMP_ID]") || !strings.Contains(got, "[REDACTED:CARD]") {
		t.Errorf("expected redaction tags in output:\n%s", got)
	}
}

func TestSpillPermissionsShapeAndAutoWipe(t *testing.T) {
	g, err := New(Config{
		MaxInlineBytes: 64,
		SpillAlways:    []string{"list_customers"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if !g.ShouldSpill("default", "list_customers", 10) {
		t.Errorf("expected SpillAlways glob to trigger spill even for small payload")
	}
	if !g.ShouldSpill("default", "other", 100) {
		t.Errorf("expected payload > MaxInlineBytes to trigger spill")
	}
	if g.ShouldSpill("default", "other", 10) {
		t.Errorf("expected small non-matching tool not to spill")
	}

	raw := []byte(`[{"id":"1","email":"a@b.com","spend":100},{"id":"2","email":"c@d.com","spend":200}]`)
	receipt, err := g.Spill("default", "list_customers", raw, true)
	if err != nil {
		t.Fatalf("Spill: %v", err)
	}
	if !receipt.Spilled || receipt.Records == nil || *receipt.Records != 2 {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if len(receipt.Keys) != 3 || receipt.Keys[0] != "email" || receipt.Keys[1] != "id" || receipt.Keys[2] != "spend" {
		t.Errorf("unexpected schema keys: %v", receipt.Keys)
	}

	fi, err := os.Stat(receipt.File)
	if err != nil {
		t.Fatalf("Stat spilled file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("expected 0600 permissions on spilled file, got %o", perm)
	}

	spillDir := g.SpillDir()
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(receipt.File); !os.IsNotExist(err) {
		t.Errorf("expected spilled file to be auto-wiped on Close")
	}
	if _, err := os.Stat(spillDir); !os.IsNotExist(err) {
		t.Errorf("expected managed spill dir to be removed on Close")
	}
}

func TestRedactJSONPreservesValidSyntaxAndCoversNewSecrets(t *testing.T) {
	g, err := New(Config{Redact: true, RedactSpilled: true, MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// Numeric card + numeric mobile + sensitive keys + DB URL + GCP/Stripe/GitLab keys + PII map key!
	raw := []byte(`{
		"id": 4111111111111111,
		"mobile": 13812345678,
		"password": "super-plain-password",
		"db": "postgres://admin:s3cretPass@db.internal:5432/prod",
		"gcp": "AIzaSyA12345678901234567890123456789012",
		"stripe": "rk_live_1234567890abcdefghij",
		"alice@example.com": "value"
	}`)

	out, count := g.RedactPayload(raw, true)
	if count < 6 {
		t.Fatalf("expected >= 6 redactions, got %d: %s", count, string(out))
	}
	// CRITICAL: output MUST remain strictly valid JSON even after redacting numeric fields!
	if !json.Valid(out) {
		t.Fatalf("RedactJSON produced invalid JSON:\n%s", string(out))
	}
	for _, leak := range []string{"4111111111111111", "13812345678", "super-plain-password", "s3cretPass", "AIzaSyA", "rk_live_", "alice@example.com"} {
		if strings.Contains(string(out), leak) {
			t.Errorf("secret %q leaked in RedactJSON output:\n%s", leak, string(out))
		}
	}

	// Verify SpillReceipt.Keys are redacted as well.
	receipt, err := g.Spill("default", "dump", raw, true)
	if err != nil {
		t.Fatalf("Spill: %v", err)
	}
	for _, k := range receipt.Keys {
		if strings.Contains(k, "alice@example.com") {
			t.Errorf("PII map key leaked in SpillReceipt.Keys: %v", receipt.Keys)
		}
	}
}

func TestInvalidSpillAlwaysGlobRejected(t *testing.T) {
	if _, err := New(Config{SpillAlways: []string{"[invalid"}}); err == nil {
		t.Errorf("expected invalid --spill-always glob to return error")
	}
}

func TestRedactCamelCaseArraysNestedJSONAndRegexEdgeCases(t *testing.T) {
	g, err := New(Config{Redact: true, SpillAlways: []string{"*list*"}, MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// H-01: camelCase, kebab-case, nested arrays/objects under sensitive keys, nested JSON string in content[].text,
	// Stripe sk_live_, username-less redis://:pass@, US phone (415) 555-1234, duplicate PII map keys, and plain text KV.
	raw := []byte(`{
		"accessToken": "opaque-camel-token",
		"refreshToken": "opaque-refresh-token",
		"x-api-key": "custom-header-secret",
		"passwords": ["hunter2", "pass3"],
		"secrets": {"db": "nested-db-secret"},
		"stripeMain": "sk_live_1234567890abcdefghij",
		"redis": "redis://:redispass@127.0.0.1:6379/0",
		"usPhone": "Call (415) 555-1234 or 415-555-9999",
		"alice@a.com": 1,
		"bob@b.com": 2,
		"content": [{"type":"text","text":"{\"password\":\"innerpass\",\"privateKey\":\"innerkey\"}"}]
	}`)

	out, count := g.RedactPayload(raw, true)
	if !json.Valid(out) {
		t.Fatalf("output must be valid JSON:\n%s", string(out))
	}
	if count < 10 {
		t.Fatalf("expected >=10 redactions, got %d:\n%s", count, string(out))
	}
	for _, leak := range []string{
		"opaque-camel-token", "opaque-refresh-token", "custom-header-secret",
		"hunter2", "pass3", "nested-db-secret", "sk_live_1234567890abcdefghij",
		"redispass", "555-1234", "555-9999", "innerpass", "innerkey",
		"alice@a.com", "bob@b.com",
	} {
		if strings.Contains(string(out), leak) {
			t.Errorf("secret/PII %q leaked:\n%s", leak, string(out))
		}
	}
	// Duplicate redacted map keys must not silently drop entries.
	if !strings.Contains(string(out), "[REDACTED:EMAIL]#2") {
		t.Errorf("expected collision-disambiguated redacted key #2:\n%s", string(out))
	}

	// Plain text key=value redaction.
	plainOut, n := g.RedactBytes([]byte("error: password=myplainpass token=ok"))
	if n == 0 || strings.Contains(string(plainOut), "myplainpass") {
		t.Errorf("plain text password= leaked: %q", string(plainOut))
	}

	// H-02: slash-containing tool names must NOT bypass --spill-always globs.
	if !g.ShouldSpill("default", "db/list_customers", 5) {
		t.Errorf("expected --spill-always '*list*' to match slash-namespaced tool 'db/list_customers'")
	}
}

func TestThirdRoundGuardHardening(t *testing.T) {
	g, err := New(Config{Redact: true, RedactSpilled: true, MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}

	// C-01: Quoted KV, prefixed HTTP JSON error, NDJSON, HasPrefix bypass, and no HTML escaping.
	quotedOut, n := g.RedactBytes([]byte(`password="hunter2" API_KEY='mysecret' "token": "tokval"`))
	if n < 3 || strings.Contains(string(quotedOut), "hunter2") || strings.Contains(string(quotedOut), "mysecret") || strings.Contains(string(quotedOut), "tokval") {
		t.Errorf("quoted KV leaked:\n%s", string(quotedOut))
	}

	httpErrOut, n := g.RedactBytes([]byte(`http 500: {"error":"bad auth","password":"errpass","accessToken":"errtok"}`))
	if n < 2 || strings.Contains(string(httpErrOut), "errpass") || strings.Contains(string(httpErrOut), "errtok") {
		t.Errorf("prefixed HTTP JSON error leaked:\n%s", string(httpErrOut))
	}

	ndjsonOut, n := g.RedactBytes([]byte("{\"password\":\"nd1\"}\n{\"ok\":true,\"url\":\"https://a.com?x=1&y=2\"}"))
	if n < 1 || strings.Contains(string(ndjsonOut), "nd1") {
		t.Errorf("NDJSON secret leaked:\n%s", string(ndjsonOut))
	}
	if strings.Contains(string(ndjsonOut), `\u0026`) {
		t.Errorf("HTML char '&' was unexpectedly escaped:\n%s", string(ndjsonOut))
	}

	// HasPrefix("[REDACTED:") bypass attempt under sensitive key.
	bypassOut, _ := g.RedactPayload([]byte(`{"password":"[REDACTED:x] real-secret","url":"https://a.com?x=1&y=2"}`), true)
	if strings.Contains(string(bypassOut), "real-secret") {
		t.Errorf("HasPrefix bypass succeeded:\n%s", string(bypassOut))
	}
	if !strings.Contains(string(bypassOut), "x=1&y=2") {
		t.Errorf("expected unescaped '&' in RedactJSON output:\n%s", string(bypassOut))
	}

	// C-08: 13-digit Unix millisecond timestamp passing Luhn MUST NOT be corrupted, while real Visa IS redacted.
	// 1734941234565 passes Luhn checksum (verify!) yet starts with "17" (not a card IIN).
	tsPayload := []byte(`{"created_ms": 1734941234565, "card": 4111111111111111}`)
	tsOut, _ := g.RedactPayload(tsPayload, true)
	if !strings.Contains(string(tsOut), `"created_ms":1734941234565`) {
		t.Errorf("Unix ms timestamp was falsely corrupted:\n%s", string(tsOut))
	}
	if strings.Contains(string(tsOut), "4111111111111111") {
		t.Errorf("real Visa card leaked:\n%s", string(tsOut))
	}

	// C-03: Spill after Close must fail cleanly.
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Spill("default", "t", []byte("late"), false); err == nil {
		t.Errorf("expected Spill after Close to fail")
	}
}

func TestFourthRoundGuardRegressions(t *testing.T) {
	g, err := New(Config{Redact: true, RedactSpilled: true, MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// C-1: RedactSchema MUST preserve structural fields (`type`, `properties` keys) on `password`/`token` params
	// while still redacting secrets inside `description`/`default`.
	schema := json.RawMessage(`{
		"type": "object",
		"properties": {
			"password": {"type": "string", "description": "Contact alice@example.com for reset", "default": "sk-proj-leak1234567890abcd"},
			"token":    {"type": "string", "description": "Auth token"}
		},
		"required": ["password"]
	}`)
	cleanSchema := g.RedactSchema(schema)
	if !strings.Contains(string(cleanSchema), `"password":{"default":"[REDACTED:SECRET]","description":"Contact [REDACTED:EMAIL] for reset","type":"string"}`) {
		t.Errorf("RedactSchema corrupted structure or missed doc redaction:\n%s", string(cleanSchema))
	}
	if !strings.Contains(string(cleanSchema), `"token":{"description":"Auth token","type":"string"}`) {
		t.Errorf("RedactSchema corrupted token parameter schema:\n%s", string(cleanSchema))
	}

	// C-2: Valid JSON string with zero redaction hits MUST NOT fall through to plain-text regexes!
	noHitJSON := `{"order_id": 13812345678, "ok": true}`
	out, n := g.RedactBytes([]byte(noHitJSON))
	if n != 0 || !json.Valid(out) || string(out) != noHitJSON {
		t.Fatalf("C-2 regression: valid zero-hit JSON was corrupted (n=%d): %s", n, string(out))
	}

	// C-3: Compound KV (AWS_SECRET_ACCESS_KEY, SECRET_KEY with escaped quote), HTTPS cred URL, PGP block, base64 blob.
	compoundText := strings.Join([]string{
		`AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
		`SECRET_KEY="a\"b_secret"`,
		`endpoint=https://admin:SuperPass99@internal.corp/api`,
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\nabcdef\n-----END PGP PRIVATE KEY BLOCK-----",
	}, "\n")
	cOut, cn := g.RedactBytes([]byte(compoundText))
	if cn < 4 {
		t.Fatalf("expected >=4 redactions, got %d:\n%s", cn, string(cOut))
	}
	for _, leak := range []string{"wJalrXUtnFEMI", "b_secret", "SuperPass99", "abcdef"} {
		if strings.Contains(string(cOut), leak) {
			t.Errorf("C-3 secret %q leaked:\n%s", leak, string(cOut))
		}
	}

	// Base64 text blob inside MCP embedded resource must be decoded and redacted.
	secretBlob := base64.StdEncoding.EncodeToString([]byte("user=bob@corp.com password=blobpass"))
	blobJSON := []byte(`{"content":[{"type":"resource","resource":{"uri":"mem://x","mimeType":"text/plain","blob":"` + secretBlob + `"}}]}`)
	bOut, bn := g.RedactPayload(blobJSON, true)
	if bn < 2 || strings.Contains(string(bOut), secretBlob) {
		t.Errorf("base64 embedded resource blob was not redacted (hits=%d):\n%s", bn, string(bOut))
	}

	// Very long tool name (>255 bytes) must not fail Spill with ENAMETOOLONG.
	longName := strings.Repeat("a", 300)
	if _, err := g.Spill("default", longName, []byte(`{"ok":true}`), true); err != nil {
		t.Errorf("Spill failed on 300-char tool name: %v", err)
	}
}

func TestFifthRoundGuardRegressions(t *testing.T) {
	custom, err := ParsePattern("ACCT_NO=9988[0-9]{4}")
	if err != nil {
		t.Fatal(err)
	}
	// H-4: RedactSpilled alone must auto-enable RedactEnabled().
	g, err := New(Config{
		RedactSpilled:  true,
		CustomPatterns: []PatternRule{custom},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if !g.RedactEnabled() {
		t.Fatalf("expected RedactSpilled=true to auto-enable RedactEnabled()")
	}

	// C-1: SanitizeURI strips credentials on arbitrary schemes (not just http/postgres).
	for _, tc := range []struct {
		uri  string
		leak string
	}{
		{"db://admin:SuperSecret@prod.internal:5432/users", "SuperSecret"},
		{"ssh://root:Pass123@10.0.0.5/etc/hosts", "Pass123"},
		{"s3://AKIA1234567890ABCDEF:wJalrXUtnFEMI@bucket/path/alice@corp.com", "wJalrXUtnFEMI"},
	} {
		clean := g.SanitizeURI(tc.uri)
		if strings.Contains(clean, tc.leak) || strings.Contains(clean, "alice@corp.com") {
			t.Errorf("SanitizeURI(%q) leaked secret/PII: %q", tc.uri, clean)
		}
	}

	// H-2: RedactSegment disambiguates colliding redacted PII URI segments with a salted hash suffix.
	segA := g.RedactSegment("crm://users/alice@corp.com/profile", "alice@corp.com")
	segB := g.RedactSegment("crm://users/bob@corp.com/profile", "bob@corp.com")
	if strings.Contains(segA, "alice@corp.com") || strings.Contains(segB, "bob@corp.com") {
		t.Fatalf("RedactSegment leaked email: A=%q B=%q", segA, segB)
	}
	if segA == segB {
		t.Errorf("RedactSegment collided for distinct PII URIs: A=%q B=%q", segA, segB)
	}
	if got := g.RedactSegment("docs://guide/overview.md", "overview.md"); got != "overview.md" {
		t.Errorf("RedactSegment altered clean segment: %q", got)
	}

	// C-2: ContentBlock.data base64 (with embedded newlines & unpadded RawStdEncoding) must be decoded and redacted.
	rawData := base64.RawStdEncoding.EncodeToString([]byte("email=carol@corp.com password=datablobpass"))
	wrappedData := rawData[:12] + "\n" + rawData[12:]
	dataJSON, _ := json.Marshal(map[string]any{
		"content": []map[string]any{
			{"type": "audio", "mimeType": "text/plain", "data": wrappedData},
		},
	})
	dOut, dn := g.RedactPayload(dataJSON, true)
	if dn < 2 || strings.Contains(string(dOut), rawData[:12]) {
		t.Errorf("base64 ContentBlock.data was not decoded & redacted (hits=%d):\n%s", dn, string(dOut))
	}

	// M-4: reInlineKV must NOT redact max_tokens/prompt_tokens, MUST redact token/access_token, and stop at '&'.
	kvIn := "max_tokens: 4096, prompt_tokens=150, access_token=tok_secret_1&page=2&token=tok_secret_2"
	kvOut, kn := g.RedactBytes([]byte(kvIn))
	kvStr := string(kvOut)
	if kn != 2 {
		t.Errorf("expected exactly 2 KV redactions, got %d: %q", kn, kvStr)
	}
	if !strings.Contains(kvStr, "max_tokens: 4096") || !strings.Contains(kvStr, "prompt_tokens=150") {
		t.Errorf("LLM token counters were falsely redacted: %q", kvStr)
	}
	if !strings.Contains(kvStr, "&page=2&") {
		t.Errorf("query parameter '&page=2&' was swallowed by KV regex: %q", kvStr)
	}
	if strings.Contains(kvStr, "tok_secret_1") || strings.Contains(kvStr, "tok_secret_2") {
		t.Errorf("token values leaked: %q", kvStr)
	}

	// H-4: CustomPatterns on json.Number + phone key on 10-digit string.
	numJSON := []byte(`{"account_id": 99881234, "phone": "4155551234", "other_id": "4155551234"}`)
	nOut, nn := g.RedactPayload(numJSON, true)
	if !json.Valid(nOut) || nn < 2 {
		t.Fatalf("expected valid JSON and >=2 redactions (hits=%d): %s", nn, string(nOut))
	}
	if strings.Contains(string(nOut), "99881234") {
		t.Errorf("CustomPatterns missed json.Number: %s", string(nOut))
	}
	if strings.Contains(string(nOut), `"phone":"4155551234"`) {
		t.Errorf("phone key missed 10-digit string: %s", string(nOut))
	}
	if !strings.Contains(string(nOut), `"other_id":"4155551234"`) {
		t.Errorf("non-phone 10-digit ID was falsely redacted: %s", string(nOut))
	}

	// Embedded JSON with trailing text + Slack webhook + Google OAuth + singular schema "example".
	trailOut, tn := g.RedactBytes([]byte(`http 500: {"passwords":["hunter2"]} (retry)`))
	if tn < 1 || strings.Contains(string(trailOut), "hunter2") {
		t.Errorf("embedded JSON with trailing text leaked: %s", string(trailOut))
	}
	fakeSlackHook := "https://hooks.slack.com/" + "services/T00000000/B00000000/" + strings.Repeat("X", 24)
	webhookOut, wn := g.RedactBytes([]byte("hook=" + fakeSlackHook + " oauth=ya29.a0AfH6SMBx1234567890abcdef"))
	if wn < 2 || strings.Contains(string(webhookOut), "hooks.slack.com/services/") || strings.Contains(string(webhookOut), "ya29.a0") {
		t.Errorf("Slack webhook or Google OAuth leaked (hits=%d): %s", wn, string(webhookOut))
	}
	exSchema := g.RedactSchema(json.RawMessage(`{"type":"object","properties":{"email":{"type":"string","example":"alice@corp.com"}}}`))
	if strings.Contains(string(exSchema), "alice@corp.com") || !strings.Contains(string(exSchema), `"type":"string"`) {
		t.Errorf("RedactSchema failed on singular example field: %s", string(exSchema))
	}
}

func TestSixthRoundGuardRegressions(t *testing.T) {
	g, err := New(Config{Redact: true, RedactSpilled: true, MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// H-04: Normal business fields MUST NOT be falsely redacted!
	bizJSON := []byte(`{
		"cancelled_at": "2026-12-23",
		"cancelled_ts": 1734941234,
		"hotel_id": 12345678,
		"telemetry_id": 12345678,
		"satellite_id": "98765432",
		"authorization_status": "approved",
		"password_updated_at": "2026-01-01T00:00:00Z",
		"secret_name": "prod/db",
		"credit_card_brand": "visa",
		"cookie_policy": "strict"
	}`)
	bizOut, bizHits := g.RedactPayload(bizJSON, true)
	if bizHits != 0 || !json.Valid(bizOut) {
		t.Fatalf("H-04 false positive: normal business JSON was redacted (hits=%d):\n%s", bizHits, string(bizOut))
	}

	// H-03 (1): Multiple embedded JSON objects in one error line -> BOTH parsed without corrupting JSON!
	multiErr := `http 500: {} details: {"passwords":["hunter2"],"secrets":{"db":"s3cret"},"phone":"4155551234"}`
	mOut, mn := g.RedactBytes([]byte(multiErr))
	if mn < 3 || strings.Contains(string(mOut), "hunter2") || strings.Contains(string(mOut), "s3cret") || strings.Contains(string(mOut), "4155551234") {
		t.Errorf("H-03 multi-embedded JSON leaked (hits=%d):\n%s", mn, string(mOut))
	}
	if !strings.Contains(string(mOut), `"passwords":["[REDACTED:SECRET]"]`) {
		t.Errorf("H-03 multi-embedded JSON corrupted array syntax:\n%s", string(mOut))
	}

	// H-03 (2): Escaped JSON, multiline quoted secret, multi-Cookie, Authorization: ApiKey, pwd/pass/auth,
	// token URL without colon, opaque MySQL DSN, and truncated PEM private key.
	plainSecrets := strings.Join([]string{
		`error: {\"password\":\"escpass\"}`,
		"password=\"line1\nline2\"",
		`Cookie: sid=secret1; auth=secret2`,
		`Authorization: ApiKey my-secret-val`,
		`pwd=p1 pass=p2 auth=p3`,
		`url=https://opaque-oauth-token@git.internal/repo`,
		`dsn=mysql:admin:SuperPass@tcp(db:3306)/prod`,
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdefghijklmnop",
	}, "\n")
	pOut, pn := g.RedactBytes([]byte(plainSecrets))
	if pn < 8 {
		t.Fatalf("H-03 expected >=8 plain-text redactions, got %d:\n%s", pn, string(pOut))
	}
	for _, leak := range []string{
		"escpass", "line1", "line2", "secret1", "secret2", "my-secret-val",
		"p1", "p2", "p3", "opaque-oauth-token", "SuperPass", "MIIEowIBAAKCAQEA",
	} {
		if strings.Contains(string(pOut), leak) {
			t.Errorf("H-03 plain secret %q leaked:\n%s", leak, string(pOut))
		}
	}

	// H-03 (3): Base64 text blob with stray non-UTF-8 byte (0xff) must still be redacted, while PNG binary is untouched.
	dirtyBytes := append([]byte{0xff}, []byte(" email=eve@corp.com password=dirtypass")...)
	dirtyB64 := base64.StdEncoding.EncodeToString(dirtyBytes)
	dirtyJSON, _ := json.Marshal(map[string]any{
		"content": []map[string]any{
			{"type": "resource", "mimeType": "text/plain", "blob": dirtyB64},
		},
	})
	dbOut, dbn := g.RedactPayload(dirtyJSON, true)
	if dbn < 2 || strings.Contains(string(dbOut), dirtyB64) {
		t.Errorf("H-03 non-UTF-8 text base64 blob bypassed redaction (hits=%d):\n%s", dbn, string(dbOut))
	}

	// H-03 (4): URL-encoded query PII in SanitizeURI and RedactSegment.
	cleanURI := g.SanitizeURI("https://api.corp/u?email=bob%40corp.com&token=mysecrettok")
	if strings.Contains(cleanURI, "bob") || strings.Contains(cleanURI, "mysecrettok") {
		t.Errorf("H-03 URL-encoded query leaked in SanitizeURI: %q", cleanURI)
	}
	seg := g.RedactSegment("https://api.corp/u?email=bob%40corp.com", "email=bob%40corp.com")
	if strings.Contains(seg, "bob") {
		t.Errorf("H-03 URL-encoded segment leaked in RedactSegment: %q", seg)
	}

	// Post-review edge cases: authorization_code/cvv_code MUST be redacted, and multiline PEM mixed with JSON line MUST be redacted.
	codeJSON := []byte(`{"authorization_code":"raw-oauth-code","cvv_code":"987","phone_code":"+1"}`)
	codeOut, codeHits := g.RedactPayload(codeJSON, true)
	if codeHits < 2 || strings.Contains(string(codeOut), "raw-oauth-code") || strings.Contains(string(codeOut), `"987"`) {
		t.Errorf("authorization_code/cvv_code leaked (hits=%d): %s", codeHits, string(codeOut))
	}
	if !strings.Contains(string(codeOut), `"phone_code":"+1"`) {
		t.Errorf("phone_code should not be redacted: %s", string(codeOut))
	}
	mixedPEM := "meta: {\"env\":\"prod\"}\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdefghijklmnop\n-----END RSA PRIVATE KEY-----"
	mixedOut, mixedHits := g.RedactBytes([]byte(mixedPEM))
	if mixedHits < 1 || strings.Contains(string(mixedOut), "MIIEowIBAAKCAQEA") {
		t.Errorf("multiline PEM mixed with JSON line leaked (hits=%d):\n%s", mixedHits, string(mixedOut))
	}
}

func TestSeventhRoundGuardRegressions(t *testing.T) {
	g, err := New(Config{Redact: true, RedactSpilled: true, MaxInlineBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// H-3 (1): Google AIza key (39 chars total: AIza + 35 chars) ending in '-' + key adjacent to '_' must NOT escape!
	aizaTrailingDash := `key="AIzaSyA1234567890123456789012345678901-" prefix=key_sk-proj-abcdef1234567890abcd`
	aOut, an := g.RedactBytes([]byte(aizaTrailingDash))
	if an < 2 || strings.Contains(string(aOut), "AIzaSyA") || strings.Contains(string(aOut), "sk-proj-") {
		t.Errorf("H-3 (1) AIza trailing '-' or '_' prefixed key escaped (hits=%d):\n%s", an, string(aOut))
	}

	// H-3 (2): *_token / *_pass / *_pwd / *_auth keys must be redacted while LLM token counters stay intact!
	tokJSON := []byte(`{
		"api_token": "tok1",
		"oauth_token": "tok2",
		"github_token": "tok3",
		"db_pass": "p1",
		"db_pwd": "p2",
		"redis_auth": "a1",
		"max_tokens": 4096,
		"prompt_tokens": 120,
		"completion_tokens": 80,
		"total_tokens": 200
	}`)
	tOut, tn := g.RedactPayload(tokJSON, true)
	if !json.Valid(tOut) || tn != 6 {
		t.Fatalf("H-3 (2) expected exactly 6 redactions, got %d:\n%s", tn, string(tOut))
	}
	for _, leak := range []string{"tok1", "tok2", "tok3", "p1", "p2", "a1"} {
		if strings.Contains(string(tOut), leak) {
			t.Errorf("H-3 (2) credential %q leaked:\n%s", leak, string(tOut))
		}
	}
	for _, keep := range []string{`"max_tokens":4096`, `"prompt_tokens":120`, `"completion_tokens":80`, `"total_tokens":200`} {
		if !strings.Contains(string(tOut), keep) {
			t.Errorf("H-3 (2) LLM token counter %s was falsely redacted:\n%s", keep, string(tOut))
		}
	}

	// H-3 (3): Quoted Set-Cookie and Authorization: Digest headers must be redacted through EOL!
	hdrs := "Set-Cookie: sid=\"secret_val\"; HttpOnly\nAuthorization: Digest username=\"u\", response=\"6629fae49393a05397450978507c4ef1\""
	hOut, hn := g.RedactBytes([]byte(hdrs))
	if hn < 2 || strings.Contains(string(hOut), "secret_val") || strings.Contains(string(hOut), "6629fae4") {
		t.Errorf("H-3 (3) quoted Cookie/Digest header leaked (hits=%d):\n%s", hn, string(hOut))
	}

	// H-3 (4): Non-colon embedded JSON (`Error = {...}`, `INFO {...}`, `failed ({...})`) AND truncated JSON!
	nonColon := strings.Join([]string{
		`Error = {"passwords":["s3cr3t"]}`,
		`INFO {"credentials":{"k":"v_hidden"}}`,
		`failed ({"phone":"4155551234"})`,
		`http 500: {"passwords": ["trunc_pass1", "trunc_pass2"`,
		`http 500: {"phone": "4155559876", "broken":`,
	}, "\n")
	ncOut, ncn := g.RedactBytes([]byte(nonColon))
	if ncn < 5 {
		t.Fatalf("H-3 (4) expected >=5 redactions, got %d:\n%s", ncn, string(ncOut))
	}
	for _, leak := range []string{"s3cr3t", "v_hidden", "4155551234", "trunc_pass1", "trunc_pass2", "4155559876"} {
		if strings.Contains(string(ncOut), leak) {
			t.Errorf("H-3 (4) non-colon/truncated JSON secret %q leaked:\n%s", leak, string(ncOut))
		}
	}

	// H-3 (5): E.164 Chinese mobile +8613812345678 must be redacted.
	phOut, phn := g.RedactBytes([]byte("contact +8613812345678 now"))
	if phn < 1 || strings.Contains(string(phOut), "13812345678") {
		t.Errorf("H-3 (5) +8613812345678 escaped rePhone: %s", string(phOut))
	}

	// H-3 (6): Percent-encoded URI Path/Fragment in SanitizeURI & space-containing Query in RedactQuerySegment.
	u1 := g.SanitizeURI("https://example.com/users/alice%40corp.com#email=bob%40corp.com")
	if strings.Contains(u1, "alice") || strings.Contains(u1, "bob") {
		t.Errorf("H-3 (6) percent-encoded path/fragment leaked in SanitizeURI: %q", u1)
	}
	qSeg := g.RedactQuerySegment("https://api.corp/q?password=my%20secret%20phrase", "password=my%20secret%20phrase")
	if strings.Contains(qSeg, "secret") || strings.Contains(qSeg, "phrase") {
		t.Errorf("H-3 (6) space-containing query secret leaked in RedactQuerySegment: %q", qSeg)
	}

	// M-4: RedactSchema must redact nested sensitive keys inside `default`/`example` objects!
	schemaObj := g.RedactSchema(json.RawMessage(`{"type":"object","properties":{"auth":{"type":"object","default":{"password":"hunter2","user":"ok"}}}}`))
	if strings.Contains(string(schemaObj), "hunter2") {
		t.Errorf("M-4 RedactSchema leaked nested default.password: %s", string(schemaObj))
	}

	// Regression: generic "application/octet-stream" with UTF-8 text (.env/.pem) MUST still be redacted,
	// while "application/octet-stream" with PNG magic or NUL binary bytes MUST be left untouched.
	envOctetB64 := base64.StdEncoding.EncodeToString([]byte("OPENAI_API_KEY=sk-proj-abcdef1234567890abcd\nEMAIL=alice@corp.com\n"))
	envOctetJSON, _ := json.Marshal(map[string]any{
		"content": []map[string]any{
			{"type": "resource", "mimeType": "application/octet-stream", "blob": envOctetB64},
		},
	})
	eoOut, eoHits := g.RedactPayload(envOctetJSON, true)
	if eoHits < 2 || strings.Contains(string(eoOut), envOctetB64) {
		t.Errorf("application/octet-stream UTF-8 .env blob bypassed redaction (hits=%d):\n%s", eoHits, string(eoOut))
	}
	pngBytes := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00}, []byte("alice@corp.com")...)
	if IsTextLikeBytes(pngBytes, "application/octet-stream") {
		t.Errorf("PNG binary with application/octet-stream should NOT be treated as text")
	}
	nulBin := []byte{0x00, 0x01, 0x02, 0x03, 'a', 'l', 'i', 'c', 'e', '@', 'c', 'o', 'r', 'p', '.', 'c', 'o', 'm'}
	if IsTextLikeBytes(nulBin, "application/octet-stream") {
		t.Errorf("NUL-containing binary with application/octet-stream should NOT be treated as text")
	}
}

// Regression (found by FuzzRedactJSON, seed d8d23698f021f9b3): a valid JSON
// value followed by non-JSON trailing content must not be silently truncated
// to the first value. RedactJSON must reject it so RedactPayload falls back
// to plain-text redaction over the whole input, keeping redaction idempotent
// and secrets in the tail redacted.
func TestRedactJSONTrailingContentNotTruncated(t *testing.T) {
	g, err := New(Config{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	for _, input := range []string{
		`0 000-000-0000`,
		`0 [REDACTED:PHONE]`,
		`{"a":1} garbage`,
		`{"a":1} {"b":2}`,
		`"hi" x`,
		`truefalse`,
		`123abc`,
		`[1,2]]`,
		// Truncated outer object whose inner span only becomes valid JSON
		// after plain-text redaction repairs it (FuzzRedactJSON seed
		// 6ecdfbf7f29350e5): the second pass must not reformat it.
		"{\"x\":\"\",\"0\":{\"token\":\"\x00\" }",
		// Invalid JSON repaired into valid JSON by plain-text fallback
		// (seed 174e7285186efe1c): first pass must already canonicalize.
		"{\"token\":\"\x00\" }",
	} {
		if _, _, ok := g.RedactJSON([]byte(input)); ok {
			t.Errorf("RedactJSON(%q) accepted trailing content, want ok=false", input)
		}
		out, _ := g.RedactPayload([]byte(input), true)
		out2, _ := g.RedactPayload(out, true)
		if string(out) != string(out2) {
			t.Errorf("RedactPayload(%q) not idempotent: first %q, second %q", input, out, out2)
		}
	}

	// The tail must survive (redacted), not vanish.
	out, _ := g.RedactPayload([]byte(`{"a":1} password=hunter2fictional`), true)
	if strings.Contains(string(out), "hunter2fictional") {
		t.Errorf("secret in trailing content leaked: %q", out)
	}
	if !strings.Contains(string(out), `"a":1`) || !strings.Contains(string(out), "password=") {
		t.Errorf("trailing content was truncated: %q", out)
	}

	// Trailing JSON whitespace alone is still valid JSON.
	out, _, ok := g.RedactJSON([]byte("{\"password\":\"hunter2fictional\"}  \n\t "))
	if !ok || !json.Valid(out) || strings.Contains(string(out), "hunter2fictional") {
		t.Errorf("valid JSON with trailing whitespace mishandled: ok=%v out=%q", ok, out)
	}
}

// ---------------------------------------------------------------------------
// Differential equivalence guardrail (P9).
//
// diffRefRedactPlainText is a verbatim copy of the pre-optimization
// redactPlainText implementation (plus the pre-optimization key tokenizers),
// kept as a reference oracle. The optimized implementation must produce
// byte-identical output and identical redaction counts on every corpus
// entry, including near-miss samples for every rule. Golden cases below were
// generated from the pre-optimization code and spot-checked by hand (e.g.
// clean text and metadata keys pass through untouched, every planted
// fixture secret is replaced, and the existing quirk where a card match
// consumes its trailing space is preserved as-is).
// ---------------------------------------------------------------------------

func diffRefSplitIdentifierTokens(name string) []string {
	runes := []rune(name)
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

func diffRefIsSensitiveKey(k string) bool {
	tokens := diffRefSplitIdentifierTokens(k)
	if len(tokens) == 0 {
		return false
	}
	lastTok := tokens[len(tokens)-1]
	lastSing := singularizeToken(lastTok)
	if len(tokens) >= 2 && nonSecretMetaSuffixes[lastTok] {
		return false
	}
	if len(tokens) >= 2 && lastSing == "token" && llmTokenCountPrefixes[tokens[len(tokens)-2]] {
		return false
	}
	if sensitiveTrailingTokens[lastSing] {
		return true
	}
	for _, tok := range tokens {
		if sensitiveSingleTokens[tok] || sensitiveSingleTokens[singularizeToken(tok)] {
			return true
		}
	}
	for i := 0; i+1 < len(tokens); i++ {
		a := singularizeToken(tokens[i])
		b := singularizeToken(tokens[i+1])
		if sensitiveTokenPairs[[2]string{a, b}] {
			return true
		}
	}
	return false
}

func diffRefIsPhoneKey(k string) bool {
	tokens := diffRefSplitIdentifierTokens(k)
	if len(tokens) == 0 {
		return false
	}
	if len(tokens) >= 2 && (nonSecretMetaSuffixes[tokens[len(tokens)-1]] || tokens[len(tokens)-1] == "code") {
		return false
	}
	for _, tok := range tokens {
		s := singularizeToken(tok)
		if phoneExactTokens[tok] || phoneExactTokens[s] {
			return true
		}
	}
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "cell" && (tokens[i+1] == "phone" || tokens[i+1] == "number" || tokens[i+1] == "num") {
			return true
		}
	}
	return false
}

func diffRefRedactPlainText(g *Guard, s string) (string, int) {
	total := 0
	replace := func(re *regexp.Regexp, tag string) {
		s = re.ReplaceAllStringFunc(s, func(_ string) string {
			total++
			return tag
		})
	}
	replaceWithPrefix := func(re *regexp.Regexp, tag string) {
		s = re.ReplaceAllStringFunc(s, func(match string) string {
			sub := re.FindStringSubmatch(match)
			if len(sub) != 3 {
				return match
			}
			total++
			return sub[1] + tag
		})
	}

	replace(rePrivateKey, "[REDACTED:PRIVATE_KEY]")
	replace(reTruncatedPrivateKey, "[REDACTED:PRIVATE_KEY]")
	replaceWithPrefix(reJWT, "[REDACTED:JWT]")
	replaceWithPrefix(reAPIKey, "[REDACTED:SECRET]")
	s = reCredURL.ReplaceAllStringFunc(s, func(match string) string {
		total++
		if idx := strings.Index(match, "://"); idx != -1 {
			return match[:idx+3] + "[REDACTED:CREDENTIALS]@"
		}
		return "[REDACTED:CRED_URL]"
	})
	s = reOpaqueCred.ReplaceAllStringFunc(s, func(match string) string {
		sub := reOpaqueCred.FindStringSubmatch(match)
		if len(sub) != 3 {
			return match
		}
		total++
		return sub[1] + ":[REDACTED:CREDENTIALS]@"
	})
	s = reCookieHeader.ReplaceAllStringFunc(s, func(match string) string {
		sub := reCookieHeader.FindStringSubmatch(match)
		if len(sub) != 3 || reRedactedExact.MatchString(strings.TrimSpace(sub[2])) {
			return match
		}
		total++
		return sub[1] + "[REDACTED:SECRET]"
	})
	s = reAuthHeaderKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := reAuthHeaderKV.FindStringSubmatch(match)
		if len(sub) != 4 || reRedactedExact.MatchString(strings.TrimSpace(sub[3])) {
			return match
		}
		total++
		return sub[1] + "[REDACTED:TOKEN]"
	})
	s = reAuthHeader.ReplaceAllStringFunc(s, func(match string) string {
		total++
		parts := strings.Fields(match)
		if len(parts) > 0 {
			return parts[0] + " [REDACTED:TOKEN]"
		}
		return "[REDACTED:TOKEN]"
	})
	s = reEscapedKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := reEscapedKV.FindStringSubmatch(match)
		if len(sub) != 6 || !diffRefIsSensitiveKey(sub[2]) || reRedactedExact.MatchString(sub[4]) {
			return match
		}
		total++
		return sub[1] + sub[2] + sub[3] + "[REDACTED:SECRET]" + sub[5]
	})
	s = reTruncatedArrayKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := reTruncatedArrayKV.FindStringSubmatch(match)
		if len(sub) != 4 || !diffRefIsSensitiveKey(sub[2]) {
			return match
		}
		inner := reQuotedString.ReplaceAllStringFunc(sub[3], func(q string) string {
			qsub := reQuotedString.FindStringSubmatch(q)
			if len(qsub) != 2 || reRedactedExact.MatchString(qsub[1]) {
				return q
			}
			total++
			return `"[REDACTED:SECRET]"`
		})
		trailing := ""
		if strings.HasSuffix(match, "]") {
			trailing = "]"
		}
		return sub[1] + inner + trailing
	})
	s = reInlineKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := reInlineKV.FindStringSubmatch(match)
		if len(sub) != 7 || !diffRefIsSensitiveKey(sub[2]) {
			return match
		}
		val := sub[4]
		quote := ""
		if val != "" {
			quote = `"`
		} else if sub[5] != "" {
			val = sub[5]
			quote = `'`
		} else {
			val = sub[6]
		}
		if reRedactedExact.MatchString(val) {
			return match
		}
		total++
		return sub[1] + sub[2] + sub[3] + quote + "[REDACTED:SECRET]" + quote
	})
	s = rePhoneKV.ReplaceAllStringFunc(s, func(match string) string {
		sub := rePhoneKV.FindStringSubmatch(match)
		if len(sub) != 7 || !diffRefIsPhoneKey(sub[2]) {
			return match
		}
		val := sub[4]
		quote := ""
		isNum := false
		if val != "" {
			quote = `"`
		} else if sub[5] != "" {
			val = sub[5]
			quote = `'`
		} else {
			val = sub[6]
			isNum = true
		}
		if !isPlausiblePhoneString(val, isNum) {
			return match
		}
		total++
		return sub[1] + sub[2] + sub[3] + quote + "[REDACTED:PHONE]" + quote
	})
	replace(reEmail, "[REDACTED:EMAIL]")
	replace(reSSN, "[REDACTED:SSN]")
	replace(rePhone, "[REDACTED:PHONE]")

	s = reCardCand.ReplaceAllStringFunc(s, func(match string) string {
		if isPlausibleCardNumber(match) {
			total++
			return "[REDACTED:CARD]"
		}
		return match
	})

	for _, rule := range g.cfg.CustomPatterns {
		tag := "[REDACTED:" + rule.Name + "]"
		replace(rule.Regex, tag)
	}

	return s, total
}

// diffCorpusFragments holds one hit and at least one near-miss sample per
// redaction rule, plus clean/unicode/binary edge cases. All secret-shaped
// values are fictitious fixtures.
var diffCorpusFragments = []string{
	"hello world, nothing sensitive here",
	"",
	"   ",
	"plain numbers 12345 and dates 2026-12-31 and ids 17349412345671",
	"-----BEGIN PRIVATE KEY-----\nRlpaWkZJQ1RJT05BTA==\n-----END PRIVATE KEY-----",
	"-----BEGIN PRIVATE KEY-----\nRlpaWkZJQ1RJT05BTA==",
	"-----BEGIN PUBLIC KEY-----\nRlpaWkZJQ1RJT05BTA==\n-----END PUBLIC KEY-----",
	"the PRIVATE KEY words without armor",
	"jwt eyJmaXh0dXJlMDAwMDAw.eyJmaXh0dXJlMDAwMDAw.Zml4dHVyZXNpZ25hdHVyZQ end",
	"jwt eyJshort.eyJshort.short end",
	"key sk-test-fixture00000000000001 done",
	"key sk-proj-fixture00000000000001 done",
	"key ghp_fixture0000000000000001 done",
	"key AKIAFIXTURE000000001 done",
	"key AIzaFixture00000000000000000000000000001 done",
	"key xoxb-fixture0000001 done",
	"key sk-test-short ghp_short AKIAshort done",
	"url postgres://fixtureuser:fixturepass@example.invalid/db end",
	"url https://fixturetokenvalue@example.invalid/path end",
	"url ssh://git@example.invalid/repo end",
	"opaque mysql:fixtureuser:fixturepass@example.invalid end",
	"opaque redis:fixtureuser:fixturepass@example.invalid end",
	"Cookie: session=fixturesession0000; theme=dark",
	"Set-Cookie: session=fixturesession0000; HttpOnly",
	"a cookie recipe without a header",
	"Authorization: Bearer fixturetokenvalue123456",
	"Authorization: Digest username=fixture, response=fixturedigest0000",
	"Bearer fixturetokenvalue123456",
	"Basic Zml4dHVyZTpmb28=",
	"Bearer short",
	`{\"password\":\"fixture-escaped-secret\"}`,
	`{\"username\":\"fixture-escaped-user\"}`,
	"password=fixture-password-1",
	"api_key: sk-test-fixture00000000000001",
	`"secret": "fixture-quoted-secret"`,
	"token=fixture-token-1 pass=fixture-pass-1 pwd: fixture-pwd-1 auth=fixture-auth-1",
	"db_pass=fixture-db-pass redis_auth=fixture-redis-auth",
	"apiKey=fixture-camel-key accessToken=fixture-camel-token",
	"max_tokens=4096 prompt_tokens=12 total_tokens=4108",
	"password_updated_at=2026-12-31 secret_name=fixture authorization_status=ok",
	"cookie_policy=strict credit_card_brand=fixture",
	"password=\"line one\nline two fixture\"",
	`{"passwords": ["fixture-array-1", "fixture-array-2"`,
	`{"usernames": ["fixture-array-1", "fixture-array-2"`,
	"phone: +86 138 1234 5678",
	"mobile=4155550132 whatsapp=+14155550132",
	"phone_code=415 telephone=123",
	"contact fixture.user@example.invalid today",
	"contact user@invalid or a@b.c today",
	"ssn 123-45-6789 end",
	"ssn 123-45-678 end",
	"call +1 415-555-0132 or (415) 555-0132 or 13812345678",
	"call 415-555-013 or 2026-12-31",
	"card 4111 1111 1111 1111 end",
	"card 4111-1111-1111-1111 end",
	"card 4111 1111 1111 1112 end",
	"already [REDACTED:SECRET] and [REDACTED:EMAIL] here",
	"password=[REDACTED:SECRET]",
	"emp EMP-123456 end",
	"emp EMP-12345 end",
	"unicode ☃ snowman and emoji 🔐 and café",
	"api\u212aey=fixture-kelvin-key",
	"paſſword=fixture-long-s-pass",
	"invalid \xff\xfe bytes \x80 here",
	"tabs\tand\r\nCRLF endings",
	"cvv=123 cvc: 456 card_number=4111111111111111",
	"ssh_key=fixture-ssh signing_key=fixture-sign encryption_key=fixture-enc",
	"client_secret=fixture-client-secret credential=fixture-credential",
	"the token economy and password hygiene article",
	"search?q=fixture&page=2&sort=asc",
	".token=fixture-dot-token",
	"xtoken=fixture-x-token",
	"a-token=fixture-a-token",
	"abc123token=fixture-num-token",
	"xsecretx=fixture-x-secret",
	"note=password=fixture-nested-pass",
	"password_updated_at=\"password=fixture-inner\"",
	"\"password\"=\"x\"token=fixture-after-quote",
	"client_secret=fixture-client-secret-2",
	"telephone=4155550132 cellphone=4155550132",
	"myphone=4155550132 xphone=4155550132",
	"max_tokens=\"token=fixture-inner-token\"",
	// Separator + camel-tail keys: the inline-KV camel branch match
	// starts at the alphanumeric sub-run, not the key run start.
	// Regression for the Lander-found long-input leak; the long-pad
	// differential cases below exercise these through the anchored path.
	"foo.barToken=fixture-secret-value",
	"foo-barToken=fixture-secret-value",
	"foo_barToken=fixture-secret-value",
	"foo.barPass=fixture-secret-value",
	"foo.barAuth=fixture-secret-value",
	"foo.barPwd=fixture-secret-value",
	"foo.barTokens=fixture-secret-value",
	"\"foo.barToken\"=fixture-secret-value",
	"foo.\"barToken\"=fixture-secret-value",
	"a.b.cToken=fixture-secret-value",
	"foo.123Token=fixture-secret-value",
	"foo.barphone=4155550132",
	"foo-barphone=4155550132",
}

func TestRedactDifferentialEquivalence(t *testing.T) {
	custom, err := ParsePattern("EMP_ID=EMP-[0-9]{6}")
	if err != nil {
		t.Fatal(err)
	}
	guards := map[string]*Guard{}
	for name, cfg := range map[string]Config{
		"plain":  {Redact: true},
		"custom": {Redact: true, CustomPatterns: []PatternRule{custom}},
	} {
		g, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		guards[name] = g
	}

	seps := []string{" ", "\n", "; ", " | "}
	check := func(gname string, g *Guard, in string) {
		t.Helper()
		wantOut, wantN := diffRefRedactPlainText(g, in)
		gotOut, gotN := g.redactPlainText(in)
		if gotOut != wantOut || gotN != wantN {
			t.Errorf("[%s] redactPlainText(%q)\n got (%q, %d)\nwant (%q, %d)", gname, in, gotOut, gotN, wantOut, wantN)
		}
	}

	for gname, g := range guards {
		for _, frag := range diffCorpusFragments {
			check(gname, g, frag)
			check(gname, g, strings.ToUpper(frag))
			check(gname, g, strings.ToLower(frag))
		}
		for i, a := range diffCorpusFragments {
			for j, b := range diffCorpusFragments {
				check(gname, g, a+seps[(i+j)%len(seps)]+b)
			}
		}
		// Long inputs exercise the candidate-anchored KV fast path
		// (only used above a length threshold) against the reference.
		pad := strings.Repeat("clean filler text with ordinary words and numbers 12345. ", 8)
		for _, frag := range diffCorpusFragments {
			check(gname, g, pad+frag+" "+pad)
			check(gname, g, frag+" "+pad+frag)
		}
		for i := 0; i < len(diffCorpusFragments); i += 3 {
			a := diffCorpusFragments[i]
			b := diffCorpusFragments[(i+17)%len(diffCorpusFragments)]
			c := diffCorpusFragments[(i+41)%len(diffCorpusFragments)]
			check(gname, g, a+" "+b+"\n"+c)
		}
	}
}

func TestRedactDifferentialKeyClassification(t *testing.T) {
	parts := []string{
		"api", "key", "secret", "token", "tokens", "password", "pass", "pwd",
		"auth", "access", "refresh", "private", "client", "cookie", "session",
		"id", "card", "number", "credit", "phone", "mobile", "cell", "tel",
		"max", "prompt", "total", "name", "status", "updated", "at", "code",
		"user", "count", "ssh", "signing", "encryption", "cvv", "ssn",
		"credential", "authorization", "whatsapp", "msisdn", "fax", "sms",
	}
	keys := []string{"", "x", "APIKey", "apiKey", "accessToken", "maxTokens", "phoneNumber", "cellPhone", "passwords", "secrets", "tokens"}
	for _, a := range parts {
		keys = append(keys, a, strings.ToUpper(a))
		for _, b := range parts {
			keys = append(keys, a+"_"+b, a+"-"+b, a+"."+b)
		}
	}
	for _, k := range keys {
		if got, want := isSensitiveKey(k), diffRefIsSensitiveKey(k); got != want {
			t.Errorf("isSensitiveKey(%q) = %v, want %v", k, got, want)
		}
		if got, want := isPhoneKey(k), diffRefIsPhoneKey(k); got != want {
			t.Errorf("isPhoneKey(%q) = %v, want %v", k, got, want)
		}
	}
}

// Golden outputs generated from the pre-optimization implementation and
// spot-checked by hand; see the guardrail note above.
func TestRedactDifferentialGolden(t *testing.T) {
	g, err := New(Config{Redact: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	custom, err := ParsePattern("EMP_ID=EMP-[0-9]{6}")
	if err != nil {
		t.Fatal(err)
	}
	gc, err := New(Config{Redact: true, CustomPatterns: []PatternRule{custom}})
	if err != nil {
		t.Fatal(err)
	}
	defer gc.Close()

	bytesCases := []struct {
		in   string
		want string
		n    int
	}{
		{"hello world, nothing sensitive here", "hello world, nothing sensitive here", 0},
		{"contact fixture.user@example.invalid or +1 415-555-0132", "contact [REDACTED:EMAIL] or [REDACTED:PHONE]", 2},
		{"password=fixture-password-1 api_key: sk-test-fixture00000000000001", "password=[REDACTED:SECRET] api_key: [REDACTED:SECRET]", 2},
		{"Authorization: Bearer fixturetokenvalue123456", "Authorization: [REDACTED:TOKEN]", 1},
		{"Cookie: session=fixturesession0000; theme=dark", "Cookie: [REDACTED:SECRET]", 1},
		{"card 4111 1111 1111 1111 ssn 123-45-6789 order 17349412345671", "card [REDACTED:CARD]ssn [REDACTED:SSN] order 17349412345671", 2},
		{"postgres://fixtureuser:fixturepass@example.invalid/db and mysql:fixtureuser:fixturepass@example.invalid", "postgres://[REDACTED:CREDENTIALS]@example.invalid/db and mysql:[REDACTED:CREDENTIALS]@example.invalid", 2},
		{"jwt eyJmaXh0dXJlMDAwMDAw.eyJmaXh0dXJlMDAwMDAw.Zml4dHVyZXNpZ25hdHVyZQ end", "jwt [REDACTED:JWT] end", 1},
		{"-----BEGIN PRIVATE KEY-----\nRlpaWkZJQ1RJT05BTA==\n-----END PRIVATE KEY-----", "[REDACTED:PRIVATE_KEY]", 1},
		{"max_tokens=4096 password_updated_at=2026-12-31 secret_name=fixture", "max_tokens=4096 password_updated_at=2026-12-31 secret_name=fixture", 0},
		{"phone: +86 138 1234 5678 mobile=4155550132 phone_code=415", "phone: [REDACTED:PHONE] mobile=[REDACTED:PHONE] phone_code=415", 2},
		{`{"password":"fixture-json-secret","nested":{"api_key":"fixture-key-1"},"max_tokens":10}`, `{"max_tokens":10,"nested":{"api_key":"[REDACTED:SECRET]"},"password":"[REDACTED:SECRET]"}`, 2},
		{"INFO failed {\"api_token\":\"fixture-token-1\"} retrying password=fixture-pass-2", "INFO failed {\"api_token\":\"[REDACTED:SECRET]\"} retrying password=[REDACTED:SECRET]", 2},
		{"line one\n{\"secret\":\"fixture-ndjson-secret\"}\nline three email=a@b.invalid", "line one\n{\"secret\":\"[REDACTED:SECRET]\"}\nline three email=[REDACTED:EMAIL]", 2},
		{`{"passwords": ["fixture-array-1", "fixture-array-2"`, `{"passwords": ["[REDACTED:SECRET]", "[REDACTED:SECRET]"`, 2},
		{`{\"password\":\"fixture-escaped-secret\"}`, `{\"password\":\"[REDACTED:SECRET]\"}`, 1},
		{"token=fixture-token-3 pass=fixture-pass-3 pwd: fixture-pwd-3 auth=fixture-auth-3", "token=[REDACTED:SECRET] pass=[REDACTED:SECRET] pwd: [REDACTED:SECRET] auth=[REDACTED:SECRET]", 4},
		{"near miss sk-test-short ghp_short user@invalid a@b.c 123-45-678 4111 1111", "near miss sk-test-short ghp_short user@invalid a@b.c 123-45-678 4111 1111", 0},
	}
	for _, tc := range bytesCases {
		out, n := g.RedactBytes([]byte(tc.in))
		if string(out) != tc.want || n != tc.n {
			t.Errorf("RedactBytes(%q) = (%q, %d), want (%q, %d)", tc.in, out, n, tc.want, tc.n)
		}
	}

	blob := base64.StdEncoding.EncodeToString([]byte("password=fixture-blob-secret\nemail=blob.user@example.invalid\n"))
	jsonCases := []struct {
		in   string
		want string
		n    int
	}{
		{`{"user":{"name":"Fixture","email":"fixture.user@example.invalid","password":"fixture-pw","phone":"+1 415-555-0132"},"max_tokens":4096,"password_updated_at":"2026-12-31"}`,
			`{"max_tokens":4096,"password_updated_at":"2026-12-31","user":{"email":"[REDACTED:EMAIL]","name":"Fixture","password":"[REDACTED:SECRET]","phone":"[REDACTED:PHONE]"}}`, 3},
		{`{"card_number":4111111111111111,"amount":12345,"secret":123456,"phone":4155550132}`,
			`{"amount":12345,"card_number":"[REDACTED:SECRET]","phone":"[REDACTED:PHONE]","secret":"[REDACTED:SECRET]"}`, 3},
		{`{"type":"text","mimeType":"text/plain","blob":"` + blob + `"}`,
			`{"blob":"cGFzc3dvcmQ9W1JFREFDVEVEOlNFQ1JFVF0KZW1haWw9W1JFREFDVEVEOkVNQUlMXQo=","mimeType":"text/plain","type":"text"}`, 2},
		{`{"nested":"{\"api_key\":\"fixture-nested-key\"}","list":["fixture.user@example.invalid","clean"]}`,
			`{"list":["[REDACTED:EMAIL]","clean"],"nested":"{\"api_key\":\"[REDACTED:SECRET]\"}"}`, 2},
		{`[{"authorization":"Bearer fixturetoken123456"},{"cookie":"session=fixture0000"}]`,
			`[{"authorization":"[REDACTED:SECRET]"},{"cookie":"[REDACTED:SECRET]"}]`, 2},
	}
	for _, tc := range jsonCases {
		out, n, ok := g.RedactJSON([]byte(tc.in))
		if !ok || string(out) != tc.want || n != tc.n {
			t.Errorf("RedactJSON(%q) = (%q, %d, %v), want (%q, %d, true)", tc.in, out, n, ok, tc.want, tc.n)
		}
	}

	schema := `{"type":"object","properties":{"api_key":{"type":"string","description":"key like sk-test-fixture00000000000001","default":"fixture-default-secret","example":{"password":"fixture-example-pw"}}},"required":["api_key"]}`
	wantSchema := `{"properties":{"api_key":{"default":"fixture-default-secret","description":"key like [REDACTED:SECRET]","example":{"password":"[REDACTED:SECRET]"},"type":"string"}},"required":["api_key"],"type":"object"}`
	if got := string(g.RedactSchema([]byte(schema))); got != wantSchema {
		t.Errorf("RedactSchema = %q, want %q", got, wantSchema)
	}

	uriCases := []struct{ in, want string }{
		{"https://fixtureuser:fixturepass@example.invalid/path?api_key=fixture-query-key&page=2#section",
			"https://[REDACTED:CREDENTIALS]@example.invalid/path?api_key=[REDACTED:SECRET]&page=2#section"},
		{"fixture://host/docs/fixture.user@example.invalid.md?phone=4155550132&ok=1",
			"fixture://host/docs/%5BREDACTED:EMAIL%5D?phone=[REDACTED:PHONE]&ok=1"},
		{"https://example.invalid/clean/path?page=2", "https://example.invalid/clean/path?page=2"},
	}
	for _, tc := range uriCases {
		if got := g.SanitizeURI(tc.in); got != tc.want {
			t.Errorf("SanitizeURI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	customCases := []struct {
		in   string
		want string
		n    int
	}{
		{"emp EMP-123456 and password=fixture-pw", "emp [REDACTED:EMP_ID] and password=[REDACTED:SECRET]", 2},
		{"EMP-12345 near miss", "EMP-12345 near miss", 0},
	}
	for _, tc := range customCases {
		out, n := gc.RedactBytes([]byte(tc.in))
		if string(out) != tc.want || n != tc.n {
			t.Errorf("custom RedactBytes(%q) = (%q, %d), want (%q, %d)", tc.in, out, n, tc.want, tc.n)
		}
	}
}
