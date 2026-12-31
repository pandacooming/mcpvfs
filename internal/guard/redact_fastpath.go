package guard

import (
	"regexp"
	"strings"
)

// Prescreen fast path for redactPlainText (P9).
//
// redactPlainText historically ran every redaction regex over every string,
// including the thousands of short clean keys/values in a JSON payload. The
// prescreen below makes one cheap byte scan and records which rules could
// possibly match. A rule is skipped only when a necessary condition for any
// match is absent, so skipping can never change the output:
//
//   - private key: the pattern contains the literal "PRIVATE KEY".
//   - JWT: every match contains "eyJ".
//   - API key: every alternative starts with one of the literal prefixes
//     checked below (sk-, sk_, rk_, whsec_, ghp_/gho_/ghu_/ghs_/ghr_,
//     github_pat_, glpat-, hf_, AIza, ya29., AKIA, ASIA, xox, SG., npm_,
//     pypi-, hvs., hooks.slack.com).
//   - credential URL: every match contains "://".
//   - opaque credential: the scheme is mysql/postgres/postgresql/redis/
//     mongodb (case-insensitive) followed by ':'.
//   - cookie header: contains "cookie" (case-insensitive) and ':'.
//   - authorization header KV: contains "authorization" (ci) and ':'.
//   - auth header: contains one of bearer/basic/apikey/token/digest/oauth/
//     ssws/bot (case-insensitive).
//   - escaped KV: contains the two bytes \".
//   - truncated array KV: contains '"', ':' and '['.
//   - inline KV: the key necessarily contains one of pass/secret/api/
//     private/authorization/cookie/credential/cvv/cvc/card/ssn/ssh/signing/
//     encryption/token/pwd/auth (case-insensitive; e.g. password/passwd/
//     passphrase all contain "pass", api[_-]?key contains "api",
//     client_secret contains "secret", card[_-]?number contains "card"),
//     and the match contains ':' or '='.
//   - phone KV: the key necessarily contains phone/mobile/whatsapp/msisdn
//     (case-insensitive; telephone/cellphone contain "phone"), and the
//     match contains ':' or '='.
//   - email: contains '@'.
//   - SSN: contains '-' and at least 9 digits.
//   - phone: every alternative contains at least 10 digits.
//   - card candidate: contains at least 13 digits.
//
// Two cases always fall back to running every rule, exactly as before:
//   - custom --redact-pattern rules are configured (their necessary
//     conditions are unknown), and
//   - the input contains non-ASCII bytes (case-insensitive regex matching
//     folds some non-ASCII runes, e.g. U+212A KELVIN SIGN matches 'k' and
//     U+017F matches 's', which an ASCII scan cannot prove absent).
//
// The differential equivalence test in guard_test.go compares this path
// against a verbatim copy of the pre-optimization implementation over a
// corpus with a hit and a near-miss sample per rule.

const (
	prescreenPrivateKey uint32 = 1 << iota
	prescreenJWT
	prescreenAPIKey
	prescreenCredURL
	prescreenOpaqueCred
	prescreenCookieHeader
	prescreenAuthHeaderKV
	prescreenAuthHeader
	prescreenInlineKV
	prescreenPhoneKV
)

type redactPrescreen struct {
	flags          uint32
	digitCount     int
	hasColon       bool
	hasColonOrEq   bool
	hasQuote       bool
	hasBracket     bool
	hasEscapedQ    bool
	hasAt          bool
	hasDash        bool
	fallbackToFull bool
}

// prescreenRedact scans s once. Needle checks are ASCII case-insensitive
// prefix tests dispatched on the first byte, so clean short strings cost a
// single pass with no allocations.
func prescreenRedact(s string) redactPrescreen {
	var p redactPrescreen
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			p.fallbackToFull = true
			return p
		}
		switch {
		case c >= '0' && c <= '9':
			p.digitCount++
		case c == '@':
			p.hasAt = true
		case c == ':':
			p.hasColon = true
			p.hasColonOrEq = true
			if i+2 < len(s) && s[i+1] == '/' && s[i+2] == '/' {
				p.flags |= prescreenCredURL
			}
		case c == '=':
			p.hasColonOrEq = true
		case c == '"':
			p.hasQuote = true
			if i > 0 && s[i-1] == '\\' {
				p.hasEscapedQ = true
			}
		case c == '[':
			p.hasBracket = true
		case c == '-':
			p.hasDash = true
		}
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			continue
		}
		rest := s[i:]
		switch lowerASCII(c) {
		case 'a':
			if hasFoldPrefix(rest, "aiza") || hasFoldPrefix(rest, "akia") || hasFoldPrefix(rest, "asia") {
				p.flags |= prescreenAPIKey
			}
			if hasFoldPrefix(rest, "authorization") {
				p.flags |= prescreenAuthHeaderKV | prescreenInlineKV
			} else if hasFoldPrefix(rest, "auth") {
				p.flags |= prescreenInlineKV
			}
			if hasFoldPrefix(rest, "apikey") {
				p.flags |= prescreenAuthHeader
			}
			if hasFoldPrefix(rest, "api") {
				p.flags |= prescreenInlineKV
			}
		case 'b':
			if hasFoldPrefix(rest, "bearer") || hasFoldPrefix(rest, "basic") || hasFoldPrefix(rest, "bot") {
				p.flags |= prescreenAuthHeader
			}
		case 'c':
			if hasFoldPrefix(rest, "cookie") {
				p.flags |= prescreenCookieHeader | prescreenInlineKV
			}
			if hasFoldPrefix(rest, "credential") || hasFoldPrefix(rest, "cvv") ||
				hasFoldPrefix(rest, "cvc") || hasFoldPrefix(rest, "card") {
				p.flags |= prescreenInlineKV
			}
		case 'd':
			if hasFoldPrefix(rest, "digest") {
				p.flags |= prescreenAuthHeader
			}
		case 'e':
			if hasFoldPrefix(rest, "encryption") {
				p.flags |= prescreenInlineKV
			}
			if hasFoldPrefix(rest, "eyj") {
				p.flags |= prescreenJWT
			}
		case 'g':
			if hasFoldPrefix(rest, "ghp_") || hasFoldPrefix(rest, "gho_") ||
				hasFoldPrefix(rest, "ghu_") || hasFoldPrefix(rest, "ghs_") ||
				hasFoldPrefix(rest, "ghr_") || hasFoldPrefix(rest, "github_pat_") ||
				hasFoldPrefix(rest, "glpat-") {
				p.flags |= prescreenAPIKey
			}
		case 'h':
			if hasFoldPrefix(rest, "hf_") || hasFoldPrefix(rest, "hooks.slack.com") ||
				hasFoldPrefix(rest, "hvs.") {
				p.flags |= prescreenAPIKey
			}
		case 'm':
			if hasFoldPrefix(rest, "mysql") || hasFoldPrefix(rest, "mongodb") {
				p.flags |= prescreenOpaqueCred
			}
			if hasFoldPrefix(rest, "mobile") || hasFoldPrefix(rest, "msisdn") {
				p.flags |= prescreenPhoneKV
			}
		case 'n':
			if hasFoldPrefix(rest, "npm_") {
				p.flags |= prescreenAPIKey
			}
		case 'o':
			if hasFoldPrefix(rest, "oauth") {
				p.flags |= prescreenAuthHeader
			}
		case 'p':
			if hasFoldPrefix(rest, "private key") {
				p.flags |= prescreenPrivateKey
			}
			if hasFoldPrefix(rest, "private") || hasFoldPrefix(rest, "pass") ||
				hasFoldPrefix(rest, "pwd") {
				p.flags |= prescreenInlineKV
			}
			if hasFoldPrefix(rest, "phone") {
				p.flags |= prescreenPhoneKV
			}
			if hasFoldPrefix(rest, "pypi-") {
				p.flags |= prescreenAPIKey
			}
			if hasFoldPrefix(rest, "postgres") {
				p.flags |= prescreenOpaqueCred
			}
		case 'r':
			if hasFoldPrefix(rest, "rk_") {
				p.flags |= prescreenAPIKey
			}
			if hasFoldPrefix(rest, "redis") {
				p.flags |= prescreenOpaqueCred
			}
		case 's':
			if hasFoldPrefix(rest, "sk-") || hasFoldPrefix(rest, "sk_") ||
				hasFoldPrefix(rest, "sg.") {
				p.flags |= prescreenAPIKey
			}
			if hasFoldPrefix(rest, "secret") || hasFoldPrefix(rest, "ssn") ||
				hasFoldPrefix(rest, "ssh") || hasFoldPrefix(rest, "signing") {
				p.flags |= prescreenInlineKV
			}
			if hasFoldPrefix(rest, "ssws") {
				p.flags |= prescreenAuthHeader
			}
		case 't':
			if hasFoldPrefix(rest, "token") {
				p.flags |= prescreenAuthHeader | prescreenInlineKV
			}
		case 'w':
			if hasFoldPrefix(rest, "whsec_") {
				p.flags |= prescreenAPIKey
			}
			if hasFoldPrefix(rest, "whatsapp") {
				p.flags |= prescreenPhoneKV
			}
		case 'x':
			if hasFoldPrefix(rest, "xox") {
				p.flags |= prescreenAPIKey
			}
		case 'y':
			if hasFoldPrefix(rest, "ya29.") {
				p.flags |= prescreenAPIKey
			}
		}
	}
	return p
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// hasFoldPrefix reports whether s starts with the lowercase ASCII needle,
// comparing ASCII letters case-insensitively. Callers only use it on
// all-ASCII input (non-ASCII input falls back to the full path).
func hasFoldPrefix(s, needle string) bool {
	if len(s) < len(needle) {
		return false
	}
	for i := 0; i < len(needle); i++ {
		if lowerASCII(s[i]) != needle[i] {
			return false
		}
	}
	return true
}

// replaceRuleMatches applies one redaction rule in a single regex pass.
// fn receives the input and the submatch index pairs for one match and
// returns the replacement text and whether the match counts as a redaction.
// Matches fn declines are copied through untouched, and if no match is
// applied the original string is returned as-is. This replaces the old
// ReplaceAllStringFunc + FindStringSubmatch pairing, which re-ran the regex
// on every match and copied the whole string for every rule.
func replaceRuleMatches(s string, re *regexp.Regexp, fn func(s string, idx []int) (string, bool)) (string, int) {
	matches := re.FindAllStringSubmatchIndex(s, -1)
	if len(matches) == 0 {
		return s, 0
	}
	var b strings.Builder
	count := 0
	last := 0
	for _, idx := range matches {
		repl, applied := fn(s, idx)
		if !applied {
			continue
		}
		if count == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[last:idx[0]])
		b.WriteString(repl)
		last = idx[1]
		count++
	}
	if count == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), count
}

// matchGroup returns capture group i of a match, or "" if it did not
// participate, mirroring FindStringSubmatch.
func matchGroup(s string, idx []int, i int) string {
	if 2*i+1 >= len(idx) || idx[2*i] < 0 {
		return ""
	}
	return s[idx[2*i]:idx[2*i+1]]
}

// Candidate-anchored execution for the two KV rules.
//
// reInlineKV and rePhoneKV dominate plain-text redaction on large inputs:
// their key patterns ([A-Za-z0-9_.-]*keyword[A-Za-z0-9_.-]*) make the RE2
// simulation track key runs at every byte position. For large inputs we
// instead enumerate candidate match starts and run the same regex anchored
// at each candidate:
//
//   - Every match of either rule contains a keyword, and every keyword
//     contains one of the needles below (same argument as the prescreen).
//   - The match key contains that needle and is optionally preceded by a
//     quote. Where the match can start depends on the branch, so the
//     candidate set includes both starts below (each with its preceding
//     quote position, if any):
//   - start of the key-character run [A-Za-z0-9_.-] containing the
//     needle: covers the inline-KV branches whose key charset is the
//     full run charset (keyword-containing keys and separated trailing
//     token/pass/pwd/auth keys) and the phone-KV key, whose conditions
//     are properties of the whole run; a bare token/pass/pwd/auth word
//     is either the whole run or follows a separator inside it, in
//     which case the separated-trailing branch matches from the run
//     start at an earlier position.
//   - start of the alphanumeric sub-run containing the needle: covers
//     the inline-KV camel branch [A-Za-z0-9]+(?:Token|Tokens|Pass|Pwd|
//     Auth), whose key charset excludes the separators, so a match can
//     start after a separator inside the run (foo.barToken=... starts
//     at barToken, and anchoring only at foo would miss it).
//   - Candidates are tried in ascending order; the first anchored match is
//     the leftmost match. After any match (applied or declined by the
//     callback, mirroring FindAll consumption) scanning resumes at the
//     match end. A later match's key run cannot cross that end position:
//     an unquoted value consumes key characters, and a quoted value ends
//     with a quote, so the next run starts at or after the cursor.
//
// The anchored patterns are the original patterns wrapped in ^(?:...), so
// group numbering and match preference are unchanged. This path is only
// used for inputs of at least kvAnchorMinLen bytes without custom patterns
// and without non-ASCII bytes (the full-fallback cases); short inputs keep
// the plain whole-string regex execution. The differential test exercises
// this path with long padded corpus entries.
const kvAnchorMinLen = 256

var (
	reInlineKVAnchored = regexp.MustCompile(`^(?:` + reInlineKV.String() + `)`)
	rePhoneKVAnchored  = regexp.MustCompile(`^(?:` + rePhoneKV.String() + `)`)
)

var inlineKVNeedles = []string{
	"pass", "secret", "api", "private", "authorization", "cookie",
	"credential", "cvv", "cvc", "card", "ssn", "ssh", "signing",
	"encryption", "token", "pwd", "auth",
}

var phoneKVNeedles = []string{"phone", "mobile", "whatsapp", "msisdn"}

func isKVKeyChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
}

// scanKVCandidates returns candidate match starts (ascending, deduplicated)
// for a KV rule: for each needle occurrence, the start of the key-character
// run containing it and the start of the alphanumeric sub-run containing
// it, each plus the preceding quote position if any. See the candidate
// argument above for why both starts are needed.
func scanKVCandidates(s string, needles []string) []int {
	var candidates []int
	add := func(start int) {
		for _, prev := range candidates[max(0, len(candidates)-6):] {
			if prev == start {
				return
			}
		}
		candidates = append(candidates, start)
	}
	addWithQuote := func(start int) {
		if start > 0 && (s[start-1] == '"' || s[start-1] == '\'') {
			add(start - 1)
		}
		add(start)
	}
	for i := 0; i < len(s); i++ {
		c := lowerASCII(s[i])
		if c < 'a' || c > 'z' {
			continue
		}
		for _, needle := range needles {
			if needle[0] != c || !hasFoldPrefix(s[i:], needle) {
				continue
			}
			runStart := i
			for runStart > 0 && isKVKeyChar(s[runStart-1]) {
				runStart--
			}
			addWithQuote(runStart)
			subStart := i
			for subStart > 0 && isAlnumASCII(s[subStart-1]) {
				subStart--
			}
			addWithQuote(subStart)
			break
		}
	}
	return candidates
}

func isAlnumASCII(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// replaceKVCandidates runs an anchored KV rule at candidate starts,
// mirroring FindAll leftmost, non-overlapping consumption including
// matches the callback declines.
func replaceKVCandidates(s string, anchored *regexp.Regexp, candidates []int, fn func(s string, idx []int) (string, bool)) (string, int) {
	var b strings.Builder
	count := 0
	last := 0
	cursor := 0
	for _, start := range candidates {
		if start < cursor {
			continue
		}
		idx := anchored.FindStringSubmatchIndex(s[start:])
		if idx == nil {
			continue
		}
		for i := range idx {
			if idx[i] >= 0 {
				idx[i] += start
			}
		}
		repl, applied := fn(s, idx)
		if applied {
			if count == 0 {
				b.Grow(len(s))
			}
			b.WriteString(s[last:start])
			b.WriteString(repl)
			last = idx[1]
			count++
		}
		cursor = idx[1]
	}
	if count == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), count
}
