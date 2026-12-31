package guard

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	maxSpillFiles      = 4096
	maxSpillTotalBytes = 2 << 30 // 2 GiB aggregate cap per daemon session
)

// Config controls local data-plane protection: PII/secret redaction and local disk spilling.
type Config struct {
	Redact          bool
	RedactSpilled   bool
	CustomPatterns  []PatternRule
	MaxInlineBytes  int // > 0 spills tool outputs larger than this threshold to local disk
	SpillDir        string
	KeepSpillOnExit bool
	SpillAlways     []string // glob patterns of tools whose outputs always spill to local disk
}

// PatternRule defines a named custom redaction regex.
type PatternRule struct {
	Name  string
	Regex *regexp.Regexp
}

// ParsePattern parses "name=regex" into a compiled PatternRule.
func ParsePattern(raw string) (PatternRule, error) {
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 || eq == len(raw)-1 {
		return PatternRule{}, fmt.Errorf("invalid --redact-pattern %q (expected NAME=REGEX)", raw)
	}
	name := strings.ToUpper(strings.TrimSpace(raw[:eq]))
	re, err := regexp.Compile(raw[eq+1:])
	if err != nil {
		return PatternRule{}, fmt.Errorf("invalid regex for %q: %w", name, err)
	}
	return PatternRule{Name: name, Regex: re}, nil
}

// SpillReceipt is returned inline to the agent instead of raw large/sensitive payloads.
type SpillReceipt struct {
	Spilled  bool     `json:"mcpvfs_spilled"`
	File     string   `json:"file"`
	Bytes    int      `json:"bytes"`
	Records  *int     `json:"records,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	Redacted int      `json:"redacted,omitempty"`
	Hint     string   `json:"hint"`
}

// Guard enforces redaction and local-disk spilling so raw sensitive payloads stay out of cloud LLMs.
type Guard struct {
	cfg          Config
	managedSpill bool
	// spillLock is the open owner-lock file inside a managed spill dir,
	// flock'ed for the Guard's lifetime so a later mount can tell a live
	// instance from a crashed one's leftover. Nil for custom --spill-dir
	// (never marked or reaped) and on non-unix platforms.
	spillLock *os.File
	salt      [16]byte

	mu            sync.Mutex
	closed        bool
	spillWG       sync.WaitGroup
	spilledFiles  map[string]struct{}
	spilledBytes  int64
	reservedFiles int
	reservedBytes int64
}

var (
	rePrivateKey          = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	reTruncatedPrivateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[A-Za-z0-9+/=\r\n\s]{32,}`)
	// Use explicit non-alnum prefix instead of \b so tokens adjacent to '_' (key_sk-...) or ending in '-' (AIza...-) never escape.
	reJWT    = regexp.MustCompile(`(^|[^A-Za-z0-9])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`)
	reAPIKey = regexp.MustCompile(`(^|[^A-Za-z0-9])((?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hvs\.[A-Za-z0-9_-]{20,}|https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+))`)
	// Match both scheme://user:pass@host and scheme://long-token@host (>=8 chars) without false-positiving ssh://git@host.
	reCredURL    = regexp.MustCompile(`(?i)\b[A-Za-z][A-Za-z0-9+.-]*://(?:[^:\s/@"']*:[^@\s/"']+|[^:\s/@"']{8,})@`)
	reOpaqueCred = regexp.MustCompile(`(?i)\b(mysql|postgres|postgresql|redis|mongodb):([^:\s/@"']+:[^@\s/"']+)@`)
	// Match entire Cookie/Set-Cookie and Authorization header values through end-of-line (including quoted values & Digest headers).
	reCookieHeader = regexp.MustCompile(`(?im)(?:^|\b)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)`)
	reAuthHeaderKV = regexp.MustCompile(`(?im)(?:^|\b)(Authorization\s*:\s*)([A-Za-z0-9._-]+\s+)([^\r\n]+)`)
	reAuthHeader   = regexp.MustCompile(`(?i)\b(Bearer|Basic|ApiKey|Token|Digest|OAuth|SSWS|Bot)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reEscapedKV    = regexp.MustCompile(`(?i)(\\")([A-Za-z0-9_.-]+)(\\"\s*[:=]\s*\\")((?:\\\\.|[^"\\\r\n])+)(\\")`)
	// Sensitive KV pattern (further filtered by isSensitiveKey() to exclude metadata suffixes and LLM token counters),
	// covering *_token / *_pass / *_pwd / *_auth compounds, multiline quoted secrets, and never matching '[' or '{' as scalar values.
	reInlineKV = regexp.MustCompile(`(?i)(["']?)((?:[A-Za-z0-9_.-]*(?:password|passwd|passphrase|secret|api[_-]?key|private[_-]?key|client[_-]?secret|authorization|cookie|credential|cvv|cvc|card[_-]?number|ssn|ssh[_-]?key|signing[_-]?key|encryption[_-]?key)[A-Za-z0-9_.-]*)|(?:[A-Za-z0-9_.-]*[_.-](?:token|tokens|pass|pwd|auth))|(?:[A-Za-z0-9]+(?:Token|Tokens|Pass|Pwd|Auth))|\b(?:token|tokens|pwd|pass|auth)\b)(["']?\s*[:=]\s*)(?:"((?:\\.|[^"\\])+)"|'((?:\\.|[^'\\])+)'|([^\s"',;}\]{[&]+))`)
	// Heuristic fallback for truncated/malformed JSON fragments like `"passwords": ["s3cr3t", "p2"` or `"phone": "4155551234"`.
	reTruncatedArrayKV = regexp.MustCompile(`(?i)("([A-Za-z0-9_.-]+)"\s*:\s*\[)([^\]]*)(?:]|$)`)
	rePhoneKV          = regexp.MustCompile(`(?i)(["']?)([A-Za-z0-9_.-]*(?:phone|mobile|telephone|cellphone|whatsapp|msisdn)[A-Za-z0-9_.-]*)(["']?\s*[:=]\s*)(?:"([+\d().\-\s]{7,24})"|'([+\d().\-\s]{7,24})'|(\+?\d{7,15})\b)`)
	reEmail            = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reSSN              = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	// Fixed +86 boundary: allow +8613812345678 as well as +86-138-1234-5678 and bare 13812345678.
	rePhone         = regexp.MustCompile(`(?:\+?86[-\s]?|\b)1[3-9]\d[-\s]?\d{4}[-\s]?\d{4}\b|\+1[-\s]?\(?\d{3}\)?[-\s]?\d{3}[-\s]?\d{4}\b|(?:\(\d{3}\)\s?\d{3}-\d{4}|\b\d{3}-\d{3}-\d{4}\b)`)
	reCardCand      = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	reRedactedExact = regexp.MustCompile(`^\[REDACTED:[A-Z0-9_]+\]$`)
	rePhoneDigits   = regexp.MustCompile(`^[+\d().\-\s]{7,24}$`)
	reISODate       = regexp.MustCompile(`^\d{4}[-/]\d{2}[-/]\d{2}$`)
	reQuotedString  = regexp.MustCompile(`"((?:\\.|[^"\\])+)"`)
)

// Exact token matches (after identifier splitting and singularization) that denote sensitive credential fields.
var sensitiveSingleTokens = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "secret": true,
	"apikey": true, "accesstoken": true, "refreshtoken": true, "idtoken": true,
	"authtoken": true, "bearertoken": true, "sessiontoken": true, "csrftoken": true,
	"privatekey": true, "clientsecret": true, "authorization": true,
	"cookie": true, "setcookie": true, "creditcard": true, "cardnumber": true,
	"cvv": true, "cvc": true, "ssn": true, "credential": true,
}

// Trailing tokens that indicate credentials when appearing as the final token of a key
// (e.g. api_token, oauth_token, github_token, db_pass, db_pwd, redis_auth), excluding LLM token counters.
var sensitiveTrailingTokens = map[string]bool{
	"token": true,
	"pass":  true,
	"pwd":   true,
	"auth":  true,
}

// Known LLM / billing token-count prefixes that must NOT be treated as secret tokens.
var llmTokenCountPrefixes = map[string]bool{
	"max": true, "min": true, "prompt": true, "completion": true, "total": true,
	"input": true, "output": true, "cached": true, "reasoning": true, "thought": true,
	"billable": true, "context": true, "budget": true, "num": true, "count": true,
	"used": true, "remaining": true, "limit": true, "avg": true, "average": true,
	"estimated": true, "billed": true, "free": true, "available": true,
}

// Adjacent token pairs (after identifier splitting & singularization) that denote sensitive credentials.
var sensitiveTokenPairs = map[[2]string]bool{
	{"api", "key"}:        true,
	{"api", "secret"}:     true,
	{"access", "token"}:   true,
	{"refresh", "token"}:  true,
	{"id", "token"}:       true,
	{"auth", "token"}:     true,
	{"auth", "key"}:       true,
	{"bearer", "token"}:   true,
	{"session", "token"}:  true,
	{"session", "id"}:     true,
	{"csrf", "token"}:     true,
	{"private", "key"}:    true,
	{"client", "secret"}:  true,
	{"set", "cookie"}:     true,
	{"credit", "card"}:    true,
	{"card", "number"}:    true,
	{"secret", "key"}:     true,
	{"secret", "id"}:      true,
	{"secret", "value"}:   true,
	{"ssh", "key"}:        true,
	{"signing", "key"}:    true,
	{"encryption", "key"}: true,
}

// Non-secret metadata suffixes: when a multi-token key ends with one of these tokens
// (e.g. password_updated_at, secret_name, authorization_status, credit_card_brand, cookie_policy),
// it describes metadata rather than a secret value.
var nonSecretMetaSuffixes = map[string]bool{
	"at": true, "time": true, "timestamp": true, "date": true,
	"count": true, "length": true, "len": true, "size": true,
	"status": true, "state": true, "type": true, "kind": true,
	"brand": true, "last4": true, "policy": true, "required": true,
	"verified": true, "enabled": true, "disabled": true, "expired": true,
	"expiry": true, "expires": true, "ttl": true, "name": true,
	"arn": true, "version": true, "updated": true, "created": true,
	"rotated": true, "hint": true, "scheme": true, "method": true,
	"mode": true, "scope": true, "scopes": true, "alg": true,
	"algorithm": true, "issuer": true, "audience": true, "format": true,
	"label": true, "description": true, "title": true, "country": true,
	"carrier": true, "limit": true, "used": true, "remaining": true,
}

// Exact tokens indicating a phone number field (token-level matching avoids "cancelled_at", "hotel_id", "telemetry_id").
var phoneExactTokens = map[string]bool{
	"phone": true, "mobile": true, "telephone": true, "cellphone": true,
	"tel": true, "sms": true, "whatsapp": true, "msisdn": true, "fax": true,
}

// JSON Schema metadata fields that may contain free-text descriptions or examples.
// Structural keywords (type, properties, required, enum, format, etc.) are NEVER redacted.
var schemaDocFields = map[string]bool{
	"description": true,
	"title":       true,
	"default":     true,
	"example":     true,
	"examples":    true,
	"$comment":    true,
}

// MatchGlob performs glob matching where '*' matches '/' as well (avoiding path.Match slash bypasses).
func MatchGlob(pattern, target string) bool {
	normPat := strings.ReplaceAll(pattern, "/", "\x1f")
	normTarget := strings.ReplaceAll(target, "/", "\x1f")
	ok, err := path.Match(normPat, normTarget)
	if err != nil {
		return pattern == target
	}
	return ok
}

// ValidateGlob checks glob syntax upfront so malformed patterns fail closed at startup.
func ValidateGlob(pattern string) error {
	normPat := strings.ReplaceAll(pattern, "/", "\x1f")
	_, err := path.Match(normPat, "")
	return err
}

// New initializes a Guard, validating all globs and creating a private 0700 owner-verified spill directory if spilling is active.
// Setting RedactSpilled automatically enables Redact so it never fails silently.
func New(cfg Config) (*Guard, error) {
	if cfg.RedactSpilled {
		cfg.Redact = true
	}
	for _, pat := range cfg.SpillAlways {
		if err := ValidateGlob(pat); err != nil {
			return nil, fmt.Errorf("invalid --spill-always pattern %q: %w", pat, err)
		}
	}
	g := &Guard{
		cfg:          cfg,
		spilledFiles: make(map[string]struct{}),
	}
	_, _ = rand.Read(g.salt[:])

	// Only initialize/chmod spill directory when spilling can actually trigger.
	needSpill := cfg.MaxInlineBytes > 0 || len(cfg.SpillAlways) > 0
	if needSpill {
		if g.cfg.SpillDir == "" {
			dir, err := os.MkdirTemp("", "mcpvfs-data-*")
			if err != nil {
				return nil, fmt.Errorf("create spill dir: %w", err)
			}
			if err := os.Chmod(dir, 0o700); err != nil {
				_ = os.RemoveAll(dir)
				return nil, fmt.Errorf("chmod spill dir: %w", err)
			}
			// Mark ownership (lock first, then marker) before the dir is
			// used, so a later mount can reap it if this process dies
			// without running Close. Any failure removes the half-made
			// dir rather than leaving an unmarked or half-marked one.
			lockFile, err := createSpillOwnerMark(dir, cfg.KeepSpillOnExit)
			if err != nil {
				_ = os.RemoveAll(dir)
				return nil, err
			}
			g.spillLock = lockFile
			g.cfg.SpillDir = dir
			g.managedSpill = true
		} else {
			absSpill, err := filepath.Abs(g.cfg.SpillDir)
			if err != nil {
				return nil, fmt.Errorf("resolve --spill-dir %q: %w", g.cfg.SpillDir, err)
			}
			g.cfg.SpillDir = absSpill
			if fi, err := os.Lstat(absSpill); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
					return nil, fmt.Errorf("refusing to use symlink or non-directory as --spill-dir: %s", absSpill)
				}
				if err := verifySpillDirOwner(absSpill, fi); err != nil {
					return nil, err
				}
			} else if os.IsNotExist(err) {
				if err := os.MkdirAll(absSpill, 0o700); err != nil {
					return nil, fmt.Errorf("create spill dir %q: %w", absSpill, err)
				}
				if fi, serr := os.Lstat(absSpill); serr == nil {
					if err := verifySpillDirOwner(absSpill, fi); err != nil {
						return nil, err
					}
				}
			} else {
				return nil, fmt.Errorf("stat spill dir %q: %w", absSpill, err)
			}
			if err := os.Chmod(absSpill, 0o700); err != nil {
				return nil, fmt.Errorf("chmod spill dir %q: %w", absSpill, err)
			}
		}
	}
	return g, nil
}

// SpillDir returns the active local spill directory (empty if spilling is disabled).
func (g *Guard) SpillDir() string {
	if g == nil {
		return ""
	}
	return g.cfg.SpillDir
}

// SpillActive reports whether spilling can actually trigger (either via MaxInlineBytes or SpillAlways).
func (g *Guard) SpillActive() bool {
	if g == nil || g.cfg.SpillDir == "" {
		return false
	}
	return g.cfg.MaxInlineBytes > 0 || len(g.cfg.SpillAlways) > 0
}

// RedactEnabled reports whether inline/resource redaction is active.
func (g *Guard) RedactEnabled() bool {
	return g != nil && g.cfg.Redact
}

// RedactSpilledEnabled reports whether spilled files are also redacted before hitting disk.
func (g *Guard) RedactSpilledEnabled() bool {
	return g != nil && g.cfg.Redact && g.cfg.RedactSpilled
}

// SanitizeURI strips userinfo credentials from ANY URI scheme via url.Parse,
// unescapes & redacts URL-encoded path segments, query parameters, and fragments when --redact is enabled.
func (g *Guard) SanitizeURI(rawURI string) string {
	out := rawURI
	if u, err := url.Parse(rawURI); err == nil {
		changed := false
		if u.User != nil {
			u.User = url.User("REDACTED")
			changed = true
		}
		if g.RedactEnabled() {
			if u.Path != "" {
				parts := strings.Split(u.Path, "/")
				pathChanged := false
				for i, p := range parts {
					if p == "" {
						continue
					}
					dec := p
					if un, uerr := url.PathUnescape(p); uerr == nil {
						dec = un
					}
					clean, hits := g.redactStringDepth(dec, 0)
					if hits > 0 {
						parts[i] = clean
						pathChanged = true
					}
				}
				if pathChanged {
					u.Path = strings.Join(parts, "/")
					u.RawPath = ""
					changed = true
				}
			}
			if u.RawQuery != "" {
				q, qChanged := g.sanitizeRawQuery(u.RawQuery)
				if qChanged {
					u.RawQuery = q
					changed = true
				}
			}
			if u.Fragment != "" {
				frag, fChanged := g.sanitizeFragment(u.Fragment)
				if fChanged {
					u.Fragment = frag
					u.RawFragment = ""
					changed = true
				}
			}
		}
		if changed {
			out = u.String()
		}
	}
	if g.RedactEnabled() {
		cleaned, _ := g.RedactBytes([]byte(out))
		return string(cleaned)
	}
	return out
}

func (g *Guard) sanitizeFragment(rawFrag string) (string, bool) {
	if strings.Contains(rawFrag, "=") {
		return g.sanitizeRawQuery(rawFrag)
	}
	dec := rawFrag
	if un, err := url.QueryUnescape(rawFrag); err == nil {
		dec = un
	}
	clean, hits := g.redactStringDepth(dec, 0)
	if hits > 0 {
		return clean, true
	}
	return rawFrag, false
}

func (g *Guard) sanitizeRawQuery(rawQuery string) (string, bool) {
	parts := strings.Split(rawQuery, "&")
	anyChanged := false
	for i, part := range parts {
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			decoded, err := url.QueryUnescape(part)
			if err != nil {
				decoded = part
			}
			clean, hits := g.redactStringDepth(decoded, 0)
			if hits > 0 {
				parts[i] = clean
				anyChanged = true
			}
			continue
		}
		rawK, rawV := part[:eq], part[eq+1:]
		k, err := url.QueryUnescape(rawK)
		if err != nil {
			k = rawK
		}
		v, err := url.QueryUnescape(rawV)
		if err != nil {
			v = rawV
		}
		cleanK, kh := g.redactStringDepth(k, 0)
		if isSensitiveKey(k) && v != "" && !reRedactedExact.MatchString(v) {
			parts[i] = cleanK + "=[REDACTED:SECRET]"
			anyChanged = true
			continue
		}
		if isPhoneKey(k) && isPlausiblePhoneString(v, false) {
			parts[i] = cleanK + "=[REDACTED:PHONE]"
			anyChanged = true
			continue
		}
		cleanV, vh := g.redactStringDepth(v, 0)
		if kh > 0 || vh > 0 {
			parts[i] = cleanK + "=" + cleanV
			anyChanged = true
		}
	}
	return strings.Join(parts, "&"), anyChanged
}

func (g *Guard) saltedSuffix(rawURI, seg string) string {
	h := sha256.New()
	_, _ = h.Write(g.salt[:])
	_, _ = h.Write([]byte(rawURI))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(seg))
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// RedactSegment redacts a URI path segment (after percent-decoding) when --redact is enabled
// and appends a per-process salted short hash whenever redaction occurs so distinct PII URIs
// (e.g. alice@ vs bob@) never collide onto the same VFS path.
func (g *Guard) RedactSegment(rawURI, seg string) string {
	if !g.RedactEnabled() || seg == "" {
		return seg
	}
	candidate := seg
	if unescaped, err := url.PathUnescape(seg); err == nil && unescaped != "" {
		candidate = unescaped
	}
	if strings.Contains(candidate, "%") {
		if unescaped, err := url.QueryUnescape(candidate); err == nil && unescaped != "" {
			candidate = unescaped
		}
	}
	out, hits := g.RedactBytes([]byte(candidate))
	if hits == 0 {
		return seg
	}
	return string(out) + "-" + g.saltedSuffix(rawURI, seg)
}

// RedactQuerySegment redacts a URI RawQuery or Fragment for VFS path segments,
// handling space-containing percent-encoded secret values (e.g. ?password=my%20secret%20phrase).
func (g *Guard) RedactQuerySegment(rawURI, rawQuery string) string {
	if !g.RedactEnabled() || rawQuery == "" {
		return rawQuery
	}
	cleaned, changed := g.sanitizeFragment(rawQuery)
	if !changed {
		return rawQuery
	}
	return cleaned + "-" + g.saltedSuffix(rawURI, rawQuery)
}

// Close marks the guard closed (rejecting new spills), waits for any in-flight spill writes to complete,
// and wipes spilled files unless KeepSpillOnExit is set.
func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()

	// Wait for any in-flight disk writes to finish before wiping files/directory.
	g.spillWG.Wait()

	g.mu.Lock()
	if g.cfg.KeepSpillOnExit {
		g.mu.Unlock()
		// Directory and marker stay (marker says keep_spill, so the
		// reaper skips it forever); only the lock is released.
		g.releaseSpillLock()
		return nil
	}
	files := make([]string, 0, len(g.spilledFiles))
	for f := range g.spilledFiles {
		files = append(files, f)
	}
	g.spilledFiles = make(map[string]struct{})
	g.spilledBytes = 0
	g.mu.Unlock()

	for _, f := range files {
		_ = os.Remove(f)
	}
	if g.managedSpill && g.cfg.SpillDir != "" {
		// Remove the directory while still holding the lock, then
		// release it: a concurrent reaper either sees the lock held
		// (skip) or the directory already gone.
		err := os.RemoveAll(g.cfg.SpillDir)
		g.releaseSpillLock()
		return err
	}
	g.releaseSpillLock()
	return nil
}

// releaseSpillLock unlocks and closes the managed spill owner lock, if
// any. Safe to call more than once.
func (g *Guard) releaseSpillLock() {
	g.mu.Lock()
	lockFile := g.spillLock
	g.spillLock = nil
	g.mu.Unlock()
	if lockFile != nil {
		_ = unlockSpillFile(lockFile)
		_ = lockFile.Close()
	}
}

// RedactSchema redacts documentation/example/default metadata inside a JSON Schema
// (`description`, `title`, `default`, `example`, `examples`, `$comment`), preserving all
// structural keywords (`type`, `properties` keys, `required`, `enum`, `format`).
// Structured `default`/`example`/`examples` objects are redacted via full redactValue().
func (g *Guard) RedactSchema(raw json.RawMessage) json.RawMessage {
	if g == nil || !g.cfg.Redact || len(raw) == 0 {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return raw
	}
	cleaned := g.redactSchemaNode(parsed, false)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cleaned); err != nil {
		return raw
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func (g *Guard) redactSchemaNode(v any, inDocField bool) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			if k == "properties" || k == "$defs" || k == "definitions" {
				if props, ok := elem.(map[string]any); ok {
					cleanProps := make(map[string]any, len(props))
					for pk, pv := range props {
						cleanProps[pk] = g.redactSchemaNode(pv, false)
					}
					out[k] = cleanProps
					continue
				}
			}
			// Structured example/default values may contain nested objects with sensitive keys
			// like {"password": "hunter2"} — run full structured redactValue on them!
			if k == "default" || k == "example" || k == "examples" {
				dummy := 0
				out[k] = g.redactValue(elem, "", false, 0, &dummy)
				continue
			}
			out[k] = g.redactSchemaNode(elem, inDocField || schemaDocFields[k])
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = g.redactSchemaNode(elem, inDocField)
		}
		return out
	case string:
		if inDocField {
			clean, _ := g.redactPlainText(val)
			return clean
		}
		return val
	default:
		return v
	}
}

// RedactPayload safely redacts either structured JSON (preserving valid JSON syntax and HTML chars)
// or plain text bytes (including prefixed error messages with embedded JSON and NDJSON).
func (g *Guard) RedactPayload(in []byte, isJSON bool) ([]byte, int) {
	if g == nil || !g.cfg.Redact || len(in) == 0 {
		return in, 0
	}
	if isJSON {
		if out, n, ok := g.RedactJSON(in); ok {
			return out, n
		}
		out, n := g.RedactBytes(in)
		// Plain-text fallback can repair invalid JSON into valid JSON
		// (e.g. a NUL inside a string value redacted to a placeholder).
		// Canonicalize that result now so a second JSON-mode pass does
		// not reformat it, keeping redaction idempotent.
		if json.Valid(out) {
			if canon, cn, ok := g.RedactJSON(out); ok {
				return canon, n + cn
			}
		}
		return out, n
	}
	return g.RedactBytes(in)
}

// RedactJSON parses raw JSON with json.Number preservation, recursively redacts sensitive keys
// (including nested arrays/objects), strings (including nested JSON strings and embedded base64 text blobs/data),
// and matching numeric values into valid JSON strings, and re-serializes cleanly without escaping <, >, &.
func (g *Guard) RedactJSON(raw []byte) ([]byte, int, bool) {
	return g.redactJSONDepth(raw, 0)
}

func (g *Guard) redactJSONDepth(raw []byte, depth int) ([]byte, int, bool) {
	if g == nil || !g.cfg.Redact || len(raw) == 0 || depth > 4 {
		return raw, 0, true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return nil, 0, false
	}
	// Reject anything after the first JSON value other than JSON whitespace.
	// A second Decode is not enough: it errors on non-JSON trailing content
	// (e.g. `{"a":1} garbage`), and treating that error as "no extra content"
	// would silently truncate the tail. Returning ok=false lets callers fall
	// back to plain-text redaction over the whole input instead.
	if rest := bytes.Trim(raw[dec.InputOffset():], " \t\r\n"); len(rest) > 0 {
		return nil, 0, false
	}

	total := 0
	cleaned := g.redactValue(parsed, "", false, depth, &total)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(cleaned); err != nil {
		return nil, 0, false
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), total, true
}

func (g *Guard) redactValue(v any, parentKey string, underSensitiveKey bool, depth int, total *int) any {
	switch val := v.(type) {
	case map[string]any:
		origKeys := make([]string, 0, len(val))
		for k := range val {
			origKeys = append(origKeys, k)
		}
		sort.Strings(origKeys)

		_, hasURI := val["uri"]
		mimeVal, hasMime := val["mimeType"].(string)
		_, hasType := val["type"]
		isEncodedBlock := hasURI || hasMime || hasType

		out := make(map[string]any, len(val))
		for _, k := range origKeys {
			elem := val[k]
			cleanKey, keyHits := g.redactStringDepth(k, depth)
			*total += keyHits
			finalKey := cleanKey
			if _, exists := out[finalKey]; exists {
				for suffix := 2; ; suffix++ {
					cand := fmt.Sprintf("%s#%d", cleanKey, suffix)
					if _, exists := out[cand]; !exists {
						finalKey = cand
						break
					}
				}
			}
			// Decode & redact text-like base64 payloads inside MCP `blob` and `data` content blocks.
			if isEncodedBlock && (k == "blob" || k == "data") {
				if b64, ok := elem.(string); ok && len(b64) >= 8 {
					if redactedB64, hits, changed := g.redactBase64Blob(b64, mimeVal, depth); changed {
						*total += hits
						out[finalKey] = redactedB64
						continue
					}
				}
			}
			childSensitive := underSensitiveKey || isSensitiveKey(k)
			out[finalKey] = g.redactValue(elem, k, childSensitive, depth, total)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = g.redactValue(elem, parentKey, underSensitiveKey, depth, total)
		}
		return out
	case string:
		if underSensitiveKey && val != "" {
			if !reRedactedExact.MatchString(val) {
				*total++
				return "[REDACTED:SECRET]"
			}
			return val
		}
		if isPhoneKey(parentKey) && val != "" && !reRedactedExact.MatchString(val) && isPlausiblePhoneString(val, false) {
			*total++
			return "[REDACTED:PHONE]"
		}
		clean, hits := g.redactStringDepth(val, depth)
		*total += hits
		return clean
	case json.Number:
		if underSensitiveKey {
			*total++
			return "[REDACTED:SECRET]"
		}
		s := val.String()
		if isPlausibleCardNumber(s) {
			*total++
			return "[REDACTED:CARD]"
		}
		if isPhoneKey(parentKey) && isPlausiblePhoneString(s, true) {
			*total++
			return "[REDACTED:PHONE]"
		}
		// Apply custom --redact-pattern rules to JSON numbers too.
		if len(g.cfg.CustomPatterns) > 0 {
			for _, rule := range g.cfg.CustomPatterns {
				if rule.Regex.MatchString(s) {
					*total++
					return "[REDACTED:" + rule.Name + "]"
				}
			}
		}
		return val
	default:
		return v
	}
}

func isPlausiblePhoneString(s string, isNumber bool) bool {
	trimmed := strings.TrimSpace(s)
	if !rePhoneDigits.MatchString(trimmed) {
		return false
	}
	if reISODate.MatchString(trimmed) {
		return false
	}
	digits := 0
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] >= '0' && trimmed[i] <= '9' {
			digits++
		}
	}
	if digits < 7 || digits > 15 {
		return false
	}
	if isNumber && digits == 10 && trimmed[0] == '1' && trimmed[1] >= '6' && trimmed[1] <= '9' {
		return false
	}
	return true
}

// IsTextLikeBytes reports whether raw bytes appear to be text rather than a binary format
// (PNG, JPEG, PDF, ZIP, GZIP, ELF, audio/video/image MIME), avoiding binary corruption during redaction.
func IsTextLikeBytes(b []byte, mimeType string) bool {
	if len(b) == 0 {
		return false
	}
	mt := strings.ToLower(strings.TrimSpace(mimeType))
	// Only skip unambiguously binary MIME types; generic "application/octet-stream" falls through
	// to magic-header and UTF-8/NUL content sniffing so .env/.pem/.log files are still redacted.
	for _, binPrefix := range []string{"image/", "video/", "audio/", "font/", "application/pdf", "application/zip", "application/gzip", "application/wasm"} {
		if strings.HasPrefix(mt, binPrefix) {
			return false
		}
	}
	for _, magic := range [][]byte{
		{0x89, 'P', 'N', 'G'},
		{0xff, 0xd8, 0xff},
		[]byte("GIF8"),
		[]byte("%PDF-"),
		{'P', 'K', 0x03, 0x04},
		{0x1f, 0x8b},
		{0x7f, 'E', 'L', 'F'},
	} {
		if bytes.HasPrefix(b, magic) {
			return false
		}
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	if utf8.Valid(b) {
		return true
	}
	// Allow text-like Latin-1 / logs / payloads with stray non-UTF-8 bytes (prevents 0xff prefix bypass).
	printable := 0
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7e) || c >= 0xa0 {
			printable++
		}
	}
	return printable*100 >= len(b)*70
}

func (g *Guard) redactBase64Blob(b64, mimeType string, depth int) (string, int, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, b64)
	if len(compact) < 8 {
		return "", 0, false
	}
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		decoded, err = enc.DecodeString(compact)
		if err == nil && len(decoded) > 0 {
			break
		}
	}
	if err != nil || !IsTextLikeBytes(decoded, mimeType) {
		return "", 0, false
	}
	clean, hits := g.redactStringDepth(string(decoded), depth+1)
	if hits == 0 {
		return "", 0, false
	}
	return base64.StdEncoding.EncodeToString([]byte(clean)), hits, true
}

func splitIdentifierTokens(name string) []string {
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

func singularizeToken(tok string) string {
	if len(tok) > 3 && strings.HasSuffix(tok, "s") && !strings.HasSuffix(tok, "ss") {
		return tok[:len(tok)-1]
	}
	return tok
}

// forEachIdentifierToken yields the lowercased identifier tokens of name,
// with the same splitting rules as splitIdentifierTokens. ASCII names (the
// overwhelmingly common case for JSON keys) are scanned in place: tokens
// without uppercase letters are substrings of the input, so classification
// allocates nothing. Non-ASCII names fall back to splitIdentifierTokens,
// preserving the original unicode behavior exactly.
func forEachIdentifierToken(name string, fn func(tok string)) {
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			for _, tok := range splitIdentifierTokens(name) {
				fn(tok)
			}
			return
		}
	}
	isUpper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLower := func(c byte) bool { return c >= 'a' && c <= 'z' }
	start := -1
	hasUpper := false
	flush := func(end int) {
		tok := name[start:end]
		if hasUpper {
			tok = strings.ToLower(tok)
		}
		fn(tok)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isLower(c) && !isUpper(c) && !(c >= '0' && c <= '9') {
			if start >= 0 {
				flush(i)
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
			hasUpper = isUpper(c)
			continue
		}
		if isUpper(c) {
			prev := name[i-1]
			nextIsLower := i+1 < len(name) && isLower(name[i+1])
			if isLower(prev) || (isUpper(prev) && nextIsLower) {
				flush(i)
				start = i
				hasUpper = true
				continue
			}
			hasUpper = true
		}
	}
	if start >= 0 {
		flush(len(name))
	}
}

func isSensitiveKey(k string) bool {
	count := 0
	var last, secondLast, prevSing string
	singleHit, pairHit := false, false
	forEachIdentifierToken(k, func(tok string) {
		count++
		secondLast = last
		last = tok
		sing := singularizeToken(tok)
		if sensitiveSingleTokens[tok] || sensitiveSingleTokens[sing] {
			singleHit = true
		}
		if count > 1 && sensitiveTokenPairs[[2]string{prevSing, sing}] {
			pairHit = true
		}
		prevSing = sing
	})
	if count == 0 {
		return false
	}
	lastSing := singularizeToken(last)

	// Multi-token metadata keys like password_updated_at, secret_name, authorization_status,
	// credit_card_brand, cookie_policy are metadata rather than secret values.
	if count >= 2 && nonSecretMetaSuffixes[last] {
		return false
	}
	// Exclude LLM token counters (max_tokens, prompt_tokens, completion_tokens, total_tokens, etc.).
	if count >= 2 && lastSing == "token" && llmTokenCountPrefixes[secondLast] {
		return false
	}
	// Trailing credential token (token, pass, pwd, auth) catches api_token, oauth_token, github_token,
	// db_pass, db_pwd, redis_auth, proxy_auth, as well as bare token/pass/pwd/auth.
	if sensitiveTrailingTokens[lastSing] {
		return true
	}
	return singleHit || pairHit
}

func isPhoneKey(k string) bool {
	count := 0
	var last, prev string
	phoneHit, cellPair := false, false
	forEachIdentifierToken(k, func(tok string) {
		count++
		last = tok
		if phoneExactTokens[tok] || phoneExactTokens[singularizeToken(tok)] {
			phoneHit = true
		}
		if prev == "cell" && (tok == "phone" || tok == "number" || tok == "num") {
			cellPair = true
		}
		prev = tok
	})
	if count == 0 {
		return false
	}
	if count >= 2 && (nonSecretMetaSuffixes[last] || last == "code") {
		return false
	}
	return phoneHit || cellPair
}

// RedactBytes masks secrets and PII in plain text bytes when enabled.
func (g *Guard) RedactBytes(in []byte) ([]byte, int) {
	if g == nil || !g.cfg.Redact || len(in) == 0 {
		return in, 0
	}
	out, count := g.redactStringDepth(string(in), 0)
	return []byte(out), count
}

func (g *Guard) redactStringDepth(s string, depth int) (string, int) {
	// 1. Direct JSON object/array string (common in MCP content[].text and isError).
	// Always return immediately when JSON parsing succeeds (even if n == 0!) so we NEVER fall
	// through to plain-text regexes that could corrupt bare numeric JSON fields into invalid JSON.
	trimmed := strings.TrimSpace(s)
	if depth < 3 && len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
		if out, n, ok := g.redactJSONDepth([]byte(trimmed), depth+1); ok {
			if n > 0 {
				return string(out), n
			}
			return s, 0
		}
	}

	// 2. Multi-line NDJSON / mixed log lines containing JSON objects/arrays.
	if depth < 3 && strings.Contains(s, "\n") && (strings.Contains(s, "{") || strings.Contains(s, "[")) {
		work := s
		pemHits := 0
		if strings.Contains(work, "PRIVATE KEY") {
			work = rePrivateKey.ReplaceAllStringFunc(work, func(_ string) string {
				pemHits++
				return "[REDACTED:PRIVATE_KEY]"
			})
			work = reTruncatedPrivateKey.ReplaceAllStringFunc(work, func(_ string) string {
				pemHits++
				return "[REDACTED:PRIVATE_KEY]"
			})
		}
		lines := strings.Split(work, "\n")
		anyJSONLine := false
		total := pemHits
		for i, line := range lines {
			lt := strings.TrimSpace(line)
			if len(lt) >= 2 && (lt[0] == '{' || lt[0] == '[') && json.Valid([]byte(lt)) {
				if out, n, ok := g.redactJSONDepth([]byte(lt), depth+1); ok {
					anyJSONLine = true
					if n > 0 {
						lines[i] = string(out)
						total += n
					}
					continue
				}
			}
			if embedded, en, found := g.redactEmbeddedJSONSpans(line, depth); found {
				anyJSONLine = true
				lines[i] = embedded
				total += en
				continue
			}
			clean, n := g.redactPlainText(line)
			lines[i] = clean
			total += n
		}
		if anyJSONLine {
			return strings.Join(lines, "\n"), total
		}
	}

	// 3. Single-line text containing one or more embedded JSON objects/arrays
	// (e.g. `http 500: {} details: {"passwords":["hunter2"]}`, `Error = {...}`, `INFO {...}`, `failed ({...})`).
	if depth < 3 {
		if out, n, found := g.redactEmbeddedJSONSpans(s, depth); found {
			return out, n
		}
	}

	return g.redactPlainText(s)
}

// redactEmbeddedJSONSpans iteratively parses and redacts ALL valid embedded JSON
// objects/arrays in s so multiple spans in one message never bypass structured JSON redaction.
func (g *Guard) redactEmbeddedJSONSpans(s string, depth int) (string, int, bool) {
	var b strings.Builder
	cursor := 0
	total := 0
	found := false

	for cursor < len(s) {
		relStart, relEnd, ok := findEmbeddedJSONSpan(s[cursor:])
		if !ok {
			break
		}
		start := cursor + relStart
		end := cursor + relEnd
		cleanMid, mn, mok := g.redactJSONDepth([]byte(s[start:end]), depth+1)
		if !mok {
			cursor = start + 1
			continue
		}
		found = true
		cleanPrefix, pn := g.redactPlainText(s[cursor:start])
		b.WriteString(cleanPrefix)
		if mn == 0 {
			// Nothing redacted inside the span: keep the original text
			// instead of the re-serialized form, so formatting (and
			// duplicate keys) survive and redaction stays idempotent
			// even when a previous plain-text pass repaired invalid
			// JSON into a valid embedded span.
			b.WriteString(s[start:end])
		} else {
			b.Write(cleanMid)
		}
		total += pn + mn
		cursor = end
	}
	if !found {
		return s, 0, false
	}
	if cursor < len(s) {
		cleanTail, tn := g.redactPlainText(s[cursor:])
		b.WriteString(cleanTail)
		total += tn
	}
	return b.String(), total, true
}

// findEmbeddedJSONSpan finds the first valid embedded JSON object/array starting at a natural
// delimiter (start of string, whitespace, ':', '=', '(', '[', ',').
func findEmbeddedJSONSpan(s string) (start, end int, ok bool) {
	for i := 0; i < len(s)-1; i++ {
		if s[i] != '{' && s[i] != '[' {
			continue
		}
		if i > 0 {
			prev := s[i-1]
			if prev != ':' && prev != '=' && prev != ' ' && prev != '\t' && prev != '(' && prev != '[' && prev != ',' {
				continue
			}
		}
		dec := json.NewDecoder(strings.NewReader(s[i:]))
		var tmp any
		if err := dec.Decode(&tmp); err == nil {
			consumed := int(dec.InputOffset())
			if consumed >= 2 && i+consumed <= len(s) {
				return i, i + consumed, true
			}
		}
	}
	return 0, 0, false
}

func (g *Guard) redactPlainText(s string) (string, int) {
	// Prescreen: skip rules whose necessary conditions are absent (see
	// redact_fastpath.go for the per-rule argument). Custom patterns and
	// non-ASCII input always run the full rule set, as before.
	full := len(g.cfg.CustomPatterns) > 0
	var pre redactPrescreen
	if !full {
		pre = prescreenRedact(s)
		full = pre.fallbackToFull
	}
	run := func(flag uint32) bool { return full || pre.flags&flag != 0 }

	total := 0
	apply := func(re *regexp.Regexp, fn func(s string, idx []int) (string, bool)) {
		var n int
		s, n = replaceRuleMatches(s, re, fn)
		total += n
	}
	replace := func(re *regexp.Regexp, tag string) {
		apply(re, func(string, []int) (string, bool) { return tag, true })
	}
	replaceWithPrefix := func(re *regexp.Regexp, tag string) {
		apply(re, func(s string, idx []int) (string, bool) {
			return matchGroup(s, idx, 1) + tag, true
		})
	}

	if run(prescreenPrivateKey) {
		replace(rePrivateKey, "[REDACTED:PRIVATE_KEY]")
		replace(reTruncatedPrivateKey, "[REDACTED:PRIVATE_KEY]")
	}
	if run(prescreenJWT) {
		replaceWithPrefix(reJWT, "[REDACTED:JWT]")
	}
	if run(prescreenAPIKey) {
		replaceWithPrefix(reAPIKey, "[REDACTED:SECRET]")
	}
	if run(prescreenCredURL) {
		apply(reCredURL, func(s string, idx []int) (string, bool) {
			match := s[idx[0]:idx[1]]
			if i := strings.Index(match, "://"); i != -1 {
				return match[:i+3] + "[REDACTED:CREDENTIALS]@", true
			}
			return "[REDACTED:CRED_URL]", true
		})
	}
	if full || (pre.flags&prescreenOpaqueCred != 0 && pre.hasColon) {
		apply(reOpaqueCred, func(s string, idx []int) (string, bool) {
			return matchGroup(s, idx, 1) + ":[REDACTED:CREDENTIALS]@", true
		})
	}
	if full || (pre.flags&prescreenCookieHeader != 0 && pre.hasColon) {
		apply(reCookieHeader, func(s string, idx []int) (string, bool) {
			if reRedactedExact.MatchString(strings.TrimSpace(matchGroup(s, idx, 2))) {
				return "", false
			}
			return matchGroup(s, idx, 1) + "[REDACTED:SECRET]", true
		})
	}
	if full || (pre.flags&prescreenAuthHeaderKV != 0 && pre.hasColon) {
		apply(reAuthHeaderKV, func(s string, idx []int) (string, bool) {
			if reRedactedExact.MatchString(strings.TrimSpace(matchGroup(s, idx, 3))) {
				return "", false
			}
			return matchGroup(s, idx, 1) + "[REDACTED:TOKEN]", true
		})
	}
	if run(prescreenAuthHeader) {
		apply(reAuthHeader, func(s string, idx []int) (string, bool) {
			// The match starts with the scheme word; the first field is
			// the run up to the first whitespace, as strings.Fields
			// would return for this shape.
			match := s[idx[0]:idx[1]]
			word := match
			for i := 0; i < len(match); i++ {
				if c := match[i]; c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r' {
					word = match[:i]
					break
				}
			}
			if word == "" {
				return "[REDACTED:TOKEN]", true
			}
			return word + " [REDACTED:TOKEN]", true
		})
	}
	if full || pre.hasEscapedQ {
		apply(reEscapedKV, func(s string, idx []int) (string, bool) {
			if !isSensitiveKey(matchGroup(s, idx, 2)) || reRedactedExact.MatchString(matchGroup(s, idx, 4)) {
				return "", false
			}
			return matchGroup(s, idx, 1) + matchGroup(s, idx, 2) + matchGroup(s, idx, 3) +
				"[REDACTED:SECRET]" + matchGroup(s, idx, 5), true
		})
	}
	// Handle truncated/malformed JSON arrays under sensitive keys (e.g. `"passwords": ["s3cr3t", "p2"`).
	// The historical count is the inner quoted-string redactions only, so
	// this rule bypasses apply (which counts outer matches) and accumulates
	// inner hits separately.
	if full || (pre.hasQuote && pre.hasColon && pre.hasBracket) {
		innerTotal := 0
		s, _ = replaceRuleMatches(s, reTruncatedArrayKV, func(s string, idx []int) (string, bool) {
			if !isSensitiveKey(matchGroup(s, idx, 2)) {
				return "", false
			}
			inner, innerHits := replaceRuleMatches(matchGroup(s, idx, 3), reQuotedString,
				func(qs string, qidx []int) (string, bool) {
					if reRedactedExact.MatchString(matchGroup(qs, qidx, 1)) {
						return "", false
					}
					return `"[REDACTED:SECRET]"`, true
				})
			innerTotal += innerHits
			trailing := ""
			if idx[1] > idx[0] && s[idx[1]-1] == ']' {
				trailing = "]"
			}
			return matchGroup(s, idx, 1) + inner + trailing, true
		})
		total += innerTotal
	}
	if full || (pre.flags&prescreenInlineKV != 0 && pre.hasColonOrEq) {
		inlineFn := func(s string, idx []int) (string, bool) {
			if !isSensitiveKey(matchGroup(s, idx, 2)) {
				return "", false
			}
			val := matchGroup(s, idx, 4)
			quote := ""
			if val != "" {
				quote = `"`
			} else if matchGroup(s, idx, 5) != "" {
				val = matchGroup(s, idx, 5)
				quote = `'`
			} else {
				val = matchGroup(s, idx, 6)
			}
			if reRedactedExact.MatchString(val) {
				return "", false
			}
			return matchGroup(s, idx, 1) + matchGroup(s, idx, 2) + matchGroup(s, idx, 3) +
				quote + "[REDACTED:SECRET]" + quote, true
		}
		if !full && len(s) >= kvAnchorMinLen {
			var n int
			s, n = replaceKVCandidates(s, reInlineKVAnchored, scanKVCandidates(s, inlineKVNeedles), inlineFn)
			total += n
		} else {
			apply(reInlineKV, inlineFn)
		}
	}
	if full || (pre.flags&prescreenPhoneKV != 0 && pre.hasColonOrEq) {
		phoneFn := func(s string, idx []int) (string, bool) {
			if !isPhoneKey(matchGroup(s, idx, 2)) {
				return "", false
			}
			val := matchGroup(s, idx, 4)
			quote := ""
			isNum := false
			if val != "" {
				quote = `"`
			} else if matchGroup(s, idx, 5) != "" {
				val = matchGroup(s, idx, 5)
				quote = `'`
			} else {
				val = matchGroup(s, idx, 6)
				isNum = true
			}
			if !isPlausiblePhoneString(val, isNum) {
				return "", false
			}
			return matchGroup(s, idx, 1) + matchGroup(s, idx, 2) + matchGroup(s, idx, 3) +
				quote + "[REDACTED:PHONE]" + quote, true
		}
		if !full && len(s) >= kvAnchorMinLen {
			var n int
			s, n = replaceKVCandidates(s, rePhoneKVAnchored, scanKVCandidates(s, phoneKVNeedles), phoneFn)
			total += n
		} else {
			apply(rePhoneKV, phoneFn)
		}
	}
	if full || pre.hasAt {
		replace(reEmail, "[REDACTED:EMAIL]")
	}
	if full || (pre.hasDash && pre.digitCount >= 9) {
		replace(reSSN, "[REDACTED:SSN]")
	}
	if full || pre.digitCount >= 10 {
		replace(rePhone, "[REDACTED:PHONE]")
	}
	if full || pre.digitCount >= 13 {
		apply(reCardCand, func(s string, idx []int) (string, bool) {
			if isPlausibleCardNumber(s[idx[0]:idx[1]]) {
				return "[REDACTED:CARD]", true
			}
			return "", false
		})
	}

	for _, rule := range g.cfg.CustomPatterns {
		tag := "[REDACTED:" + rule.Name + "]"
		s = rule.Regex.ReplaceAllStringFunc(s, func(_ string) string {
			total++
			return tag
		})
	}

	return s, total
}

// isPlausibleCardNumber checks BOTH valid payment-card IIN/BIN prefix+length AND Luhn checksum
// so 13-digit Unix millisecond timestamps (17...) and arbitrary numeric IDs are never corrupted.
func isPlausibleCardNumber(s string) bool {
	digits := make([]byte, 0, 19)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, c)
		}
	}
	n := len(digits)
	if n < 13 || n > 19 {
		return false
	}
	num := string(digits)
	validIIN := false
	switch {
	case digits[0] == '4' && (n == 13 || n == 16 || n == 19):
		validIIN = true
	case n == 16 && ((num[:2] >= "51" && num[:2] <= "55") || (num[:4] >= "2221" && num[:4] <= "2720")):
		validIIN = true
	case n == 15 && (num[:2] == "34" || num[:2] == "37"):
		validIIN = true
	case (n == 16 || n == 19) && (num[:4] == "6011" || num[:2] == "65" || (num[:3] >= "644" && num[:3] <= "649")):
		validIIN = true
	case (n >= 16 && n <= 19) && num[:2] == "62":
		validIIN = true
	case n == 16 && (num[:4] >= "3528" && num[:4] <= "3589"):
		validIIN = true
	}
	if !validIIN {
		return false
	}
	return isValidLuhnDigits(digits)
}

func isValidLuhnDigits(digits []byte) bool {
	sum := 0
	dbl := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if dbl {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		dbl = !dbl
	}
	return sum%10 == 0
}

// ShouldSpill returns true if the tool output should be spilled to local disk instead of returned inline.
func (g *Guard) ShouldSpill(server, tool string, payloadLen int) bool {
	if g == nil || g.cfg.SpillDir == "" {
		return false
	}
	qualified := server + ":" + tool
	for _, pat := range g.cfg.SpillAlways {
		if MatchGlob(pat, tool) || MatchGlob(pat, qualified) {
			return true
		}
	}
	return g.cfg.MaxInlineBytes > 0 && payloadLen > g.cfg.MaxInlineBytes
}

// Spill writes payload bytes (redacted when RedactSpilled is enabled) to a newly created 0600 file
// using O_EXCL inside SpillDir without holding g.mu during disk I/O, atomically reserving quota upfront.
func (g *Guard) Spill(server, tool string, payload []byte, isJSON bool) (SpillReceipt, error) {
	redactedCount := 0
	toWrite := payload
	if g.cfg.Redact && g.cfg.RedactSpilled {
		toWrite, redactedCount = g.RedactPayload(payload, isJSON)
	}

	ext := ".txt"
	if isJSON {
		ext = ".json"
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	safeTool := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, tool)
	if len(safeTool) > 64 {
		safeTool = safeTool[:64]
	}
	if safeTool == "" {
		safeTool = "tool"
	}
	filename := fmt.Sprintf("%s-%s%s", safeTool, hex.EncodeToString(rnd[:]), ext)
	fullPath := filepath.Join(g.cfg.SpillDir, filename)
	writeSize := int64(len(toWrite))

	// Atomically reserve spill quota under g.mu BEFORE disk I/O (eliminates quota TOCTOU).
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return SpillReceipt{}, errors.New("mcpvfs is shutting down; refusing new spill write")
	}
	if len(g.spilledFiles)+g.reservedFiles >= maxSpillFiles || g.spilledBytes+g.reservedBytes+writeSize > maxSpillTotalBytes {
		g.mu.Unlock()
		return SpillReceipt{}, fmt.Errorf("spill quota exceeded (files=%d/%d, bytes=%d/%d)", len(g.spilledFiles)+g.reservedFiles, maxSpillFiles, g.spilledBytes+g.reservedBytes, maxSpillTotalBytes)
	}
	g.reservedFiles++
	g.reservedBytes += writeSize
	g.spillWG.Add(1)
	g.mu.Unlock()
	defer g.spillWG.Done()

	releaseReservation := func() {
		g.mu.Lock()
		g.reservedFiles--
		g.reservedBytes -= writeSize
		g.mu.Unlock()
	}

	f, err := os.OpenFile(fullPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		releaseReservation()
		return SpillReceipt{}, fmt.Errorf("create spilled payload: %w", err)
	}
	_, werr := f.Write(toWrite)
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(fullPath)
		releaseReservation()
		return SpillReceipt{}, fmt.Errorf("write spilled payload: %w", werr)
	}
	if cerr != nil {
		_ = os.Remove(fullPath)
		releaseReservation()
		return SpillReceipt{}, fmt.Errorf("close spilled payload: %w", cerr)
	}

	g.mu.Lock()
	g.reservedFiles--
	g.reservedBytes -= writeSize
	if g.closed {
		g.mu.Unlock()
		_ = os.Remove(fullPath)
		return SpillReceipt{}, errors.New("mcpvfs is shutting down; refusing new spill write")
	}
	g.spilledFiles[fullPath] = struct{}{}
	g.spilledBytes += writeSize
	g.mu.Unlock()

	records, keys := inspectJSONShape(toWrite)
	if g.cfg.Redact && len(keys) > 0 {
		for i, k := range keys {
			cleanKey, _ := g.redactStringDepth(k, 0)
			keys[i] = cleanKey
		}
	}
	hint := "Raw data kept on local disk out of LLM context. Process locally with jq/python3 and print only aggregated results."
	if g.cfg.Redact && g.cfg.RedactSpilled {
		hint = "Redacted payload kept on local disk out of LLM context. Process locally with jq/python3 and print only aggregated results."
	}
	return SpillReceipt{
		Spilled:  true,
		File:     fullPath,
		Bytes:    len(toWrite),
		Records:  records,
		Keys:     keys,
		Redacted: redactedCount,
		Hint:     hint,
	}, nil
}

func inspectJSONShape(raw []byte) (records *int, keys []string) {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, nil
	}
	switch v := parsed.(type) {
	case []any:
		n := len(v)
		records = &n
		keySet := map[string]bool{}
		limit := len(v)
		if limit > 10 {
			limit = 10
		}
		for i := 0; i < limit; i++ {
			if obj, ok := v[i].(map[string]any); ok {
				for k := range obj {
					keySet[k] = true
				}
			}
		}
		keys = sortedKeys(keySet)
	case map[string]any:
		keySet := map[string]bool{}
		for k := range v {
			keySet[k] = true
		}
		keys = sortedKeys(keySet)
	}
	return records, keys
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}
