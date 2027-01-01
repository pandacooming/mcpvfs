package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
)

// MCPConfigFile matches the standard Claude Desktop / Claude Code / Cursor mcp.json format.
type MCPConfigFile struct {
	MCPServers map[string]struct {
		Type     string            `json:"type,omitempty"`
		Command  string            `json:"command,omitempty"`
		Args     []string          `json:"args,omitempty"`
		Env      map[string]string `json:"env,omitempty"`
		URL      string            `json:"url,omitempty"`
		Headers  map[string]string `json:"headers,omitempty"`
		Disabled bool              `json:"disabled,omitempty"`
	} `json:"mcpServers"`
}

// DefaultConfigPaths returns well-known local MCP client config files on macOS/Linux.
func DefaultConfigPaths(source string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	switch source {
	case "claude", "claude-code":
		return []string{
			filepath.Join(home, ".claude.json"),
			filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
			filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		}, nil
	case "cursor":
		return []string{
			filepath.Join(home, ".cursor", "mcp.json"),
		}, nil
	case "auto":
		return []string{
			filepath.Join(home, ".claude.json"),
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
			filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		}, nil
	default:
		return []string{source}, nil
	}
}

// LoadFromFile loads ServerSpecs from a standard mcp.json file.
//
// For each enabled server, the optional type field is validated first, then
// ${VAR} / ${VAR:-default} placeholders are expanded from the host
// environment in the fields of the selected transport only: url and headers
// values for HTTP, command, args, and env values for stdio. Fields of the
// unselected transport (for example command when url wins, or headers on a
// stdio server) are not expanded, so an undefined variable or malformed
// placeholder there cannot fail the load. Disabled servers are skipped
// entirely: neither validated nor expanded. Expanded values are never
// included in error messages, which name only the server, the field, and
// the variable or type involved.
func LoadFromFile(path string) ([]mcpclient.ServerSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg MCPConfigFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	names := make([]string, 0, len(cfg.MCPServers))
	for name := range cfg.MCPServers {
		names = append(names, name)
	}
	sort.Strings(names)

	var specs []mcpclient.ServerSpec
	for _, name := range names {
		s := cfg.MCPServers[name]
		if s.Disabled {
			continue
		}
		serverType, err := validateType(name, s.Type, s.Command, s.URL)
		if err != nil {
			return nil, err
		}

		// Only the selected transport's fields are expanded. The closures
		// below are invoked solely for the transport that is finally used,
		// so placeholders in the other transport's fields are never looked
		// up and cannot fail the load.
		loadStdio := func() (mcpclient.ServerSpec, error) {
			command, err := expandField(name, "command", s.Command, os.LookupEnv)
			if err != nil {
				return mcpclient.ServerSpec{}, err
			}
			var args []string
			for i, arg := range s.Args {
				expanded, err := expandField(name, fmt.Sprintf("args[%d]", i), arg, os.LookupEnv)
				if err != nil {
					return mcpclient.ServerSpec{}, err
				}
				args = append(args, expanded)
			}
			env, err := expandMap(name, "env", s.Env, os.LookupEnv)
			if err != nil {
				return mcpclient.ServerSpec{}, err
			}
			if s.Command != "" && command == "" {
				return mcpclient.ServerSpec{}, fmt.Errorf("server %q: command: expanded to an empty string (variable %q)", name, firstPlaceholderVariable(s.Command))
			}
			return mcpclient.ServerSpec{
				Name:    name,
				URI:     "stdio://",
				Command: append([]string{command}, args...),
				Env:     env,
			}, nil
		}
		// loadHTTP expands headers and checks the scheme of an already
		// expanded url. An empty url passes the scheme check here; the
		// caller decides between the stdio fallback and the empty-url
		// error, and does not call loadHTTP at all when falling back, so
		// headers stay unexpanded in that case.
		loadHTTP := func(url string) (mcpclient.ServerSpec, error) {
			headers, err := expandMap(name, "headers", s.Headers, os.LookupEnv)
			if err != nil {
				return mcpclient.ServerSpec{}, err
			}
			if url != "" && !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
				// Do not echo the URL: it may contain an expanded secret, and
				// the downstream client error would quote it verbatim.
				return mcpclient.ServerSpec{}, fmt.Errorf("server %q: url: must start with http:// or https://", name)
			}
			return mcpclient.ServerSpec{
				Name:    name,
				URI:     url,
				Headers: headers,
			}, nil
		}

		switch {
		case serverType == "stdio":
			spec, err := loadStdio()
			if err != nil {
				return nil, err
			}
			specs = append(specs, spec)
		case serverType == "http" || serverType == "streamable-http":
			url, err := expandField(name, "url", s.URL, os.LookupEnv)
			if err != nil {
				return nil, err
			}
			spec, err := loadHTTP(url)
			if err != nil {
				return nil, err
			}
			if url == "" {
				// A url was configured but expanded to empty; fail loudly
				// instead of silently dropping the server, mirroring the
				// empty-command rule. Explicit http has no stdio fallback
				// (validateType already required command to be empty).
				return nil, fmt.Errorf("server %q: url: expanded to an empty string (variable %q)", name, firstPlaceholderVariable(s.URL))
			}
			specs = append(specs, spec)
		case s.URL != "":
			// No type: url wins over command, but only once it expands to
			// a non-empty value. Expand url first; headers are expanded
			// only if HTTP is actually used.
			url, err := expandField(name, "url", s.URL, os.LookupEnv)
			if err != nil {
				return nil, err
			}
			switch {
			case url != "":
				spec, err := loadHTTP(url)
				if err != nil {
					return nil, err
				}
				specs = append(specs, spec)
			case s.Command != "":
				// Historical fallback: an empty expanded url with a
				// command present means stdio. Only now are the stdio
				// fields expanded; headers are left untouched.
				spec, err := loadStdio()
				if err != nil {
					return nil, err
				}
				specs = append(specs, spec)
			default:
				// A url was configured but expanded to empty and there is
				// no command to fall back to; fail loudly instead of
				// silently dropping the server.
				return nil, fmt.Errorf("server %q: url: expanded to an empty string (variable %q)", name, firstPlaceholderVariable(s.URL))
			}
		case s.Command != "":
			spec, err := loadStdio()
			if err != nil {
				return nil, err
			}
			specs = append(specs, spec)
		default:
			// No type, command, or url: keep the historical silent skip,
			// without expanding anything. Explicit stdio/http types with
			// a missing field already failed in validateType above.
			continue
		}
	}
	return specs, nil
}

// validateType checks the optional type field against the raw (pre-expansion)
// command/url presence and returns the normalized type. An empty type keeps
// the historical inference: url wins over command, both empty is skipped by
// the caller.
func validateType(server, rawType, command, url string) (string, error) {
	serverType := strings.ToLower(strings.TrimSpace(rawType))
	switch serverType {
	case "":
		return serverType, nil
	case "stdio":
		if command == "" {
			return "", fmt.Errorf("server %q: type %q requires command to be set", server, serverType)
		}
		if url != "" {
			return "", fmt.Errorf("server %q: type %q requires url to be empty", server, serverType)
		}
		return serverType, nil
	case "http", "streamable-http":
		if url == "" {
			return "", fmt.Errorf("server %q: type %q requires url to be set", server, serverType)
		}
		if command != "" {
			return "", fmt.Errorf("server %q: type %q requires command to be empty", server, serverType)
		}
		return serverType, nil
	case "sse", "ws", "websocket":
		return "", fmt.Errorf("server %q: type %q is not supported; use Streamable HTTP (type: \"http\") or stdio", server, serverType)
	default:
		return "", fmt.Errorf("server %q: unknown type %q; allowed types are \"stdio\", \"http\", \"streamable-http\"", server, serverType)
	}
}

// expandError describes a failed placeholder expansion. It deliberately
// carries only the variable name, never the field value or expanded result,
// either of which may contain a secret.
type expandError struct {
	variable  string
	undefined bool
}

func (e *expandError) Error() string {
	if e.undefined {
		return fmt.Sprintf("environment variable %q is not set", e.variable)
	}
	if e.variable != "" {
		return fmt.Sprintf("malformed environment variable placeholder (variable %q)", e.variable)
	}
	return "malformed environment variable placeholder"
}

// expandField expands one field value and wraps any failure with the server
// and field path, e.g. `server "docs": headers.Authorization: ...`.
func expandField(server, field, value string, lookup func(string) (string, bool)) (string, error) {
	expanded, err := expandValue(value, lookup)
	if err != nil {
		return "", fmt.Errorf("server %q: %s: %w", server, field, err)
	}
	return expanded, nil
}

// expandMap expands each value in m; keys are never expanded. Keys are
// visited in sorted order so error reporting is deterministic. A nil map
// stays nil.
func expandMap(server, field string, m map[string]string, lookup func(string) (string, bool)) (map[string]string, error) {
	if m == nil {
		return nil, nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	expanded := make(map[string]string, len(m))
	for _, k := range keys {
		v, err := expandField(server, field+"."+k, m[k], lookup)
		if err != nil {
			return nil, err
		}
		expanded[k] = v
	}
	return expanded, nil
}

// expandValue expands ${VAR} and ${VAR:-default} placeholders using lookup
// (os.LookupEnv in production, so defined-but-empty is distinct from unset).
//
// Semantics, fixed by the P3 brief:
//   - ${VAR}: unset is an error; defined-but-empty expands to "".
//   - ${VAR:-default}: unset or empty uses the literal default (which may
//     be empty and is never itself expanded); the default runs to the
//     first '}'.
//   - $${VAR}: escape, yielding the literal ${VAR} with no lookup. The
//     same escape applies to a ${VAR:-default} placeholder.
//   - Bare $VAR, a lone $, and any other $$ are left untouched, so
//     passwords and arguments containing '$' are not mangled.
//   - Malformed placeholders (${, ${}, ${1X}, ${VAR:}, ${VAR-default},
//     ...) are errors, never silently kept.
//   - Expanded values are inserted verbatim and never re-expanded.
//
// os.ExpandEnv is deliberately not used: its bare $VAR semantics differ.
func expandValue(value string, lookup func(string) (string, bool)) (string, error) {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); {
		if value[i] == '$' && i+2 < len(value) && value[i+1] == '$' && value[i+2] == '{' {
			// Escaped placeholder: emit it literally, without lookup.
			_, _, _, end, err := parsePlaceholder(value, i+1)
			if err != nil {
				return "", err
			}
			b.WriteString(value[i+1 : end])
			i = end
			continue
		}
		if value[i] == '$' && i+1 < len(value) && value[i+1] == '{' {
			name, def, hasDefault, end, err := parsePlaceholder(value, i)
			if err != nil {
				return "", err
			}
			v, ok := lookup(name)
			switch {
			case hasDefault:
				if !ok || v == "" {
					v = def
				}
			case !ok:
				return "", &expandError{variable: name, undefined: true}
			}
			b.WriteString(v)
			i = end
			continue
		}
		b.WriteByte(value[i])
		i++
	}
	return b.String(), nil
}

// parsePlaceholder parses a placeholder starting at value[start] == '$' with
// value[start+1] == '{'. It returns the variable name, the literal default
// (if a :-default part is present), and the index just past the closing '}'.
// Malformed placeholders return an expandError naming the variable part when
// one can be identified; the raw placeholder body is never included, since a
// default could be a literal secret.
func parsePlaceholder(value string, start int) (name, def string, hasDefault bool, end int, err error) {
	rest := value[start+2:]
	close := strings.IndexByte(rest, '}')
	if close < 0 {
		return "", "", false, 0, &expandError{variable: leadingNamePart(rest)}
	}
	body := rest[:close]
	end = start + 2 + close + 1
	if idx := strings.Index(body, ":-"); idx >= 0 {
		name, def, hasDefault = body[:idx], body[idx+2:], true
		if !validVariableName(name) {
			return "", "", false, 0, &expandError{variable: leadingNamePart(body)}
		}
		return name, def, hasDefault, end, nil
	}
	if !validVariableName(body) {
		return "", "", false, 0, &expandError{variable: leadingNamePart(body)}
	}
	return body, "", false, end, nil
}

// validVariableName reports whether name matches [A-Za-z_][A-Za-z0-9_]*.
func validVariableName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z'):
		case '0' <= c && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// leadingNamePart extracts the leading [A-Za-z0-9_]+ run of s, used only to
// name the variable part of a malformed placeholder in error messages.
func leadingNamePart(s string) string {
	i := 0
	for i < len(s) {
		c := s[i]
		if c != '_' && !('a' <= c && c <= 'z') && !('A' <= c && c <= 'Z') && !('0' <= c && c <= '9') {
			break
		}
		i++
	}
	return s[:i]
}

// firstPlaceholderVariable returns the variable name of the first unescaped
// placeholder in value, or "" if there is none. It is used to name the
// variable responsible when a field expands to an empty string; expansion
// has already succeeded at that point, so placeholders are well-formed.
func firstPlaceholderVariable(value string) string {
	for i := 0; i+1 < len(value); i++ {
		if value[i] != '$' {
			continue
		}
		if i+2 < len(value) && value[i+1] == '$' && value[i+2] == '{' {
			if _, _, _, end, err := parsePlaceholder(value, i+1); err == nil {
				i = end - 1
				continue
			}
		}
		if value[i+1] == '{' {
			if name, _, _, _, err := parsePlaceholder(value, i); err == nil {
				return name
			}
		}
	}
	return ""
}

// Discover loads MCP servers from one or more well-known client config paths (or an explicit JSON path).
func Discover(source string) ([]mcpclient.ServerSpec, []string, error) {
	paths, err := DefaultConfigPaths(source)
	if err != nil {
		return nil, nil, err
	}
	seen := make(map[string]bool)
	var specs []mcpclient.ServerSpec
	var usedFiles []string
	for _, p := range paths {
		loaded, err := LoadFromFile(p)
		if err != nil {
			if os.IsNotExist(err) && source != p {
				continue
			}
			if source == p {
				return nil, nil, err
			}
			fmt.Fprintf(os.Stderr, "mcpvfs: warning: ignoring invalid MCP config %s: %v\n", p, err)
			continue
		}
		if len(loaded) > 0 {
			usedFiles = append(usedFiles, p)
		}
		for _, spec := range loaded {
			if !seen[spec.Name] {
				seen[spec.Name] = true
				specs = append(specs, spec)
			}
		}
	}
	if len(specs) == 0 {
		return nil, usedFiles, fmt.Errorf("no MCP servers found in %q", source)
	}
	return specs, usedFiles, nil
}
