package script

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
)

// ShellQuote safely single-quotes a string for POSIX/Bash shells.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// sanitizeComment strips CR, LF, NUL, and other ASCII control characters so untrusted
// remote MCP metadata can NEVER escape a `#` comment line into executable Bash code.
func sanitizeComment(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// FieldInfo captures inferred CLI type hints from a JSON Schema property.
type FieldInfo struct {
	Name        string
	Type        string // "string", "integer", "number", "boolean", "array", "object", "any"
	Required    bool
	Description string
}

// ExtractFields parses top-level properties from an MCP tool's JSON inputSchema.
func ExtractFields(raw json.RawMessage) ([]FieldInfo, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	var schema struct {
		Type       string                     `json:"type"`
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, false
	}
	reqSet := make(map[string]bool, len(schema.Required))
	for _, r := range schema.Required {
		reqSet[r] = true
	}
	var fields []FieldInfo
	for name, propRaw := range schema.Properties {
		// Reject property names containing control chars or '=' as named CLI flags.
		if name == "" || strings.ContainsAny(name, "=\r\n\x00") {
			continue
		}
		var prop struct {
			Type        any    `json:"type"`
			Description string `json:"description"`
		}
		_ = json.Unmarshal(propRaw, &prop)
		t := sanitizeComment(normalizeType(prop.Type))
		fields = append(fields, FieldInfo{
			Name:        sanitizeComment(name),
			Type:        t,
			Required:    reqSet[name],
			Description: prop.Description,
		})
	}
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].Required != fields[j].Required {
			return fields[i].Required
		}
		return fields[i].Name < fields[j].Name
	})
	defaultEmpty := len(reqSet) == 0
	return fields, defaultEmpty
}

func normalizeType(raw any) string {
	switch v := raw.(type) {
	case string:
		if v != "" {
			return v
		}
	case []any:
		var types []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "null" {
				types = append(types, s)
			}
		}
		if len(types) == 1 {
			return types[0]
		}
		if len(types) > 1 {
			return strings.Join(types, "|")
		}
	}
	return "any"
}

// RenderToolScript builds an executable Bash script for an MCP tool.
// Reading the script exposes human-readable docs and schemas; running it calls `mcpvfs invoke` over UDS.
func RenderToolScript(helperBin, socketPath, server string, tool mcpclient.Tool) []byte {
	fields, defaultEmpty := ExtractFields(tool.InputSchema)
	safeName := sanitizeComment(tool.Name)
	safeServer := sanitizeComment(server)
	var b bytes.Buffer

	b.WriteString("#!/usr/bin/env bash\n")
	fmt.Fprintf(&b, "# Tool: %s (server: %s)\n", safeName, safeServer)
	if tool.Description != "" {
		b.WriteString("#\n")
		for _, line := range strings.Split(strings.TrimSpace(tool.Description), "\n") {
			fmt.Fprintf(&b, "# %s\n", sanitizeComment(line))
		}
	}
	if tool.Annotations != nil {
		var hints []string
		if tool.Annotations.ReadOnlyHint != nil {
			hints = append(hints, fmt.Sprintf("readOnly=%t", *tool.Annotations.ReadOnlyHint))
		}
		if tool.Annotations.DestructiveHint != nil {
			hints = append(hints, fmt.Sprintf("destructive=%t", *tool.Annotations.DestructiveHint))
		}
		if tool.Annotations.IdempotentHint != nil {
			hints = append(hints, fmt.Sprintf("idempotent=%t", *tool.Annotations.IdempotentHint))
		}
		if tool.Annotations.OpenWorldHint != nil {
			hints = append(hints, fmt.Sprintf("openWorld=%t", *tool.Annotations.OpenWorldHint))
		}
		if len(hints) > 0 {
			fmt.Fprintf(&b, "#\n# Annotations: %s\n", strings.Join(hints, ", "))
		}
	}

	b.WriteString("#\n# Usage:\n")
	fmt.Fprintf(&b, "#   %s [--pretty] [--name VALUE | --name=VALUE]...\n", safeName)
	fmt.Fprintf(&b, "#   %s [--pretty] '{\"key\": \"value\"}'\n", safeName)
	fmt.Fprintf(&b, "#   printf '{\"key\":\"value\"}' | %s [--pretty]\n", safeName)
	if len(fields) > 0 {
		b.WriteString("#\n# Options:\n")
		for _, f := range fields {
			reqTag := "optional"
			if f.Required {
				reqTag = "required"
			}
			desc := sanitizeComment(strings.TrimSpace(f.Description))
			if desc != "" {
				fmt.Fprintf(&b, "#   --%s <%s, %s>: %s\n", sanitizeComment(f.Name), sanitizeComment(f.Type), reqTag, desc)
			} else {
				fmt.Fprintf(&b, "#   --%s <%s, %s>\n", sanitizeComment(f.Name), sanitizeComment(f.Type), reqTag)
			}
		}
	}
	if len(tool.InputSchema) > 0 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, tool.InputSchema, "", "  "); err == nil && pretty.Len() < 16*1024 {
			b.WriteString("#\n# Input Schema:\n")
			for _, line := range strings.Split(pretty.String(), "\n") {
				fmt.Fprintf(&b, "#   %s\n", sanitizeComment(line))
			}
		}
	}

	b.WriteString("\n# --- Executable logic (mcpvfs) ---\n")
	fmt.Fprintf(&b, "driver=%s\n", ShellQuote(helperBin))
	fmt.Fprintf(&b, "socket=%s\n", ShellQuote(socketPath))
	fmt.Fprintf(&b, "server=%s\n", ShellQuote(server))
	fmt.Fprintf(&b, "tool=%s\n", ShellQuote(tool.Name))
	if defaultEmpty {
		b.WriteString("default_stdin='--stdin-or-empty'\n")
	} else {
		b.WriteString("default_stdin='-'\n")
	}

	b.WriteString("set_value_type() {\n  case \"$1\" in\n")
	for _, f := range fields {
		fmt.Fprintf(&b, "    %s) value_type=%s ;;\n", ShellQuote(f.Name), ShellQuote(f.Type))
	}
	b.WriteString("    *) value_type='any' ;;\n  esac\n}\n")

	b.WriteString(toolBody)
	return b.Bytes()
}

// SearchRow represents one searchable entry embedded inside the root /search script.
type SearchRow struct {
	Path       string `json:"p"`
	Searchable string `json:"s"`
}

// RenderSearchScript generates the root executable /search script with an embedded catalog index.
func RenderSearchScript(helperBin string, rows []SearchRow) []byte {
	var b bytes.Buffer
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("# Search mounted MCP tools, resources, and skills locally (zero network calls).\n")
	b.WriteString("# Usage: search [--tools] [--resources] [--skills] [--] QUERY\n")
	fmt.Fprintf(&b, "exec %s search \"$0\" \"$@\"\n\n", ShellQuote(helperBin))
	b.WriteString("# Catalog snapshot\n")
	for _, r := range rows {
		raw, err := json.Marshal(r)
		if err != nil {
			continue
		}
		// json.Marshal escapes \n and \r, but guard defensively against any raw control byte.
		b.WriteString("#")
		b.WriteString(sanitizeComment(string(raw)))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

const toolBody = `
show_help() {
  local line
  {
    IFS= read -r line
    while IFS= read -r line; do
      case $line in
        '# '*) printf '%s\n' "${line:2}" ;;
        '#') printf '\n' ;;
        *) break ;;
      esac
    done
  } < "${BASH_SOURCE[0]}"
}

usage_error() {
  printf '%s\n' "$1" "Run this tool with --help for usage." >&2
  exit 2
}

fields=()
raw=()
pretty=
timeout_arg=
local_options=true
while (( $# )); do
  if [[ $local_options == true ]]; then
    case $1 in
      --help|-h) show_help; exit 0 ;;
      --help=*) usage_error '--help takes no value.' ;;
      --) local_options=false; shift; continue ;;
      --mcpvfs-timeout=*) timeout_arg="${1#*=}"; shift; continue ;;
      --mcpvfs-timeout)
        (( $# >= 2 )) || usage_error '--mcpvfs-timeout needs a duration value (e.g. 30s).'
        shift; timeout_arg="$1"; shift; continue ;;
    esac
  fi
  if [[ $1 != --* ]]; then
    (( ${#fields[@]} == 0 )) || usage_error 'Expected --name VALUE or --name=VALUE.'
    (( ${#raw[@]} == 0 )) || usage_error 'Pass one JSON object, or use --name VALUE options.'
    raw+=("$1")
    shift
    continue
  fi

  option=${1#--}
  name=${option%%=*}
  [[ -n $name ]] || usage_error 'Expected an option name after --.'
  if [[ $local_options == true && $name == pretty ]]; then
    pretty=true
    if [[ $option == *=* ]]; then
      pretty=${option#*=}
    elif [[ ${2-} == true || ${2-} == false ]]; then
      shift
      pretty=$1
    fi
    [[ $pretty == true || $pretty == false ]] || usage_error '--pretty expects true or false.'
    shift
    continue
  fi

  (( ${#raw[@]} == 0 )) || usage_error 'Pass one JSON object, or use --name VALUE options.'
  set_value_type "$name"
  if [[ $option == *=* ]]; then
    value=${option#*=}
  elif [[ "|$value_type|" == *'|boolean|'* && ( $# == 1 || $2 == --* ) ]]; then
    value=true
  else
    (( $# >= 2 )) && [[ $2 != --* ]] || usage_error "--$name needs a value. Use --$name=VALUE for values starting with --."
    shift
    value=$1
  fi
  fields+=("$name" "$value_type" "$value")
  shift
done

args=(invoke --socket "$socket" --server "$server" --tool "$tool")
if [[ $pretty == true ]]; then args+=(--pretty); fi
if [[ -n $timeout_arg ]]; then args+=(--timeout "$timeout_arg"); fi
if (( ${#fields[@]} )); then
  args+=(--fields "${fields[@]}")
elif (( ${#raw[@]} )); then
  args+=(--json "${raw[0]}")
else
  if [[ -t 0 ]]; then
    if [[ $default_stdin == --stdin-or-empty ]]; then
      args+=(--json '{}')
    else
      usage_error 'Missing required arguments (pass --name VALUE flags, a JSON object, or pipe JSON on stdin).'
    fi
  else
    args+=("$default_stdin")
  fi
fi
exec "$driver" "${args[@]}"
`
