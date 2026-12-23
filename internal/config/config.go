package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/pandacooming/mcpvfs/internal/mcpclient"
)

// MCPConfigFile matches the standard Claude Desktop / Claude Code / Cursor mcp.json format.
type MCPConfigFile struct {
	MCPServers map[string]struct {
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
		if s.URL != "" {
			specs = append(specs, mcpclient.ServerSpec{
				Name:    name,
				URI:     s.URL,
				Headers: s.Headers,
			})
		} else if s.Command != "" {
			cmd := append([]string{s.Command}, s.Args...)
			specs = append(specs, mcpclient.ServerSpec{
				Name:    name,
				URI:     "stdio://",
				Command: cmd,
				Env:     s.Env,
			})
		}
	}
	return specs, nil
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
