package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pandacooming/mcpvfs/internal/policy"
)

const maxStdioLineBytes = 32 * 1024 * 1024

// MCP protocol negotiation (handshake era). We propose the newest version we
// support and accept the server's counter-offer only if it is in the supported
// set; anything else disconnects with the returned version named, rather than
// silently speaking the wrong semantics. 2024-11-05 predates Streamable HTTP,
// so it is accepted over stdio only. The stateless 2026-07-28 revision (no
// initialize handshake) is not supported yet.
const (
	proposedProtocolVersion = "2025-11-25"
	modernProtocolVersion   = "2026-07-28"
	legacyStdioVersion      = "2024-11-05"
)

var supportedProtocolVersions = map[string]bool{
	"2025-11-25": true,
	"2025-06-18": true,
	"2025-03-26": true,
}

func protocolVersionSupported(version string, stdio bool) bool {
	if supportedProtocolVersions[version] {
		return true
	}
	return stdio && version == legacyStdioVersion
}

// clientVersion reports the build version for clientInfo, falling back to
// "dev" for local/development builds where no module version is embedded.
func clientVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

// Safe baseline environment variables inherited by stdio MCP subprocesses.
// Host secrets (AWS_*, OPENAI_API_KEY, MCPVFS_BEARER_TOKEN, proxy credentials, etc.) are NOT
// inherited unless explicitly passed via ServerSpec.Env / --env-from.
var safeStdioEnvKeys = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR",
	"LANG", "LC_ALL", "LC_CTYPE", "TERM", "SHELL",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
}

// ServerSpec describes how to connect to one MCP server.
type ServerSpec struct {
	Name           string            `json:"name"`
	URI            string            `json:"uri"` // "stdio://" or "http(s)://..."
	Command        []string          `json:"command,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	BearerToken    string            `json:"-"`
	Headers        map[string]string `json:"headers,omitempty"`
	RequestTimeout time.Duration     `json:"-"`
}

// Tool represents an MCP tool definition.
type Tool struct {
	Name         string              `json:"name"`
	Description  string              `json:"description,omitempty"`
	InputSchema  json.RawMessage     `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage     `json:"outputSchema,omitempty"`
	Annotations  *policy.Annotations `json:"annotations,omitempty"`
}

// Resource represents an MCP resource entry.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
	Size        int64  `json:"size,omitempty"`
}

// ResourceData is the resolved payload from resources/read.
type ResourceData struct {
	Bytes    []byte
	MimeType string
}

// ToolResult is the normalized output from tools/call.
type ToolResult struct {
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	Content           []ContentBlock  `json:"content,omitempty"`
	IsError           bool            `json:"isError,omitempty"`
}

type ContentBlock struct {
	Type        string          `json:"type"`
	Text        string          `json:"text,omitempty"`
	Data        string          `json:"data,omitempty"`
	MimeType    string          `json:"mimeType,omitempty"`
	Resource    json.RawMessage `json:"resource,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// NotificationHandler is invoked on server-initiated MCP notifications.
type NotificationHandler func(method string, params json.RawMessage)

// Client is a concurrency-safe MCP JSON-RPC 2.0 client (stdio or Streamable HTTP).
type Client struct {
	spec     ServerSpec
	onNotify NotificationHandler
	timeout  time.Duration

	nextID atomic.Int64

	// stdio transport state
	cmd            *exec.Cmd
	stdin          io.WriteCloser
	writeMu        sync.Mutex
	pendingMu      sync.Mutex
	pending        map[int64]chan rpcResponse
	closed         chan struct{}
	reaped         chan struct{}
	notifySem      chan struct{}
	closeInputOnce sync.Once
	shutdownOnce   sync.Once

	// http transport state
	httpClient *http.Client
	sessionMu  sync.RWMutex
	sessionID  string

	// negotiated protocol version from the initialize response
	protocolMu      sync.RWMutex
	protocolVersion string
}

// ProtocolVersion returns the protocol version negotiated during Connect,
// or "" if negotiation has not completed.
func (c *Client) ProtocolVersion() string {
	c.protocolMu.RLock()
	defer c.protocolMu.RUnlock()
	return c.protocolVersion
}

func (c *Client) setProtocolVersion(v string) {
	c.protocolMu.Lock()
	c.protocolVersion = v
	c.protocolMu.Unlock()
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      *int64 `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message)
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Connect starts the transport and performs the MCP initialize handshake.
func Connect(ctx context.Context, spec ServerSpec, onNotify NotificationHandler) (*Client, error) {
	timeout := spec.RequestTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	c := &Client{
		spec:      spec,
		onNotify:  onNotify,
		timeout:   timeout,
		pending:   make(map[int64]chan rpcResponse),
		closed:    make(chan struct{}),
		reaped:    make(chan struct{}),
		notifySem: make(chan struct{}, 16),
	}

	if strings.HasPrefix(spec.URI, "stdio://") || (spec.URI == "" && len(spec.Command) > 0) {
		if err := c.startStdio(); err != nil {
			return nil, err
		}
	} else if strings.HasPrefix(spec.URI, "http://") || strings.HasPrefix(spec.URI, "https://") {
		c.httpClient = &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				if len(via) > 0 {
					// Refuse HTTPS -> HTTP downgrade so Bearer tokens and session IDs never go cleartext.
					if strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
						return errors.New("refusing insecure redirect from https to http")
					}
					// Strip all auth/session headers when redirected across hosts.
					if req.URL.Host != via[0].URL.Host {
						req.Header.Del("Authorization")
						req.Header.Del("Cookie")
						req.Header.Del("Mcp-Session-Id")
						req.Header.Del("MCP-Protocol-Version")
						for k := range spec.Headers {
							req.Header.Del(k)
						}
					}
				}
				return nil
			},
		}
		close(c.reaped)
	} else {
		return nil, fmt.Errorf("unsupported MCP server URI %q (expected stdio://, http://, or https://)", spec.URI)
	}

	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	initParams := map[string]any{
		"protocolVersion": proposedProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    "mcpvfs",
			"version": clientVersion(),
		},
	}
	initResult, err := c.call(initCtx, "initialize", initParams)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("initialize %s: %w", spec.Name, err)
	}
	negotiated, err := parseNegotiatedVersion(initResult)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("initialize %s: %w", spec.Name, err)
	}
	if !protocolVersionSupported(negotiated, c.httpClient == nil) {
		_ = c.Close()
		if negotiated == modernProtocolVersion {
			return nil, fmt.Errorf("initialize %s: unsupported protocol version %q returned by server: this server uses the %s stateless protocol, which mcpvfs does not support yet", spec.Name, negotiated, modernProtocolVersion)
		}
		return nil, fmt.Errorf("initialize %s: unsupported protocol version %q returned by server (supported: 2025-11-25, 2025-06-18, 2025-03-26; 2024-11-05 over stdio only)", spec.Name, negotiated)
	}
	c.setProtocolVersion(negotiated)
	if err := c.notify(initCtx, "notifications/initialized", map[string]any{}); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("notifications/initialized %s: %w", spec.Name, err)
	}
	fmt.Fprintf(os.Stderr, "mcpvfs: connected %s (protocol %s)\n", spec.Name, negotiated)
	return c, nil
}

// parseNegotiatedVersion extracts protocolVersion from an initialize result.
// A missing field, empty string, or non-string value is a negotiation
// failure: guessing a version risks sending a wrong MCP-Protocol-Version
// header, which strict servers reject with 400.
func parseNegotiatedVersion(result json.RawMessage) (string, error) {
	var parsed struct {
		ProtocolVersion json.RawMessage `json:"protocolVersion"`
	}
	if err := json.Unmarshal(result, &parsed); err != nil || len(parsed.ProtocolVersion) == 0 {
		return "", errors.New("server did not provide a protocol version in its initialize response")
	}
	var version string
	if err := json.Unmarshal(parsed.ProtocolVersion, &version); err != nil || version == "" {
		return "", errors.New("server did not provide a protocol version in its initialize response")
	}
	return version, nil
}

func (c *Client) Spec() ServerSpec { return c.spec }

func buildSubprocessEnv(extra map[string]string) []string {
	env := make([]string, 0, len(safeStdioEnvKeys)+len(extra))
	for _, k := range safeStdioEnvKeys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func (c *Client) startStdio() error {
	if len(c.spec.Command) == 0 {
		return fmt.Errorf("stdio server %q requires a command", c.spec.Name)
	}
	cmd := exec.Command(c.spec.Command[0], c.spec.Command[1:]...)
	configureProcessGroup(cmd)
	cmd.Env = buildSubprocessEnv(c.spec.Env)
	cmd.Stderr = os.Stderr

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdio stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdio stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start stdio server %q: %w", c.spec.Name, err)
	}
	c.cmd = cmd
	c.stdin = stdin

	// readStdioLoop drains stdout completely BEFORE calling cmd.Wait() (per os/exec StdoutPipe contract).
	go c.readStdioLoop(stdout)
	return nil
}

func (c *Client) closeInput() {
	c.closeInputOnce.Do(func() {
		close(c.closed)
		// Close stdin asynchronously so a hung child with a full stdin pipe holding writeMu
		// can never deadlock Client.Close() before killProcessGroup runs.
		go func() {
			c.writeMu.Lock()
			if c.stdin != nil {
				_ = c.stdin.Close()
			}
			c.writeMu.Unlock()
		}()
	})
}

func (c *Client) readStdioLoop(r io.Reader) {
	defer func() {
		c.closeInput()
		c.pendingMu.Lock()
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		c.pendingMu.Unlock()
		// Drain any unread bytes if scanner stopped early, then reap subprocess safely.
		_, _ = io.Copy(io.Discard, r)
		if c.cmd != nil {
			_ = c.cmd.Wait()
		}
		close(c.reaped)
	}()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxStdioLineBytes)
	for scanner.Scan() {
		trimmed := bytes.TrimSpace(scanner.Bytes())
		if len(trimmed) == 0 {
			continue
		}
		var msg rpcResponse
		if jerr := json.Unmarshal(trimmed, &msg); jerr == nil {
			c.dispatchMessage(msg)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "mcpvfs: stdio reader error (%s): %v\n", c.spec.Name, err)
	}
}

func (c *Client) spawnBounded(fn func()) {
	select {
	case c.notifySem <- struct{}{}:
		go func() {
			defer func() { <-c.notifySem }()
			fn()
		}()
	default:
		// Drop excess concurrent server-initiated bursts rather than spawning unbounded goroutines.
	}
}

func (c *Client) dispatchMessage(msg rpcResponse) {
	// Any message with a non-empty Method is server-initiated (notification or server request).
	// Never route server-initiated requests into c.pending, even if their ID collides with ours!
	if msg.Method != "" {
		hasID := len(msg.ID) > 0 && string(bytes.TrimSpace(msg.ID)) != "null"
		if !hasID {
			if c.onNotify != nil {
				method, params := msg.Method, msg.Params
				c.spawnBounded(func() { c.onNotify(method, params) })
			}
			return
		}
		m := msg
		c.spawnBounded(func() { c.handleServerRequest(m) })
		return
	}

	if len(msg.ID) == 0 || string(bytes.TrimSpace(msg.ID)) == "null" {
		return
	}
	var id int64
	if err := json.Unmarshal(msg.ID, &id); err != nil {
		return
	}
	c.pendingMu.Lock()
	ch, ok := c.pending[id]
	if ok {
		delete(c.pending, id)
	}
	c.pendingMu.Unlock()
	if ok {
		ch <- msg
		close(ch)
	}
}

func (c *Client) handleServerRequest(msg rpcResponse) {
	var resp map[string]any
	if msg.Method == "ping" {
		resp = map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"result":  map[string]any{},
		}
	} else {
		resp = map[string]any{
			"jsonrpc": "2.0",
			"id":      msg.ID,
			"error": map[string]any{
				"code":    -32601,
				"message": "method not supported by client: " + msg.Method,
			},
		}
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	data = append(data, '\n')
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.closed:
		return
	default:
	}
	if c.stdin != nil {
		_, _ = c.stdin.Write(data)
	}
}

func (c *Client) Close() error {
	c.shutdownOnce.Do(func() {
		c.closeInput()
		if c.httpClient != nil {
			c.httpClient.CloseIdleConnections()
		}
		if c.cmd != nil && c.cmd.Process != nil {
			select {
			case <-c.reaped:
			case <-time.After(300 * time.Millisecond):
				select {
				case <-c.reaped:
				default:
					killProcessGroup(c.cmd)
					// Never block shutdown forever if an orphaned grandchild somehow keeps an fd open.
					select {
					case <-c.reaped:
					case <-time.After(1 * time.Second):
					}
				}
			}
		}
	})
	return nil
}

func (c *Client) withDefaultTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.timeout)
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	ctx, cancel := c.withDefaultTimeout(ctx)
	defer cancel()
	req := rpcRequest{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
	}
	if c.httpClient != nil {
		_, err := c.doHTTP(ctx, req, true)
		return err
	}
	return c.writeStdio(req)
}

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := c.withDefaultTimeout(ctx)
	defer cancel()

	id := c.nextID.Add(1)
	req := rpcRequest{
		JSONRPC: "2.0",
		ID:      &id,
		Method:  method,
		Params:  params,
	}
	if c.httpClient != nil {
		resp, err := c.doHTTP(ctx, req, false)
		if err != nil {
			return nil, err
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}

	ch := make(chan rpcResponse, 1)
	c.pendingMu.Lock()
	select {
	case <-c.closed:
		c.pendingMu.Unlock()
		return nil, errors.New("stdio MCP server connection closed")
	default:
	}
	c.pending[id] = ch
	c.pendingMu.Unlock()

	if err := c.writeStdio(req); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("stdio MCP server closed while awaiting response")
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, ctx.Err()
	}
}

func (c *Client) writeStdio(req rpcRequest) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	select {
	case <-c.closed:
		return errors.New("stdio MCP server connection closed")
	default:
	}
	_, err = c.stdin.Write(data)
	return err
}

func (c *Client) doHTTP(ctx context.Context, req rpcRequest, isNotification bool) (rpcResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return rpcResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.spec.URI, bytes.NewReader(body))
	if err != nil {
		return rpcResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	if c.spec.BearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.spec.BearerToken)
	}
	for k, v := range c.spec.Headers {
		httpReq.Header.Set(k, v)
	}
	c.sessionMu.RLock()
	if c.sessionID != "" {
		httpReq.Header.Set("Mcp-Session-Id", c.sessionID)
	}
	c.sessionMu.RUnlock()
	// The initialize request itself carries no version header (negotiation
	// has not happened yet); every later request carries the negotiated
	// version from the initialize response, never the proposed value.
	if req.Method == "initialize" {
		httpReq.Header.Del("MCP-Protocol-Version")
	} else if v := c.ProtocolVersion(); v != "" {
		httpReq.Header.Set("MCP-Protocol-Version", v)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return rpcResponse{}, sanitizeHTTPError(err)
	}
	defer resp.Body.Close()

	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.sessionMu.Lock()
		c.sessionID = sid
		c.sessionMu.Unlock()
	}

	if resp.StatusCode >= 400 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return rpcResponse{}, fmt.Errorf("http %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if isNotification {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		return rpcResponse{}, nil
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return rpcResponse{}, fmt.Errorf("unexpected empty HTTP %d response for %s", resp.StatusCode, req.Method)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		return c.parseSSEResponse(resp.Body, *req.ID)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return rpcResponse{}, err
	}
	var out rpcResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return rpcResponse{}, fmt.Errorf("decode mcp json response: %w", err)
	}
	return out, nil
}

func (c *Client) parseSSEResponse(r io.Reader, wantID int64) (rpcResponse, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 32*1024*1024)
	var dataLines []string
	var last rpcResponse
	found := false

	flush := func() bool {
		if len(dataLines) == 0 {
			return false
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		var msg rpcResponse
		if err := json.Unmarshal([]byte(payload), &msg); err != nil {
			return false
		}
		if msg.Method != "" {
			// Server-initiated notification or request: never mistake it for our RPC response even if ID matches.
			if len(msg.ID) == 0 || string(bytes.TrimSpace(msg.ID)) == "null" {
				if c.onNotify != nil {
					method, params := msg.Method, msg.Params
					c.spawnBounded(func() { c.onNotify(method, params) })
				}
			}
			return false
		}
		if len(msg.ID) > 0 {
			var id int64
			if err := json.Unmarshal(msg.ID, &id); err == nil && id == wantID {
				last = msg
				found = true
				return true
			}
		}
		return false
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if flush() {
				return last, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if flush() || found {
		return last, nil
	}
	if err := scanner.Err(); err != nil {
		return rpcResponse{}, err
	}
	return rpcResponse{}, errors.New("SSE stream ended without matching JSON-RPC response")
}

// ListTools fetches all tools across pagination cursors.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	var cursor string
	seenCursors := map[string]bool{}
	for page := 0; page < 100; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "tools/list", params)
		if err != nil {
			var re *rpcError
			if errors.As(err, &re) && re.Code == -32601 {
				return nil, nil
			}
			return nil, err
		}
		var pageResp struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &pageResp); err != nil {
			return nil, err
		}
		all = append(all, pageResp.Tools...)
		if pageResp.NextCursor == "" || seenCursors[pageResp.NextCursor] {
			break
		}
		seenCursors[pageResp.NextCursor] = true
		cursor = pageResp.NextCursor
	}
	return all, nil
}

// ListResources fetches all resources across pagination cursors.
func (c *Client) ListResources(ctx context.Context) ([]Resource, error) {
	var all []Resource
	var cursor string
	seenCursors := map[string]bool{}
	for page := 0; page < 100; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := c.call(ctx, "resources/list", params)
		if err != nil {
			var re *rpcError
			if errors.As(err, &re) && re.Code == -32601 {
				return nil, nil
			}
			return nil, err
		}
		var pageResp struct {
			Resources  []Resource `json:"resources"`
			NextCursor string     `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &pageResp); err != nil {
			return nil, err
		}
		all = append(all, pageResp.Resources...)
		if pageResp.NextCursor == "" || seenCursors[pageResp.NextCursor] {
			break
		}
		seenCursors[pageResp.NextCursor] = true
		cursor = pageResp.NextCursor
	}
	return all, nil
}

// ReadResource reads a single resource URI and normalizes text/blob/multipart output.
func (c *Client) ReadResource(ctx context.Context, uri string) (ResourceData, error) {
	raw, err := c.call(ctx, "resources/read", map[string]any{"uri": uri})
	if err != nil {
		return ResourceData{}, err
	}
	var resp struct {
		Contents []struct {
			URI      string  `json:"uri"`
			MimeType string  `json:"mimeType,omitempty"`
			Text     *string `json:"text,omitempty"`
			Blob     *string `json:"blob,omitempty"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ResourceData{}, err
	}
	if len(resp.Contents) == 0 {
		return ResourceData{}, nil
	}
	if len(resp.Contents) == 1 {
		item := resp.Contents[0]
		if item.Text != nil {
			return ResourceData{Bytes: []byte(*item.Text), MimeType: item.MimeType}, nil
		}
		if item.Blob != nil {
			decoded, err := base64.StdEncoding.DecodeString(*item.Blob)
			if err != nil {
				return ResourceData{}, fmt.Errorf("decode base64 blob for %s: %w", uri, err)
			}
			return ResourceData{Bytes: decoded, MimeType: item.MimeType}, nil
		}
	}
	encoded, err := json.Marshal(resp.Contents)
	if err != nil {
		return ResourceData{}, err
	}
	return ResourceData{Bytes: encoded, MimeType: "application/json"}, nil
}

// CallTool invokes an MCP tool with the given arguments.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
	if args == nil {
		args = map[string]any{}
	}
	raw, err := c.call(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		return ToolResult{}, err
	}
	var res ToolResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return ToolResult{}, fmt.Errorf("decode tools/call response: %w", err)
	}
	return res, nil
}

// sanitizeHTTPError strips userinfo credentials and query tokens from *url.Error URLs
// so remote MCP server secrets never leak to stderr or audit logs even without --redact.
func sanitizeHTTPError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" {
		if u, perr := url.Parse(ue.URL); perr == nil {
			changed := false
			if u.User != nil {
				u.User = url.User("REDACTED")
				changed = true
			}
			if u.RawQuery != "" {
				u.RawQuery = "REDACTED"
				changed = true
			}
			if changed {
				return &url.Error{Op: ue.Op, URL: u.String(), Err: ue.Err}
			}
		}
	}
	return err
}
