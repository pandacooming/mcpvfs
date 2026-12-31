package mcpclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStreamableHTTPJSONAndSSE(t *testing.T) {
	const wantToken = "secret-token-123"
	const sessionID = "sess-abc"

	var sawSession bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+wantToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Mcp-Session-Id") == sessionID {
			sawSession = true
		}

		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params map[string]any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", sessionID)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			// Exercise pagination across 2 pages using SSE response for page 2.
			cursor, _ := req.Params["cursor"].(string)
			if cursor == "" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"t1","description":"page 1"}],"nextCursor":"p2"}}`, req.ID)
			} else {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"t2\",\"description\":\"page 2\"}]}}\n\n", req.ID)
			}
		case "resources/list":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"resources":[{"uri":"bin://logo.bin","name":"logo","mimeType":"application/octet-stream"}]}}`, req.ID)
		case "resources/read":
			encoded := base64.StdEncoding.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef})
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"contents":[{"uri":"bin://logo.bin","mimeType":"application/octet-stream","blob":%q}]}}`, req.ID, encoded)
		case "tools/call":
			// Return SSE stream containing a server-initiated request with the SAME ID as the client call
			// (must be ignored, not mistaken for the response!), followed by the real response.
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"method\":\"ping\",\"params\":{}}\n\n", req.ID)
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n")
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"structuredContent\":{\"ok\":true}}}\n\n", req.ID)
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"not found"}}`, req.ID)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := Connect(ctx, ServerSpec{
		Name:        "http-test",
		URI:         srv.URL,
		BearerToken: wantToken,
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Close()

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) != 2 || tools[0].Name != "t1" || tools[1].Name != "t2" {
		t.Fatalf("expected 2 paginated tools, got %+v", tools)
	}
	if !sawSession {
		t.Errorf("expected Mcp-Session-Id header to be sent on follow-up requests")
	}

	resData, err := client.ReadResource(ctx, "bin://logo.bin")
	if err != nil {
		t.Fatalf("ReadResource: %v", err)
	}
	if string(resData.Bytes) != string([]byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected decoded blob bytes: %x", resData.Bytes)
	}

	callRes, err := client.CallTool(ctx, "t2", map[string]any{"x": 1})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if string(callRes.StructuredContent) != `{"ok":true}` {
		t.Fatalf("unexpected CallTool structuredContent: %s", callRes.StructuredContent)
	}
}

func TestStdioCloseDoesNotDeadlockOnBlockedStdinPipe(t *testing.T) {
	// H-01: Subprocess responds to initialize, then hangs without reading stdin.
	// Filling the stdin pipe blocks writeStdio holding writeMu; Client.Close() must NOT deadlock!
	py := `import sys, time
line = sys.stdin.readline()
sys.stdout.write('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{}}}\n')
sys.stdout.flush()
time.sleep(30)
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Connect(ctx, ServerSpec{
		Name:    "hung-stdio",
		URI:     "stdio://",
		Command: []string{"python3", "-u", "-c", py},
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Fill OS stdin pipe buffer in background so writeStdio blocks while holding c.writeMu.
	big := strings.Repeat("A", 512*1024)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := 0; i < 8; i++ {
			if err := c.notify(ctx, "notifications/test", map[string]any{"pad": big}); err != nil {
				return
			}
		}
	}()

	time.Sleep(150 * time.Millisecond)

	closeDone := make(chan struct{})
	go func() {
		_ = c.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("H-01 regression: Client.Close() deadlocked while writeStdio was blocked on full stdin pipe")
	}
	select {
	case <-writerDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked writeStdio goroutine did not unblock after Client.Close()")
	}
}

// --- P8 protocol negotiation matrix ---

type recordedRequest struct {
	Method         string
	ProtocolHeader string
	HasProtocolHdr bool
	SessionHeader  string
	Params         map[string]any
}

type negotiationRecorder struct {
	mu   sync.Mutex
	reqs []recordedRequest
}

func (r *negotiationRecorder) record(req *http.Request, method string, params map[string]any) {
	_, hasHdr := req.Header["Mcp-Protocol-Version"]
	r.mu.Lock()
	r.reqs = append(r.reqs, recordedRequest{
		Method:         method,
		ProtocolHeader: req.Header.Get("MCP-Protocol-Version"),
		HasProtocolHdr: hasHdr,
		SessionHeader:  req.Header.Get("Mcp-Session-Id"),
		Params:         params,
	})
	r.mu.Unlock()
}

func (r *negotiationRecorder) methods() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.reqs))
	for i, q := range r.reqs {
		out[i] = q.Method
	}
	return out
}

func (r *negotiationRecorder) byMethod(method string) (recordedRequest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, q := range r.reqs {
		if q.Method == method {
			return q, true
		}
	}
	return recordedRequest{}, false
}

// newNegotiationServer serves initialize with the given raw JSON
// protocolVersion value (empty string omits the field entirely).
func newNegotiationServer(t *testing.T, versionJSON string, initializedStatus int) (*httptest.Server, *negotiationRecorder) {
	t.Helper()
	rec := &negotiationRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params map[string]any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec.record(r, req.Method, req.Params)
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-neg")
			w.Header().Set("Content-Type", "application/json")
			if versionJSON == "" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"capabilities":{}}}`, req.ID)
			} else {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":%s,"capabilities":{}}}`, req.ID, versionJSON)
			}
		case "notifications/initialized":
			if initializedStatus != 0 && initializedStatus != http.StatusAccepted {
				http.Error(w, "initialized rejected", initializedStatus)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, req.ID)
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"not found"}}`, req.ID)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func TestNegotiateProposalAndSupportedVersions(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2025-06-18", "2025-03-26"} {
		t.Run(version, func(t *testing.T) {
			srv, rec := newNegotiationServer(t, `"`+version+`"`, 0)
			ctx := context.Background()
			client, err := Connect(ctx, ServerSpec{Name: "neg-test", URI: srv.URL}, nil)
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer client.Close()
			if got := client.ProtocolVersion(); got != version {
				t.Errorf("ProtocolVersion() = %q, want negotiated %q", got, version)
			}
			if _, err := client.ListTools(ctx); err != nil {
				t.Fatalf("ListTools: %v", err)
			}

			init, ok := rec.byMethod("initialize")
			if !ok {
				t.Fatal("server never saw initialize")
			}
			if got := init.Params["protocolVersion"]; got != "2025-11-25" {
				t.Errorf("proposed protocolVersion = %v, want 2025-11-25", got)
			}
			if caps, ok := init.Params["capabilities"].(map[string]any); !ok || len(caps) != 0 {
				t.Errorf("capabilities = %v, want empty object", init.Params["capabilities"])
			}
			if info, ok := init.Params["clientInfo"].(map[string]any); !ok || info["name"] != "mcpvfs" || info["version"] != clientVersion() || info["version"] == "0.1.0" {
				t.Errorf("clientInfo = %v, want name mcpvfs and build version %q", init.Params["clientInfo"], clientVersion())
			}
			if init.HasProtocolHdr {
				t.Errorf("initialize carried MCP-Protocol-Version %q, want no header", init.ProtocolHeader)
			}
			// Later requests carry the negotiated version, even when the
			// server counter-offered an older one than we proposed.
			for _, method := range []string{"notifications/initialized", "tools/list"} {
				q, ok := rec.byMethod(method)
				if !ok {
					t.Fatalf("server never saw %s (saw %v)", method, rec.methods())
				}
				if q.ProtocolHeader != version {
					t.Errorf("%s MCP-Protocol-Version = %q, want negotiated %q", method, q.ProtocolHeader, version)
				}
			}
		})
	}
}

func TestNegotiateUnsupportedVersionDisconnects(t *testing.T) {
	for _, tc := range []struct {
		version  string
		wantHint string
	}{
		{"2026-07-28", "stateless"},
		{"2099-01-01", ""},
		{"2024-11-05", ""}, // legacy version is stdio-only; HTTP must reject
	} {
		t.Run(tc.version, func(t *testing.T) {
			srv, rec := newNegotiationServer(t, `"`+tc.version+`"`, 0)
			_, err := Connect(context.Background(), ServerSpec{Name: "neg-test", URI: srv.URL}, nil)
			if err == nil {
				t.Fatalf("Connect succeeded with unsupported version %s", tc.version)
			}
			if !strings.Contains(err.Error(), "neg-test") || !strings.Contains(err.Error(), tc.version) {
				t.Errorf("error %q must name the server and the returned version %s", err, tc.version)
			}
			if tc.wantHint != "" && !strings.Contains(err.Error(), tc.wantHint) {
				t.Errorf("error %q must hint at the %s protocol", err, tc.wantHint)
			}
			if got := rec.methods(); len(got) != 1 || got[0] != "initialize" {
				t.Errorf("after failed negotiation server saw %v, want only [initialize]", got)
			}
		})
	}
}

func TestNegotiateMissingOrInvalidVersion(t *testing.T) {
	for _, tc := range []struct {
		name        string
		versionJSON string
	}{
		{"missing field", ""},
		{"empty string", `""`},
		{"non-string", `20251125`},
		{"null", `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, rec := newNegotiationServer(t, tc.versionJSON, 0)
			_, err := Connect(context.Background(), ServerSpec{Name: "neg-test", URI: srv.URL}, nil)
			if err == nil {
				t.Fatal("Connect succeeded without a usable protocol version")
			}
			if !strings.Contains(err.Error(), "neg-test") || !strings.Contains(err.Error(), "did not provide a protocol version") {
				t.Errorf("error %q must name the server and the missing version", err)
			}
			if got := rec.methods(); len(got) != 1 || got[0] != "initialize" {
				t.Errorf("after failed negotiation server saw %v, want only [initialize]", got)
			}
		})
	}
}

func TestInitializeNotificationFailureIsFatal(t *testing.T) {
	srv, rec := newNegotiationServer(t, `"2025-11-25"`, http.StatusInternalServerError)
	_, err := Connect(context.Background(), ServerSpec{Name: "neg-test", URI: srv.URL}, nil)
	if err == nil {
		t.Fatal("Connect succeeded despite notifications/initialized failing")
	}
	if !strings.Contains(err.Error(), "notifications/initialized") || !strings.Contains(err.Error(), "neg-test") {
		t.Errorf("error %q must name the notification and the server", err)
	}
	if got := rec.methods(); len(got) != 2 || got[0] != "initialize" || got[1] != "notifications/initialized" {
		t.Errorf("server saw %v, want [initialize notifications/initialized] and nothing after", got)
	}
}

func TestProtocolVersionHeaderRedirectStripping(t *testing.T) {
	decode := func(t *testing.T, r *http.Request) (string, json.RawMessage) {
		t.Helper()
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return req.Method, req.ID
	}

	t.Run("cross-host strips version and session", func(t *testing.T) {
		targetRec := &negotiationRecorder{}
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method, id := decode(t, r)
			targetRec.record(r, method, nil)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, id)
		}))
		defer target.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method, id := decode(t, r)
			switch method {
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "sess-neg")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`, id)
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				http.Redirect(w, r, target.URL+"/tools", http.StatusTemporaryRedirect)
			}
		}))
		defer origin.Close()

		ctx := context.Background()
		client, err := Connect(ctx, ServerSpec{Name: "redir-test", URI: origin.URL}, nil)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer client.Close()
		if _, err := client.ListTools(ctx); err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		q, ok := targetRec.byMethod("tools/list")
		if !ok {
			t.Fatal("redirect target never saw tools/list")
		}
		if q.HasProtocolHdr || q.SessionHeader != "" {
			t.Errorf("cross-host redirect leaked headers: protocol=%q session=%q, want both stripped", q.ProtocolHeader, q.SessionHeader)
		}
	})

	t.Run("same-host keeps version and session", func(t *testing.T) {
		rec := &negotiationRecorder{}
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			method, id := decode(t, r)
			if r.URL.Path == "/target" {
				rec.record(r, method, nil)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"tools":[]}}`, id)
				return
			}
			switch method {
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "sess-neg")
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}`, id)
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				http.Redirect(w, r, srv.URL+"/target", http.StatusTemporaryRedirect)
			}
		}))
		defer srv.Close()

		ctx := context.Background()
		client, err := Connect(ctx, ServerSpec{Name: "redir-test", URI: srv.URL + "/mcp"}, nil)
		if err != nil {
			t.Fatalf("Connect: %v", err)
		}
		defer client.Close()
		if _, err := client.ListTools(ctx); err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		q, ok := rec.byMethod("tools/list")
		if !ok {
			t.Fatal("redirect target never saw tools/list")
		}
		if q.ProtocolHeader != "2025-06-18" || q.SessionHeader != "sess-neg" {
			t.Errorf("same-host redirect headers: protocol=%q session=%q, want 2025-06-18/sess-neg kept", q.ProtocolHeader, q.SessionHeader)
		}
	})
}

func stdioVersionScript(versionJSON string) string {
	return fmt.Sprintf(`import sys, json
for line in sys.stdin:
    req = json.loads(line)
    method = req.get("method")
    if method == "initialize":
        result = {"capabilities": {}}
        v = %s
        if v is not None:
            result["protocolVersion"] = v
        print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}), flush=True)
    elif method == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"tools": []}}), flush=True)
`, versionJSON)
}

func TestNegotiateStdioVersions(t *testing.T) {
	for _, tc := range []struct {
		name        string
		versionJSON string // Python literal
		wantErr     string
	}{
		{"2024-11-05 accepted over stdio", `"2024-11-05"`, ""},
		{"2025-11-25 accepted", `"2025-11-25"`, ""},
		{"2026-07-28 rejected", `"2026-07-28"`, "2026-07-28"},
		{"missing rejected", `None`, "did not provide a protocol version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			client, err := Connect(ctx, ServerSpec{
				Name:    "stdio-neg",
				URI:     "stdio://",
				Command: []string{"python3", "-u", "-c", stdioVersionScript(tc.versionJSON)},
			}, nil)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "stdio-neg") {
					t.Fatalf("Connect err = %v, want failure naming server and %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer client.Close()
			if _, err := client.ListTools(ctx); err != nil {
				t.Fatalf("ListTools: %v", err)
			}
		})
	}
}

func TestNegotiateMockServerEnvVersions(t *testing.T) {
	for _, tc := range []struct {
		env     string
		wantErr string
	}{
		{"", ""}, // default counter-offer 2025-11-25
		{"2025-03-26", ""},
		{"2024-11-05", ""},
		{"2026-07-28", "2026-07-28"},
		{"__missing__", "did not provide a protocol version"},
		{"__empty__", "did not provide a protocol version"},
		{"__nonstring__", "did not provide a protocol version"},
	} {
		name := tc.env
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			spec := ServerSpec{
				Name:    "mock-neg",
				URI:     "stdio://",
				Command: []string{"python3", "-u", "../../testdata/mock_mcp.py"},
			}
			if tc.env != "" {
				spec.Env = map[string]string{"MOCK_MCP_PROTOCOL_VERSION": tc.env}
			}
			client, err := Connect(ctx, spec, nil)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Connect err = %v, want failure containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
			defer client.Close()
			tools, err := client.ListTools(ctx)
			if err != nil || len(tools) == 0 {
				t.Fatalf("ListTools = %d tools, err %v", len(tools), err)
			}
		})
	}
}
