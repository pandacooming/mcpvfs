package mcpclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
