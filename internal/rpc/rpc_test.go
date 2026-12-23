package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestUDSServerPermissionsInvokeAndShutdown(t *testing.T) {
	// Keep socket path under macOS's 104-byte sockaddr_un.sun_path limit.
	sock := fmt.Sprintf("/tmp/mcpvfs-test-%d-%d.sock", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() { _ = os.Remove(sock) })
	shutdownCalled := make(chan struct{}, 1)
	srv, err := Start(context.Background(), sock, func(ctx context.Context, req InvokeRequest) InvokeResponse {
		if req.Tool == "badjson" {
			return InvokeResponse{Status: "json", Body: json.RawMessage("{invalid")}
		}
		if req.Tool == "slow" {
			select {
			case <-ctx.Done():
				return InvokeResponse{Status: "error", Error: ctx.Err().Error()}
			case <-time.After(2 * time.Second):
				return InvokeResponse{Status: "text", Text: "done"}
			}
		}
		raw, _ := json.Marshal(map[string]any{
			"server": req.Server,
			"tool":   req.Tool,
			"args":   req.Arguments,
		})
		return InvokeResponse{Status: "json", Body: raw}
	}, func() {
		select {
		case shutdownCalled <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	// Verify strict 0600 socket permissions so other local users cannot invoke tools.
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatalf("Stat socket: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected socket mode 0600, got %o", perm)
	}

	resp, err := Invoke(context.Background(), sock, InvokeRequest{
		Server:    "demo",
		Tool:      "echo",
		Arguments: map[string]any{"x": 42, "snowflake": int64(9007199254740993)},
	})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if resp.Status != "json" {
		t.Fatalf("expected json status, got %+v", resp)
	}
	// H-2: Verify 64-bit integer > 2^53 preserved exact precision across UDS RPC (no float64 rounding).
	if !json.Valid(resp.Body) || !strings.Contains(string(resp.Body), "9007199254740993") {
		t.Fatalf("H-2 regression: 64-bit integer lost precision across UDS RPC: %s", string(resp.Body))
	}

	// Verify invalid json.RawMessage returns a clean JSON error instead of empty EOF.
	badResp, err := Invoke(context.Background(), sock, InvokeRequest{Server: "demo", Tool: "badjson"})
	if err != nil {
		t.Fatalf("expected clean JSON error envelope for malformed Body, got transport err: %v", err)
	}
	if badResp.Status != "error" {
		t.Fatalf("expected error status for malformed Body, got %+v", badResp)
	}

	// Verify timeout propagation.
	slowResp, err := Invoke(context.Background(), sock, InvokeRequest{
		Server:    "demo",
		Tool:      "slow",
		TimeoutMs: 50,
	})
	if err != nil {
		t.Fatalf("slow Invoke transport error: %v", err)
	}
	if slowResp.Status != "error" {
		t.Fatalf("expected timeout error response, got %+v", slowResp)
	}

	// Verify starting a second daemon on an active socket fails instead of clobbering it.
	if _, err := Start(context.Background(), sock, func(context.Context, InvokeRequest) InvokeResponse {
		return InvokeResponse{}
	}, nil); err == nil {
		t.Fatalf("expected second rpc.Start on active socket to fail")
	}

	// Verify /shutdown triggers onShutdown callback.
	if err := Shutdown(context.Background(), sock); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case <-shutdownCalled:
	case <-time.After(time.Second):
		t.Fatalf("expected onShutdown callback to fire")
	}
}
