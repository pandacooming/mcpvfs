package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// InvokeRequest is sent from `mcpvfs invoke` to the local mount daemon over UDS.
type InvokeRequest struct {
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	TimeoutMs int64          `json:"timeout_ms,omitempty"`
}

// InvokeResponse is returned by the mount daemon over UDS.
type InvokeResponse struct {
	Status string          `json:"status"` // "json" | "text" | "error"
	Body   json.RawMessage `json:"body,omitempty"`
	Text   string          `json:"text,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Handler handles tool invocation requests inside the mount daemon.
type Handler func(ctx context.Context, req InvokeRequest) InvokeResponse

// Server exposes tool invocation and graceful shutdown over a private 0600 Unix Domain Socket
// inside an owner-verified 0700 parent directory.
type Server struct {
	socketPath string
	listener   net.Listener
	httpServer *http.Server
}

// Start creates a private Unix Domain Socket and begins serving invocation requests.
// baseCtx is wired into http.Server.BaseContext so Ctrl+C / shutdown cancels in-flight RPCs & dialogs.
func Start(baseCtx context.Context, socketPath string, handler Handler, onShutdown func()) (*Server, error) {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	// Verify socket parent directory is not a symlink and is owned by current UID.
	if dir != os.TempDir() && dir != "/tmp" && dir != "/private/tmp" {
		fi, err := os.Lstat(dir)
		if err != nil {
			return nil, fmt.Errorf("stat socket dir %s: %w", dir, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, fmt.Errorf("refusing to use non-directory/symlink socket dir %s", dir)
		}
		if err := verifyDirOwner(dir, fi); err != nil {
			return nil, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod socket dir %s: %w", dir, err)
		}
	}

	// Probe existing socket before replacing it so we never clobber an active daemon for the same mountpoint.
	if _, err := os.Lstat(socketPath); err == nil {
		if conn, derr := net.DialTimeout("unix", socketPath, 200*time.Millisecond); derr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("mountpoint is already served by a running mcpvfs daemon (%s)", socketPath)
		}
		_ = os.Remove(socketPath)
	}

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket %s: %w", socketPath, err)
	}
	// Disable automatic unlink on listener close so `mcpvfs unmount` only observes socket removal
	// AFTER spill wipe, MCP shutdown, and audit log flush have all completed.
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("chmod unix socket: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/invoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req InvokeRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 16*1024*1024))
		dec.UseNumber()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, InvokeResponse{
				Status: "error",
				Error:  fmt.Sprintf("invalid request json: %v", err),
			})
			return
		}
		ctx := r.Context()
		var cancel context.CancelFunc
		if req.TimeoutMs > 0 {
			ctx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMs)*time.Millisecond)
			defer cancel()
		}
		resp := handler(ctx, req)
		code := http.StatusOK
		if resp.Status == "error" {
			code = http.StatusUnprocessableEntity
		}
		writeJSON(w, code, resp)
	})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("shutting down\n"))
		if onShutdown != nil {
			go onShutdown()
		}
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
	go func() { _ = srv.Serve(ln) }()

	return &Server{
		socketPath: socketPath,
		listener:   ln,
		httpServer: srv,
	}, nil
}

// writeJSON marshals BEFORE writing headers so invalid json.RawMessage can never produce an empty 200 body.
func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		fallback, _ := json.Marshal(InvokeResponse{
			Status: "error",
			Error:  fmt.Sprintf("encode daemon response: %v", err),
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(fallback)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) SocketPath() string { return s.socketPath }

// ShutdownServer stops accepting new RPCs and drains in-flight invocations without unlinking socketPath yet.
func (s *Server) ShutdownServer() error {
	if s == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.httpServer.Shutdown(ctx)
	return s.listener.Close()
}

// RemoveSocket removes the UDS path; call this as the very last cleanup step.
func (s *Server) RemoveSocket() error {
	if s == nil {
		return nil
	}
	err := os.Remove(s.socketPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	_ = s.ShutdownServer()
	return s.RemoveSocket()
}

func udsClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
}

// Invoke sends one tool invocation request over the local Unix Domain Socket.
func Invoke(ctx context.Context, socketPath string, req InvokeRequest) (InvokeResponse, error) {
	client := udsClient(socketPath)
	payload, err := json.Marshal(req)
	if err != nil {
		return InvokeResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/invoke", bytes.NewReader(payload))
	if err != nil {
		return InvokeResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return InvokeResponse{}, fmt.Errorf("connect to mcpvfs daemon (%s): %w", socketPath, err)
	}
	defer httpResp.Body.Close()

	var resp InvokeResponse
	if err := json.NewDecoder(httpResp.Body).Decode(&resp); err != nil {
		return InvokeResponse{}, fmt.Errorf("decode daemon response: %w", err)
	}
	return resp, nil
}

// Shutdown requests the daemon listening on socketPath to unmount cleanly and exit (triggering spill wipe).
func Shutdown(ctx context.Context, socketPath string) error {
	client := udsClient(socketPath)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/shutdown", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("shutdown returned status %d", resp.StatusCode)
	}
	return nil
}
