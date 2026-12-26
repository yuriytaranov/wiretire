package clientipc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"wiretire/internal/clientcore"
	"wiretire/internal/model"
)

// SocketPath returns the canonical local Unix domain socket path for configDir.
// Falls back to a short deterministic /tmp path when configDir/daemon.sock exceeds the
// 104-byte macOS/BSD sockaddr_un sun_path limit.
func SocketPath(configDir string) string {
	p := filepath.Join(configDir, "daemon.sock")
	if len(p) <= 95 {
		return p
	}
	abs, err := filepath.Abs(configDir)
	if err != nil {
		abs = configDir
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join("/tmp", "wt-ipc-"+hex.EncodeToString(sum[:8])+".sock")
}

// Server exposes a stable local-only HTTP/JSON + NDJSON IPC interface over a 0600 Unix domain socket
// so CLI commands and future native desktop UIs share one long-lived clientcore.Core owner.
type Server struct {
	sockPath string
	core     *clientcore.Core
	ln       net.Listener
	httpSrv  *http.Server
	onStop   func()
	closeMu  sync.Mutex
	closed   bool
}

func StartServer(configDir string, core *clientcore.Core, onStop func()) (*Server, error) {
	sockPath := SocketPath(configDir)
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)

	s := &Server{
		sockPath: sockPath,
		core:     core,
		ln:       ln,
		onStop:   onStop,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/watch", s.handleWatch)
	mux.HandleFunc("/v1/connect", s.handleConnect)
	mux.HandleFunc("/v1/disconnect", s.handleDisconnect)
	mux.HandleFunc("/v1/autostart", s.handleAutostart)
	mux.HandleFunc("/v1/route/check", s.handleRouteCheck)
	mux.HandleFunc("/v1/shutdown", s.handleShutdown)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return s, nil
}

func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.httpSrv.Shutdown(ctx)
	_ = s.ln.Close()
	_ = os.Remove(s.sockPath)
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pid": os.Getpid()})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.core.Status())
}

func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)

	ch, unsub := s.core.WatchState(r.Context())
	defer unsub()
	enc := json.NewEncoder(w)
	for snap := range ch {
		if err := enc.Encode(snap); err != nil {
			return
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req clientcore.ConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	snap, err := s.core.Connect(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "session": snap})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteRef string `json:"route_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	snap, err := s.core.Disconnect(r.Context(), req.RouteRef)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "session": snap})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleAutostart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteRef  string `json:"route_ref"`
		Autostart bool   `json:"autostart"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	b, err := s.core.SetAutostart(r.Context(), req.RouteRef, req.Autostart)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleRouteCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteRef string `json:"route_ref"`
		Revision uint64 `json:"revision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := s.core.CheckRoute(r.Context(), req.RouteRef, req.Revision)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"stopping": true})
	if s.onStop != nil {
		go s.onStop()
	}
}

// --- Client ---

type Client struct {
	sockPath string
	hc       *http.Client
}

func NewClient(configDir string) *Client {
	sp := SocketPath(configDir)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sp)
		},
	}
	return &Client{
		sockPath: sp,
		hc:       &http.Client{Transport: tr},
	}
}

func (c *Client) Ping(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/health", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (c *Client) Status(ctx context.Context) (clientcore.CoreSnapshot, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/status", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return clientcore.CoreSnapshot{}, err
	}
	defer resp.Body.Close()
	var out clientcore.CoreSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) Connect(ctx context.Context, cr clientcore.ConnectRequest) (clientcore.RouteSessionSnapshot, error) {
	raw, _ := json.Marshal(cr)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/connect", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return clientcore.RouteSessionSnapshot{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var errWrap struct {
			Error   string                         `json:"error"`
			Session clientcore.RouteSessionSnapshot `json:"session"`
		}
		_ = json.Unmarshal(body, &errWrap)
		if errWrap.Error == "" {
			errWrap.Error = strings.TrimSpace(string(body))
		}
		return errWrap.Session, errors.New(errWrap.Error)
	}
	var out clientcore.RouteSessionSnapshot
	if err := json.Unmarshal(body, &out); err != nil {
		return out, err
	}
	return out, nil
}

func (c *Client) Disconnect(ctx context.Context, routeRef string) (clientcore.RouteSessionSnapshot, error) {
	raw, _ := json.Marshal(map[string]string{"route_ref": routeRef})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/disconnect", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return clientcore.RouteSessionSnapshot{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return clientcore.RouteSessionSnapshot{}, errors.New(strings.TrimSpace(string(body)))
	}
	var out clientcore.RouteSessionSnapshot
	_ = json.Unmarshal(body, &out)
	return out, nil
}

func (c *Client) SetAutostart(ctx context.Context, routeRef string, enabled bool) (model.LocalBinding, error) {
	raw, _ := json.Marshal(map[string]any{"route_ref": routeRef, "autostart": enabled})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/autostart", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return model.LocalBinding{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return model.LocalBinding{}, errors.New(strings.TrimSpace(string(body)))
	}
	var out model.LocalBinding
	_ = json.Unmarshal(body, &out)
	return out, nil
}

func (c *Client) Shutdown(ctx context.Context) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/shutdown", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (c *Client) Watch(ctx context.Context, onEvent func(clientcore.CoreSnapshot) bool) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/watch", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var snap clientcore.CoreSnapshot
		if err := json.Unmarshal([]byte(line), &snap); err != nil {
			continue
		}
		if !onEvent(snap) {
			return nil
		}
	}
	return sc.Err()
}
