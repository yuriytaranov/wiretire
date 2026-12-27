package clientipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"wiretire/internal/clientcore"
	"wiretire/internal/model"
)

// SocketPath returns the canonical per-user local IPC endpoint for configDir
// (Unix domain socket on Linux/macOS, Named Pipe on Windows).
func SocketPath(configDir string) string {
	return UserEndpoint(configDir)
}

// ResolveEndpoint discovers the active WireTire service IPC endpoint:
// - explicit endpoint (if non-empty) or WIRETIRE_IPC_ADDR env var
// - system mode ("system"): SystemEndpoint()
// - user mode ("user"): UserEndpoint(configDir)
// - auto ("auto" or ""): prefers active running endpoint (checks SystemEndpoint first if reachable, then UserEndpoint).
func ResolveEndpoint(mode, configDir, explicit string) (endpoint string, resolvedMode string) {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit), mode
	}
	if env := strings.TrimSpace(os.Getenv("WIRETIRE_IPC_ADDR")); env != "" {
		return env, mode
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "system":
		return SystemEndpoint(), "system"
	case "user":
		return UserEndpoint(configDir), "user"
	default:
		ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
		defer cancel()
		sysEP := SystemEndpoint()
		if NewClientAt(sysEP).Ping(ctx) {
			return sysEP, "system"
		}
		usrEP := UserEndpoint(configDir)
		if NewClientAt(usrEP).Ping(ctx) {
			return usrEP, "user"
		}
		return usrEP, "user"
	}
}

// ServerOptions configures the local IPC HTTP/JSON + NDJSON server.
type ServerOptions struct {
	Endpoint      string
	SystemMode    bool
	AllowedGroup  string
	Core          *clientcore.Core
	CoreGetter    func() *clientcore.Core
	ExtraHandlers func(mux *http.ServeMux)
	OnStop        func()
}

// Server exposes a stable local-only HTTP/JSON + NDJSON IPC interface over a Unix domain socket
// (Linux/macOS) or DACL-protected Windows Named Pipe (Windows).
type Server struct {
	endpoint   string
	coreGetter func() *clientcore.Core
	ln         net.Listener
	cleanup    func()
	httpSrv    *http.Server
	onStop     func()
	closeMu    sync.Mutex
	closed     bool
}

// StartServer starts a user-mode IPC server for configDir (preserving full M07-M10 compatibility).
func StartServer(configDir string, core *clientcore.Core, onStop func()) (*Server, error) {
	return StartServerWithOptions(ServerOptions{
		Endpoint:   SocketPath(configDir),
		SystemMode: false,
		Core:       core,
		OnStop:     onStop,
	})
}

// StartServerWithOptions starts a cross-platform local IPC server (user or system mode).
func StartServerWithOptions(opts ServerOptions) (*Server, error) {
	ep := strings.TrimSpace(opts.Endpoint)
	if ep == "" {
		if opts.SystemMode {
			ep = SystemEndpoint()
		} else {
			return nil, errors.New("IPC endpoint is required")
		}
	}
	getter := opts.CoreGetter
	if getter == nil {
		fixedCore := opts.Core
		getter = func() *clientcore.Core { return fixedCore }
	}

	ln, cleanup, err := listenIPC(ep, opts.SystemMode, opts.AllowedGroup)
	if err != nil {
		return nil, err
	}

	s := &Server{
		endpoint:   ep,
		coreGetter: getter,
		ln:         ln,
		cleanup:    cleanup,
		onStop:     opts.OnStop,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/watch", s.handleWatch)
	mux.HandleFunc("/v1/connect", s.handleConnect)
	mux.HandleFunc("/v1/disconnect", s.handleDisconnect)
	mux.HandleFunc("/v1/autostart", s.handleAutostart)
	mux.HandleFunc("/v1/binding/configure", s.handleConfigureBinding)
	mux.HandleFunc("/v1/route/check", s.handleRouteCheck)
	mux.HandleFunc("/v1/shutdown", s.handleShutdown)
	if opts.ExtraHandlers != nil {
		opts.ExtraHandlers(mux)
	}

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = s.httpSrv.Serve(ln)
	}()
	return s, nil
}

func (s *Server) Endpoint() string { return s.endpoint }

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
	if s.cleanup != nil {
		s.cleanup()
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) requireCore(w http.ResponseWriter) *clientcore.Core {
	c := s.coreGetter()
	if c == nil {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{
			"error":    "device is not enrolled yet",
			"enrolled": false,
		})
		return nil
	}
	return c
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	c := s.coreGetter()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"pid":      os.Getpid(),
		"enrolled": c != nil,
		"endpoint": s.endpoint,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	c := s.coreGetter()
	if c == nil {
		writeJSON(w, http.StatusOK, clientcore.CoreSnapshot{
			ControlState: clientcore.ControlUnreachable,
			HumanSummary: "устройство не подключено к сети (ожидает приглашения)",
			ObservedAt:   time.Now().UTC(),
			Routes:       []clientcore.RouteSessionSnapshot{},
		})
		return
	}
	writeJSON(w, http.StatusOK, c.Status())
}

func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)

	c := s.coreGetter()
	if c == nil {
		_ = enc.Encode(clientcore.CoreSnapshot{
			ControlState: clientcore.ControlUnreachable,
			HumanSummary: "устройство не подключено к сети (ожидает приглашения)",
			ObservedAt:   time.Now().UTC(),
			Routes:       []clientcore.RouteSessionSnapshot{},
		})
		if fl != nil {
			fl.Flush()
		}
		// Wait either for context cancellation or for enrollment to initialize Core.
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-t.C:
				if c = s.coreGetter(); c != nil {
					goto watchCore
				}
			}
		}
	}

watchCore:
	ch, unsub := c.WatchState(r.Context())
	defer unsub()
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
	c := s.requireCore(w)
	if c == nil {
		return
	}
	var req clientcore.ConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	snap, err := c.Connect(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "session": snap})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	c := s.requireCore(w)
	if c == nil {
		return
	}
	var req struct {
		RouteRef string `json:"route_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	snap, err := c.Disconnect(r.Context(), req.RouteRef)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "session": snap})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleAutostart(w http.ResponseWriter, r *http.Request) {
	c := s.requireCore(w)
	if c == nil {
		return
	}
	var req struct {
		RouteRef  string `json:"route_ref"`
		Autostart bool   `json:"autostart"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	b, err := c.SetAutostart(r.Context(), req.RouteRef, req.Autostart)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleConfigureBinding(w http.ResponseWriter, r *http.Request) {
	c := s.requireCore(w)
	if c == nil {
		return
	}
	var req struct {
		RouteRef      string             `json:"route_ref"`
		SocksPort     *uint16            `json:"socks_port,omitempty"`
		AutostartMode clientcore.RunMode `json:"autostart_mode,omitempty"`
		Autostart     *bool              `json:"autostart,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	b, err := c.ConfigureBinding(r.Context(), req.RouteRef, req.SocksPort, req.AutostartMode, req.Autostart)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func (s *Server) handleRouteCheck(w http.ResponseWriter, r *http.Request) {
	c := s.requireCore(w)
	if c == nil {
		return
	}
	var req struct {
		RouteRef string `json:"route_ref"`
		Revision uint64 `json:"revision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := c.CheckRoute(r.Context(), req.RouteRef, req.Revision)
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
	endpoint string
	hc       *http.Client
}

// NewClient creates an IPC client for configDir's user endpoint.
func NewClient(configDir string) *Client {
	return NewClientAt(SocketPath(configDir))
}

// NewClientAt creates an IPC client targeting an explicit Unix socket path or Windows Named Pipe.
func NewClientAt(endpoint string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialIPC(ctx, endpoint)
		},
	}
	return &Client{
		endpoint: endpoint,
		hc:       &http.Client{Transport: tr},
	}
}

func (c *Client) Endpoint() string { return c.endpoint }

// DoJSON executes a generic JSON RPC over the local IPC channel (used by wiretirectl and desktop GUI).
func (c *Client) DoJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://ipc"+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var errWrap struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rawResp, &errWrap) == nil && errWrap.Error != "" {
			return errors.New(errWrap.Error)
		}
		return errors.New(strings.TrimSpace(string(rawResp)))
	}
	if respOut != nil && len(rawResp) > 0 {
		return json.Unmarshal(rawResp, respOut)
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ipc/v1/health", nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (c *Client) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.DoJSON(ctx, http.MethodGet, "/v1/health", nil, &out)
	return out, err
}

func (c *Client) Status(ctx context.Context) (clientcore.CoreSnapshot, error) {
	var out clientcore.CoreSnapshot
	err := c.DoJSON(ctx, http.MethodGet, "/v1/status", nil, &out)
	return out, err
}

func (c *Client) Connect(ctx context.Context, cr clientcore.ConnectRequest) (clientcore.RouteSessionSnapshot, error) {
	raw, _ := json.Marshal(cr)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://ipc/v1/connect", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return clientcore.RouteSessionSnapshot{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		var errWrap struct {
			Error   string                          `json:"error"`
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
	var out clientcore.RouteSessionSnapshot
	err := c.DoJSON(ctx, http.MethodPost, "/v1/disconnect", map[string]string{"route_ref": routeRef}, &out)
	return out, err
}

func (c *Client) SetAutostart(ctx context.Context, routeRef string, enabled bool) (model.LocalBinding, error) {
	var out model.LocalBinding
	err := c.DoJSON(ctx, http.MethodPost, "/v1/autostart", map[string]any{"route_ref": routeRef, "autostart": enabled}, &out)
	return out, err
}

func (c *Client) ConfigureBinding(ctx context.Context, routeRef string, socksPort *uint16, autostartMode clientcore.RunMode, autostart *bool) (model.LocalBinding, error) {
	var out model.LocalBinding
	payload := map[string]any{"route_ref": routeRef}
	if socksPort != nil {
		payload["socks_port"] = *socksPort
	}
	if autostartMode != "" {
		payload["autostart_mode"] = autostartMode
	}
	if autostart != nil {
		payload["autostart"] = *autostart
	}
	err := c.DoJSON(ctx, http.MethodPost, "/v1/binding/configure", payload, &out)
	return out, err
}

func (c *Client) CheckRoute(ctx context.Context, routeRef string, revision uint64) (clientcore.RouteCheckResult, error) {
	var out clientcore.RouteCheckResult
	err := c.DoJSON(ctx, http.MethodPost, "/v1/route/check", map[string]any{"route_ref": routeRef, "revision": revision}, &out)
	return out, err
}

func (c *Client) Shutdown(ctx context.Context) error {
	return c.DoJSON(ctx, http.MethodPost, "/v1/shutdown", nil, nil)
}

func (c *Client) Watch(ctx context.Context, onEvent func(clientcore.CoreSnapshot) bool) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ipc/v1/watch", nil)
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
