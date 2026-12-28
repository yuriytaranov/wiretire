package desktopui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"wiretire/internal/brandicon"
	"wiretire/internal/clientcore"
	"wiretire/internal/clientipc"
	"wiretire/internal/desktopsvc"
)

//go:embed ui/index.html
var uiFS embed.FS

// BridgeOptions configures the authenticated local loopback UI bridge for native desktop webviews.
type BridgeOptions struct {
	Mode      string // "auto" | "system" | "user"
	ConfigDir string
	IPCSocket string
	EnsureDaemon func(ctx context.Context) error
}

// BridgeServer hosts the embedded role-aware WireTire GUI on 127.0.0.1:<ephemeral>
// protected by a random 256-bit per-launch session token and strict Host/Origin validation,
// forwarding all actions over the local Unix domain socket or Windows Named Pipe.
type BridgeServer struct {
	opts    BridgeOptions
	token   string
	ln      net.Listener
	httpSrv *http.Server
	addr    string

	mu        sync.Mutex
	closed    bool
}

func StartBridge(opts BridgeOptions) (*BridgeServer, error) {
	if opts.Mode == "" {
		opts.Mode = "auto"
	}
	var tokBytes [32]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(tokBytes[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen local UI bridge: %w", err)
	}

	b := &BridgeServer{
		opts:  opts,
		token: token,
		ln:    ln,
		addr:  ln.Addr().String(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", b.handleIndex)
	mux.HandleFunc("/favicon.svg", b.handleFaviconSVG)
	mux.HandleFunc("/favicon.ico", b.handleFaviconICO)
	mux.HandleFunc("/api/state", b.requireAuth(b.handleState))
	mux.HandleFunc("/api/connect", b.requireAuth(b.handleConnect))
	mux.HandleFunc("/api/disconnect", b.requireAuth(b.handleDisconnect))
	mux.HandleFunc("/api/binding", b.requireAuth(b.handleBinding))
	mux.HandleFunc("/api/route/check", b.requireAuth(b.handleRouteCheck))
	mux.HandleFunc("/api/route/primary", b.requireAuth(b.handleProxyPOST("/v1/desktop/route/primary")))
	mux.HandleFunc("/api/route/save", b.requireAuth(b.handleProxyPOST("/v1/desktop/route/save")))
	mux.HandleFunc("/api/route/delete", b.requireAuth(b.handleProxyPOST("/v1/desktop/route/delete")))
	mux.HandleFunc("/api/edge/check", b.requireAuth(b.handleProxyPOST("/v1/desktop/edge/check")))
	mux.HandleFunc("/api/endpoint", b.requireAuth(b.handleProxyPOST("/v1/desktop/endpoint")))
	mux.HandleFunc("/api/enroll/preview", b.requireAuth(b.handleProxyPOST("/v1/desktop/enroll/preview")))
	mux.HandleFunc("/api/enroll/submit", b.requireAuth(b.handleProxyPOST("/v1/desktop/enroll/submit")))
	mux.HandleFunc("/api/enroll/complete", b.requireAuth(b.handleProxyPOST("/v1/desktop/enroll/complete")))
	mux.HandleFunc("/api/profile/reset", b.requireAuth(b.handleProxyPOST("/v1/desktop/profile/reset")))
	mux.HandleFunc("/api/device/invite", b.requireAuth(b.handleProxyPOST("/v1/desktop/device/invite")))
	mux.HandleFunc("/api/device/delete", b.requireAuth(b.handleProxyPOST("/v1/desktop/device/delete")))
	mux.HandleFunc("/api/update/check", b.requireAuth(b.handleProxyPOST("/v1/desktop/update/check")))
	mux.HandleFunc("/api/update/postpone", b.requireAuth(b.handleProxyPOST("/v1/desktop/update/postpone")))
	mux.HandleFunc("/api/update/config", b.requireAuth(b.handleProxyPOST("/v1/desktop/update/config")))
	mux.HandleFunc("/api/service/status", b.requireAuth(b.handleServiceStatus))

	// Owner-only endpoints (daemon also enforces requireOwner!):
	mux.HandleFunc("/api/owner/node/enable", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/node/enable")))
	mux.HandleFunc("/api/owner/node/remove", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/node/remove")))
	mux.HandleFunc("/api/owner/invite/create", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/invite/create")))
	mux.HandleFunc("/api/owner/enrollment/approve", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/enrollment/approve")))
	mux.HandleFunc("/api/owner/device/revoke", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/device/revoke")))
	mux.HandleFunc("/api/owner/user/upsert", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/user/upsert")))
	mux.HandleFunc("/api/owner/grant/set", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/grant/set")))
	mux.HandleFunc("/api/owner/ca/import", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/ca/import")))
	mux.HandleFunc("/api/owner/ca/remove", b.requireAuth(b.handleProxyPOST("/v1/desktop/owner/ca/remove")))

	b.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = b.httpSrv.Serve(ln)
	}()
	return b, nil
}

func (b *BridgeServer) Addr() string  { return b.addr }
func (b *BridgeServer) Token() string { return b.token }

// URL returns the authenticated local URL targeting an optional initial tab ("routes", "editor", "settings", "network").
func (b *BridgeServer) URL(tab string) string {
	u := fmt.Sprintf("http://%s/?token=%s", b.addr, b.token)
	if tab != "" {
		u += "#" + tab
	}
	return u
}

func (b *BridgeServer) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = b.httpSrv.Shutdown(ctx)
	return b.ln.Close()
}

func (b *BridgeServer) ipcClient(ctx context.Context) (*clientipc.Client, error) {
	cfgDir := b.opts.ConfigDir
	if cfgDir == "" {
		if b.opts.Mode == "system" {
			cfgDir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeSystem)
		} else {
			cfgDir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeUser)
		}
	}
	ep, _ := clientipc.ResolveEndpoint(b.opts.Mode, cfgDir, b.opts.IPCSocket)
	cli := clientipc.NewClientAt(ep)
	if !cli.Ping(ctx) && b.opts.EnsureDaemon != nil {
		if err := b.opts.EnsureDaemon(ctx); err == nil {
			ep, _ = clientipc.ResolveEndpoint(b.opts.Mode, cfgDir, b.opts.IPCSocket)
			cli = clientipc.NewClientAt(ep)
		}
	}
	return cli, nil
}

// FetchState queries the current DesktopState over IPC (used by system tray & menu builders).
func (b *BridgeServer) FetchState(ctx context.Context, refresh bool) (desktopsvc.DesktopState, error) {
	cli, err := b.ipcClient(ctx)
	if err != nil {
		return desktopsvc.DesktopState{}, err
	}
	path := "/v1/desktop/state"
	if refresh {
		path += "?refresh=1"
	}
	var st desktopsvc.DesktopState
	err = cli.DoJSON(ctx, http.MethodGet, path, nil, &st)
	return st, err
}

// ConnectRoute connects a route over IPC (used by right-click tray menu actions).
func (b *BridgeServer) ConnectRoute(ctx context.Context, req clientcore.ConnectRequest) (clientcore.RouteSessionSnapshot, error) {
	cli, err := b.ipcClient(ctx)
	if err != nil {
		return clientcore.RouteSessionSnapshot{}, err
	}
	return cli.Connect(ctx, req)
}

// DisconnectRoute disconnects a route over IPC (used by right-click tray menu actions).
func (b *BridgeServer) DisconnectRoute(ctx context.Context, routeRef string) (clientcore.RouteSessionSnapshot, error) {
	cli, err := b.ipcClient(ctx)
	if err != nil {
		return clientcore.RouteSessionSnapshot{}, err
	}
	return cli.Disconnect(ctx, routeRef)
}

func (b *BridgeServer) checkToken(r *http.Request) bool {
	// Enforce strict Host header match to prevent DNS rebinding.
	if r.Host != b.addr {
		return false
	}
	if orig := r.Header.Get("Origin"); orig != "" && orig != "http://"+b.addr {
		return false
	}
	if q := r.URL.Query().Get("token"); q != "" {
		if subtle.ConstantTimeCompare([]byte(q), []byte(b.token)) == 1 {
			return true
		}
	}
	if hdr := r.Header.Get("X-WireTire-Token"); hdr != "" {
		if subtle.ConstantTimeCompare([]byte(hdr), []byte(b.token)) == 1 {
			return true
		}
	}
	if ck, err := r.Cookie("wt_ui_token"); err == nil {
		if subtle.ConstantTimeCompare([]byte(ck.Value), []byte(b.token)) == 1 {
			return true
		}
	}
	return false
}

func (b *BridgeServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !b.checkToken(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (b *BridgeServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	if !b.checkToken(r) {
		http.Error(w, "unauthorized: launch WireTire GUI from tray or desktop app", http.StatusUnauthorized)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "wt_ui_token",
		Value:    b.token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	raw, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Inject CSRF session token into the page cleanly without exposing anything outside this authenticated response.
	html := strings.Replace(string(raw), "__WIRETIRE_SESSION_TOKEN__", b.token, 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, html)
}

func (b *BridgeServer) handleFaviconSVG(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = io.WriteString(w, brandicon.AppIconSVG)
}

func (b *BridgeServer) handleFaviconICO(w http.ResponseWriter, _ *http.Request) {
	ico, err := brandicon.BuildWindowsICO()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/x-icon")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(ico)
}

func writeBridgeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeBridgeErr(w http.ResponseWriter, code int, err error) {
	if err == nil {
		err = errors.New("unknown error")
	}
	writeBridgeJSON(w, code, map[string]string{"error": err.Error()})
}

func (b *BridgeServer) handleState(w http.ResponseWriter, r *http.Request) {
	st, err := b.FetchState(r.Context(), r.URL.Query().Get("refresh") == "1")
	if err != nil {
		writeBridgeErr(w, http.StatusBadGateway, fmt.Errorf("служба WireTire недоступна: %w", err))
		return
	}
	writeBridgeJSON(w, http.StatusOK, st)
}

func (b *BridgeServer) handleConnect(w http.ResponseWriter, r *http.Request) {
	var req clientcore.ConnectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	snap, err := b.ConnectRoute(r.Context(), req)
	if err != nil {
		writeBridgeErr(w, http.StatusConflict, err)
		return
	}
	writeBridgeJSON(w, http.StatusOK, snap)
}

func (b *BridgeServer) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteRef string `json:"route_ref"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	snap, err := b.DisconnectRoute(r.Context(), req.RouteRef)
	if err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	writeBridgeJSON(w, http.StatusOK, snap)
}

func (b *BridgeServer) handleBinding(w http.ResponseWriter, r *http.Request) {
	cli, err := b.ipcClient(r.Context())
	if err != nil {
		writeBridgeErr(w, http.StatusBadGateway, err)
		return
	}
	var req struct {
		RouteRef      string             `json:"route_ref"`
		SocksPort     *uint16            `json:"socks_port,omitempty"`
		AutostartMode clientcore.RunMode `json:"autostart_mode,omitempty"`
		Autostart     *bool              `json:"autostart,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	out, err := cli.ConfigureBinding(r.Context(), req.RouteRef, req.SocksPort, req.AutostartMode, req.Autostart)
	if err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	writeBridgeJSON(w, http.StatusOK, out)
}

func (b *BridgeServer) handleRouteCheck(w http.ResponseWriter, r *http.Request) {
	cli, err := b.ipcClient(r.Context())
	if err != nil {
		writeBridgeErr(w, http.StatusBadGateway, err)
		return
	}
	var req struct {
		RouteRef string `json:"route_ref"`
		Revision uint64 `json:"revision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	out, err := cli.CheckRoute(r.Context(), req.RouteRef, req.Revision)
	if err != nil {
		writeBridgeErr(w, http.StatusBadRequest, err)
		return
	}
	writeBridgeJSON(w, http.StatusOK, out)
}

func (b *BridgeServer) handleServiceStatus(w http.ResponseWriter, _ *http.Request) {
	sysSt := desktopsvc.QueryOSServiceStatus(desktopsvc.ServiceModeSystem, "")
	usrSt := desktopsvc.QueryOSServiceStatus(desktopsvc.ServiceModeUser, b.opts.ConfigDir)
	writeBridgeJSON(w, http.StatusOK, map[string]any{
		"system": sysSt,
		"user":   usrSt,
	})
}

func (b *BridgeServer) handleProxyPOST(ipcPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cli, err := b.ipcClient(r.Context())
		if err != nil {
			writeBridgeErr(w, http.StatusBadGateway, err)
			return
		}
		var payload map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&payload)
		}
		if payload == nil {
			payload = map[string]any{}
		}
		var out any
		if err := cli.DoJSON(r.Context(), http.MethodPost, ipcPath, payload, &out); err != nil {
			code := http.StatusBadRequest
			if strings.Contains(err.Error(), "OWNER_REQUIRED") {
				code = http.StatusForbidden
			}
			writeBridgeErr(w, code, err)
			return
		}
		writeBridgeJSON(w, http.StatusOK, out)
	}
}
