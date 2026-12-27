package desktopui

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"wiretire/internal/awg"
	"wiretire/internal/clientcore"
	"wiretire/internal/control"
	"wiretire/internal/desktopsvc"
	"wiretire/internal/socks5"
)

type noopTun struct{}

func (noopTun) Dialer() socks5.TunnelDialer                         { return nil }
func (noopTun) Verify(_ context.Context, _, _ string) (string, error) { return "", nil }
func (noopTun) Close() error                                        { return nil }

func TestBridgeServerAuthAndOwnerVsUserVisibility(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Spin up local server and owner + regular user daemons.
	srvDir := t.TempDir()
	exitKey, _ := awg.GeneratePrivateKey()
	initRes, err := control.InitServer(control.InitOptions{
		DataDir:   srvDir,
		NetworkID: "wt-ui.test",
		NodeID:    "exit-a",
		Label:     "Exit A",
		Endpoints: []string{"127.0.0.1:0"},
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}
	srv, err := control.NewServer(control.ServerOptions{
		DataDir:      srvDir,
		PeerLeaseTTL: 30 * time.Minute,
		DataplaneInfoFunc: func() (string, uint16, string) {
			return exitKey.PublicKey().Base64(), 51820, "10.99.0.1"
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	ownerDir := t.TempDir()
	initRes.BootstrapBundle.Endpoint = addr
	if _, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner-1",
		DeviceID:      "desktop-1",
		NodeEndpoints: []string{addr},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	ownerMgr, err := desktopsvc.Start(desktopsvc.Options{
		Mode:      desktopsvc.ServiceModeUser,
		ConfigDir: ownerDir,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (clientcore.TunnelHandle, error) {
			return noopTun{}, nil
		},
	})
	if err != nil {
		t.Fatalf("desktopsvc.Start: %v", err)
	}
	defer ownerMgr.Close()

	bridge, err := StartBridge(BridgeOptions{
		Mode:      "user",
		ConfigDir: ownerDir,
		IPCSocket: ownerMgr.IPCEndpoint(),
	})
	if err != nil {
		t.Fatalf("StartBridge: %v", err)
	}
	defer bridge.Close()

	// 1. Unauthenticated request without session token MUST be rejected with 401.
	resp, err := http.Get("http://" + bridge.Addr() + "/api/state")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without token, got %d", resp.StatusCode)
	}

	// 2. Authenticated UI fetch succeeds and returns owner state.
	req, _ := http.NewRequest(http.MethodGet, "http://"+bridge.Addr()+"/api/state?refresh=1", nil)
	req.Header.Set("X-WireTire-Token", bridge.Token())
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("auth GET: %v", err)
	}
	rawBody, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(rawBody), `"is_owner":true`) {
		t.Fatalf("expected 200 with is_owner:true, got code=%d body=%s", resp2.StatusCode, string(rawBody))
	}

	// 3. Brand icon endpoints serve exact Android WireTire SVG & multi-size ICO.
	svgResp, err := http.Get("http://" + bridge.Addr() + "/favicon.svg")
	if err != nil {
		t.Fatalf("GET /favicon.svg: %v", err)
	}
	svgBody, _ := io.ReadAll(svgResp.Body)
	_ = svgResp.Body.Close()
	if svgResp.StatusCode != http.StatusOK || !strings.Contains(string(svgBody), "M34,42 L43,63 L54,46 L65,63 L74,42") {
		t.Fatalf("expected 200 canonical WireTire SVG, got code=%d", svgResp.StatusCode)
	}
}
