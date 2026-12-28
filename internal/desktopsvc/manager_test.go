package desktopsvc

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/clientcore"
	"wiretire/internal/clientipc"
	"wiretire/internal/control"
	"wiretire/internal/socks5"
)

type fakeTun struct{}

func (fakeTun) Dialer() socks5.TunnelDialer                         { return nil }
func (fakeTun) Verify(_ context.Context, _, _ string) (string, error) { return "198.51.100.99", nil }
func (fakeTun) Close() error                                        { return nil }

func reserveFreeTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestDesktopServiceUnenrolledBootEnrollOwnerVsUserAndAutostart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Spin up an in-process control-plane server node.
	srvDir := t.TempDir()
	ctrlAddr := reserveFreeTCPAddr(t)
	exitKey, _ := awg.GeneratePrivateKey()
	initRes, err := control.InitServer(control.InitOptions{
		DataDir:   srvDir,
		NetworkID: "net-desktop.test",
		NodeID:    "exit-a",
		Label:     "Exit A",
		Endpoints: []string{ctrlAddr},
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
	if _, err := srv.Start(ctrlAddr); err != nil {
		_ = srv.Stop()
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	// 1. Start an UNENROLLED desktop daemon (simulating fresh OS boot after DMG/MSI/DEB install).
	unregDir := t.TempDir()
	unregMgr, err := Start(Options{
		Mode:      ServiceModeUser,
		ConfigDir: unregDir,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (clientcore.TunnelHandle, error) {
			return fakeTun{}, nil
		},
	})
	if err != nil {
		t.Fatalf("Start unenrolled Manager: %v", err)
	}
	defer unregMgr.Close()

	unregCli := clientipc.NewClientAt(unregMgr.IPCEndpoint())
	if !unregCli.Ping(ctx) {
		t.Fatalf("expected unenrolled daemon IPC to respond to Ping")
	}
	var unregState DesktopState
	if err := unregCli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state", nil, &unregState); err != nil {
		t.Fatalf("GET /v1/desktop/state on unenrolled daemon: %v", err)
	}
	if unregState.Enrolled || unregState.IsOwner || unregState.Owner != nil {
		t.Fatalf("unexpected enrolled/owner state on fresh daemon: %+v", unregState)
	}

	// 2. Bootstrap owner profile and start owner desktop daemon.
	ownerDir := t.TempDir()
	initRes.BootstrapBundle.Endpoint = ctrlAddr
	if _, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner-1",
		DeviceID:      "desktop-1",
		NodeEndpoints: []string{ctrlAddr},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	ownerMgr, err := Start(Options{
		Mode:      ServiceModeUser,
		ConfigDir: ownerDir,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (clientcore.TunnelHandle, error) {
			return fakeTun{}, nil
		},
	})
	if err != nil {
		t.Fatalf("Start owner Manager: %v", err)
	}
	defer ownerMgr.Close()
	ownerCli := clientipc.NewClientAt(ownerMgr.IPCEndpoint())

	var ownerState DesktopState
	if err := ownerCli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state?refresh=1", nil, &ownerState); err != nil {
		t.Fatalf("owner /v1/desktop/state: %v", err)
	}
	if !ownerState.Enrolled || !ownerState.IsOwner || ownerState.Role != "owner" || ownerState.Owner == nil {
		t.Fatalf("expected owner role with OwnerManagementView, got enrolled=%v is_owner=%v role=%q owner=%v",
			ownerState.Enrolled, ownerState.IsOwner, ownerState.Role, ownerState.Owner)
	}

	// 3. Owner creates route + user "user-1" + grant + device invite via desktop IPC, and unenrolled daemon enrolls live!
	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/route/save", map[string]any{
		"route_id":     "work",
		"name":         "Работа",
		"relays":       []string{},
		"exit_id":      "exit-a",
		"allow_direct": true,
		"publish":      true,
	}, nil); err != nil {
		t.Fatalf("owner save/publish route: %v", err)
	}

	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/user/upsert", map[string]any{
		"user_id":     "user-1",
		"role":        "user",
		"enabled":     true,
		"create_only": true,
	}, nil); err != nil {
		t.Fatalf("owner create user-1: %v", err)
	}
	// Duplicate user creation with create_only=true must return an explicit error (not silently succeed).
	if dupErr := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/user/upsert", map[string]any{
		"user_id":     "user-1",
		"role":        "user",
		"enabled":     true,
		"create_only": true,
	}, nil); dupErr == nil || !strings.Contains(dupErr.Error(), "уже существует") {
		t.Fatalf("expected explicit duplicate user error on create_only=true, got %v", dupErr)
	}

	var invResp struct {
		InviteURI string `json:"invite_uri"`
	}
	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/invite/create", map[string]any{
		"user_id":  "user-1",
		"kind":     "device",
		"ttl_sec":  600,
		"endpoint": ctrlAddr,
	}, &invResp); err != nil {
		t.Fatalf("owner create invite: %v", err)
	}
	if invResp.InviteURI == "" {
		t.Fatalf("empty invite_uri")
	}

	var subRes struct {
		EnrollmentID         string `json:"enrollment_id"`
		PublicKeyFingerprint string `json:"public_key_fingerprint"`
	}
	if err := unregCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/enroll/submit", map[string]any{
		"invite_uri": invResp.InviteURI,
		"device_id":  "desktop-2",
	}, &subRes); err != nil {
		t.Fatalf("user enroll submit: %v", err)
	}

	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/enrollment/approve", map[string]any{
		"enrollment_id": subRes.EnrollmentID,
		"fingerprint":   subRes.PublicKeyFingerprint,
	}, nil); err != nil {
		t.Fatalf("owner approve enrollment: %v", err)
	}

	var compRes struct {
		Status string `json:"status"`
	}
	if err := unregCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/enroll/complete", map[string]any{}, &compRes); err != nil {
		t.Fatalf("user enroll complete: %v", err)
	}
	if compRes.Status != "approved" {
		t.Fatalf("expected approved status, got %q", compRes.Status)
	}

	// 4. Verify regular user does NOT see OwnerManagementView AND is blocked from owner endpoints!
	var userState DesktopState
	if err := unregCli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state?refresh=1", nil, &userState); err != nil {
		t.Fatalf("user /v1/desktop/state: %v", err)
	}
	if !userState.Enrolled || userState.IsOwner || userState.Role != "user" || userState.Owner != nil {
		t.Fatalf("regular user MUST NOT have IsOwner or Owner view: is_owner=%v role=%q owner=%+v",
			userState.IsOwner, userState.Role, userState.Owner)
	}
	if len(userState.Routes) != 1 || userState.Routes[0].RouteID != "work" {
		t.Fatalf("expected auto-granted route work visible to user-1 without manual grant, got %+v", userState.Routes)
	}

	// Owner publishes a NEW route "reserve" -> must automatically appear for existing user-1 without manual grant!
	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/route/save", map[string]any{
		"route_id":     "reserve",
		"name":         "Резерв",
		"relays":       []string{},
		"exit_id":      "exit-a",
		"allow_direct": true,
		"publish":      true,
	}, nil); err != nil {
		t.Fatalf("owner save/publish second route reserve: %v", err)
	}
	if err := unregCli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state?refresh=1", nil, &userState); err != nil {
		t.Fatalf("user /v1/desktop/state after new route: %v", err)
	}
	if len(userState.Routes) != 2 {
		t.Fatalf("expected newly created route reserve to be auto-granted to user-1, got %+v", userState.Routes)
	}

	// Owner can disable user-1 and re-enable user-1 to restore access cleanly.
	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/user/upsert", map[string]any{
		"user_id": "user-1",
		"role":    "user",
		"enabled": false,
	}, nil); err != nil {
		t.Fatalf("owner disable user-1: %v", err)
	}
	if err := ownerCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/user/upsert", map[string]any{
		"user_id": "user-1",
		"role":    "user",
		"enabled": true,
	}, nil); err != nil {
		t.Fatalf("owner re-enable user-1: %v", err)
	}

	err = unregCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/owner/invite/create", map[string]any{
		"user_id": "user-1",
		"kind":    "device",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "OWNER_REQUIRED") {
		t.Fatalf("expected OWNER_REQUIRED rejection for non-owner admin invite creation, got %v", err)
	}

	// Regular user CAN create a self-device invite strictly for their own user_id ("user-1") via /v1/desktop/device/invite!
	var selfInv struct {
		InviteURI    string   `json:"invite_uri"`
		TargetUserID string   `json:"target_user_id"`
		QRRows       []string `json:"qr_rows"`
	}
	if err := unregCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/device/invite", map[string]any{"ttl_sec": 600}, &selfInv); err != nil {
		t.Fatalf("expected regular user /v1/desktop/device/invite to succeed, got %v", err)
	}
	if selfInv.InviteURI == "" || selfInv.TargetUserID != "user-1" || len(selfInv.QRRows) == 0 {
		t.Fatalf("unexpected self-device invite response: %+v", selfInv)
	}
	if len(ownerState.OwnDevices) == 0 || len(userState.OwnDevices) == 0 {
		t.Fatalf("expected OwnDevices populated for both owner (%d) and user (%d)", len(ownerState.OwnDevices), len(userState.OwnDevices))
	}

	// 5. Verify designated Primary OS VPN (/v1/desktop/route/primary) and default unassigned SOCKS5 port (23480):
	if err := unregCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/route/primary", map[string]any{"route_id": "work"}, nil); err != nil {
		t.Fatalf("set primary route: %v", err)
	}
	var afterPrim DesktopState
	if err := unregCli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state", nil, &afterPrim); err != nil {
		t.Fatalf("get state after primary: %v", err)
	}
	if afterPrim.PrimarySystemRouteID != "work" || len(afterPrim.Routes) < 1 {
		t.Fatalf("expected PrimarySystemRouteID=work, got %+v", afterPrim)
	}
	var foundPrimary bool
	for _, r := range afterPrim.Routes {
		if r.RouteID == "work" && r.IsPrimarySystem {
			foundPrimary = true
		}
	}
	if !foundPrimary {
		t.Fatalf("expected work IsPrimarySystem=true, got %+v", afterPrim.Routes)
	}

	// Connect SOCKS5 with SocksPort=0 (auto) and Autostart=true -> must pick DefaultSocksBasePort (23480), NOT 1081!
	autoTrue := true
	sessSnap, err := unregCli.Connect(ctx, clientcore.ConnectRequest{
		RouteRef:  "work",
		Mode:      clientcore.ModeSOCKS5,
		SocksPort: 0,
		Autostart: &autoTrue,
	})
	if err != nil {
		t.Fatalf("user connect SOCKS5: %v", err)
	}
	if sessSnap.VPNState != clientcore.VPNConnected || sessSnap.SocksPort < clientcore.DefaultSocksBasePort {
		t.Fatalf("expected SOCKS5 port >= %d, got %+v", clientcore.DefaultSocksBasePort, sessSnap)
	}
	assignedSocksPort := sessSnap.SocksPort
	_ = unregMgr.Close()

	rebootMgr, err := Start(Options{
		Mode:      ServiceModeUser,
		ConfigDir: unregDir,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (clientcore.TunnelHandle, error) {
			return fakeTun{}, nil
		},
	})
	if err != nil {
		t.Fatalf("Start rebooted Manager: %v", err)
	}
	defer rebootMgr.Close()
	rebootCli := clientipc.NewClientAt(rebootMgr.IPCEndpoint())

	var restored bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cs, serr := rebootCli.Status(ctx)
		if serr == nil && cs.PrimarySystemRouteID == "work" {
			for _, rs := range cs.Routes {
				if rs.RouteID == "work" && rs.Mode == clientcore.ModeSOCKS5 && rs.VPNState == clientcore.VPNConnected && rs.SocksPort == assignedSocksPort && rs.IsPrimarySystem {
					restored = true
					break
				}
			}
		}
		if restored {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !restored {
		t.Fatalf("expected autostart SOCKS5 route (:%d) and PrimarySystemRouteID=work to restore on service restart", clientcore.DefaultSocksBasePort)
	}

	// Clearing primary_system_route_id removes the designation cleanly.
	if err := rebootCli.DoJSON(ctx, http.MethodPost, "/v1/desktop/route/primary", map[string]any{"route_id": ""}, nil); err != nil {
		t.Fatalf("clear primary route: %v", err)
	}
	var clearedPrim DesktopState
	if err := rebootCli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state", nil, &clearedPrim); err != nil {
		t.Fatalf("get state after clear primary: %v", err)
	}
	if clearedPrim.PrimarySystemRouteID != "" || (len(clearedPrim.Routes) > 0 && clearedPrim.Routes[0].IsPrimarySystem) {
		t.Fatalf("expected cleared PrimarySystemRouteID, got %+v", clearedPrim)
	}

	// 6. Verify launchd & systemd manifest generators produce valid boot-autostart definitions.
	plist := RenderLaunchdPlist(MacSystemLabel, "/usr/local/bin/wiretire", ServiceModeSystem, "/Library/Application Support/WireTire/client", "/var/log/wiretire.log")
	if !strings.Contains(plist, "<key>RunAtLoad</key><true/>") || !strings.Contains(plist, "--mode") || !strings.Contains(plist, "system") {
		t.Fatalf("unexpected launchd plist:\n%s", plist)
	}
	unit := RenderSystemdUnit("/usr/bin/wiretire", ServiceModeSystem, "")
	if !strings.Contains(unit, "WantedBy=multi-user.target") || !strings.Contains(unit, "daemon --mode system") {
		t.Fatalf("unexpected systemd unit:\n%s", unit)
	}
}

func TestControlRefreshAfterTimeout(t *testing.T) {
	st := DesktopState{ControlState: clientcore.ControlConnected}
	st.setControlResult(nil, context.DeadlineExceeded)
	if st.ControlState != clientcore.ControlUnreachable || st.ControlLastError != context.DeadlineExceeded.Error() {
		t.Fatalf("timeout: state=%s error=%q", st.ControlState, st.ControlLastError)
	}
	for _, stale := range []bool{false, true} {
		cached := DesktopState{ControlState: clientcore.ControlConnected}
		out := mergeLiveSessionsIntoCached(cached, st, nil, nil)
		if out.ControlState != st.ControlState || out.ControlLastError != st.ControlLastError {
			t.Fatal("cached catalog hid the current timeout")
		}
		out.setControlResult(&pb.ReadMeta{ConfigRevision: 7, Stale: stale}, nil)
		want := clientcore.ControlConnected
		if stale {
			want = clientcore.ControlDegraded
		}
		if out.ControlState != want || out.ControlLastError != "" || out.ConfigRevision != 7 {
			t.Fatalf("refresh: state=%s error=%q revision=%d", out.ControlState, out.ControlLastError, out.ConfigRevision)
		}
	}
	st.setControlResult(nil, errors.New("device_revoked"))
	st.setControlResult(nil, context.DeadlineExceeded)
	if st.ControlState != clientcore.ControlRevoked {
		t.Fatal("transient error masked a revoked device")
	}
}
