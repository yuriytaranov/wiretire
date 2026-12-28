package clientcore

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/control"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/socks5"
)

type fakeTunnel struct {
	verifyDelay time.Duration
	verifyErr   atomic.Value // error
	verifyCalls atomic.Int32
	closed      atomic.Bool
	blockVerify chan struct{}
}

func (f *fakeTunnel) Dialer() socks5.TunnelDialer { return nil }

func (f *fakeTunnel) Verify(ctx context.Context, _, _ string) (string, error) {
	f.verifyCalls.Add(1)
	if f.blockVerify != nil {
		select {
		case <-f.blockVerify:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if f.verifyDelay > 0 {
		select {
		case <-time.After(f.verifyDelay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if v := f.verifyErr.Load(); v != nil {
		if err, ok := v.(error); ok && err != nil {
			return "", err
		}
	}
	return "203.0.113.21", nil
}

func (f *fakeTunnel) Close() error {
	f.closed.Store(true)
	return nil
}

func startTestControlCluster(t *testing.T) (srv *control.Server, addr string, ownerDir string, devBDir string) {
	t.Helper()
	dataDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = ln.Addr().String()
	_ = ln.Close()

	initRes, err := control.InitServer(control.InitOptions{
		DataDir:   dataDir,
		NetworkID: "m07-core-net",
		NodeID:    "relay-a",
		Label:     "Узел A",
		Endpoints: []string{addr},
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}
	exitPriv, _ := awg.GeneratePrivateKey()
	exitPub := exitPriv.PublicKey().Base64()

	srv, err = control.NewServer(control.ServerOptions{
		DataDir:      dataDir,
		PeerLeaseTTL: 5 * time.Minute,
		DataplaneInfoFunc: func() (string, uint16, string) {
			return exitPub, 51820, "203.0.113.10"
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.Start(addr); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })

	ownerDir = t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	initRes.BootstrapBundle.Endpoint = addr
	if _, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "dev-a",
		NodeEndpoints: []string{addr},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	// Enroll Device B
	cc, prof, err := control.DialClientDir(ownerDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	fp, _ := srv.ServerCertFingerprint()
	invResp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "inv-dev-b"},
		TargetUserId: "owner",
		InviteKind:   "device",
		TtlNs:        int64(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	devBDir = t.TempDir()
	pend, err := control.JoinDeviceFlow(ctx, devBDir, pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          invResp.GetInviteId(),
		InviteToken:       invResp.GetInviteToken(),
		Kind:              "device",
		TargetUserID:      "owner",
		Endpoint:          addr,
		ServerFingerprint: fp,
		ExpiresAt:         time.Unix(0, invResp.GetExpiresAtUnixNs()).UTC(),
	}, "dev-b", nil)
	if err != nil {
		t.Fatalf("JoinDeviceFlow: %v", err)
	}
	if err := control.ApproveEnrollmentFlow(ctx, ownerDir, pend.EnrollmentID, pend.PublicKeyFingerprint, 0, nil); err != nil {
		t.Fatalf("ApproveEnrollmentFlow: %v", err)
	}
	if _, st, err := control.CompleteDeviceJoin(ctx, devBDir, nil); err != nil || st != "approved" {
		t.Fatalf("CompleteDeviceJoin: st=%s err=%v", st, err)
	}

	// Save, prepare, publish route "work" ("Работа") and "daily" ("Повседневный") on Device A.
	rCli := pb.NewRoutesServiceClient(cc)
	for _, item := range []struct{ id, name string }{{"work", "Работа"}, {"daily", "Повседневный"}} {
		if _, err := rCli.Save(ctx, &pb.SaveRouteRequest{
			Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "save-" + item.id},
			RouteId:     item.id,
			Name:        item.name,
			AllowDirect: true,
			Revision:    &pb.RouteRevision{ExitId: "relay-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
		}); err != nil {
			t.Fatalf("Save %s: %v", item.id, err)
		}
		if _, err := rCli.Prepare(ctx, &pb.PrepareRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "prep-" + item.id},
			RouteId:  item.id,
			Revision: 1,
		}); err != nil {
			t.Fatalf("Prepare %s: %v", item.id, err)
		}
		if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub-" + item.id},
			RouteId:  item.id,
			Revision: 1,
		}); err != nil {
			t.Fatalf("Publish %s: %v", item.id, err)
		}
	}
	return srv, addr, ownerDir, devBDir
}

func TestM07_T13_CrossDeviceSyncIdempotencyGenerationFenceAndControlSeparation(t *testing.T) {
	srv, _, devADir, devBDir := startTestControlCluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Device A sets local port 1081 & AndroidPolicy -> verify NOT synced to Device B!
	var aFactoryCalls atomic.Int32
	coreA, err := Open(Options{
		ConfigDir:           devADir,
		HealthCheckInterval: 500 * time.Millisecond,
		BaseRetryDelay:      100 * time.Millisecond,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (TunnelHandle, error) {
			aFactoryCalls.Add(1)
			return &fakeTunnel{}, nil
		},
	})
	if err != nil {
		t.Fatalf("Open coreA: %v", err)
	}
	defer coreA.Shutdown(ctx)

	if err := coreA.SetDevicePolicy(model.AndroidPolicy{
		Mode:     model.AndroidInclude,
		Packages: []string{"com.example.work"},
	}); err != nil {
		t.Fatalf("SetDevicePolicy: %v", err)
	}
	autoTrue := true
	snapA, err := coreA.Connect(ctx, ConnectRequest{
		RouteRef:  "Работа", // connect by human Name!
		Mode:      ModeSOCKS5,
		SocksPort: 0, // picks default >=1081
		Autostart: &autoTrue,
	})
	if err != nil || snapA.VPNState != VPNConnected {
		t.Fatalf("coreA Connect failed: snap=%+v err=%v", snapA, err)
	}
	// Repeat Connect MUST be idempotent (zero duplicate tunnels!).
	snapA2, err := coreA.Connect(ctx, ConnectRequest{
		RouteRef:  "work",
		Mode:      ModeSOCKS5,
		SocksPort: snapA.SocksPort,
	})
	if err != nil || snapA2.Generation != snapA.Generation || aFactoryCalls.Load() != 1 {
		t.Fatalf("repeat Connect created duplicate tunnel: gen=%d->%d calls=%d", snapA.Generation, snapA2.Generation, aFactoryCalls.Load())
	}

	// Verify JSON snapshot has zero secrets!
	rawJSON, _ := json.Marshal(coreA.Status())
	if strings.Contains(string(rawJSON), "PRIVATE KEY") || strings.Contains(string(rawJSON), "private_key") {
		t.Fatalf("secret leaked in CoreSnapshot JSON: %s", string(rawJSON))
	}

	// 2. Device B sees shared route "work" ("Работа"), does NOT inherit Device A's local port or AndroidPolicy,
	// restarts cleanly, and connects by name in one action!
	var bCreatedMu sync.Mutex
	var bTunnels []*fakeTunnel
	coreB1, err := Open(Options{
		ConfigDir:           devBDir,
		HealthCheckInterval: 500 * time.Millisecond,
		BaseRetryDelay:      100 * time.Millisecond,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (TunnelHandle, error) {
			ft := &fakeTunnel{}
			bCreatedMu.Lock()
			bTunnels = append(bTunnels, ft)
			bCreatedMu.Unlock()
			return ft, nil
		},
	})
	if err != nil {
		t.Fatalf("Open coreB1: %v", err)
	}
	bStatus := coreB1.Status()
	if bStatus.AndroidPolicy != nil {
		t.Fatalf("Device B illegally inherited Device A's AndroidPolicy: %+v", bStatus.AndroidPolicy)
	}
	foundWork := false
	for _, r := range bStatus.Routes {
		if r.RouteID == "work" && r.RouteName == "Работа" && r.SocksPort == 0 {
			foundWork = true
		}
	}
	if !foundWork {
		t.Fatalf("Device B missing synced route 'work' or leaked local port: %+v", bStatus.Routes)
	}
	_ = coreB1.Shutdown(ctx)

	// Restart Device B core and test late-success generation fencing (T13)!
	releaseGate := make(chan struct{})
	var gateOnce sync.Once
	coreB2, err := Open(Options{
		ConfigDir:           devBDir,
		HealthCheckInterval: 500 * time.Millisecond,
		BaseRetryDelay:      100 * time.Millisecond,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (TunnelHandle, error) {
			return &fakeTunnel{blockVerify: releaseGate}, nil
		},
	})
	if err != nil {
		t.Fatalf("Open coreB2: %v", err)
	}
	defer coreB2.Shutdown(ctx)

	// Start WatchState subscription.
	watchCh, unsubWatch := coreB2.WatchState(ctx)
	defer unsubWatch()
	initSnap := <-watchCh
	if initSnap.DeviceID != "dev-b" {
		t.Fatalf("unexpected WatchState initial snapshot: %+v", initSnap)
	}

	// Kick off Connect with tiny wait timeout so Verify is still blocked in-flight!
	_, _ = coreB2.Connect(ctx, ConnectRequest{
		RouteRef:    "Работа",
		Mode:        ModeVerify,
		WaitTimeout: 80 * time.Millisecond,
	})
	// Immediately Disconnect BEFORE blocked Verify returns!
	discSnap, err := coreB2.Disconnect(ctx, "work")
	if err != nil || discSnap.VPNState != VPNOff {
		t.Fatalf("Disconnect failed: %+v err=%v", discSnap, err)
	}
	// Now release the stale generation's Verify completion!
	gateOnce.Do(func() { close(releaseGate) })
	time.Sleep(150 * time.Millisecond)

	afterLate := coreB2.Status()
	for _, r := range afterLate.Routes {
		if r.RouteID == "work" && r.VPNState != VPNOff {
			t.Fatalf("late success from obsolete generation flipped disconnected route back to %s!", r.VPNState)
		}
	}
	// Control plane MUST still be connected while VPN is off (M07.3)!
	if afterLate.ControlState != ControlConnected {
		t.Fatalf("expected ControlState=connected while VPN off, got %s", afterLate.ControlState)
	}

	// 3. Port conflict isolation (M08.2): occupy a loopback port externally, try connecting 'daily' to it ->
	// ONLY 'daily' gets LOCAL_PORT_IN_USE while 'work' on coreA stays connected!
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()
	busyPort := uint16(busyLn.Addr().(*net.TCPAddr).Port)

	failSnap, err := coreA.Connect(ctx, ConnectRequest{
		RouteRef:  "daily",
		Mode:      ModeSOCKS5,
		SocksPort: busyPort,
	})
	if err == nil || failSnap.LastErrorReason != model.ReasonLocalPortInUse || failSnap.SocksPort != busyPort {
		t.Fatalf("expected LOCAL_PORT_IN_USE preserving port %d, got snap=%+v err=%v", busyPort, failSnap, err)
	}
	// Verify 'work' on coreA is STILL connected!
	stA := coreA.Status()
	for _, r := range stA.Routes {
		if r.RouteID == "work" && r.VPNState != VPNConnected {
			t.Fatalf("port conflict on daily disturbed work: %+v", r)
		}
	}

	// 4. Control Plane stops while coreA has live lease-valid VPN -> ControlState becomes unreachable
	// while VPNState stays connected! (M07.3)
	_ = srv.Stop()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := coreA.Status()
		if st.ControlState == ControlUnreachable {
			for _, r := range st.Routes {
				if r.RouteID == "work" && r.VPNState != VPNConnected {
					t.Fatalf("control plane stop killed live valid VPN: %+v", r)
				}
			}
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("ControlState did not transition to unreachable after server stop: %+v", coreA.Status())
}

func TestM07_AllowedRemoteEntriesAndRetryStopOnDisconnect(t *testing.T) {
	_, _, ownerDir, _ := startTestControlCluster(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Disallowed remote control entry is rejected at Open()!
	if _, err := Open(Options{
		ConfigDir:            ownerDir,
		AllowedRemoteEntries: []string{"192.0.2.11"}, // server is on 127.0.0.1 -> must be rejected!
	}); err == nil {
		t.Fatal("expected Open to reject control endpoint outside AllowedRemoteEntries")
	}

	// 2. Failing tunnel enters retrying, and manual Disconnect halts retries permanently!
	var attempts atomic.Int32
	core, err := Open(Options{
		ConfigDir:            ownerDir,
		AllowedRemoteEntries: []string{"127.0.0.1"},
		BaseRetryDelay:       60 * time.Millisecond,
		MaxRetryDelay:        120 * time.Millisecond,
		TunnelFactory: func(_ context.Context, _ awg.DeviceConfig) (TunnelHandle, error) {
			attempts.Add(1)
			ft := &fakeTunnel{}
			ft.verifyErr.Store(errors.New("simulated relay down"))
			return ft, nil
		},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer core.Shutdown(ctx)

	snap, err := core.Connect(ctx, ConnectRequest{
		RouteRef:    "work",
		Mode:        ModeVerify,
		WaitTimeout: 1 * time.Second,
	})
	if err != nil || snap.VPNState != VPNRetrying {
		t.Fatalf("expected VPNRetrying on failing tunnel, got snap=%+v err=%v", snap, err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := core.Disconnect(ctx, "work"); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	countAfterDisc := attempts.Load()
	time.Sleep(250 * time.Millisecond)
	if attempts.Load() != countAfterDisc {
		t.Fatalf("retries continued after manual Disconnect: %d -> %d", countAfterDisc, attempts.Load())
	}
}

func TestAllowedUDPPortsForHelper(t *testing.T) {
	c := &Core{sessions: map[string]*routeSession{
		"socks": {entryEndpoint: "192.0.2.1:35899", desiredState: DesiredConnected},
		"off":   {entryEndpoint: "192.0.2.2:11111", desiredState: DesiredOff},
	}}
	candidates := []string{"192.0.2.1:20000", "192.0.2.2:51820", "invalid", "192.0.2.3:0"}
	for i := 0; i < 80; i++ {
		candidates = append(candidates, "192.0.2.4:38582")
	}
	if got := c.allowedUDPPortsForHelper(candidates...); !slices.Equal(got, []uint16{35899, 38582}) {
		t.Fatalf("unexpected UDP exceptions: %v", got)
	}
}
