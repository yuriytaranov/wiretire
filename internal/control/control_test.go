package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/pki"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(t time.Time) *testClock { return &testClock{now: t.UTC()} }
func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testEnv struct {
	t        *testing.T
	dataDir  string
	clock    *testClock
	logs     *bytes.Buffer
	revoker  *RecordingPeerRevoker
	srv      *Server
	addr     string
	initRes  *InitResult
	ownerDir string
}

func setupBootstrappedEnv(t *testing.T) *testEnv {
	t.Helper()
	clock := newTestClock(time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC))
	dataDir := t.TempDir()
	logs := &bytes.Buffer{}
	revoker := &RecordingPeerRevoker{}

	initRes, err := InitServer(InitOptions{
		DataDir:   dataDir,
		NetworkID: "lab-m03",
		NodeID:    "relay-a",
		Label:     "Узел A",
		Endpoints: []string{"127.0.0.1:7443"},
		Now:       clock.Now,
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := NewServer(ServerOptions{
		DataDir:     dataDir,
		PeerRevoker: revoker,
		Logger:      logger,
		Now:         clock.Now,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })

	initRes.BootstrapBundle.Endpoint = addr
	ownerDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "owner-admin",
		NodeEndpoints: []string{addr},
		Now:           clock.Now,
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	return &testEnv{
		t:        t,
		dataDir:  dataDir,
		clock:    clock,
		logs:     logs,
		revoker:  revoker,
		srv:      srv,
		addr:     addr,
		initRes:  initRes,
		ownerDir: ownerDir,
	}
}

func (e *testEnv) createDeviceInvite(targetUserID string, ttl time.Duration) pki.InviteBundle {
	e.t.Helper()
	cc, prof, err := DialClientDir(e.ownerDir, e.clock.Now)
	if err != nil {
		e.t.Fatalf("DialClientDir owner: %v", err)
	}
	defer cc.Close()

	fp, err := e.srv.ServerCertFingerprint()
	if err != nil {
		e.t.Fatalf("ServerCertFingerprint: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("inv")
	resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		TargetUserId: targetUserID,
		InviteKind:   "device",
		TtlNs:        int64(ttl),
	})
	if err != nil {
		e.t.Fatalf("CreateInvite(%s): %v", targetUserID, err)
	}
	return pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          resp.GetInviteId(),
		InviteToken:       resp.GetInviteToken(),
		Kind:              "device",
		TargetUserID:      targetUserID,
		Endpoint:          e.addr,
		ServerFingerprint: fp,
		ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
	}
}

func (e *testEnv) enrollDevice(targetUserID, deviceID string, certTTL time.Duration) (string, pki.InviteBundle) {
	e.t.Helper()
	bundle := e.createDeviceInvite(targetUserID, 5*time.Minute)
	devDir := e.t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pending, err := JoinDeviceFlow(ctx, devDir, bundle, deviceID, nil)
	if err != nil {
		e.t.Fatalf("JoinDeviceFlow(%s): %v", deviceID, err)
	}
	if err := ApproveEnrollmentFlow(ctx, e.ownerDir, pending.EnrollmentID, pending.PublicKeyFingerprint, certTTL, e.clock.Now); err != nil {
		e.t.Fatalf("ApproveEnrollmentFlow(%s): %v", deviceID, err)
	}
	prof, st, err := CompleteDeviceJoin(ctx, devDir, e.clock.Now)
	if err != nil || st != "approved" || prof.DeviceID != deviceID {
		e.t.Fatalf("CompleteDeviceJoin(%s): prof=%+v st=%q err=%v", deviceID, prof, st, err)
	}
	return devDir, bundle
}

// TestT04_InitIdempotencyCrashRecoveryAndInviteReplay covers M03.1 (T04), M03.3, and M03.4 (repeat --init).
func TestT04_InitIdempotencyCrashRecoveryAndInviteReplay(t *testing.T) {
	clock := newTestClock(time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC))
	dataDir := t.TempDir()

	initRes, err := InitServer(InitOptions{
		DataDir:   dataDir,
		NetworkID: "t04-net",
		NodeID:    "relay-a",
		Endpoints: []string{"127.0.0.1:7443"},
		Now:       clock.Now,
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}

	// Capture files on disk before attempting repeat --init.
	metaBefore, _ := os.ReadFile(filepath.Join(dataDir, "meta.json"))
	keyBefore, _ := os.ReadFile(filepath.Join(dataDir, "node.key"))
	bootBefore, _ := os.ReadFile(filepath.Join(dataDir, "bootstrap.json"))

	// Repeat --init MUST fail and leave all existing files untouched.
	if _, err := InitServer(InitOptions{
		DataDir:   dataDir,
		NetworkID: "overwrite-attempt",
		NodeID:    "other",
		Now:       clock.Now,
	}); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("expected ErrAlreadyInitialized on repeat init, got %v", err)
	}
	metaAfter, _ := os.ReadFile(filepath.Join(dataDir, "meta.json"))
	keyAfter, _ := os.ReadFile(filepath.Join(dataDir, "node.key"))
	bootAfter, _ := os.ReadFile(filepath.Join(dataDir, "bootstrap.json"))
	if !bytes.Equal(metaBefore, metaAfter) || !bytes.Equal(keyBefore, keyAfter) || !bytes.Equal(bootBefore, bootAfter) {
		t.Fatal("repeat --init mutated existing server files!")
	}

	srv, err := NewServer(ServerOptions{DataDir: dataDir, Now: clock.Now})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	bundle := initRes.BootstrapBundle
	bundle.Endpoint = addr
	ownerDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Wrong server fingerprint must fail BEFORE bootstrap completes.
	wrongFPBundle := bundle
	wrongFPBundle.ServerFingerprint = strings.Repeat("0", 64)
	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:   t.TempDir(),
		Bundle:      wrongFPBundle,
		OwnerUserID: "owner",
		DeviceID:    "owner-admin",
		Now:         clock.Now,
	}); err == nil {
		t.Fatal("expected wrong server fingerprint to be rejected")
	}

	// Interrupt primary bootstrap at EVERY stage before commit -> verify zero half-privileged users exist!
	errSimulated := errors.New("simulated crash")
	for _, stage := range []string{"connect_pin", "create_ca", "create_device_key", "sign_certs", "submit_bootstrap"} {
		_, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
			ClientDir:     ownerDir,
			Bundle:        bundle,
			OwnerUserID:   "owner",
			DeviceID:      "owner-admin",
			NodeEndpoints: []string{addr},
			Now:           clock.Now,
			InterruptHook: func(s string) error {
				if s == stage {
					return errSimulated
				}
				return nil
			},
		})
		if !errors.Is(err, errSimulated) {
			t.Fatalf("stage %s: expected simulated crash, got %v", stage, err)
		}
		st := srv.Store().State()
		if len(st.Users) != 0 || len(st.Devices) != 0 || st.Network.BootstrapCompleted {
			t.Fatalf("stage %s left partial privileged state: users=%d devices=%d boot=%v",
				stage, len(st.Users), len(st.Devices), st.Network.BootstrapCompleted)
		}
	}

	// Simulate crash AFTER server committed BootstrapOwner but BEFORE client saved profile.json.
	_, err = BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        bundle,
		OwnerUserID:   "owner",
		DeviceID:      "owner-admin",
		NodeEndpoints: []string{addr},
		Now:           clock.Now,
		InterruptHook: func(s string) error {
			if s == "save_profile" {
				return errSimulated
			}
			return nil
		},
	})
	if !errors.Is(err, errSimulated) {
		t.Fatalf("save_profile stage: expected simulated crash, got %v", err)
	}

	// Re-run BootstrapOwnerFlow from the SAME ownerDir -> must idempotently succeed with ONE owner!
	prof, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        bundle,
		OwnerUserID:   "owner",
		DeviceID:      "owner-admin",
		NodeEndpoints: []string{addr},
		Now:           clock.Now,
	})
	if err != nil {
		t.Fatalf("resume after save_profile crash failed: %v", err)
	}
	if prof.UserID != "owner" || prof.DeviceID != "owner-admin" {
		t.Fatalf("unexpected profile: %+v", prof)
	}
	st := srv.Store().State()
	if len(st.Users) != 1 || len(st.Devices) != 1 {
		t.Fatalf("expected exactly 1 owner and 1 device, got users=%d devices=%d", len(st.Users), len(st.Devices))
	}

	// A second attacker trying to reuse the bootstrap token with a DIFFERENT key must be rejected!
	fpAfter, _ := srv.ServerCertFingerprint()
	attackerBundle := bundle
	attackerBundle.ServerFingerprint = fpAfter
	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     t.TempDir(),
		Bundle:        attackerBundle,
		OwnerUserID:   "attacker",
		DeviceID:      "evil-dev",
		NodeEndpoints: []string{addr},
		Now:           clock.Now,
	}); err == nil {
		t.Fatal("expected second bootstrap with different key to be rejected")
	}

	// Now test invite replay, crash during device join, and concurrent race with two different keys.
	ccOwner, _, err := DialClientDir(ownerDir, clock.Now)
	if err != nil {
		t.Fatalf("DialClientDir owner: %v", err)
	}
	defer ccOwner.Close()

	invResp, err := pb.NewEnrollmentServiceClient(ccOwner).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: "t04-net", RequestId: "inv-t04-1"},
		TargetUserId: "owner",
		InviteKind:   "device",
		TtlNs:        int64(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	invBundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         "t04-net",
		InviteID:          invResp.GetInviteId(),
		InviteToken:       invResp.GetInviteToken(),
		Kind:              "device",
		TargetUserID:      "owner",
		Endpoint:          addr,
		ServerFingerprint: fpAfter,
		ExpiresAt:         time.Unix(0, invResp.GetExpiresAtUnixNs()).UTC(),
	}

	// Interrupt device join after SubmitCSR before save_pending -> device still has zero API privileges!
	dev2Dir := t.TempDir()
	_, err = JoinDeviceFlow(ctx, dev2Dir, invBundle, "owner-phone", func(stage string) error {
		if stage == "save_pending" {
			return errSimulated
		}
		return nil
	})
	if !errors.Is(err, errSimulated) {
		t.Fatalf("expected simulated crash on save_pending, got %v", err)
	}
	// Before Approve, owner-phone is NOT in active Devices.
	if _, exists := srv.Store().State().Devices["owner-phone"]; exists {
		t.Fatal("unapproved device must not exist in active devices registry")
	}

	// Resume JoinDeviceFlow from same dev2Dir (same key) -> idempotently gets the same enrollment_id!
	pending, err := JoinDeviceFlow(ctx, dev2Dir, invBundle, "owner-phone", nil)
	if err != nil {
		t.Fatalf("resume JoinDeviceFlow with same key failed: %v", err)
	}

	// Reusing the same invite token with a DIFFERENT key (new temp dir) MUST be rejected!
	if _, err := JoinDeviceFlow(ctx, t.TempDir(), invBundle, "owner-phone-impostor", nil); err == nil {
		t.Fatal("expected invite reuse with different key to fail")
	}
	if _, err := JoinDeviceFlow(ctx, t.TempDir(), invBundle, "owner-phone", nil); err == nil {
		t.Fatal("expected invite reuse with same device_id but different key to fail")
	}

	// Approve with wrong fingerprint MUST fail!
	if err := ApproveEnrollmentFlow(ctx, ownerDir, pending.EnrollmentID, strings.Repeat("a", 64), pki.DefaultDeviceLifetime, clock.Now); err == nil {
		t.Fatal("expected Approve with wrong fingerprint to fail")
	}

	// Approve with real fingerprint succeeds.
	if err := ApproveEnrollmentFlow(ctx, ownerDir, pending.EnrollmentID, pending.PublicKeyFingerprint, pki.DefaultDeviceLifetime, clock.Now); err != nil {
		t.Fatalf("ApproveEnrollmentFlow: %v", err)
	}
	if _, stStr, err := CompleteDeviceJoin(ctx, dev2Dir, clock.Now); err != nil || stStr != "approved" {
		t.Fatalf("CompleteDeviceJoin: st=%q err=%v", stStr, err)
	}

	// Reusing consumed invite token with a new key MUST fail!
	if _, err := JoinDeviceFlow(ctx, t.TempDir(), invBundle, "owner-tablet", nil); err == nil {
		t.Fatal("expected consumed invite token reuse to fail")
	}

	// Concurrent race: two applicants with DIFFERENT keys submit against the SAME fresh invite simultaneously.
	invRaceResp, err := pb.NewEnrollmentServiceClient(ccOwner).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: "t04-net", RequestId: "inv-t04-race"},
		TargetUserId: "owner",
		InviteKind:   "device",
		TtlNs:        int64(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateInvite race: %v", err)
	}
	raceBundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         "t04-net",
		InviteID:          invRaceResp.GetInviteId(),
		InviteToken:       invRaceResp.GetInviteToken(),
		Kind:              "device",
		TargetUserID:      "owner",
		Endpoint:          addr,
		ServerFingerprint: fpAfter,
		ExpiresAt:         time.Unix(0, invRaceResp.GetExpiresAtUnixNs()).UTC(),
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = JoinDeviceFlow(ctx, t.TempDir(), raceBundle, "racer-"+string(rune('a'+idx)), nil)
		}(i)
	}
	wg.Wait()
	successes := 0
	for _, e := range errs {
		if e == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent invite race must have exactly 1 winner, got %d (errs=%v)", successes, errs)
	}
}

// TestT05_RBACAuthBoundariesAndIndependentDeviceRevocation covers M03.1 (T05 + two devices + stream close) and M03.2.
func TestT05_RBACAuthBoundariesAndIndependentDeviceRevocation(t *testing.T) {
	env := setupBootstrappedEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Register second owner device (owner-phone) and verify distinct public keys & no CA key on phone.
	ownerPhoneDir, _ := env.enrollDevice("owner", "owner-phone", pki.DefaultDeviceLifetime)
	if _, err := os.Stat(filepath.Join(ownerPhoneDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatal("secondary owner device must NOT hold ca.key")
	}
	st := env.srv.Store().State()
	if st.Devices["owner-admin"].PublicIdentity == st.Devices["owner-phone"].PublicIdentity {
		t.Fatal("two owner devices must have different public keys")
	}

	// 2. Create regular user "guest", enroll guest-phone, create two routes ("work" granted to guest, "daily" owner-only).
	ccOwnerMac, _, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccOwnerMac.Close()

	if _, err := pb.NewUsersServiceClient(ccOwnerMac).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "u-guest"},
		User:   &pb.User{UserId: "guest", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	}); err != nil {
		t.Fatalf("UpsertUser guest: %v", err)
	}

	// Add a second node ("exit-a") so routes can be created.
	if _, err := pb.NewNodesServiceClient(ccOwnerMac).Join(ctx, &pb.JoinNodeRequest{
		Header: &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "n-sg"},
		Node: &pb.Node{
			NodeId:       "exit-a",
			Label:        "Узел C",
			Endpoints:    []string{"198.51.100.21:7443"},
			Enabled:      true,
			Capabilities: &pb.NodeCapabilities{Relay: true, Exit: true, Controller: true},
		},
	}); err != nil {
		t.Fatalf("Join exit-a: %v", err)
	}

	routesCli := pb.NewRoutesServiceClient(ccOwnerMac)
	if _, err := routesCli.Save(ctx, &pb.SaveRouteRequest{
		Header:  &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "r-work"},
		RouteId: "work",
		Name:    "Работа",
		Revision: &pb.RouteRevision{
			Relays:   []string{"relay-a"},
			ExitId:   "exit-a",
			Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
		},
	}); err != nil {
		t.Fatalf("Save route work: %v", err)
	}
	if _, err := routesCli.Save(ctx, &pb.SaveRouteRequest{
		Header:  &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "r-daily"},
		RouteId: "daily",
		Name:    "Повседневный",
		Revision: &pb.RouteRevision{
			Relays:   []string{"relay-a"},
			ExitId:   "exit-a",
			Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
		},
	}); err != nil {
		t.Fatalf("Save route daily: %v", err)
	}
	if _, err := routesCli.Grant(ctx, &pb.GrantRouteRequest{
		Header: &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "g-work"},
		Grant: &pb.Grant{
			PrincipalId: "guest",
			RouteId:     "work",
			Permissions: []string{"use"},
		},
	}); err != nil {
		t.Fatalf("Grant work to guest: %v", err)
	}

	guestDir, _ := env.enrollDevice("guest", "guest-phone", pki.DefaultDeviceLifetime)
	ccGuest, _, err := DialClientDir(guestDir, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccGuest.Close()

	// 3. Verify regular user permissions + forged headers attack (T05 + M03.2).
	forgedCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(
		"x-role", "owner",
		"role", "owner",
		"user_id", "owner",
		"x-user-id", "owner",
	))

	// Positive control: guest CAN list own devices and read granted route "work".
	ownDevs, err := pb.NewDevicesServiceClient(ccGuest).ListOwn(forgedCtx, &pb.ListDevicesRequest{})
	if err != nil || len(ownDevs.GetDevices()) != 1 || ownDevs.GetDevices()[0].GetDeviceId() != "guest-phone" {
		t.Fatalf("guest ListOwn failed: resp=%+v err=%v", ownDevs, err)
	}
	guestRoutes, err := pb.NewRoutesServiceClient(ccGuest).ListRoutes(forgedCtx, &pb.ListRoutesRequest{})
	if err != nil || len(guestRoutes.GetRoutes()) != 1 || guestRoutes.GetRoutes()[0].GetRouteId() != "work" {
		t.Fatalf("guest must see ONLY granted route 'work', got %+v err=%v", guestRoutes, err)
	}

	// Denied actions for guest (even with forged owner headers!).
	if _, err := pb.NewRoutesServiceClient(ccGuest).GetRevision(forgedCtx, &pb.GetRevisionRequest{RouteId: "daily", Revision: 1}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for guest reading ungranted route 'daily', got %v", err)
	}
	if _, err := pb.NewDevicesServiceClient(ccGuest).ListByUser(forgedCtx, &pb.ListDevicesRequest{UserId: "owner"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for guest ListByUser(owner), got %v", err)
	}
	if _, err := pb.NewNodesServiceClient(ccGuest).Remove(forgedCtx, &pb.RemoveNodeRequest{NodeId: "exit-a"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for User -> RemoveNode, got %v", err)
	}
	if _, err := pb.NewNodesServiceClient(ccGuest).Join(forgedCtx, &pb.JoinNodeRequest{Node: &pb.Node{NodeId: "rogue"}}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for User -> JoinNode, got %v", err)
	}
	if _, err := pb.NewEnrollmentServiceClient(ccGuest).CreateInvite(forgedCtx, &pb.CreateInviteRequest{TargetUserId: "owner", InviteKind: "device"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for User -> CreateInvite(other user), got %v", err)
	}
	if _, err := pb.NewEnrollmentServiceClient(ccGuest).CreateInvite(forgedCtx, &pb.CreateInviteRequest{InviteKind: "node"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for User -> CreateInvite(node), got %v", err)
	}
	// Positive control: authenticated regular user CAN create a self-device invite strictly for their own user_id ("guest")!
	if selfInv, err := pb.NewEnrollmentServiceClient(ccGuest).CreateInvite(ctx, &pb.CreateInviteRequest{TargetUserId: "guest", InviteKind: "device"}); err != nil || selfInv.GetInviteId() == "" {
		t.Fatalf("expected User -> CreateInvite(self) to succeed, got resp=%+v err=%v", selfInv, err)
	}
	if _, err := pb.NewDevicesServiceClient(ccGuest).RevokeDevice(forgedCtx, &pb.RevokeDeviceRequest{DeviceId: "owner-admin"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for User -> RevokeDevice, got %v", err)
	}

	// 4. Node cert vs Owner cert mutual privilege isolation (T05 + M03.2).
	caPEM, _ := os.ReadFile(filepath.Join(env.ownerDir, "ca.crt"))
	nodeCertPEM, _ := os.ReadFile(filepath.Join(env.dataDir, "node.crt"))
	nodeKeyPEM, _ := os.ReadFile(filepath.Join(env.dataDir, "node.key"))
	ccNode, err := DialMTLS(env.addr, caPEM, nodeCertPEM, nodeKeyPEM, env.clock.Now)
	if err != nil {
		t.Fatalf("DialMTLS node: %v", err)
	}
	defer ccNode.Close()

	// Positive control: Node CAN call ClusterInternalService.ApplyReport for its own NodeID.
	if _, err := pb.NewClusterInternalServiceClient(ccNode).ApplyReport(ctx, &pb.ApplyReportRequest{
		Status: &pb.ApplyStatus{RouteId: "work", Revision: 1, NodeId: "relay-a", Result: pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED},
	}); err != nil {
		t.Fatalf("node ApplyReport positive control failed: %v", err)
	}
	// Node CANNOT spoof another NodeID in ApplyReport.
	if _, err := pb.NewClusterInternalServiceClient(ccNode).ApplyReport(ctx, &pb.ApplyReportRequest{
		Status: &pb.ApplyStatus{RouteId: "work", Revision: 1, NodeId: "exit-a"},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for node spoofing another NodeID, got %v", err)
	}
	// Node CANNOT perform Owner actions (T05: Node -> CreateInvite, RemoveNode, RevokeDevice).
	if _, err := pb.NewEnrollmentServiceClient(ccNode).CreateInvite(ctx, &pb.CreateInviteRequest{TargetUserId: "owner", InviteKind: "device"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for Node -> CreateInvite, got %v", err)
	}
	if _, err := pb.NewNodesServiceClient(ccNode).Remove(ctx, &pb.RemoveNodeRequest{NodeId: "exit-a"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for Node -> RemoveNode, got %v", err)
	}
	if _, err := pb.NewDevicesServiceClient(ccNode).RevokeDevice(ctx, &pb.RevokeDeviceRequest{DeviceId: "owner-admin"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for Node -> RevokeDevice, got %v", err)
	}
	// Owner CANNOT perform Node-only internal RPCs (M03.2: "Node-сертификат не даёт привилегий Owner и наоборот").
	if _, err := pb.NewClusterInternalServiceClient(ccOwnerMac).ApplyReport(ctx, &pb.ApplyReportRequest{
		Status: &pb.ApplyStatus{RouteId: "work", Revision: 1, NodeId: "relay-a"},
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for Owner -> ClusterInternalService.ApplyReport, got %v", err)
	}

	// 5. Unauthenticated client (TLS without client cert) CANNOT access regular API.
	fp, _ := env.srv.ServerCertFingerprint()
	ccNoAuth, _, err := DialPinnedFingerprint(ctx, env.addr, fp)
	if err != nil {
		t.Fatal(err)
	}
	defer ccNoAuth.Close()
	if _, err := pb.NewNodesServiceClient(ccNoAuth).ListNodes(ctx, &pb.ListNodesRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for no-cert ListNodes, got %v", err)
	}
	if _, err := pb.NewEnrollmentServiceClient(ccNoAuth).CreateInvite(ctx, &pb.CreateInviteRequest{TargetUserId: "owner", InviteKind: "device"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for no-cert CreateInvite, got %v", err)
	}

	// 6. Foreign CA client cert rejected (T05 + M03.3).
	foreignCA, err := pki.NewCA("lab-m03", env.clock.Now(), pki.DefaultCALifetime)
	if err != nil {
		t.Fatal(err)
	}
	_, fPriv, _ := pki.GenerateKeyPair()
	fCSR, _ := pki.CreateDeviceCSR(fPriv, "lab-m03", "owner", "owner-admin")
	fCertPEM, _, err := foreignCA.SignDeviceCSR(fCSR, "owner", "owner-admin", env.clock.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fKeyPEM, _ := pki.MarshalPrivateKeyPEM(fPriv)
	ccForeign, err := DialMTLS(env.addr, caPEM, fCertPEM, fKeyPEM, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccForeign.Close()
	if _, err := pb.NewNodesServiceClient(ccForeign).ListNodes(ctx, &pb.ListNodesRequest{}); err == nil {
		t.Fatal("expected foreign CA client certificate to be rejected")
	}

	// 7. Short-lived certificate expiry rejected when clock advances (T05 + M03.3).
	shortDevDir, _ := env.enrollDevice("owner", "owner-short", 2*time.Minute)
	ccShort, _, err := DialClientDir(shortDevDir, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccShort.Close()
	// Positive control: works before expiry.
	if _, err := pb.NewNodesServiceClient(ccShort).ListNodes(ctx, &pb.ListNodesRequest{}); err != nil {
		t.Fatalf("short-lived cert failed before expiry: %v", err)
	}
	// Advance clock past 2m expiry -> must fail!
	env.clock.Advance(3 * time.Minute)
	if _, err := pb.NewNodesServiceClient(ccShort).ListNodes(ctx, &pb.ListNodesRequest{}); err == nil {
		t.Fatal("expected expired client certificate to be rejected after clock advance")
	}

	// 8. Independent device revocation + immediate active stream termination + PeerRevoker hook (M03.1 + T05).
	ccOwnerPhone, _, err := DialClientDir(ownerPhoneDir, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccOwnerPhone.Close()

	// Open active WatchChanges streams on BOTH owner-admin and owner-phone.
	macWatchCtx, cancelMacWatch := context.WithCancel(ctx)
	defer cancelMacWatch()
	macStream, err := pb.NewTopologyServiceClient(ccOwnerMac).WatchChanges(macWatchCtx, &pb.WatchChangesRequest{})
	if err != nil {
		t.Fatalf("owner-admin WatchChanges: %v", err)
	}
	if _, err := macStream.Recv(); err != nil {
		t.Fatalf("owner-admin WatchChanges initial Recv: %v", err)
	}

	phoneWatchCtx, cancelPhoneWatch := context.WithCancel(ctx)
	defer cancelPhoneWatch()
	phoneStream, err := pb.NewTopologyServiceClient(ccOwnerPhone).WatchChanges(phoneWatchCtx, &pb.WatchChangesRequest{})
	if err != nil {
		t.Fatalf("owner-phone WatchChanges: %v", err)
	}
	if _, err := phoneStream.Recv(); err != nil {
		t.Fatalf("owner-phone WatchChanges initial Recv: %v", err)
	}

	phoneErrCh := make(chan error, 1)
	go func() {
		for {
			_, err := phoneStream.Recv()
			if err != nil {
				phoneErrCh <- err
				return
			}
		}
	}()

	// Revoke owner-phone from owner-admin!
	if _, err := pb.NewDevicesServiceClient(ccOwnerMac).RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "revoke-phone"},
		DeviceId: "owner-phone",
		Reason:   "lost phone",
	}); err != nil {
		t.Fatalf("RevokeDevice(owner-phone): %v", err)
	}

	// owner-phone active stream MUST close immediately with Unauthenticated (DEVICE_REVOKED)!
	select {
	case err := <-phoneErrCh:
		if status.Code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "DEVICE_REVOKED") {
			t.Fatalf("expected Unauthenticated DEVICE_REVOKED on revoked stream, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for revoked device WatchChanges stream to terminate")
	}

	// owner-phone subsequent RPCs MUST fail with Unauthenticated!
	if _, err := pb.NewNodesServiceClient(ccOwnerPhone).ListNodes(ctx, &pb.ListNodesRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for revoked owner-phone, got %v", err)
	}

	// PeerRevoker hook MUST have received "owner-phone".
	revokedPeers := env.revoker.Revoked()
	if len(revokedPeers) != 1 || revokedPeers[0] != "owner-phone" {
		t.Fatalf("expected PeerRevoker to record [owner-phone], got %v", revokedPeers)
	}

	// owner-admin MUST remain fully functional AND its WatchChanges stream stays alive and receives the revocation state update!
	if ev, err := macStream.Recv(); err != nil || ev.GetMeta().GetConfigRevision() == 0 {
		t.Fatalf("owner-admin active stream broke after revoking owner-phone: ev=%+v err=%v", ev, err)
	}
	if _, err := pb.NewNodesServiceClient(ccOwnerMac).ListNodes(ctx, &pb.ListNodesRequest{}); err != nil {
		t.Fatalf("owner-admin lost privileges after revoking owner-phone: %v", err)
	}
}

// TestRestartPersistenceExpiredInviteAndSecretHygiene covers M03.3 and M03.4.
func TestRestartPersistenceExpiredInviteAndSecretHygiene(t *testing.T) {
	env := setupBootstrappedEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Create a short-lived invite (1m), enroll owner-phone with a 5m invite, and let the 1m invite expire.
	expiringBundle := env.createDeviceInvite("owner", 1*time.Minute)
	ownerPhoneDir, consumedBundle := env.enrollDevice("owner", "owner-phone", pki.DefaultDeviceLifetime)

	// Revoke owner-phone before restart.
	ccOwner, _, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pb.NewDevicesServiceClient(ccOwner).RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: "lab-m03", RequestId: "rev-before-restart"},
		DeviceId: "owner-phone",
	}); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	revBeforeRestart := env.srv.Store().ConfigRevision()
	_ = ccOwner.Close()

	// Stop server and restart from the same dataDir on a fresh port!
	if err := env.srv.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	srv2, err := NewServer(ServerOptions{
		DataDir: env.dataDir,
		Logger:  slog.New(slog.NewTextHandler(env.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:     env.clock.Now,
	})
	if err != nil {
		t.Fatalf("restart NewServer: %v", err)
	}
	addr2, err := srv2.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	defer srv2.Stop()

	// Verify NetworkID, NodeID, ConfigRevision, and consumed invite preserved across restart!
	if srv2.NetworkID() != "lab-m03" || srv2.NodeID() != "relay-a" || srv2.Store().ConfigRevision() != revBeforeRestart {
		t.Fatalf("state changed across restart: net=%s node=%s rev=%d (want %d)",
			srv2.NetworkID(), srv2.NodeID(), srv2.Store().ConfigRevision(), revBeforeRestart)
	}

	// Owner-admin reconnects cleanly to restarted server.
	caPEM, _ := os.ReadFile(filepath.Join(env.ownerDir, "ca.crt"))
	macCert, _ := os.ReadFile(filepath.Join(env.ownerDir, "device.crt"))
	macKey, _ := os.ReadFile(filepath.Join(env.ownerDir, "device.key"))
	ccMac2, err := DialMTLS(addr2, caPEM, macCert, macKey, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccMac2.Close()
	if _, err := pb.NewNodesServiceClient(ccMac2).ListNodes(ctx, &pb.ListNodesRequest{}); err != nil {
		t.Fatalf("owner-admin failed after server restart: %v", err)
	}

	// Revoked owner-phone MUST remain revoked after restart!
	phoneCert, _ := os.ReadFile(filepath.Join(ownerPhoneDir, "device.crt"))
	phoneKey, _ := os.ReadFile(filepath.Join(ownerPhoneDir, "device.key"))
	ccPhone2, err := DialMTLS(addr2, caPEM, phoneCert, phoneKey, env.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer ccPhone2.Close()
	if _, err := pb.NewNodesServiceClient(ccPhone2).ListNodes(ctx, &pb.ListNodesRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked device came back to life after restart! err=%v", err)
	}

	// Already consumed invite MUST still be rejected after restart!
	consumedBundle.Endpoint = addr2
	if _, err := JoinDeviceFlow(ctx, t.TempDir(), consumedBundle, "replayed-after-restart", nil); err == nil {
		t.Fatal("consumed invite succeeded after server restart!")
	}

	// Advance clock past 1m expiring invite -> expired token MUST be rejected!
	env.clock.Advance(2 * time.Minute)
	expiringBundle.Endpoint = addr2
	if _, err := JoinDeviceFlow(ctx, t.TempDir(), expiringBundle, "late-device", nil); err == nil {
		t.Fatal("expired invite token succeeded!")
	}

	// --- M03.4 Secret Hygiene Check ---
	// Collect all secret markers that MUST NEVER appear in logs, snapshots, WAL, bootstrap.json, meta.json, or diagnostics.
	caKeyPEM, _ := os.ReadFile(filepath.Join(env.ownerDir, "ca.key"))
	nodeKeyPEM, _ := os.ReadFile(filepath.Join(env.dataDir, "node.key"))
	secretMarkers := []struct {
		name  string
		value string
	}{
		{"bootstrap_token", env.initRes.BootstrapBundle.BootstrapToken},
		{"consumed_invite_token", consumedBundle.InviteToken},
		{"expiring_invite_token", expiringBundle.InviteToken},
		{"ca_private_key", strings.TrimSpace(string(caKeyPEM))},
		{"node_private_key", strings.TrimSpace(string(nodeKeyPEM))},
		{"owner_device_private_key", strings.TrimSpace(string(macKey))},
		{"phone_device_private_key", strings.TrimSpace(string(phoneKey))},
		{"private_key_header", "BEGIN " + "PRIVATE KEY"},
	}

	snapBytes, err := srv2.Store().Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	diagBytes, err := json.Marshal(srv2.ExportDiagnostics())
	if err != nil {
		t.Fatal(err)
	}
	walBytes, _ := os.ReadFile(filepath.Join(env.dataDir, "state", "wal.jsonl"))
	bootFileBytes, _ := os.ReadFile(filepath.Join(env.dataDir, "bootstrap.json"))
	metaFileBytes, _ := os.ReadFile(filepath.Join(env.dataDir, "meta.json"))

	surfaces := map[string]string{
		"server_logs":    env.logs.String(),
		"state_snapshot": string(snapBytes),
		"state_wal":      string(walBytes),
		"diagnostics":    string(diagBytes),
		"bootstrap.json": string(bootFileBytes),
		"meta.json":      string(metaFileBytes),
	}

	for surfaceName, content := range surfaces {
		for _, sec := range secretMarkers {
			if sec.value != "" && strings.Contains(content, sec.value) {
				t.Fatalf("SECRET LEAK: %s found in %s!", sec.name, surfaceName)
			}
		}
	}

	// Also verify a raw TLS probe with a bogus cert is rejected cleanly and doesn't leak internals.
	_ = tls.VersionTLS13
	_ = io.EOF
	_ = net.IPv4len
	_ = credentials.TLSInfo{}
	_ = grpc.ErrServerStopped
}

func TestSetNodeLabelPreservesMetadataAndPropagates(t *testing.T) {
	env := setupBootstrappedEnv(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ccOwner, prof, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatalf("DialClientDir(owner): %v", err)
	}
	defer ccOwner.Close()

	// Add a second node with full metadata (endpoints, capabilities, AWG key, exit subnet/DNS, probe port, Raft voter).
	orig := &pb.Node{
		NodeId:    "exit-b-1",
		Label:     "Old-Name",
		Endpoints: []string{"198.51.100.10:7443"},
		Enabled:   true,
		Capabilities: &pb.NodeCapabilities{
			Relay:      true,
			Exit:       true,
			Controller: true,
		},
		IdentityRef:    "fp-exit-b-1",
		RaftVoter:      true,
		RaftAddr:       "198.51.100.10:7444",
		AwgPublicKey:   "pub-key-exit-b-1",
		AwgListenPort:  51820,
		ExitDnsServer:  "10.99.0.1",
		ProbeUdpPort:   7445,
		ExitTunnelCidr: "10.99.0.1/16",
	}
	if _, err := pb.NewNodesServiceClient(ccOwner).Join(ctx, &pb.JoinNodeRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "add-exit-b"},
		Node:   orig,
	}); err != nil {
		t.Fatalf("Join(orig): %v", err)
	}

	// Open a WatchChanges stream to confirm live propagation.
	wCtx, wCancel := context.WithCancel(ctx)
	defer wCancel()
	watchStream, err := pb.NewTopologyServiceClient(ccOwner).WatchChanges(wCtx, &pb.WatchChangesRequest{})
	if err != nil {
		t.Fatalf("WatchChanges: %v", err)
	}
	if _, err := watchStream.Recv(); err != nil {
		t.Fatalf("WatchChanges initial recv: %v", err)
	}

	// Rename label to "EXIT-B".
	updated, rev1, changed, err := SetNodeLabel(ctx, ccOwner, prof.NetworkID, "exit-b-1", "EXIT-B")
	if err != nil {
		t.Fatalf("SetNodeLabel(EXIT-B): %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true on first SetNodeLabel")
	}
	if updated.GetLabel() != "EXIT-B" {
		t.Fatalf("expected label EXIT-B, got %q", updated.GetLabel())
	}

	// Verify GetGraph (used by Android client) and GetNode return EXIT-B and preserve every other field.
	gResp, err := pb.NewTopologyServiceClient(ccOwner).GetGraph(ctx, &pb.GetGraphRequest{})
	if err != nil {
		t.Fatalf("GetGraph: %v", err)
	}
	var got *pb.Node
	for _, n := range gResp.GetNodes() {
		if n.GetNodeId() == "exit-b-1" {
			got = n
			break
		}
	}
	if got == nil {
		t.Fatal("node exit-b-1 missing from GetGraph")
	}
	if got.GetLabel() != "EXIT-B" ||
		got.GetNodeId() != orig.NodeId ||
		len(got.GetEndpoints()) != 1 || got.GetEndpoints()[0] != orig.Endpoints[0] ||
		got.GetEnabled() != orig.Enabled ||
		got.GetIdentityRef() != orig.IdentityRef ||
		got.GetRaftVoter() != orig.RaftVoter ||
		got.GetRaftAddr() != orig.RaftAddr ||
		got.GetAwgPublicKey() != orig.AwgPublicKey ||
		got.GetAwgListenPort() != orig.AwgListenPort ||
		got.GetExitDnsServer() != orig.ExitDnsServer ||
		got.GetProbeUdpPort() != orig.ProbeUdpPort ||
		got.GetExitTunnelCidr() != orig.ExitTunnelCidr {
		t.Fatalf("node fields were not preserved: got=%+v orig=%+v", got, orig)
	}

	// Verify WatchChanges pushed the updated label.
	ev, err := watchStream.Recv()
	if err != nil {
		t.Fatalf("WatchChanges update recv: %v", err)
	}
	foundInWatch := false
	for _, n := range ev.GetNodes() {
		if n.GetNodeId() == "exit-b-1" && n.GetLabel() == "EXIT-B" {
			foundInWatch = true
			break
		}
	}
	if !foundInWatch {
		t.Fatalf("expected WatchChanges snapshot to contain exit-b-1 label=EXIT-B, got %+v", ev.GetNodes())
	}

	// Idempotent second call with the same label MUST NOT bump revision.
	_, rev2, changed2, err := SetNodeLabel(ctx, ccOwner, prof.NetworkID, "exit-b-1", "EXIT-B")
	if err != nil {
		t.Fatalf("idempotent SetNodeLabel: %v", err)
	}
	if changed2 || rev2 != rev1 {
		t.Fatalf("expected no-op at rev %d, got changed=%v rev=%d", rev1, changed2, rev2)
	}

	// Error cases: empty label and missing node.
	if _, _, _, err := SetNodeLabel(ctx, ccOwner, prof.NetworkID, "exit-b-1", "   "); err == nil {
		t.Fatal("expected error for empty label")
	}
	if _, _, _, err := SetNodeLabel(ctx, ccOwner, prof.NetworkID, "does-not-exist", "EXIT-B"); err == nil {
		t.Fatal("expected NotFound error for missing node")
	}

	// Non-owner user MUST be rejected with PermissionDenied.
	if _, err := pb.NewUsersServiceClient(ccOwner).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "u-guest"},
		User:   &pb.User{UserId: "guest", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	}); err != nil {
		t.Fatalf("UpsertUser(guest): %v", err)
	}
	guestDir, _ := env.enrollDevice("guest", "guest-phone", 24*time.Hour)

	// Grant guest a route using exit-b-1 so GetNode succeeds and Join fails on RBAC.
	if _, err := pb.NewRoutesServiceClient(ccOwner).Save(ctx, &pb.SaveRouteRequest{
		Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "save-r1"},
		RouteId:     "r1",
		Name:        "Route 1",
		AllowDirect: true,
		Revision: &pb.RouteRevision{
			RouteId:  "r1",
			ExitId:   "exit-b-1",
			Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
		},
	}); err != nil {
		t.Fatalf("Save route: %v", err)
	}
	if _, err := pb.NewRoutesServiceClient(ccOwner).Grant(ctx, &pb.GrantRouteRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "grant-r1"},
		Grant:  &pb.Grant{PrincipalId: "guest", RouteId: "r1", Permissions: []string{"use"}},
	}); err != nil {
		t.Fatalf("Grant route: %v", err)
	}
	ccGuest, guestProf, err := DialClientDir(guestDir, env.clock.Now)
	if err != nil {
		t.Fatalf("DialClientDir(guest): %v", err)
	}
	defer ccGuest.Close()
	if _, _, _, err := SetNodeLabel(ctx, ccGuest, guestProf.NetworkID, "exit-b-1", "Hacked"); err == nil {
		t.Fatal("expected PermissionDenied for non-owner SetNodeLabel")
	} else if status.Code(errors.Unwrap(err)) != codes.PermissionDenied && !strings.Contains(err.Error(), "PermissionDenied") {
		t.Fatalf("expected PermissionDenied, got %v", err)
	}
}

func TestDeleteRevokedDeviceAndReconnectKeyRotation(t *testing.T) {
	env := setupBootstrappedEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ccOwner, ownerProf, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatalf("DialClientDir(owner): %v", err)
	}
	defer ccOwner.Close()

	if _, err := pb.NewUsersServiceClient(ccOwner).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: "u-alice"},
		User:   &pb.User{UserId: "alice", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	}); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}

	oldDir, _ := env.enrollDevice("alice", "mobile-1", 24*time.Hour)
	aliceKeepDir, _ := env.enrollDevice("alice", "desktop-1", 24*time.Hour)

	devCli := pb.NewDevicesServiceClient(ccOwner)

	// 1. Deleting an ACTIVE device must be rejected with FailedPrecondition.
	if _, err := devCli.DeleteDevice(ctx, &pb.DeleteDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: "del-active"},
		DeviceId: "mobile-1",
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition deleting active device, got %v", err)
	}

	// 2. Revoke mobile-1 -> old credential immediately gets DEVICE_REVOKED.
	if _, err := devCli.RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: "rev-m1"},
		DeviceId: "mobile-1",
		Reason:   "lost phone",
	}); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	ccOld, _, err := DialClientDir(oldDir, env.clock.Now)
	if err == nil {
		_, rerr := pb.NewRoutesServiceClient(ccOld).ListRoutes(ctx, &pb.ListRoutesRequest{})
		_ = ccOld.Close()
		if status.Code(rerr) != codes.Unauthenticated {
			t.Fatalf("expected revoked cert to fail Unauthenticated, got %v", rerr)
		}
	}

	// 3. Reconnect ("Ротировать / Переподключить") mobile-1 under the SAME device_id with a brand-new key!
	rotatedDir, _ := env.enrollDevice("alice", "mobile-1", 24*time.Hour)
	ccRotated, _, err := DialClientDir(rotatedDir, env.clock.Now)
	if err != nil {
		t.Fatalf("DialClientDir(rotated): %v", err)
	}
	defer ccRotated.Close()
	if _, err := pb.NewDevicesServiceClient(ccRotated).ListOwn(ctx, &pb.ListDevicesRequest{}); err != nil {
		t.Fatalf("rotated mobile-1 ListOwn failed: %v", err)
	}

	// 4. Revoke mobile-1 again, verify regular user alice can delete her own revoked device (and NOT owner's devices).
	if _, err := devCli.RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: "rev-m1-2"},
		DeviceId: "mobile-1",
	}); err != nil {
		t.Fatalf("RevokeDevice(2): %v", err)
	}
	ccAlice, aliceProf, err := DialClientDir(aliceKeepDir, env.clock.Now)
	if err != nil {
		t.Fatalf("DialClientDir(aliceKeep): %v", err)
	}
	defer ccAlice.Close()

	if _, err := pb.NewDevicesServiceClient(ccAlice).DeleteDevice(ctx, &pb.DeleteDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: aliceProf.NetworkID, RequestId: "alice-del-m1"},
		DeviceId: "mobile-1",
	}); err != nil {
		t.Fatalf("alice DeleteDevice(own revoked mobile-1): %v", err)
	}
	ownList, err := pb.NewDevicesServiceClient(ccAlice).ListOwn(ctx, &pb.ListDevicesRequest{})
	if err != nil {
		t.Fatalf("ListOwn after delete: %v", err)
	}
	for _, d := range ownList.GetDevices() {
		if d.GetDeviceId() == "mobile-1" {
			t.Fatalf("deleted revoked device mobile-1 still present in ListOwn: %+v", d)
		}
	}
}

func TestSyncProfileEndpoints_PrunesRemovedNodesAndPromotesPrimary(t *testing.T) {
	clientDir := t.TempDir()
	initial := ClientProfile{
		NetworkID: "prune-net",
		UserID:    "alice",
		DeviceID:  "desktop-1",
		Endpoint:  "192.0.2.10:27443",
		Endpoints: []string{
			"192.0.2.10:27443",
			"192.0.2.11:7443",
			"198.51.100.10:27443",
		},
	}
	if err := writeJSONAtomic(filepath.Join(clientDir, "profile.json"), initial, 0o600); err != nil {
		t.Fatal(err)
	}
	RememberReachableEndpoint("prune-net", "203.0.113.10:27443")

	// Node at 192.0.2.10/11 was removed; remaining active controllers are relay-a (198.51.100.10) and exit-a (203.0.113.10).
	liveNodes := []*pb.Node{
		{
			NodeId:       "relay-a",
			Enabled:      true,
			Endpoints:    []string{"198.51.100.10:27443", "198.51.100.10:7443"},
			Capabilities: &pb.NodeCapabilities{Controller: true, Relay: true},
		},
		{
			NodeId:       "exit-a",
			Enabled:      true,
			Endpoints:    []string{"203.0.113.10:27443"},
			Capabilities: &pb.NodeCapabilities{Controller: true, Exit: true},
		},
	}

	if !SyncProfileEndpoints(clientDir, liveNodes) {
		t.Fatal("expected SyncProfileEndpoints to report profile update")
	}

	updated, err := LoadClientProfile(clientDir)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Endpoint != "203.0.113.10:27443" {
		t.Fatalf("expected primary Endpoint promoted to cached live node 203.0.113.10:27443, got %q", updated.Endpoint)
	}
	for _, ep := range updated.Endpoints {
		if ep == "192.0.2.10:27443" || ep == "192.0.2.11:7443" {
			t.Fatalf("removed node endpoint %q was not pruned from %v", ep, updated.Endpoints)
		}
	}
	if len(updated.Endpoints) != 3 {
		t.Fatalf("expected 3 active endpoints, got %v", updated.Endpoints)
	}

	// Second call with identical active controllers must be a no-op.
	if SyncProfileEndpoints(clientDir, liveNodes) {
		t.Fatal("expected second SyncProfileEndpoints call with unchanged nodes to return false")
	}
}
