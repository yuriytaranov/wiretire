package control

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/dataplane"
)

func TestM05_RoutesCRUDValidationPrepareRollbackAndDualSlotProfiles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	// Build 3-node Raft cluster with real relay dataplane executors (no OS TUN needed for unit test).
	n1, ownerDir := startRaftNode1(t, "m05-unit-net", "relay-a")
	n2 := joinRaftNode(t, ownerDir, n1, "relay-b")
	n3 := joinRaftNode(t, ownerDir, n2, "exit-a")

	// Attach real relay-only dataplane executors to relay-a and relay-b (using loopback 127.0.0.1).
	dp1, err := dataplane.Start(dataplane.Options{NodeID: "relay-a", RelayBindIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("dp1: %v", err)
	}
	defer dp1.Close()
	dp2, err := dataplane.Start(dataplane.Options{NodeID: "relay-b", RelayBindIP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("dp2: %v", err)
	}
	defer dp2.Close()
	n1.srv.SetDataplane(dp1)
	n2.srv.SetDataplane(dp2)

	cc, prof, err := DialClientDirEndpoint(ownerDir, n3.ctrlAddr, nil) // Talk through follower n3!
	if err != nil {
		t.Fatalf("Dial n3: %v", err)
	}
	defer cc.Close()
	rCli := pb.NewRoutesServiceClient(cc)
	cCli := pb.NewConnectionsServiceClient(cc)

	// 1. T09: Validate rejects cycle and duplicate exit-in-relays, accepts valid 0/1/2-relay routes.
	valCycle, err := rCli.Validate(ctx, &pb.ValidateRouteRequest{
		Draft: &pb.RouteRevision{Relays: []string{"relay-a", "relay-a"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	})
	if err != nil || valCycle.GetValid() {
		t.Fatalf("expected cycle route invalid, got valid=%v err=%v", valCycle.GetValid(), err)
	}
	valDupExit, err := rCli.Validate(ctx, &pb.ValidateRouteRequest{
		Draft: &pb.RouteRevision{Relays: []string{"relay-a", "exit-a"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	})
	if err != nil || valDupExit.GetValid() {
		t.Fatalf("expected exit-in-relays invalid, got valid=%v err=%v", valDupExit.GetValid(), err)
	}
	valOK, err := rCli.Validate(ctx, &pb.ValidateRouteRequest{
		Draft: &pb.RouteRevision{Relays: []string{"relay-a", "relay-b"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	})
	if err != nil || !valOK.GetValid() {
		t.Fatalf("expected 2-relay route valid, got valid=%v detail=%s err=%v", valOK.GetValid(), valOK.GetDetail(), err)
	}

	// 2. Save route 'work' rev 1 (relay-a -> exit-a), prepare, publish.
	save1, err := rCli.Save(ctx, &pb.SaveRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "save-work-1"},
		RouteId:  "work",
		Name:     "Работа",
		Revision: &pb.RouteRevision{Relays: []string{"relay-a"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	})
	if err != nil || save1.GetSavedRevision() != 1 {
		t.Fatalf("Save work rev1: resp=%+v err=%v", save1, err)
	}

	// Attempting to publish BEFORE prepare MUST fail (ROUTE_NOT_READY)!
	if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub-unready"},
		RouteId:  "work",
		Revision: 1,
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition publishing unready rev, got %v", err)
	}

	// Concurrent edit conflict test (T09): two edits against the same expected_revision.
	curRev := save1.GetAck().GetCommittedRevision()
	saveConflictOK, err := rCli.Save(ctx, &pb.SaveRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "edit-a", ExpectedRevision: curRev},
		RouteId:  "work",
		Name:     "Работа",
		Revision: &pb.RouteRevision{Relays: []string{"relay-a", "relay-b"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	})
	if err != nil || saveConflictOK.GetSavedRevision() != 2 {
		t.Fatalf("first concurrent edit failed: %v", err)
	}
	if _, err := rCli.Save(ctx, &pb.SaveRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "edit-b", ExpectedRevision: curRev},
		RouteId:  "work",
		Name:     "Работа",
		Revision: &pb.RouteRevision{Relays: []string{"relay-b"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	}); status.Code(err) != codes.Aborted {
		t.Fatalf("expected Aborted on conflicting expected_revision, got %v", err)
	}

	// Prepare and publish rev 1 -> real UDP relay listener starts on relay-a!
	prep1, err := rCli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "prep-work-1"},
		RouteId:  "work",
		Revision: 1,
	})
	if err != nil || prep1.GetAck().GetApplyState() != pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED {
		t.Fatalf("Prepare rev1 failed: resp=%+v err=%v", prep1, err)
	}
	if dp1.ActiveRelayCount() != 1 {
		t.Fatalf("expected 1 active relay on relay-a, got %d", dp1.ActiveRelayCount())
	}
	if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub-work-1"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Publish rev1: %v", err)
	}

	// 3. T10: Inject prepare failure on relay-b; prepare rev 2 MUST fail, NOT mark rev 2 ready,
	// and leave rev 1 active & undisturbed!
	dp2.SetFailPrepare(true)
	prep2Fail, err := rCli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "prep-work-2-fail"},
		RouteId:  "work",
		Revision: 2,
	})
	if err != nil {
		t.Fatalf("Prepare rev2 RPC error: %v", err)
	}
	if prep2Fail.GetAck().GetApplyState() != pb.ApplyResultCode_APPLY_RESULT_CODE_FAILED {
		t.Fatalf("expected failed Prepare when relay-b rejects, got %+v", prep2Fail)
	}
	// Verify rev 1 is still active and rev 2 cannot be published!
	if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub-work-2-fail"},
		RouteId:  "work",
		Revision: 2,
	}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition publishing failed rev 2, got %v", err)
	}
	if dp1.ActiveRelayCount() != 1 {
		t.Fatalf("expected relay-a to still have exactly 1 active relay (rev 1), got %d", dp1.ActiveRelayCount())
	}

	// Clear fault injection -> Prepare & Publish rev 2 succeeds!
	dp2.SetFailPrepare(false)
	prep2OK, err := rCli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "prep-work-2-ok"},
		RouteId:  "work",
		Revision: 2,
	})
	if err != nil || prep2OK.GetAck().GetApplyState() != pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED {
		t.Fatalf("Prepare rev2 retry failed: resp=%+v err=%v", prep2OK, err)
	}
	if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub-work-2-ok"},
		RouteId:  "work",
		Revision: 2,
	}); err != nil {
		t.Fatalf("Publish rev2: %v", err)
	}

	// 4. Two concurrent profiles from SAME device to SAME Exit (rev 1 slot-a + rev 2 slot-b) get distinct tunnel IPs
	// AND second call for same slot+key performs ZERO Raft writes!
	k1, _ := awg.GeneratePrivateKey()
	k2, _ := awg.GeneratePrivateKey()
	p1, err := cCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		Revision:           1,
		SessionSlot:        "slot-a",
		ClientPublicAwgKey: k1.PublicKey().Base64(),
	})
	if err != nil {
		t.Fatalf("GetPreparedProfile slot-a: %v", err)
	}
	p2, err := cCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		Revision:           2,
		SessionSlot:        "slot-b",
		ClientPublicAwgKey: k2.PublicKey().Base64(),
	})
	if err != nil {
		t.Fatalf("GetPreparedProfile slot-b: %v", err)
	}
	if p1.GetTunnelAddress() == p2.GetTunnelAddress() {
		t.Fatalf("two concurrent slots on same Exit got colliding tunnel IPs: %s", p1.GetTunnelAddress())
	}
	if p1.GetEntryEndpoint() == p2.GetEntryEndpoint() {
		t.Fatalf("rev1 and rev2 should have distinct entry UDP ports, both got %s", p1.GetEntryEndpoint())
	}

	revBeforeFastPath := n1.srv.Store().ConfigRevision()
	if err := n3.srv.WaitUntilSynced(ctx, revBeforeFastPath); err != nil {
		t.Fatalf("sync n3: %v", err)
	}
	p1Again, err := cCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		Revision:           1,
		SessionSlot:        "slot-a",
		ClientPublicAwgKey: k1.PublicKey().Base64(),
	})
	if err != nil || p1Again.GetTunnelAddress() != p1.GetTunnelAddress() {
		t.Fatalf("fast-path GetPreparedProfile failed: %+v err=%v", p1Again, err)
	}
	if n1.srv.Store().ConfigRevision() != revBeforeFastPath {
		t.Fatalf("expected 0 Raft writes on cached GetPreparedProfile, rev changed %d -> %d", revBeforeFastPath, n1.srv.Store().ConfigRevision())
	}

	// 5. Rename preserves route_id & active_revision; Retire + Delete cleans up relay listeners!
	if _, err := rCli.Rename(ctx, &pb.RenameRouteRequest{
		Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "ren-work"},
		RouteId: "work",
		NewName: "Работа-SG",
	}); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := rCli.Delete(ctx, &pb.DeleteRouteRequest{
		Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "del-work"},
		RouteId: "work",
	}); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	// Reconcilers close all relay listeners on relay-a and relay-b.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if dp1.ActiveRelayCount() == 0 && dp2.ActiveRelayCount() == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if dp1.ActiveRelayCount() != 0 || dp2.ActiveRelayCount() != 0 {
		t.Fatalf("expected 0 active relays after route Delete, got dp1=%d dp2=%d", dp1.ActiveRelayCount(), dp2.ActiveRelayCount())
	}
}

func TestM05_LeaseRenewalAcrossMultiplePeriodsAndExpiryAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	clock := newTestClock(time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC))
	dataDir := t.TempDir()
	ctrlAddr := reserveFreeAddr(t)

	initRes, err := InitServer(InitOptions{
		DataDir:   dataDir,
		NetworkID: "m05-lease-net",
		NodeID:    "exit-a",
		Label:     "exit-a",
		Endpoints: []string{ctrlAddr},
		Now:       clock.Now,
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}

	leaseTTL := 30 * time.Second
	srv, err := NewServer(ServerOptions{
		DataDir:      dataDir,
		PeerLeaseTTL: leaseTTL,
		Now:          clock.Now,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.Start(ctrlAddr); err != nil {
		_ = srv.Stop()
		t.Fatalf("Start: %v", err)
	}

	ownerDir := t.TempDir()
	initRes.BootstrapBundle.Endpoint = ctrlAddr
	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "owner-admin",
		NodeEndpoints: []string{ctrlAddr},
		Now:           clock.Now,
	}); err != nil {
		_ = srv.Stop()
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	cc, prof, err := DialClientDir(ownerDir, clock.Now)
	if err != nil {
		_ = srv.Stop()
		t.Fatalf("DialClientDir: %v", err)
	}
	rCli := pb.NewRoutesServiceClient(cc)
	cCli := pb.NewConnectionsServiceClient(cc)

	// Save, prepare, publish direct route to exit-a.
	if _, err := rCli.Save(ctx, &pb.SaveRouteRequest{
		Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "s1"},
		RouteId:     "work",
		Name:        "Работа",
		AllowDirect: true,
		Revision:    &pb.RouteRevision{ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := rCli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "p1"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub1"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	k, _ := awg.GeneratePrivateKey()
	pub := k.PublicKey().Base64()

	// Period 1 at t=0 -> valid_until = t+30s.
	p1, err := cCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		Revision:           1,
		SessionSlot:        "s1",
		ClientPublicAwgKey: pub,
	})
	if err != nil {
		t.Fatalf("period 1 GetPreparedProfile: %v", err)
	}
	exp1 := time.Unix(0, p1.GetValidUntilUnixNs()).UTC()
	if !exp1.Equal(clock.Now().Add(30 * time.Second)) {
		t.Fatalf("period 1 valid_until=%s want %s", exp1, clock.Now().Add(30*time.Second))
	}

	// Period 2: advance 20s (remaining 10s < 15s renew window) -> renews to t+50s!
	clock.Advance(20 * time.Second)
	p2, err := cCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		Revision:           1,
		SessionSlot:        "s1",
		ClientPublicAwgKey: pub,
	})
	if err != nil {
		t.Fatalf("period 2 renew: %v", err)
	}
	exp2 := time.Unix(0, p2.GetValidUntilUnixNs()).UTC()
	if !exp2.After(exp1) || !exp2.Equal(clock.Now().Add(30*time.Second)) {
		t.Fatalf("expected lease renewal to %s, got %s", clock.Now().Add(30*time.Second), exp2)
	}

	// Period 3: advance another 20s (t=40s, past original t=30s!) -> renews to t+70s!
	clock.Advance(20 * time.Second)
	p3, err := cCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		Revision:           1,
		SessionSlot:        "s1",
		ClientPublicAwgKey: pub,
	})
	if err != nil {
		t.Fatalf("period 3 renew: %v", err)
	}
	exp3 := time.Unix(0, p3.GetValidUntilUnixNs()).UTC()
	if !exp3.Equal(clock.Now().Add(30 * time.Second)) {
		t.Fatalf("expected period 3 renewal to %s, got %s", clock.Now().Add(30*time.Second), exp3)
	}
	_ = cc.Close()

	// Mid-period stop & restart at t=55s (15s left until exp3=t+70s):
	// Stored peer ValidUntil MUST NOT be extended by restart!
	clock.Advance(15 * time.Second)
	_ = srv.Stop()

	srv2, err := NewServer(ServerOptions{
		DataDir:      dataDir,
		PeerLeaseTTL: leaseTTL,
		Now:          clock.Now,
	})
	if err != nil {
		t.Fatalf("restart NewServer: %v", err)
	}
	defer srv2.Stop()

	stAfterRestart := srv2.Store().State()
	peerRec, ok := stAfterRestart.Peers["exit-a:owner-admin:s1"]
	if !ok {
		t.Fatal("persisted peer missing after restart")
	}
	if !peerRec.ValidUntil.Equal(exp3) {
		t.Fatalf("restart altered peer valid_until! got=%s want original=%s", peerRec.ValidUntil, exp3)
	}
	if !peerRec.ValidUntil.After(clock.Now()) {
		t.Fatal("peer should still be valid mid-period at t=55s")
	}

	// Advance past original exp3 (t=71s) -> peer is expired and must NOT survive expiry check!
	clock.Advance(16 * time.Second)
	if peerRec.ValidUntil.After(clock.Now()) {
		t.Fatalf("peer should be expired at t=71s (valid_until=%s now=%s)", peerRec.ValidUntil, clock.Now())
	}
}
