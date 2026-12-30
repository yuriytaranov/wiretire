package control

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
	"wiretire/internal/store"
)

func reserveFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type clusterNodeHarness struct {
	id       string
	dataDir  string
	ctrlAddr string
	raftAddr string
	srv      *Server
}

func startRaftNode1(t *testing.T, netID, nodeID string) (*clusterNodeHarness, string) {
	t.Helper()
	dataDir := t.TempDir()
	ctrlAddr := reserveFreeAddr(t)
	raftAddr := reserveFreeAddr(t)

	initRes, err := InitServer(InitOptions{
		DataDir:   dataDir,
		NetworkID: netID,
		NodeID:    nodeID,
		Label:     nodeID,
		Endpoints: []string{ctrlAddr},
		RaftAddr:  raftAddr,
	})
	if err != nil {
		t.Fatalf("InitServer(%s): %v", nodeID, err)
	}

	srv, err := NewServer(ServerOptions{
		DataDir:            dataDir,
		RaftListenAddr:     raftAddr,
		RaftAdvertiseAddr:  raftAddr,
		HeartbeatTimeout:   150 * time.Millisecond,
		ElectionTimeout:    150 * time.Millisecond,
		LeaderLeaseTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer(%s): %v", nodeID, err)
	}
	if _, err := srv.Start(ctrlAddr); err != nil {
		_ = srv.Stop()
		t.Fatalf("Start(%s): %v", nodeID, err)
	}
	t.Cleanup(func() { _ = srv.Stop() })

	ownerDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "owner-admin",
		NodeEndpoints: []string{ctrlAddr},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	return &clusterNodeHarness{
		id:       nodeID,
		dataDir:  dataDir,
		ctrlAddr: ctrlAddr,
		raftAddr: raftAddr,
		srv:      srv,
	}, ownerDir
}

func joinRaftNode(t *testing.T, ownerDir string, entryNode *clusterNodeHarness, nodeID string) *clusterNodeHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Create node invite through entryNode (works even if entryNode is a follower!)
	cc, prof, err := DialClientDirEndpoint(ownerDir, entryNode.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("DialClientDirEndpoint(%s): %v", entryNode.id, err)
	}
	defer cc.Close()
	fp, err := entryNode.srv.ServerCertFingerprint()
	if err != nil {
		t.Fatalf("ServerCertFingerprint: %v", err)
	}
	reqID, _ := pki.GenerateRandomID("nodeinv")
	invResp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:     &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		InviteKind: "node",
		TtlNs:      int64(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateInvite(node): %v", err)
	}
	invBundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          invResp.GetInviteId(),
		InviteToken:       invResp.GetInviteToken(),
		Kind:              "node",
		Endpoint:          entryNode.ctrlAddr,
		ServerFingerprint: fp,
		ExpiresAt:         time.Unix(0, invResp.GetExpiresAtUnixNs()).UTC(),
	}

	dataDir := t.TempDir()
	ctrlAddr := reserveFreeAddr(t)
	raftAddr := reserveFreeAddr(t)

	// Submit node CSR via entryNode (follower forwarding tested when entryNode is follower)
	pending, completed, err := PrepareNodeJoin(ctx, NodeJoinPrepareOptions{
		DataDir:         dataDir,
		JoinEndpoint:    entryNode.ctrlAddr,
		NodeID:          nodeID,
		Label:           nodeID,
		Endpoints:       []string{ctrlAddr},
		RaftAddr:        raftAddr,
		Invite:          invBundle,
		WaitForApproval: false,
	})
	if err != nil || completed || pending == nil {
		t.Fatalf("PrepareNodeJoin(%s) submit: pending=%+v completed=%v err=%v", nodeID, pending, completed, err)
	}

	// Approve via owner
	if err := ApproveEnrollmentFlow(ctx, ownerDir, pending.EnrollmentID, pending.PublicKeyFingerprint, 0, nil); err != nil {
		t.Fatalf("ApproveEnrollmentFlow(%s): %v", nodeID, err)
	}

	// Complete enrollment fetch
	_, completed, err = PrepareNodeJoin(ctx, NodeJoinPrepareOptions{
		DataDir:         dataDir,
		JoinEndpoint:    entryNode.ctrlAddr,
		NodeID:          nodeID,
		Label:           nodeID,
		Endpoints:       []string{ctrlAddr},
		RaftAddr:        raftAddr,
		Invite:          invBundle,
		WaitForApproval: true,
		ApprovalTimeout: 10 * time.Second,
	})
	if err != nil || !completed {
		t.Fatalf("PrepareNodeJoin(%s) wait: completed=%v err=%v", nodeID, completed, err)
	}

	srv, err := NewServer(ServerOptions{
		DataDir:            dataDir,
		RaftListenAddr:     raftAddr,
		RaftAdvertiseAddr:  raftAddr,
		HeartbeatTimeout:   150 * time.Millisecond,
		ElectionTimeout:    150 * time.Millisecond,
		LeaderLeaseTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer(%s): %v", nodeID, err)
	}
	if _, err := srv.Start(ctrlAddr); err != nil {
		_ = srv.Stop()
		t.Fatalf("Start(%s): %v", nodeID, err)
	}
	t.Cleanup(func() { _ = srv.Stop() })

	jresp, err := srv.CompleteRaftJoin(ctx, entryNode.ctrlAddr)
	if err != nil {
		t.Fatalf("CompleteRaftJoin(%s): %v", nodeID, err)
	}
	if !jresp.GetRaftVoter() {
		t.Fatalf("expected node %s to be promoted to voter after sync, got %+v", nodeID, jresp)
	}

	return &clusterNodeHarness{
		id:       nodeID,
		dataDir:  dataDir,
		ctrlAddr: ctrlAddr,
		raftAddr: raftAddr,
		srv:      srv,
	}
}

func TestM04_ThreeNodeClusterLeaderProxyFailoverAndSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	// 1. Bootstrap node 1 (relay-a), join node 2 (relay-b) via relay-a, join node 3 (exit-a) via FOLLOWER relay-b!
	n1, ownerDir := startRaftNode1(t, "m04-cluster-net", "relay-a")
	n2 := joinRaftNode(t, ownerDir, n1, "relay-b")
	n3 := joinRaftNode(t, ownerDir, n2, "exit-a") // Joined through follower n2!

	// Verify all 3 nodes are voting controllers.
	cc1, prof, err := DialClientDirEndpoint(ownerDir, n1.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial n1: %v", err)
	}
	defer cc1.Close()
	csResp, err := pb.NewClusterInternalServiceClient(cc1).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("ClusterStatus: %v", err)
	}
	if len(csResp.GetVoters()) != 3 {
		t.Fatalf("expected 3 Raft voters, got %d (%+v)", len(csResp.GetVoters()), csResp.GetVoters())
	}

	// 2. Write sent to a FOLLOWER (n3) via end-to-end mTLS LeaderChannel converges on all 3 nodes (M04.1 / T06).
	cc3, _, err := DialClientDirEndpoint(ownerDir, n3.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial n3: %v", err)
	}
	defer cc3.Close()

	dedupReqID := "req-t06-idempotent-write"
	uResp, err := pb.NewUsersServiceClient(cc3).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: dedupReqID},
		User:   &pb.User{UserId: "guest", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	})
	if err != nil {
		t.Fatalf("UpsertUser via follower n3: %v", err)
	}
	committedRev := uResp.GetAck().GetCommittedRevision()

	// Verify all 3 nodes converged to committedRev.
	for _, n := range []*clusterNodeHarness{n1, n2, n3} {
		if err := n.srv.WaitUntilSynced(ctx, committedRev); err != nil {
			t.Fatalf("node %s did not converge to rev %d: %v", n.id, committedRev, err)
		}
	}

	// 3. M04.3 Security:
	// (a) Arbitrary destination override on LeaderChannel MUST be rejected.
	{
		stream, err := pb.NewClusterInternalServiceClient(cc3).LeaderChannel(ctx)
		if err != nil {
			t.Fatalf("open LeaderChannel: %v", err)
		}
		_ = stream.Send(&pb.LeaderChannelFrame{ForbiddenTargetOverride: "198.51.100.99:22"})
		_, rerr := stream.Recv()
		if status.Code(rerr) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied for forbidden_target_override, got %v", rerr)
		}
	}
	// (b) Replaying same request_id with DIFFERENT payload via follower MUST fail with Aborted.
	{
		_, err := pb.NewUsersServiceClient(cc3).UpsertUser(ctx, &pb.UpsertUserRequest{
			Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: dedupReqID},
			User:   &pb.User{UserId: "guest", Role: pb.UserRole_USER_ROLE_OWNER, Enabled: true},
		})
		if status.Code(err) != codes.Aborted {
			t.Fatalf("expected Aborted for request_id payload tamper, got %v", err)
		}
	}
	// (c) Regular user 'guest' spoofing x-role: owner through follower MUST be rejected (PermissionDenied).
	{
		fp3, _ := n3.srv.ServerCertFingerprint()
		invReqID, _ := pki.GenerateRandomID("ginv")
		invResp, err := pb.NewEnrollmentServiceClient(cc3).CreateInvite(ctx, &pb.CreateInviteRequest{
			Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: invReqID},
			TargetUserId: "guest",
			InviteKind:   "device",
			TtlNs:        int64(5 * time.Minute),
		})
		if err != nil {
			t.Fatalf("CreateInvite(guest): %v", err)
		}
		guestDir := t.TempDir()
		pend, err := JoinDeviceFlow(ctx, guestDir, pki.InviteBundle{
			Version:           1,
			NetworkID:         prof.NetworkID,
			InviteID:          invResp.GetInviteId(),
			InviteToken:       invResp.GetInviteToken(),
			Kind:              "device",
			TargetUserID:      "guest",
			Endpoint:          n3.ctrlAddr,
			ServerFingerprint: fp3,
		}, "guest-phone", nil)
		if err != nil {
			t.Fatalf("JoinDeviceFlow(guest): %v", err)
		}
		if err := ApproveEnrollmentFlow(ctx, ownerDir, pend.EnrollmentID, pend.PublicKeyFingerprint, 0, nil); err != nil {
			t.Fatalf("Approve(guest): %v", err)
		}
		if err := n3.srv.WaitUntilSynced(ctx, n1.srv.Store().ConfigRevision()); err != nil {
			t.Fatalf("n3 did not sync guest approval: %v", err)
		}
		if _, st, err := CompleteDeviceJoin(ctx, guestDir, nil); err != nil || st != "approved" {
			t.Fatalf("CompleteDeviceJoin(guest): st=%s err=%v", st, err)
		}

		ccGuest, _, err := DialClientDirEndpoint(guestDir, n3.ctrlAddr, nil)
		if err != nil {
			t.Fatalf("Dial guest: %v", err)
		}
		spoofCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("x-role", "owner", "user_id", "owner"))
		_, err = pb.NewNodesServiceClient(ccGuest).SetEnabled(spoofCtx, &pb.SetNodeEnabledRequest{
			Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "spoof-1"},
			NodeId:  "relay-b",
			Enabled: false,
		})
		_ = ccGuest.Close()
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("expected PermissionDenied for spoofed role through follower, got %v", err)
		}
	}

	// 4. T08: Disabling a node for traffic (SetEnabled=false) MUST NOT change Raft voter count;
	// Remove without confirm_quorum_impact MUST fail.
	{
		if _, err := pb.NewNodesServiceClient(cc3).SetEnabled(ctx, &pb.SetNodeEnabledRequest{
			Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "disable-relay-b"},
			NodeId:  "relay-b",
			Enabled: false,
		}); err != nil {
			t.Fatalf("SetEnabled(false): %v", err)
		}
		stAfter, err := pb.NewClusterInternalServiceClient(cc3).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
		if err != nil {
			t.Fatalf("ClusterStatus after SetEnabled(false): %v", err)
		}
		if len(stAfter.GetVoters()) != 3 {
			t.Fatalf("SetEnabled(false) changed Raft voter count to %d!", len(stAfter.GetVoters()))
		}

		_, err = pb.NewNodesServiceClient(cc3).Remove(ctx, &pb.RemoveNodeRequest{
			Header:              &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "rem-unconfirmed"},
			NodeId:              "relay-b",
			ConfirmQuorumImpact: false,
		})
		if status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("expected FailedPrecondition for unconfirmed voter removal, got %v", err)
		}
	}

	// 5. M04.1 / T06: Stop current Raft leader (n1), verify remaining 2 elect new leader and accept writes,
	// and verify idempotent retry of dedupReqID returns deduplicated=true with original revision!
	if err := n1.srv.Stop(); err != nil {
		t.Fatalf("stop leader n1: %v", err)
	}

	// Wait for new leader election among n2, n3
	deadline := time.Now().Add(8 * time.Second)
	var newLeaderID string
	for time.Now().Before(deadline) {
		st2, err := pb.NewClusterInternalServiceClient(cc3).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
		if err == nil && st2.GetLeaderId() != "" && st2.GetLeaderId() != "relay-a" {
			newLeaderID = st2.GetLeaderId()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if newLeaderID == "" {
		t.Fatal("remaining 2 nodes did not elect a new leader after stopping relay-a")
	}

	// Replay dedupReqID after leader failover -> MUST return Deduplicated=true with original revision!
	replayResp, err := pb.NewUsersServiceClient(cc3).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: dedupReqID},
		User:   &pb.User{UserId: "guest", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	})
	if err != nil {
		t.Fatalf("idempotent retry after failover failed: %v", err)
	}
	if !replayResp.GetAck().GetDeduplicated() || replayResp.GetAck().GetCommittedRevision() != committedRev {
		t.Fatalf("expected deduplicated=true rev=%d, got %+v", committedRev, replayResp.GetAck())
	}

	// Write a fresh command while n1 is down
	postFailResp, err := pb.NewUsersServiceClient(cc3).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "post-failover-write"},
		User:   &pb.User{UserId: "alice", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	})
	if err != nil {
		t.Fatalf("write after leader failover failed: %v", err)
	}
	postFailRev := postFailResp.GetAck().GetCommittedRevision()

	// 6. Restart old leader n1 and verify it catches up to postFailRev!
	restarted, err := NewServer(ServerOptions{
		DataDir:            n1.dataDir,
		RaftListenAddr:     n1.raftAddr,
		RaftAdvertiseAddr:  n1.raftAddr,
		HeartbeatTimeout:   150 * time.Millisecond,
		ElectionTimeout:    150 * time.Millisecond,
		LeaderLeaseTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("restart n1: %v", err)
	}
	if _, err := restarted.Start(n1.ctrlAddr); err != nil {
		_ = restarted.Stop()
		t.Fatalf("Start restarted n1: %v", err)
	}
	defer restarted.Stop()

	if err := restarted.WaitUntilSynced(ctx, postFailRev); err != nil {
		t.Fatalf("restarted old leader n1 failed to catch up to rev %d (at %d): %v", postFailRev, restarted.Store().ConfigRevision(), err)
	}
	if _, exists := restarted.Store().State().Users["alice"]; !exists {
		t.Fatalf("restarted n1 missing user 'alice' written while it was down")
	}

	// 7. T08: Confirmed removal of n2 succeeds via majority consensus -> voters drop from 3 to 2.
	remResp, err := pb.NewNodesServiceClient(cc3).Remove(ctx, &pb.RemoveNodeRequest{
		Header:              &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "rem-confirmed"},
		NodeId:              "relay-b",
		ConfirmQuorumImpact: true,
	})
	if err != nil {
		t.Fatalf("confirmed Remove(relay-b): %v", err)
	}
	_ = fmt.Sprintf("removed relay-b at rev %d", remResp.GetAck().GetCommittedRevision())
	stFinal, err := pb.NewClusterInternalServiceClient(cc3).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("final ClusterStatus: %v", err)
	}
	if len(stFinal.GetVoters()) != 2 {
		t.Fatalf("expected 2 Raft voters after removing relay-b, got %d", len(stFinal.GetVoters()))
	}
}

func TestM04_T08_InterruptedJoinDoesNotSplitClusterOrPromoteUnsyncedNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	n1, ownerDir := startRaftNode1(t, "m04-t08-net", "relay-a")

	// Create node invite for relay-b
	cc1, prof, err := DialClientDirEndpoint(ownerDir, n1.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial n1: %v", err)
	}
	defer cc1.Close()
	fp1, _ := n1.srv.ServerCertFingerprint()
	invResp, err := pb.NewEnrollmentServiceClient(cc1).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:     &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "t08-inv"},
		InviteKind: "node",
		TtlNs:      int64(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	invBundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          invResp.GetInviteId(),
		InviteToken:       invResp.GetInviteToken(),
		Kind:              "node",
		Endpoint:          n1.ctrlAddr,
		ServerFingerprint: fp1,
		ExpiresAt:         time.Unix(0, invResp.GetExpiresAtUnixNs()).UTC(),
	}

	dataDir := t.TempDir()
	ctrlAddr := reserveFreeAddr(t)
	raftAddr := reserveFreeAddr(t)

	// Simulate crash mid-join after submitting CSR (before approval/sync).
	_, _, err = PrepareNodeJoin(ctx, NodeJoinPrepareOptions{
		DataDir:         dataDir,
		JoinEndpoint:    n1.ctrlAddr,
		NodeID:          "relay-b",
		Label:           "Узел B",
		Endpoints:       []string{ctrlAddr},
		RaftAddr:        raftAddr,
		Invite:          invBundle,
		WaitForApproval: true,
		InterruptHook: func(stage string) error {
			if stage == "wait_approval" {
				return fmt.Errorf("simulated crash before approval/sync")
			}
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected simulated crash error")
	}

	// Verify cluster STILL has only 1 voter (relay-a); unsynced relay-b is NOT a voter!
	csMid, err := pb.NewClusterInternalServiceClient(cc1).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("ClusterStatus mid: %v", err)
	}
	if len(csMid.GetVoters()) != 1 {
		t.Fatalf("expected 1 voter after interrupted join, got %d", len(csMid.GetVoters()))
	}

	// Retry join in the same dataDir -> same NodeID, same key, approve, finish sync -> promoted to voter!
	pending, err := ReadPendingNodeJoin(dataDir)
	if err != nil {
		t.Fatalf("ReadPendingNodeJoin: %v", err)
	}
	if err := ApproveEnrollmentFlow(ctx, ownerDir, pending.EnrollmentID, pending.PublicKeyFingerprint, 0, nil); err != nil {
		t.Fatalf("ApproveEnrollmentFlow: %v", err)
	}
	_, completed, err := PrepareNodeJoin(ctx, NodeJoinPrepareOptions{
		DataDir:         dataDir,
		JoinEndpoint:    n1.ctrlAddr,
		NodeID:          "relay-b",
		Label:           "Узел B",
		Endpoints:       []string{ctrlAddr},
		RaftAddr:        raftAddr,
		Invite:          invBundle,
		WaitForApproval: true,
		ApprovalTimeout: 10 * time.Second,
	})
	if err != nil || !completed {
		t.Fatalf("retry PrepareNodeJoin: completed=%v err=%v", completed, err)
	}

	// Start relay-b WITHOUT completing JoinRaft yet: it MUST NOT bootstrap a separate cluster!
	srv2, err := NewServer(ServerOptions{
		DataDir:            dataDir,
		RaftListenAddr:     raftAddr,
		RaftAdvertiseAddr:  raftAddr,
		HeartbeatTimeout:   150 * time.Millisecond,
		ElectionTimeout:    150 * time.Millisecond,
		LeaderLeaseTimeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer(relay-b): %v", err)
	}
	if _, err := srv2.Start(ctrlAddr); err != nil {
		_ = srv2.Stop()
		t.Fatalf("Start(relay-b): %v", err)
	}
	defer srv2.Stop()

	time.Sleep(400 * time.Millisecond)
	if cs2, ok := srv2.clusterStore(); ok && cs2.IsLeader() {
		t.Fatal("unsynced joining node bootstrapped a separate cluster and became leader!")
	}

	// Now complete Raft join -> syncs and promotes to voter!
	jresp, err := srv2.CompleteRaftJoin(ctx, n1.ctrlAddr)
	if err != nil {
		t.Fatalf("CompleteRaftJoin: %v", err)
	}
	if !jresp.GetRaftVoter() {
		t.Fatalf("expected relay-b promoted to voter after sync, got %+v", jresp)
	}
	csFinal, err := pb.NewClusterInternalServiceClient(cc1).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("ClusterStatus final: %v", err)
	}
	if len(csFinal.GetVoters()) != 2 {
		t.Fatalf("expected 2 voters after completed join, got %d", len(csFinal.GetVoters()))
	}
	// Verify exactly one NodeID entry for relay-b exists after repeated join.
	if len(n1.srv.Store().State().Nodes) != 2 {
		t.Fatalf("expected exactly 2 nodes (relay-a, relay-b), got %d", len(n1.srv.Store().State().Nodes))
	}
	// Calling CompleteRaftJoin again idempotently keeps exactly one NodeID and 2 voters.
	jresp2, err := srv2.CompleteRaftJoin(ctx, n1.ctrlAddr)
	if err != nil || !jresp2.GetRaftVoter() {
		t.Fatalf("idempotent repeat CompleteRaftJoin: resp=%+v err=%v", jresp2, err)
	}
	csAfterRepeat, err := pb.NewClusterInternalServiceClient(cc1).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("ClusterStatus after repeat: %v", err)
	}
	if len(csAfterRepeat.GetVoters()) != 2 || len(n1.srv.Store().State().Nodes) != 2 {
		t.Fatalf("repeat CompleteRaftJoin created duplicate node/voter: voters=%d nodes=%d",
			len(csAfterRepeat.GetVoters()), len(n1.srv.Store().State().Nodes))
	}
}

func TestM04_ResponseLossAfterCommitRetryViaAnotherNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	n1, ownerDir := startRaftNode1(t, "m04-retry-net", "relay-a")
	n2 := joinRaftNode(t, ownerDir, n1, "relay-b")
	n3 := joinRaftNode(t, ownerDir, n2, "exit-a")

	// Send a mutating command via follower n2 (simulate client losing response after Raft commit).
	cc2, prof, err := DialClientDirEndpoint(ownerDir, n2.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial n2: %v", err)
	}
	defer cc2.Close()
	cc3, _, err := DialClientDirEndpoint(ownerDir, n3.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial n3: %v", err)
	}
	defer cc3.Close()

	reqID := "req-lost-response-cross-node"
	req := &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		User:   &pb.User{UserId: "bob", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	}

	firstResp, err := pb.NewUsersServiceClient(cc2).UpsertUser(ctx, req)
	if err != nil {
		t.Fatalf("initial UpsertUser via n2: %v", err)
	}
	if firstResp.GetAck().GetDeduplicated() {
		t.Fatal("first commit unexpectedly marked deduplicated")
	}
	firstRev := firstResp.GetAck().GetCommittedRevision()

	// Retry the EXACT same command (same request_id + payload) through ANOTHER node (n3).
	retryResp, err := pb.NewUsersServiceClient(cc3).UpsertUser(ctx, req)
	if err != nil {
		t.Fatalf("retry UpsertUser via n3: %v", err)
	}
	if !retryResp.GetAck().GetDeduplicated() || retryResp.GetAck().GetCommittedRevision() != firstRev {
		t.Fatalf("expected cross-node retry deduplicated=true rev=%d, got %+v", firstRev, retryResp.GetAck())
	}
	if n1.srv.Store().ConfigRevision() != firstRev {
		t.Fatalf("cross-node retry incremented ConfigRevision %d -> %d", firstRev, n1.srv.Store().ConfigRevision())
	}
}

func TestLeaderChannel_MultiHopTransitWhenDirectEntryToForeignLeaderBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 3-node cluster: relay-a (entry), relay-b (transit), exit-a.
	n1, ownerDir := startRaftNode1(t, "m04-multihop-net", "relay-a")
	n2 := joinRaftNode(t, ownerDir, n1, "relay-b")
	n3 := joinRaftNode(t, ownerDir, n2, "exit-a")

	// Find a follower node that is NOT the current leader and block direct TCP from that follower to the leader,
	// forcing LeaderChannel to transit via the remaining healthy intermediate node!
	var leader, entryFollower, transitPeer *clusterNodeHarness
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, cand := range []*clusterNodeHarness{n1, n2, n3} {
			if cs, ok := cand.srv.clusterStore(); ok && cs.IsLeader() {
				leader = cand
				break
			}
		}
		if leader != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if leader == nil {
		t.Fatal("no Raft leader elected")
	}
	for _, cand := range []*clusterNodeHarness{n1, n2, n3} {
		if cand.id == leader.id {
			continue
		}
		if entryFollower == nil {
			entryFollower = cand
		} else {
			transitPeer = cand
		}
	}

	// Simulate asymmetric WAN filter: entryFollower CANNOT dial leader.ctrlAddr directly over TCP,
	// while entryFollower -> transitPeer and transitPeer -> leader remain reachable.
	entryFollower.srv.leaderTCPDial = func(dctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		if addr == leader.ctrlAddr {
			return nil, fmt.Errorf("simulated WAN block to elected leader %s", addr)
		}
		d := &net.Dialer{Timeout: timeout}
		return d.DialContext(dctx, "tcp", addr)
	}

	// Client connects ONLY to entryFollower and executes mutating RPCs (UpsertUser + SubmitCSR/GetResult).
	ccEntry, prof, err := DialClientDirEndpoint(ownerDir, entryFollower.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial entryFollower %s: %v", entryFollower.id, err)
	}
	defer ccEntry.Close()

	uResp, err := pb.NewUsersServiceClient(ccEntry).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "multihop-u1"},
		User:   &pb.User{UserId: "remote-user", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	})
	if err != nil {
		t.Fatalf("UpsertUser via multi-hop LeaderChannel (%s -> %s -> %s) failed: %v",
			entryFollower.id, transitPeer.id, leader.id, err)
	}
	if err := entryFollower.srv.WaitUntilSynced(ctx, uResp.GetAck().GetCommittedRevision()); err != nil {
		t.Fatalf("entryFollower did not sync committed rev: %v", err)
	}
}

func TestMultiNodeFailoverInviteAndControlPlane(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 3-node cluster: relay-a, relay-b, exit-a.
	n1, ownerDir := startRaftNode1(t, "m04-anynode-failover", "relay-a")
	n2 := joinRaftNode(t, ownerDir, n1, "relay-b")
	n3 := joinRaftNode(t, ownerDir, n2, "exit-a")

	var leader, follower *clusterNodeHarness
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, cand := range []*clusterNodeHarness{n1, n2, n3} {
			if cs, ok := cand.srv.clusterStore(); ok && cs.IsLeader() {
				leader = cand
			} else {
				follower = cand
			}
		}
		if leader != nil && follower != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if leader == nil || follower == nil {
		t.Fatal("expected elected leader and follower")
	}

	// Open a blackhole TCP listener that accepts and hangs (simulating ISP timeout/drop) plus a closed port.
	blackholeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackholeLn.Close()
	go func() {
		for {
			c, aerr := blackholeLn.Accept()
			if aerr != nil {
				return
			}
			// Never send TLS ServerHello — simulates DPI/ISP timeout!
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	closedAddr := reserveFreeAddr(t)

	ccOwner, ownerProf, err := DialClientDir(ownerDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ccOwner.Close()

	caPEM, err := os.ReadFile(filepath.Join(ownerDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	caPubB64, err := pki.ExtractCAPubKeyBase64(caPEM)
	if err != nil {
		t.Fatalf("ExtractCAPubKeyBase64: %v", err)
	}

	invResp, err := pb.NewEnrollmentServiceClient(ccOwner).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: "anynode-inv-1"},
		TargetUserId: "owner",
		InviteKind:   "device",
		TtlNs:        int64(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	// Invite lists TWO dead/blackholed endpoints FIRST, and ONLY follower.ctrlAddr as the 3rd fallback,
	// AND pins leader's cert fingerprint (NOT follower's!) while carrying ca_pub!
	_, leaderFP, err := ProbeAnyServerCertFP(ctx, ownerProf.NetworkID, []string{leader.ctrlAddr}, caPEM, nil)
	if err != nil {
		t.Fatalf("ProbeAnyServerCertFP: %v", err)
	}
	bundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         ownerProf.NetworkID,
		InviteID:          invResp.GetInviteId(),
		InviteToken:       invResp.GetInviteToken(),
		Kind:              "device",
		TargetUserID:      "owner",
		Endpoint:          blackholeLn.Addr().String(),
		Endpoints:         []string{blackholeLn.Addr().String(), closedAddr, follower.ctrlAddr},
		ServerFingerprint: leaderFP,
		CAPubKey:          caPubB64,
		ExpiresAt:         time.Unix(0, invResp.GetExpiresAtUnixNs()).UTC(),
	}

	// 1. JoinDeviceFlow must fail over past both unreachable nodes to the reachable follower!
	newDevDir := t.TempDir()
	pend, err := JoinDeviceFlow(ctx, newDevDir, bundle, "desktop-1", nil)
	if err != nil {
		t.Fatalf("JoinDeviceFlow across unreachable nodes failed: %v", err)
	}
	if pend.Endpoint != follower.ctrlAddr {
		t.Fatalf("expected winning endpoint %s, got %s", follower.ctrlAddr, pend.Endpoint)
	}

	// 2. Owner approves, and CompleteDeviceJoin also succeeds via the sole reachable follower.
	if err := ApproveEnrollmentFlow(ctx, ownerDir, pend.EnrollmentID, pend.PublicKeyFingerprint, 0, nil); err != nil {
		t.Fatalf("ApproveEnrollmentFlow: %v", err)
	}
	if err := follower.srv.WaitUntilSynced(ctx, leader.srv.Store().ConfigRevision()); err != nil {
		t.Fatalf("WaitUntilSynced: %v", err)
	}
	devProf, st, err := CompleteDeviceJoin(ctx, newDevDir, nil)
	if err != nil || st != "approved" {
		t.Fatalf("CompleteDeviceJoin: st=%s err=%v", st, err)
	}

	// 3. Control-plane failover: overwrite profile.json primary Endpoint with blackhole, keeping follower in Endpoints.
	// Both read RPCs (ListNodes) and leader-write RPCs (UpsertUser via LeaderChannel!) must succeed automatically!
	devProf.Endpoint = blackholeLn.Addr().String()
	devProf.Endpoints = []string{blackholeLn.Addr().String(), closedAddr, follower.ctrlAddr}
	if err := writeJSONAtomic(filepath.Join(newDevDir, "profile.json"), devProf, 0o600); err != nil {
		t.Fatal(err)
	}
	RememberReachableEndpoint(devProf.NetworkID, blackholeLn.Addr().String()) // clear cache to force real failover!

	ccDev, _, err := DialClientDir(newDevDir, nil)
	if err != nil {
		t.Fatalf("DialClientDir failover: %v", err)
	}
	defer ccDev.Close()

	nodesResp, err := pb.NewNodesServiceClient(ccDev).ListNodes(ctx, &pb.ListNodesRequest{})
	if err != nil || len(nodesResp.GetNodes()) != 3 {
		t.Fatalf("ListNodes after control-plane failover: nodes=%d err=%v", len(nodesResp.GetNodes()), err)
	}
	if _, err := pb.NewUsersServiceClient(ccDev).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: devProf.NetworkID, RequestId: "failover-write-1"},
		User:   &pb.User{UserId: "guest-1", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	}); err != nil {
		t.Fatalf("UpsertUser (write via follower LeaderChannel after primary node blackhole) failed: %v", err)
	}
}

func TestSelectBetterLeaderCandidate_ScoringAndGuards(t *testing.T) {
	srv := &Server{meta: NodeMeta{NodeID: "relay-a"}}
	st := state.State{
		Nodes: map[string]model.Node{
			"relay-a": {NodeID: "relay-a", Enabled: true},
			"relay-b": {NodeID: "relay-b", Enabled: true},
			"exit-a":  {NodeID: "exit-a", Enabled: true},
		},
	}
	info := store.ClusterInfo{
		NodeID:    "relay-a",
		RaftState: "Leader",
		LeaderID:  "relay-a",
		Voters: []store.RaftMember{
			{NodeID: "relay-a", RaftAddr: "192.0.2.1:7444", Voter: true},
			{NodeID: "relay-b", RaftAddr: "198.51.100.1:7444", Voter: true},
			{NodeID: "exit-a", RaftAddr: "203.0.113.1:7444", Voter: true},
		},
	}
	ctrlObs := func(src, dst string, res model.ObservationResult) model.LinkObservation {
		return model.LinkObservation{
			Source:      src,
			Destination: dst,
			Channel:     model.ChannelControl,
			Result:      res,
		}
	}

	// 1. Full 3/3 mesh: leader already reaches every voter -> no transfer.
	if target, _, _, _ := srv.selectBetterLeaderCandidate(st, info, []model.LinkObservation{
		ctrlObs("relay-a", "relay-b", model.ObsAvailable),
		ctrlObs("relay-a", "exit-a", model.ObsAvailable),
		ctrlObs("relay-b", "relay-a", model.ObsAvailable),
		ctrlObs("relay-b", "exit-a", model.ObsAvailable),
	}); target != "" {
		t.Fatalf("expected no transfer in full mesh, got %q", target)
	}

	// 2. Startup / unknown edge (relay-a has not probed exit-a yet): wait until ObsUnreachable is confirmed.
	if target, _, _, _ := srv.selectBetterLeaderCandidate(st, info, []model.LinkObservation{
		ctrlObs("relay-a", "relay-b", model.ObsAvailable),
		ctrlObs("relay-b", "relay-a", model.ObsAvailable),
		ctrlObs("relay-b", "exit-a", model.ObsAvailable),
	}); target != "" {
		t.Fatalf("expected no transfer while self->exit-a is still unknown, got %q", target)
	}

	// 3. Partial mesh: relay-a <-> exit-a is ObsUnreachable, while hub relay-b reaches both -> transfer to relay-b.
	target, addr, selfScore, bestScore := srv.selectBetterLeaderCandidate(st, info, []model.LinkObservation{
		ctrlObs("relay-a", "relay-b", model.ObsAvailable),
		ctrlObs("relay-a", "exit-a", model.ObsUnreachable),
		ctrlObs("relay-b", "relay-a", model.ObsAvailable),
		ctrlObs("relay-b", "exit-a", model.ObsAvailable),
	})
	if target != "relay-b" || addr != "198.51.100.1:7444" || selfScore != 1 || bestScore != 2 {
		t.Fatalf("expected target=relay-b (198.51.100.1:7444) scores 1->2, got target=%q addr=%q scores=%d->%d",
			target, addr, selfScore, bestScore)
	}

	// 4. Genuine node outage: exit-a is unreachable from BOTH relay-a and relay-b -> equal scores (1 == 1), no transfer.
	if target, _, _, _ := srv.selectBetterLeaderCandidate(st, info, []model.LinkObservation{
		ctrlObs("relay-a", "relay-b", model.ObsAvailable),
		ctrlObs("relay-a", "exit-a", model.ObsUnreachable),
		ctrlObs("relay-b", "relay-a", model.ObsAvailable),
		ctrlObs("relay-b", "exit-a", model.ObsUnreachable),
	}); target != "" {
		t.Fatalf("expected no transfer when peer is down for all voters, got %q", target)
	}
}

func TestPartialMeshAutoTransfersRaftLeadershipToHubVoter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Pre-allocate all control and Raft addresses so transport hooks can filter relay-a <-> exit-a dynamically.
	aCtrl, aRaft := reserveFreeAddr(t), reserveFreeAddr(t)
	bCtrl, bRaft := reserveFreeAddr(t), reserveFreeAddr(t)
	cCtrl, cRaft := reserveFreeAddr(t), reserveFreeAddr(t)

	var blockEdgeToEdge atomic.Bool
	isBlocked := func(srcID, dstAddr string) bool {
		if !blockEdgeToEdge.Load() {
			return false
		}
		if srcID == "relay-a" && (dstAddr == cCtrl || dstAddr == cRaft) {
			return true
		}
		if srcID == "exit-a" && (dstAddr == aCtrl || dstAddr == aRaft) {
			return true
		}
		return false
	}
	makeRaftDial := func(srcID string) func(string, time.Duration) (net.Conn, error) {
		return func(addr string, timeout time.Duration) (net.Conn, error) {
			if isBlocked(srcID, addr) {
				return nil, fmt.Errorf("simulated WAN TLS block %s -> %s", srcID, addr)
			}
			d := &net.Dialer{Timeout: timeout}
			return d.Dial("tcp", addr)
		}
	}
	makeNodeDial := func(srcID string) func(context.Context, string) (net.Conn, error) {
		return func(dctx context.Context, addr string) (net.Conn, error) {
			if isBlocked(srcID, addr) {
				return nil, fmt.Errorf("simulated WAN TLS block %s -> %s", srcID, addr)
			}
			var d net.Dialer
			return d.DialContext(dctx, "tcp", addr)
		}
	}

	// 1. Bootstrap relay-a as initial Raft leader with fast topology probing enabled.
	dirA := t.TempDir()
	initRes, err := InitServer(InitOptions{
		DataDir:   dirA,
		NetworkID: "partial-mesh-net",
		NodeID:    "relay-a",
		Label:     "relay-a",
		Endpoints: []string{aCtrl},
		RaftAddr:  aRaft,
	})
	if err != nil {
		t.Fatalf("InitServer(relay-a): %v", err)
	}
	srvA, err := NewServer(ServerOptions{
		DataDir:            dirA,
		RaftListenAddr:     aRaft,
		RaftAdvertiseAddr:  aRaft,
		HeartbeatTimeout:   150 * time.Millisecond,
		ElectionTimeout:    150 * time.Millisecond,
		LeaderLeaseTimeout: 100 * time.Millisecond,
		EnableMonitoring:   true,
		ProbeInterval:      160 * time.Millisecond,
		ProbeTTL:           2 * time.Second,
		ProbeMinGap:        40 * time.Millisecond,
		RaftDial:           makeRaftDial("relay-a"),
		NodeTCPDial:        makeNodeDial("relay-a"),
	})
	if err != nil {
		t.Fatalf("NewServer(relay-a): %v", err)
	}
	if _, err := srvA.Start(aCtrl); err != nil {
		_ = srvA.Stop()
		t.Fatalf("Start(relay-a): %v", err)
	}
	t.Cleanup(func() { _ = srvA.Stop() })

	ownerDir := t.TempDir()
	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "desktop-1",
		NodeEndpoints: []string{aCtrl},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	joinWithHooks := func(nodeID, ctrlAddr, raftAddr string) *Server {
		cc, prof, derr := DialClientDirEndpoint(ownerDir, aCtrl, nil)
		if derr != nil {
			t.Fatalf("Dial(relay-a): %v", derr)
		}
		defer cc.Close()
		fp, _ := srvA.ServerCertFingerprint()
		reqID, _ := pki.GenerateRandomID("inv")
		invResp, ierr := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
			Header:     &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			InviteKind: "node",
			TtlNs:      int64(5 * time.Minute),
		})
		if ierr != nil {
			t.Fatalf("CreateInvite(%s): %v", nodeID, ierr)
		}
		inv := pki.InviteBundle{
			Version:           1,
			NetworkID:         prof.NetworkID,
			InviteID:          invResp.GetInviteId(),
			InviteToken:       invResp.GetInviteToken(),
			Kind:              "node",
			Endpoint:          aCtrl,
			ServerFingerprint: fp,
			ExpiresAt:         time.Unix(0, invResp.GetExpiresAtUnixNs()).UTC(),
		}
		dir := t.TempDir()
		pend, _, perr := PrepareNodeJoin(ctx, NodeJoinPrepareOptions{
			DataDir:      dir,
			JoinEndpoint: aCtrl,
			NodeID:       nodeID,
			Label:        nodeID,
			Endpoints:    []string{ctrlAddr},
			RaftAddr:     raftAddr,
			Invite:       inv,
		})
		if perr != nil || pend == nil {
			t.Fatalf("PrepareNodeJoin(%s): %v", nodeID, perr)
		}
		if aerr := ApproveEnrollmentFlow(ctx, ownerDir, pend.EnrollmentID, pend.PublicKeyFingerprint, 0, nil); aerr != nil {
			t.Fatalf("ApproveEnrollmentFlow(%s): %v", nodeID, aerr)
		}
		if _, done, werr := PrepareNodeJoin(ctx, NodeJoinPrepareOptions{
			DataDir:         dir,
			JoinEndpoint:    aCtrl,
			NodeID:          nodeID,
			Label:           nodeID,
			Endpoints:       []string{ctrlAddr},
			RaftAddr:        raftAddr,
			Invite:          inv,
			WaitForApproval: true,
			ApprovalTimeout: 5 * time.Second,
		}); werr != nil || !done {
			t.Fatalf("PrepareNodeJoin wait(%s): done=%v err=%v", nodeID, done, werr)
		}
		srv, nerr := NewServer(ServerOptions{
			DataDir:            dir,
			RaftListenAddr:     raftAddr,
			RaftAdvertiseAddr:  raftAddr,
			HeartbeatTimeout:   150 * time.Millisecond,
			ElectionTimeout:    150 * time.Millisecond,
			LeaderLeaseTimeout: 100 * time.Millisecond,
			EnableMonitoring:   true,
			ProbeInterval:      160 * time.Millisecond,
			ProbeTTL:           2 * time.Second,
			ProbeMinGap:        40 * time.Millisecond,
			RaftDial:           makeRaftDial(nodeID),
			NodeTCPDial:        makeNodeDial(nodeID),
		})
		if nerr != nil {
			t.Fatalf("NewServer(%s): %v", nodeID, nerr)
		}
		if _, serr := srv.Start(ctrlAddr); serr != nil {
			_ = srv.Stop()
			t.Fatalf("Start(%s): %v", nodeID, serr)
		}
		t.Cleanup(func() { _ = srv.Stop() })
		if _, jerr := srv.CompleteRaftJoin(ctx, aCtrl); jerr != nil {
			t.Fatalf("CompleteRaftJoin(%s): %v", nodeID, jerr)
		}
		return srv
	}

	srvB := joinWithHooks("relay-b", bCtrl, bRaft)
	srvC := joinWithHooks("exit-a", cCtrl, cRaft)

	csA, _ := srvA.clusterStore()
	csB, _ := srvB.clusterStore()
	csC, _ := srvC.clusterStore()
	if !csA.IsLeader() {
		t.Fatalf("expected relay-a to start as Raft leader before partial-mesh block, got leader=%s", csA.ClusterInfo().LeaderID)
	}

	// 2. Activate partial-mesh WAN block between edge voters relay-a and exit-a (hub relay-b reaches both!).
	blockEdgeToEdge.Store(true)

	// 3. Verify leadership automatically transfers to hub voter relay-b and ALL 3 nodes converge with quorum!
	deadline := time.Now().Add(8 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		infoA := csA.ClusterInfo()
		infoB := csB.ClusterInfo()
		infoC := csC.ClusterInfo()
		if csB.IsLeader() &&
			infoA.LeaderID == "relay-b" && infoA.RaftState == "Follower" &&
			infoC.LeaderID == "relay-b" && infoC.RaftState == "Follower" &&
			infoB.HasQuorum {
			converged = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !converged {
		t.Fatalf("cluster did not converge on hub leader relay-b: A=%+v B=%+v C=%+v",
			csA.ClusterInfo(), csB.ClusterInfo(), csC.ClusterInfo())
	}

	// 4. Verify writes replicate across ALL 3 nodes (including previously isolated exit-a!) and leadership stays on relay-b.
	ccB, prof, err := DialClientDirEndpoint(ownerDir, bCtrl, nil)
	if err != nil {
		t.Fatalf("Dial(relay-b): %v", err)
	}
	defer ccB.Close()
	uResp, err := pb.NewUsersServiceClient(ccB).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "partial-mesh-write-1"},
		User:   &pb.User{UserId: "hub-replicated-user", Role: pb.UserRole_USER_ROLE_USER, Enabled: true},
	})
	if err != nil {
		t.Fatalf("UpsertUser on hub leader relay-b: %v", err)
	}
	commitRev := uResp.GetAck().GetCommittedRevision()
	if err := srvA.WaitUntilSynced(ctx, commitRev); err != nil {
		t.Fatalf("relay-a did not sync rev %d: %v", commitRev, err)
	}
	if err := srvC.WaitUntilSynced(ctx, commitRev); err != nil {
		t.Fatalf("exit-a did not sync rev %d under hub leader relay-b: %v", commitRev, err)
	}

	time.Sleep(450 * time.Millisecond)
	if !csB.IsLeader() || csC.ClusterInfo().RaftState != "Follower" {
		t.Fatalf("hub leader relay-b did not remain stable: B=%+v C=%+v", csB.ClusterInfo(), csC.ClusterInfo())
	}
}
