package control

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
	"wiretire/internal/store"
)

// raftTLSAdapter implements store.RaftTLSProvider for a Server.
type raftTLSAdapter struct {
	srv *Server
}

func (a *raftTLSAdapter) NetworkID() string { return a.srv.meta.NetworkID }
func (a *raftTLSAdapter) NodeID() string    { return a.srv.meta.NodeID }
func (a *raftTLSAdapter) Now() time.Time    { return a.srv.now() }

func (a *raftTLSAdapter) NodeTLSKeyPair() (tls.Certificate, bool) {
	a.srv.tlsMu.RLock()
	defer a.srv.tlsMu.RUnlock()
	if len(a.srv.nodeCertPEM) == 0 {
		return tls.Certificate{}, false
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(a.srv.nodeKey)
	if err != nil {
		return tls.Certificate{}, false
	}
	cert, err := tls.X509KeyPair(a.srv.nodeCertPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, false
	}
	return cert, true
}

func (a *raftTLSAdapter) TrustRootsPEM() []string {
	a.srv.tlsMu.RLock()
	stStore := a.srv.store
	localCA := append([]byte(nil), a.srv.localCAPEM...)
	a.srv.tlsMu.RUnlock()
	if stStore != nil {
		st := stStore.State()
		if len(st.Network.TrustRoots) > 0 {
			return append([]string(nil), st.Network.TrustRoots...)
		}
	}
	if len(localCA) > 0 {
		return []string{string(localCA)}
	}
	return nil
}

func (a *raftTLSAdapter) AllowedNodes() (map[string]model.Node, bool) {
	a.srv.tlsMu.RLock()
	stStore := a.srv.store
	a.srv.tlsMu.RUnlock()
	if stStore == nil {
		return nil, false
	}
	st := stStore.State()
	return st.Nodes, st.Network.BootstrapCompleted
}

func (s *Server) clusterStore() (store.ClusterStore, bool) {
	cs, ok := s.store.(store.ClusterStore)
	return cs, ok
}

// applyStoreCommand commits cmd through the Store, returning structured NOT_LEADER or QUORUM_UNAVAILABLE
// errors when invoked on a follower or partitioned node.
func (s *Server) applyStoreCommand(ctx context.Context, cmd state.Command) (state.ApplyResult, error) {
	if cs, ok := s.clusterStore(); ok {
		if !cs.IsLeader() {
			info := cs.ClusterInfo()
			if info.LeaderID == "" {
				return state.ApplyResult{}, status.Errorf(codes.Unavailable, "%s: raft quorum unavailable (state=%s)", model.ReasonQuorumUnavailable, info.RaftState)
			}
			return state.ApplyResult{}, status.Errorf(codes.FailedPrecondition, "NOT_LEADER: current leader is %s", info.LeaderID)
		}
	}
	res, err := s.store.Apply(ctx, cmd)
	if err != nil {
		if errors.Is(err, store.ErrQuorumUnavailable) {
			return state.ApplyResult{}, status.Errorf(codes.Unavailable, "%s: %v", model.ReasonQuorumUnavailable, err)
		}
		if errors.Is(err, store.ErrNotLeader) {
			return state.ApplyResult{}, status.Errorf(codes.FailedPrecondition, "NOT_LEADER: %v", err)
		}
		return state.ApplyResult{}, mapDomainErr(err)
	}
	return res, nil
}

// leaderControlEndpoint returns the registered control-plane host:port of the current Raft leader.
// It NEVER trusts any client-supplied destination.
func (s *Server) leaderControlEndpoint() (leaderID string, endpoint string, err error) {
	cs, ok := s.clusterStore()
	if !ok {
		if len(s.meta.Endpoints) == 0 {
			return s.meta.NodeID, s.Addr(), nil
		}
		return s.meta.NodeID, s.meta.Endpoints[0], nil
	}
	info := cs.ClusterInfo()
	if info.LeaderID == "" {
		return "", "", status.Errorf(codes.Unavailable, "%s: no Raft leader elected", model.ReasonQuorumUnavailable)
	}
	st := s.store.State()
	n, ok := st.Nodes[info.LeaderID]
	if !ok || len(n.Endpoints) == 0 {
		return "", "", status.Errorf(codes.Unavailable, "%s: leader %q has no registered control endpoint", model.ReasonQuorumUnavailable, info.LeaderID)
	}
	return info.LeaderID, n.Endpoints[0], nil
}

// dialNodeMTLS opens an authenticated node-to-node mTLS 1.3 gRPC connection to another cluster member,
// verifying the peer certificate is a valid KindNode cert for this NetworkID.
func (s *Server) dialNodeMTLS(endpoint string, extraOpts ...grpc.DialOption) (*grpc.ClientConn, error) {
	s.tlsMu.RLock()
	nodeCertPEM := append([]byte(nil), s.nodeCertPEM...)
	localCA := append([]byte(nil), s.localCAPEM...)
	s.tlsMu.RUnlock()

	if len(nodeCertPEM) == 0 {
		return nil, errors.New("node certificate not present")
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(s.nodeKey)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(nodeCertPEM, keyPEM)
	if err != nil {
		return nil, err
	}

	var roots []string
	if s.store != nil {
		roots = s.store.State().Network.TrustRoots
	}
	if len(roots) == 0 && len(localCA) > 0 {
		roots = []string{string(localCA)}
	}
	if len(roots) == 0 {
		return nil, errors.New("trust roots not available")
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // Strictly verified in VerifyPeerCertificate below.
		Time:               s.now,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("peer presented no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			princ, err := pki.VerifyCertificate(leaf, roots, s.meta.NetworkID, s.now())
			if err != nil {
				return err
			}
			if princ.Kind != pki.KindNode {
				return fmt.Errorf("expected KindNode peer cert, got %s", princ.Kind)
			}
			return nil
		},
	}
	baseOpts := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg))}
	if s.nodeTCPDial != nil {
		baseOpts = append(baseOpts, grpc.WithContextDialer(s.nodeTCPDial))
	}
	opts := append(baseOpts, extraOpts...)
	return grpc.NewClient(endpoint, opts...)
}

// dialLeaderAsNode opens a node-to-node mTLS gRPC connection to the current Raft leader,
// falling back to transiting through an intermediate cluster peer's LeaderChannel if direct TCP is blocked.
func (s *Server) dialLeaderAsNode() (*grpc.ClientConn, error) {
	leaderID, ep, err := s.leaderControlEndpoint()
	if err != nil {
		return nil, err
	}
	return s.dialNodeMTLS("passthrough:///raft-leader", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		conn, _, derr := s.openUpstreamLeaderConn(ctx, leaderID, ep, 0)
		return conn, derr
	}))
}

// ClusterStatus reports live Raft consensus status and cluster membership.
func (s *Server) ClusterStatus(ctx context.Context, _ *pb.ClusterStatusRequest) (*pb.ClusterStatusResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() && !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only owner or node may query cluster status")
	}
	st := s.store.State()
	genID := st.Network.GenerationID
	if genID == "" {
		genID = "gen-1"
	}
	resp := &pb.ClusterStatusResponse{
		NodeId:                 s.meta.NodeID,
		RaftState:              "SingleNode",
		LeaderId:               s.meta.NodeID,
		HasQuorum:              true,
		ConfigRevision:         st.Network.ConfigRevision,
		NetworkId:              st.Network.NetworkID,
		GenerationId:           genID,
		RecoveryLockdown:       st.Network.RecoveryLockdown,
		RestoredFromRevision:   st.Network.RestoredFromRevision,
		RestoredFromGeneration: st.Network.RestoredFromGeneration,
	}
	if len(s.meta.Endpoints) > 0 {
		resp.LeaderEndpoint = s.meta.Endpoints[0]
	}
	if cs, ok := s.clusterStore(); ok {
		info := cs.ClusterInfo()
		resp.RaftState = info.RaftState
		resp.LeaderId = info.LeaderID
		resp.HasQuorum = info.HasQuorum
		resp.CommitIndex = info.CommitIndex
		resp.AppliedIndex = info.AppliedIndex
		if n, exists := st.Nodes[info.LeaderID]; exists && len(n.Endpoints) > 0 {
			resp.LeaderEndpoint = n.Endpoints[0]
		}
		for _, v := range info.Voters {
			resp.Voters = append(resp.Voters, &pb.RaftPeerInfo{
				NodeId:   v.NodeID,
				RaftAddr: v.RaftAddr,
				Voter:    true,
			})
		}
		for _, nv := range info.NonVoters {
			resp.NonVoters = append(resp.NonVoters, &pb.RaftPeerInfo{
				NodeId:   nv.NodeID,
				RaftAddr: nv.RaftAddr,
				Voter:    false,
			})
		}
	}
	return resp, nil
}

// JoinRaft handles a newly enrolled node joining the Raft cluster:
// 1. Verifies node mTLS identity and approved registration in cluster state.
// 2. Adds node as Raft non-voter first (never votes before sync).
// 3. Waits for the node's Raft FSM AppliedIndex to catch up to Leader CommitIndex.
// 4. Promotes node to voting Raft controller and records RaftVoter=true in state.
func (s *Server) JoinRaft(ctx context.Context, req *pb.JoinRaftRequest) (*pb.JoinRaftResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call JoinRaft")
	}
	if req.GetNodeId() == "" || req.GetNodeId() != caller.NodeID {
		return nil, status.Errorf(codes.PermissionDenied, "node %q cannot join Raft as %q", caller.NodeID, req.GetNodeId())
	}
	if req.GetRaftAddr() == "" {
		return nil, status.Error(codes.InvalidArgument, "raft_addr is required")
	}

	cs, ok := s.clusterStore()
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "server is running in single-node mode without Raft")
	}
	if !cs.IsLeader() {
		info := cs.ClusterInfo()
		if info.LeaderID == "" {
			return nil, status.Errorf(codes.Unavailable, "%s: raft quorum unavailable", model.ReasonQuorumUnavailable)
		}
		return nil, status.Errorf(codes.FailedPrecondition, "NOT_LEADER: leader=%s", info.LeaderID)
	}

	st := s.store.State()
	node, exists := st.Nodes[req.GetNodeId()]
	if !exists {
		return nil, status.Errorf(codes.FailedPrecondition, "node %q is not approved in cluster registry", req.GetNodeId())
	}

	endpoints := req.GetEndpoints()
	if len(endpoints) == 0 {
		endpoints = node.Endpoints
	}

	// Step 1: Add as non-voter first so an unsynchronized node NEVER participates in quorum.
	if err := cs.AddNonvoter(ctx, req.GetNodeId(), req.GetRaftAddr()); err != nil {
		return nil, status.Errorf(codes.Unavailable, "raft AddNonvoter(%s): %v", req.GetNodeId(), err)
	}

	// Record node metadata (RaftVoter=false while syncing).
	reqID1, _ := pki.GenerateRandomID("join-nv")
	cmd1, err := state.MakeCommand(s.meta.NetworkID, caller.NodeID, reqID1, 0, false, s.now(), state.CmdSetNodeRaftVoter, state.SetNodeRaftVoterPayload{
		NodeID:         req.GetNodeId(),
		RaftVoter:      false,
		RaftAddr:       req.GetRaftAddr(),
		Endpoints:      endpoints,
		Label:          req.GetLabel(),
		AWGPublicKey:   req.GetAwgPublicKey(),
		AWGListenPort:  uint16(req.GetAwgListenPort()),
		ExitTunnelCIDR: req.GetExitTunnelCidr(),
		ExitDNSServer:  req.GetExitDnsServer(),
		ProbeUDPPort:   uint16(req.GetProbeUdpPort()),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build non-voter cmd: %v", err)
	}
	res1, err := s.applyStoreCommand(ctx, cmd1)
	if err != nil {
		return nil, err
	}
	targetCommit := cs.ClusterInfo().CommitIndex
	targetRev := res1.CommittedRevision

	// Step 2: Wait until joining node has synchronized Raft log/snapshot up to targetCommit & targetRev.
	if len(endpoints) == 0 {
		return &pb.JoinRaftResponse{
			Accepted:       true,
			RaftVoter:      false,
			LeaderId:       s.meta.NodeID,
			ConfigRevision: targetRev,
			State:          "non_voter_syncing",
		}, nil
	}

	syncCtx, cancelSync := context.WithTimeout(ctx, 15*time.Second)
	defer cancelSync()
	if err := s.waitNodeSynced(syncCtx, endpoints[0], targetCommit, targetRev); err != nil {
		s.logger.Warn("joining node did not complete sync before deadline; keeping as non-voter",
			"node_id", req.GetNodeId(), "err", err)
		return nil, status.Errorf(codes.DeadlineExceeded, "node %q added as non-voter but did not finish sync: %v", req.GetNodeId(), err)
	}

	// Step 3: Synchronized! Promote to full voting Raft controller.
	if err := cs.PromoteVoter(ctx, req.GetNodeId(), req.GetRaftAddr()); err != nil {
		return nil, status.Errorf(codes.Unavailable, "raft PromoteVoter(%s): %v", req.GetNodeId(), err)
	}

	reqID2, _ := pki.GenerateRandomID("join-voter")
	cmd2, err := state.MakeCommand(s.meta.NetworkID, caller.NodeID, reqID2, 0, false, s.now(), state.CmdSetNodeRaftVoter, state.SetNodeRaftVoterPayload{
		NodeID:         req.GetNodeId(),
		RaftVoter:      true,
		RaftAddr:       req.GetRaftAddr(),
		Endpoints:      endpoints,
		Label:          req.GetLabel(),
		AWGPublicKey:   req.GetAwgPublicKey(),
		AWGListenPort:  uint16(req.GetAwgListenPort()),
		ExitTunnelCIDR: req.GetExitTunnelCidr(),
		ExitDNSServer:  req.GetExitDnsServer(),
		ProbeUDPPort:   uint16(req.GetProbeUdpPort()),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build voter cmd: %v", err)
	}
	res2, err := s.applyStoreCommand(ctx, cmd2)
	if err != nil {
		return nil, err
	}

	s.logger.Info("node synced and promoted to Raft voter",
		"node_id", req.GetNodeId(),
		"raft_addr", req.GetRaftAddr(),
		"config_revision", res2.CommittedRevision,
	)

	return &pb.JoinRaftResponse{
		Accepted:       true,
		RaftVoter:      true,
		LeaderId:       s.meta.NodeID,
		ConfigRevision: res2.CommittedRevision,
		State:          "voter",
	}, nil
}

func (s *Server) waitNodeSynced(ctx context.Context, nodeEndpoint string, targetCommit, targetRev uint64) error {
	cc, err := s.dialNodeMTLS(nodeEndpoint)
	if err != nil {
		return err
	}
	defer cc.Close()
	cli := pb.NewClusterInternalServiceClient(cc)

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		resp, err := cli.ClusterStatus(probeCtx, &pb.ClusterStatusRequest{})
		cancel()
		if err == nil && resp.GetAppliedIndex() >= targetCommit && resp.GetConfigRevision() >= targetRev {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// --- Node Join Preparation Flow (for wiretire-server --join) ---

type NodeJoinPrepareOptions struct {
	DataDir         string
	JoinEndpoint    string
	NodeID          string
	Label           string
	Endpoints       []string
	RaftAddr        string
	Invite          pki.InviteBundle
	WaitForApproval bool
	ApprovalTimeout time.Duration
	Now             func() time.Time
	InterruptHook   func(stage string) error
}

type PendingNodeJoin struct {
	NetworkID            string   `json:"network_id"`
	NodeID               string   `json:"node_id"`
	Label                string   `json:"label"`
	JoinEndpoint         string   `json:"join_endpoint"`
	ServerFingerprint    string   `json:"server_fingerprint"`
	Endpoints            []string `json:"endpoints"`
	RaftAddr             string   `json:"raft_addr"`
	EnrollmentID         string   `json:"enrollment_id"`
	PublicKeyFingerprint string   `json:"public_key_fingerprint"`
}

// PrepareNodeJoin executes the resumable enrollment phase for a new server node joining an existing cluster.
// It NEVER bootstraps a separate Raft cluster (meta.BootstrapCluster=false).
// If interrupted at any stage, re-running with the same DataDir reuses the same node.key and NodeID.
func PrepareNodeJoin(ctx context.Context, opts NodeJoinPrepareOptions) (*PendingNodeJoin, bool, error) {
	if opts.DataDir == "" || opts.NodeID == "" {
		return nil, false, errors.New("data-dir and node-id are required")
	}
	if opts.Invite.Kind != "node" {
		return nil, false, fmt.Errorf("expected node invite bundle, got kind=%q", opts.Invite.Kind)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	hook := func(stage string) error {
		if opts.InterruptHook != nil {
			return opts.InterruptHook(stage)
		}
		return nil
	}

	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return nil, false, err
	}

	// If already completed enrollment (meta.json + node.crt + ca.crt exist), return immediately.
	if _, err := os.Stat(filepath.Join(opts.DataDir, "node.crt")); err == nil {
		if _, err2 := os.Stat(filepath.Join(opts.DataDir, "meta.json")); err2 == nil {
			return nil, true, nil
		}
	}

	joinEP := opts.JoinEndpoint
	if joinEP == "" {
		joinEP = opts.Invite.Endpoint
	}
	label := opts.Label
	if label == "" {
		label = opts.NodeID
	}
	endpoints := opts.Endpoints
	if len(endpoints) == 0 {
		endpoints = []string{"127.0.0.1:7443"}
	}

	// Stage 1: Generate or reuse node.key + Node CSR with SANs for endpoints.
	if err := hook("create_node_key"); err != nil {
		return nil, false, err
	}
	keyPath := filepath.Join(opts.DataDir, "node.key")
	csrPath := filepath.Join(opts.DataDir, "node.csr")
	var priv []byte
	var nodePrivKey, _ = loadOrCreateNodeKey(keyPath)
	if nodePrivKey == nil {
		var err error
		_, nodePrivKey, err = pki.GenerateKeyPair()
		if err != nil {
			return nil, false, err
		}
		priv, err = pki.MarshalPrivateKeyPEM(nodePrivKey)
		if err != nil {
			return nil, false, err
		}
		if err := writeFileAtomic(keyPath, priv, 0o600); err != nil {
			return nil, false, err
		}
	}
	dnsNames, ips := pki.ParseEndpoints(endpoints)
	csrPEM, err := pki.CreateNodeCSR(nodePrivKey, opts.Invite.NetworkID, opts.NodeID, dnsNames, ips)
	if err != nil {
		return nil, false, err
	}
	if err := writeFileAtomic(csrPath, csrPEM, 0o644); err != nil {
		return nil, false, err
	}
	pubFP, err := pki.FingerprintPublicKey(nodePrivKey.Public())
	if err != nil {
		return nil, false, err
	}

	// Stage 2: SubmitCSR to any reachable cluster member (follower forwards SubmitCSR to leader).
	if err := hook("submit_csr"); err != nil {
		return nil, false, err
	}
	joinCandidates := opts.Invite.AllEndpoints()
	if strings.TrimSpace(joinEP) != "" {
		joinCandidates = append([]string{strings.TrimSpace(joinEP)}, joinCandidates...)
	}
	cc, chosenJoinEP, _, err := DialInviteEndpoints(ctx, opts.Invite.NetworkID, joinCandidates, opts.Invite.ServerFingerprint, opts.Invite.CAPubKey, time.Now().UTC())
	if err != nil {
		return nil, false, fmt.Errorf("connect join peer %s: %w", joinEP, err)
	}
	joinEP = chosenJoinEP
	defer cc.Close()

	enrollCli := pb.NewEnrollmentServiceClient(cc)
	subResp, err := enrollCli.SubmitCSR(ctx, &pb.SubmitCSRRequest{
		NetworkId:   opts.Invite.NetworkID,
		InviteId:    opts.Invite.InviteID,
		InviteToken: opts.Invite.InviteToken,
		ApplicantId: opts.NodeID,
		CsrPem:      csrPEM,
		RaftAddr:    opts.RaftAddr,
		Endpoints:   endpoints,
		Label:       label,
	})
	if err != nil {
		return nil, false, fmt.Errorf("SubmitCSR for node %s: %w", opts.NodeID, err)
	}

	pending := &PendingNodeJoin{
		NetworkID:            opts.Invite.NetworkID,
		NodeID:               opts.NodeID,
		Label:                label,
		JoinEndpoint:         joinEP,
		ServerFingerprint:    opts.Invite.ServerFingerprint,
		Endpoints:            endpoints,
		RaftAddr:             opts.RaftAddr,
		EnrollmentID:         subResp.GetEnrollmentId(),
		PublicKeyFingerprint: pubFP,
	}
	if err := writeJSONAtomic(filepath.Join(opts.DataDir, "pending_node_join.json"), pending, 0o600); err != nil {
		return nil, false, err
	}

	if !opts.WaitForApproval {
		return pending, false, nil
	}

	// Stage 3: Poll GetResult until owner approves.
	if err := hook("wait_approval"); err != nil {
		return pending, false, err
	}
	waitTimeout := opts.ApprovalTimeout
	if waitTimeout <= 0 {
		waitTimeout = 2 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, waitTimeout)
	defer cancel()

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		res, err := enrollCli.GetResult(waitCtx, &pb.GetEnrollmentResultRequest{
			NetworkId:            opts.Invite.NetworkID,
			EnrollmentId:         pending.EnrollmentID,
			ApplicantPublicKeyFp: pubFP,
		})
		if err == nil && res.GetStatus() == "approved" {
			cert, err := pki.ParseCertificatePEM(res.GetSignedCertPem())
			if err != nil {
				return pending, false, fmt.Errorf("parse signed node cert: %w", err)
			}
			if !certMatchesKey(cert, nodePrivKey) {
				return pending, false, errors.New("signed node cert does not match local node.key")
			}
			if _, err := pki.VerifyCertificate(cert, []string{string(res.GetTrustRootPem())}, opts.Invite.NetworkID, nowFn().UTC()); err != nil {
				return pending, false, fmt.Errorf("verify signed node cert: %w", err)
			}

			if err := writeFileAtomic(filepath.Join(opts.DataDir, "ca.crt"), res.GetTrustRootPem(), 0o644); err != nil {
				return pending, false, err
			}
			if err := writeFileAtomic(filepath.Join(opts.DataDir, "node.crt"), res.GetSignedCertPem(), 0o600); err != nil {
				return pending, false, err
			}
			// Also create a dummy completed bootstrap.json and meta.json with BootstrapCluster=false!
			meta := NodeMeta{
				NetworkID:        opts.Invite.NetworkID,
				NodeID:           opts.NodeID,
				Label:            label,
				Endpoints:        endpoints,
				RaftAddr:         opts.RaftAddr,
				BootstrapCluster: false,
				JoinPeer:         joinEP,
				InitializedAt:    nowFn().UTC(),
			}
			if err := writeJSONAtomic(filepath.Join(opts.DataDir, "meta.json"), meta, 0o600); err != nil {
				return pending, false, err
			}
			boot := BootstrapState{
				NetworkID: opts.Invite.NetworkID,
				NodeID:    opts.NodeID,
				Completed: true,
			}
			if err := writeJSONAtomic(filepath.Join(opts.DataDir, "bootstrap.json"), boot, 0o600); err != nil {
				return pending, false, err
			}
			_ = os.Remove(filepath.Join(opts.DataDir, "pending_node_join.json"))
			return pending, true, nil
		}
		if err == nil && res.GetStatus() == "rejected" {
			return pending, false, errors.New("node enrollment was rejected by owner")
		}
		select {
		case <-waitCtx.Done():
			return pending, false, fmt.Errorf("waiting for owner approval of %s: %w", pending.EnrollmentID, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func loadOrCreateNodeKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return pki.ParsePrivateKeyPEM(raw)
}

// CompleteRaftJoin connects from this already-started Server to joinEndpoint (which may be a follower,
// transparently tunneling end-to-end mTLS to the Raft leader via LeaderChannel!) and calls JoinRaft
// to join as non-voter, sync Raft state, and promote to voting controller.
func (s *Server) CompleteRaftJoin(ctx context.Context, joinEndpoint string) (*pb.JoinRaftResponse, error) {
	if joinEndpoint == "" {
		joinEndpoint = s.meta.JoinPeer
	}
	if joinEndpoint == "" {
		return nil, errors.New("join endpoint is required")
	}

	s.tlsMu.RLock()
	nodeCertPEM := append([]byte(nil), s.nodeCertPEM...)
	localCAPEM := append([]byte(nil), s.localCAPEM...)
	s.tlsMu.RUnlock()

	if len(nodeCertPEM) == 0 || len(localCAPEM) == 0 {
		return nil, errors.New("node.crt and ca.crt are required before CompleteRaftJoin")
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(s.nodeKey)
	if err != nil {
		return nil, err
	}

	cc, err := DialMTLSWithLeaderProxy(joinEndpoint, s.meta.NetworkID, localCAPEM, nodeCertPEM, keyPEM, s.now)
	if err != nil {
		return nil, fmt.Errorf("dial join peer %s: %w", joinEndpoint, err)
	}
	defer cc.Close()

	raftAddr := s.RaftAddr()
	if raftAddr == "" {
		raftAddr = s.meta.RaftAddr
	}
	endpoints := s.meta.Endpoints
	if s.Addr() != "" && (len(endpoints) == 0 || strings.HasSuffix(endpoints[0], ":0")) {
		endpoints = []string{s.Addr()}
	}

	var awgPub string
	var awgPort uint16
	var exitDNS string
	if s.dpInfoFn != nil {
		awgPub, awgPort, exitDNS = s.dpInfoFn()
	}
	exitCIDR := s.localExitTunnelCIDR()

	resp, err := pb.NewClusterInternalServiceClient(cc).JoinRaft(ctx, &pb.JoinRaftRequest{
		NodeId:         s.meta.NodeID,
		RaftAddr:       raftAddr,
		Endpoints:      endpoints,
		Label:          s.meta.Label,
		AwgPublicKey:   awgPub,
		AwgListenPort:  uint32(awgPort),
		ExitDnsServer:  exitDNS,
		ProbeUdpPort:   uint32(s.localProbeUDPPort()),
		ExitTunnelCidr: exitCIDR,
	})
	if err != nil {
		return nil, err
	}

	// Refresh TLS config once state synced so TrustRoots from Raft state are loaded.
	s.tlsMu.Lock()
	_ = s.refreshTLSConfigLocked()
	s.tlsMu.Unlock()
	return resp, nil
}

// WaitUntilBootstrappedOrSynced waits briefly until local Raft state reflects BootstrapCompleted.
func (s *Server) WaitUntilSynced(ctx context.Context, minRev uint64) error {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		if s.store.ConfigRevision() >= minRev {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (s *Server) RaftAddr() string {
	if rs, ok := s.store.(*store.RaftStore); ok {
		return rs.RaftAddr()
	}
	return s.meta.RaftAddr
}

// ReadPendingNodeJoin reads pending_node_join.json if present in dataDir.
func ReadPendingNodeJoin(dataDir string) (*PendingNodeJoin, error) {
	raw, err := os.ReadFile(filepath.Join(dataDir, "pending_node_join.json"))
	if err != nil {
		return nil, err
	}
	var p PendingNodeJoin
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// selectBetterLeaderCandidate inspects fresh ChannelControl observations among current Raft voters
// and returns (targetNodeID, targetRaftAddr, selfScore, targetScore) when another voting member
// has strictly wider direct control-plane reachability across the voting set than this leader.
//
// In partial-mesh WANs (for example, relay-a <-> relay-b <-> exit-a where direct TLS between
// relay-a and exit-a is filtered), an edge leader (relay-a or exit-a) can maintain a 2/3 quorum
// with relay-b while leaving the opposite edge voter isolated without Raft heartbeats.
// Handing Raft leadership to the hub voter (relay-b, reaching 2/2 peers vs 1/2) restores full
// 3/3 replication and eliminates isolated-candidate election churn.
func (s *Server) selectBetterLeaderCandidate(
	st state.State,
	info store.ClusterInfo,
	obsList []model.LinkObservation,
) (targetID, targetRaftAddr string, selfScore, bestScore int) {
	if len(info.Voters) < 3 {
		return "", "", 0, 0
	}
	selfID := s.meta.NodeID
	voterAddr := make(map[string]string, len(info.Voters))
	for _, v := range info.Voters {
		if v.NodeID != "" {
			voterAddr[v.NodeID] = v.RaftAddr
		}
	}
	if _, isVoter := voterAddr[selfID]; !isVoter {
		return "", "", 0, 0
	}

	edge := make(map[string]map[string]model.ObservationResult, len(voterAddr))
	for _, o := range obsList {
		if o.Channel != model.ChannelControl || o.Source == o.Destination {
			continue
		}
		if _, okSrc := voterAddr[o.Source]; !okSrc {
			continue
		}
		if _, okDst := voterAddr[o.Destination]; !okDst {
			continue
		}
		row := edge[o.Source]
		if row == nil {
			row = make(map[string]model.ObservationResult, len(voterAddr))
			edge[o.Source] = row
		}
		prev := row[o.Destination]
		if o.Result == model.ObsAvailable ||
			(o.Result == model.ObsUnreachable && prev != model.ObsAvailable) {
			row[o.Destination] = o.Result
		}
	}

	scoreOf := func(u string) int {
		row := edge[u]
		n := 0
		for v := range voterAddr {
			if v != u && row[v] == model.ObsAvailable {
				n++
			}
		}
		return n
	}

	selfScore = scoreOf(selfID)
	if selfScore >= len(voterAddr)-1 {
		return "", "", selfScore, selfScore
	}

	bestScore = selfScore
	for candID, candAddr := range voterAddr {
		if candID == selfID || candAddr == "" {
			continue
		}
		if _, exists := st.Nodes[candID]; !exists {
			continue
		}
		// Require confirmed bidirectional control reachability between current leader and candidate.
		if edge[selfID][candID] != model.ObsAvailable || edge[candID][selfID] != model.ObsAvailable {
			continue
		}
		candScore := scoreOf(candID)
		if candScore <= selfScore {
			continue
		}
		// Require at least one voter explicitly confirmed unreachable from self that candidate reaches.
		coversBlockedPeer := false
		for w := range voterAddr {
			if w == selfID || w == candID {
				continue
			}
			if edge[selfID][w] == model.ObsUnreachable && edge[candID][w] == model.ObsAvailable {
				coversBlockedPeer = true
				break
			}
		}
		if !coversBlockedPeer {
			continue
		}
		if candScore > bestScore || (candScore == bestScore && (targetID == "" || candID < targetID)) {
			bestScore = candScore
			targetID = candID
			targetRaftAddr = candAddr
		}
	}
	return targetID, targetRaftAddr, selfScore, bestScore
}

// leaderConnectivityLoop periodically checks whether another Raft voter has strictly better direct
// connectivity across the voting set than the current leader and transfers leadership after
// sustained confirmation across at least 1.5 probe intervals (preventing false transfers when a
// peer simply goes offline before neighbors refresh their observations).
func (s *Server) leaderConnectivityLoop(ctx context.Context) {
	cs, ok := s.clusterStore()
	if !ok || s.topoStore == nil || s.topoSched == nil {
		return
	}

	probeInterval := 8 * time.Second
	if iv := s.topoSched.Interval(); iv > 0 {
		probeInterval = iv
	}
	evalInterval := probeInterval / 2
	if evalInterval < 50*time.Millisecond {
		evalInterval = 50 * time.Millisecond
	}
	if evalInterval > 4*time.Second {
		evalInterval = 4 * time.Second
	}
	holdDuration := probeInterval + probeInterval/2
	cooldownDuration := 2 * probeInterval

	ticker := time.NewTicker(evalInterval)
	defer ticker.Stop()

	var pendingTarget string
	var pendingSince time.Time
	var cooldownUntil time.Time

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.topoSched.Enabled() || !cs.IsLeader() {
				pendingTarget = ""
				pendingSince = time.Time{}
				continue
			}
			now := time.Now()
			if now.Before(cooldownUntil) {
				continue
			}

			info := cs.ClusterInfo()
			if len(info.Voters) < 3 {
				pendingTarget = ""
				pendingSince = time.Time{}
				continue
			}
			st := s.store.State()
			obsList, _ := s.topoStore.Snapshot("", st.Nodes)
			targetID, targetAddr, selfScore, targetScore := s.selectBetterLeaderCandidate(st, info, obsList)
			if targetID == "" {
				pendingTarget = ""
				pendingSince = time.Time{}
				continue
			}
			if targetID != pendingTarget {
				pendingTarget = targetID
				pendingSince = now
				continue
			}
			if now.Sub(pendingSince) < holdDuration {
				continue
			}

			tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := cs.LeadershipTransferToServer(tCtx, targetID, targetAddr)
			cancel()

			pendingTarget = ""
			pendingSince = time.Time{}
			cooldownUntil = time.Now().Add(cooldownDuration)

			if err != nil {
				s.logger.Warn("Raft leadership transfer to better-connected voter failed",
					"from", s.meta.NodeID,
					"to", targetID,
					"self_reachable_voters", selfScore,
					"target_reachable_voters", targetScore,
					"total_voters", len(info.Voters),
					"err", err,
				)
			} else {
				s.logger.Info("transferred Raft leadership to better-connected voter",
					"from", s.meta.NodeID,
					"to", targetID,
					"self_reachable_voters", selfScore,
					"target_reachable_voters", targetScore,
					"total_voters", len(info.Voters),
				)
			}
		}
	}
}

// Ensure net is used cleanly.
var _ net.Listener
