package control

import (
	"context"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
)

type dataplaneExitCIDRProvider interface {
	ExitTunnelCIDR() string
}

func (s *Server) localExitTunnelCIDRLocked() string {
	if dp, ok := s.dataplane.(dataplaneExitCIDRProvider); ok {
		return dp.ExitTunnelCIDR()
	}
	return ""
}

func (s *Server) localExitTunnelCIDR() string {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	return s.localExitTunnelCIDRLocked()
}

// SyncNodeConfig updates a node's runtime dataplane metadata (ExitTunnelCIDR, ExitDNSServer,
// AWGPublicKey, AWGListenPort, ProbeUDPPort) in Raft without recreating the network or altering
// any route's ActiveRevision.
func (s *Server) SyncNodeConfig(ctx context.Context, req *pb.SyncNodeConfigRequest) (*pb.SyncNodeConfigResponse, error) {
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	if !caller.IsNode() && !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes or owner may sync node config")
	}
	nodeID := req.GetNodeId()
	if nodeID == "" && caller.IsNode() {
		nodeID = caller.NodeID
	}
	if nodeID == "" {
		return nil, status.Error(codes.InvalidArgument, "node_id is required")
	}
	if caller.IsNode() && caller.NodeID != nodeID {
		return nil, status.Errorf(codes.PermissionDenied, "node %q may only sync its own config", caller.NodeID)
	}

	st := s.store.State()
	cur, exists := st.Nodes[nodeID]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "node %q not found", nodeID)
	}

	// Fast no-op check if metadata already matches.
	if (req.GetAwgPublicKey() == "" || cur.AWGPublicKey == req.GetAwgPublicKey()) &&
		(req.GetAwgListenPort() == 0 || cur.AWGListenPort == uint16(req.GetAwgListenPort())) &&
		(req.GetExitTunnelCidr() == "" || cur.ExitTunnelCIDR == req.GetExitTunnelCidr()) &&
		(req.GetExitDnsServer() == "" || cur.ExitDNSServer == req.GetExitDnsServer()) &&
		(req.GetProbeUdpPort() == 0 || cur.ProbeUDPPort == uint16(req.GetProbeUdpPort())) {
		return &pb.SyncNodeConfigResponse{
			Updated:        false,
			ConfigRevision: st.Network.ConfigRevision,
		}, nil
	}

	// Validate new Exit subnet / DNS early before writing to Raft.
	if req.GetExitTunnelCidr() != "" || req.GetExitDnsServer() != "" {
		cidr := req.GetExitTunnelCidr()
		if cidr == "" {
			cidr = cur.ExitTunnelCIDR
		}
		dns := req.GetExitDnsServer()
		if dns == "" {
			dns = cur.ExitDNSServer
		}
		if _, _, err := model.ValidateExitConfig(cidr, dns); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid exit config: %v", err)
		}
	}

	reqID, _ := pki.GenerateRandomID("nodesync")
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, 0, false, s.now(), state.CmdSyncNodeConfig, state.SyncNodeConfigPayload{
		NodeID:         nodeID,
		AWGPublicKey:   req.GetAwgPublicKey(),
		AWGListenPort:  uint16(req.GetAwgListenPort()),
		ExitTunnelCIDR: req.GetExitTunnelCidr(),
		ExitDNSServer:  req.GetExitDnsServer(),
		ProbeUDPPort:   uint16(req.GetProbeUdpPort()),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal sync_node_config: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.SyncNodeConfigResponse{
		Updated:        true,
		ConfigRevision: res.CommittedRevision,
	}, nil
}

// syncSelfNodeConfigLoop keeps this node's Raft metadata in sync with its local dataplane flags
// (for example, after an operator restarts wiretire-server with a new --exit-tunnel-cidr or --exit-dns
// without recreating the network). Never modifies any route revisions.
func (s *Server) syncSelfNodeConfigLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.trySyncSelfNodeConfig(ctx) {
				return
			}
		}
	}
}

func (s *Server) trySyncSelfNodeConfig(ctx context.Context) bool {
	st := s.store.State()
	if !st.Network.BootstrapCompleted {
		return false
	}
	cur, ok := st.Nodes[s.meta.NodeID]
	if !ok {
		return false
	}
	var awgPub string
	var awgPort uint16
	var exitDNS string
	s.tlsMu.RLock()
	fn := s.dpInfoFn
	s.tlsMu.RUnlock()
	if fn != nil {
		awgPub, awgPort, exitDNS = fn()
	}
	exitCIDR := s.localExitTunnelCIDR()
	probePort := s.localProbeUDPPort()

	changed := (awgPub != "" && cur.AWGPublicKey != awgPub) ||
		(awgPort > 0 && cur.AWGListenPort != awgPort) ||
		(exitCIDR != "" && cur.ExitTunnelCIDR != exitCIDR) ||
		(exitDNS != "" && cur.ExitDNSServer != exitDNS) ||
		(probePort > 0 && cur.ProbeUDPPort != probePort)
	if !changed {
		return true
	}

	req := &pb.SyncNodeConfigRequest{
		NodeId:         s.meta.NodeID,
		AwgPublicKey:   awgPub,
		AwgListenPort:  uint32(awgPort),
		ExitTunnelCidr: exitCIDR,
		ExitDnsServer:  exitDNS,
		ProbeUdpPort:   uint32(probePort),
	}

	syncCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// If we are leader (or single-node), commit locally; otherwise send to leader via node mTLS.
	if cs, isCluster := s.clusterStore(); !isCluster || cs.IsLeader() {
		reqID, _ := pki.GenerateRandomID("selfsync")
		cmd, err := state.MakeCommand(s.meta.NetworkID, s.meta.NodeID, reqID, 0, false, s.now(), state.CmdSyncNodeConfig, state.SyncNodeConfigPayload{
			NodeID:         s.meta.NodeID,
			AWGPublicKey:   awgPub,
			AWGListenPort:  awgPort,
			ExitTunnelCIDR: exitCIDR,
			ExitDNSServer:  exitDNS,
			ProbeUDPPort:   probePort,
		})
		if err != nil {
			return false
		}
		if _, err := s.applyStoreCommand(syncCtx, cmd); err != nil {
			return false
		}
		s.logger.Info("synced local node dataplane config to cluster",
			"node_id", s.meta.NodeID, "exit_tunnel_cidr", exitCIDR, "exit_dns", exitDNS)
		return true
	}

	cc, err := s.dialLeaderAsNode()
	if err != nil {
		return false
	}
	defer cc.Close()
	if _, err := pb.NewClusterInternalServiceClient(cc).SyncNodeConfig(syncCtx, req); err != nil {
		return false
	}
	s.logger.Info("synced local node dataplane config to leader",
		"node_id", s.meta.NodeID, "exit_tunnel_cidr", exitCIDR, "exit_dns", exitDNS)
	return true
}
