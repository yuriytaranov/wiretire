package control

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
)

const (
	defaultRelayPortStart uint16 = 20000
	defaultRelayPortEnd   uint16 = 29999
	defaultExitAWGPort    uint16 = 24782
	DefaultPeerLeaseTTL          = 1 * time.Hour
)

// DataplaneExecutor is the local node dataplane boundary wired into Server in M05.
type DataplaneExecutor interface {
	ExitInfo() (pubKey string, listenPort uint16, dnsServer string)
	PrepareHop(role string, b model.Binding) error
	UpsertPeer(peer model.Peer) error
	RemovePeer(deviceID, sessionSlot string) error
	RevokeDevicePeers(ctx context.Context, deviceID string) error
	ReconcileState(st state.State)
}

// --- RoutesService M05 RPCs ---

func (s *Server) Validate(ctx context.Context, req *pb.ValidateRouteRequest) (*pb.ValidateRouteResponse, error) {
	if _, ok := callerFromContext(ctx); !ok {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	draft := req.GetDraft()
	if draft == nil {
		return &pb.ValidateRouteResponse{
			Valid:  false,
			Reason: pb.UIReason_UI_REASON_INVALID_ROUTE_GRAPH,
			Detail: "draft route revision is required",
		}, nil
	}
	protoName := model.ProtocolAmneziaWG
	if draft.GetProtocol() != pb.Protocol_PROTOCOL_AMNEZIAWG {
		protoName = draft.GetProtocol().String()
	}
	rev := model.RouteRevision{
		Relays:        append([]string(nil), draft.GetRelays()...),
		ExitID:        draft.GetExitId(),
		Protocol:      protoName,
		AWGProfileRef: draft.GetAwgProfileRef(),
	}
	st := s.store.State()
	if err := model.ValidateRouteRevision(rev, st.Nodes, req.GetAllowDirect()); err != nil {
		return &pb.ValidateRouteResponse{
			Valid:  false,
			Reason: domainReasonToProto(err),
			Detail: err.Error(),
		}, nil
	}
	// Also verify all referenced nodes are administratively enabled.
	for _, nid := range append(append([]string(nil), rev.Relays...), rev.ExitID) {
		if n, ok := st.Nodes[nid]; !ok || !n.Enabled {
			return &pb.ValidateRouteResponse{
				Valid:  false,
				Reason: pb.UIReason_UI_REASON_INVALID_ROUTE_GRAPH,
				Detail: fmt.Sprintf("node %q is disabled or unavailable", nid),
			}, nil
		}
	}
	return &pb.ValidateRouteResponse{Valid: true}, nil
}

func (s *Server) Rename(ctx context.Context, req *pb.RenameRouteRequest) (*pb.RenameRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may rename shared routes")
	}
	if req.GetRouteId() == "" || req.GetNewName() == "" {
		return nil, status.Error(codes.InvalidArgument, "route_id and new_name are required")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("rename")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdRenameRoute, state.RenameRoutePayload{
		RouteID: req.GetRouteId(),
		NewName: req.GetNewName(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal rename_route: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.RenameRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) Delete(ctx context.Context, req *pb.DeleteRouteRequest) (*pb.DeleteRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may delete shared routes")
	}
	if req.GetRouteId() == "" {
		return nil, status.Error(codes.InvalidArgument, "route_id is required")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("delroute")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdDeleteRoute, state.DeleteRoutePayload{
		RouteID: req.GetRouteId(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal delete_route: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.DeleteRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) Retire(ctx context.Context, req *pb.RetireRouteRequest) (*pb.RetireRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may retire route revisions")
	}
	if req.GetRouteId() == "" || req.GetRevision() == 0 {
		return nil, status.Error(codes.InvalidArgument, "route_id and revision are required")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("retire")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdRetireRoute, state.RetireRoutePayload{
		RouteID:  req.GetRouteId(),
		Revision: req.GetRevision(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal retire_route: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.RetireRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) Publish(ctx context.Context, req *pb.PublishRouteRequest) (*pb.PublishRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may publish route revisions")
	}
	if req.GetRouteId() == "" || req.GetRevision() == 0 {
		return nil, status.Error(codes.InvalidArgument, "route_id and revision are required")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("publish")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdPublishRoute, state.PublishRoutePayload{
		RouteID:  req.GetRouteId(),
		Revision: req.GetRevision(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal publish_route: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.PublishRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

// Prepare allocates conflict-free UDP relay ports and prepares the route backwards from Exit to Entry.
// If ANY hop fails, the revision is NOT marked Ready, partial allocations are rolled back,
// and any previously published revision remains completely undisturbed (M05.1 / T10).
func (s *Server) Prepare(ctx context.Context, req *pb.PrepareRouteRequest) (*pb.PrepareRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may prepare routes")
	}
	if req.GetRouteId() == "" || req.GetRevision() == 0 {
		return nil, status.Error(codes.InvalidArgument, "route_id and revision are required")
	}

	// Ensure we are the Raft leader before orchestrating preparation.
	if cs, ok := s.clusterStore(); ok && !cs.IsLeader() {
		info := cs.ClusterInfo()
		if info.LeaderID == "" {
			return nil, status.Errorf(codes.Unavailable, "%s: raft quorum unavailable", model.ReasonQuorumUnavailable)
		}
		return nil, status.Errorf(codes.FailedPrecondition, "NOT_LEADER: leader=%s", info.LeaderID)
	}

	st := s.store.State()
	route, ok := st.Routes[req.GetRouteId()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "route %q not found", req.GetRouteId())
	}
	rev, ok := route.Revisions[req.GetRevision()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "route %q revision %d not found", req.GetRouteId(), req.GetRevision())
	}
	if rev.State == model.RevRetired {
		return nil, status.Errorf(codes.FailedPrecondition, "route %q revision %d is retired", req.GetRouteId(), req.GetRevision())
	}

	// Check all participating nodes exist and are enabled.
	exitNode, ok := st.Nodes[rev.ExitID]
	if !ok || !exitNode.Enabled {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: exit node %q is missing or disabled", model.ReasonExitUnreachable, rev.ExitID)
	}
	for _, rid := range rev.Relays {
		rn, ok := st.Nodes[rid]
		if !ok || !rn.Enabled {
			return nil, status.Errorf(codes.FailedPrecondition, "%s: relay node %q is missing or disabled", model.ReasonRouteNotReady, rid)
		}
	}

	// Deterministically allocate conflict-free UDP ports backwards from Exit to Entry.
	links, err := allocateRouteBindings(st, rev)
	if err != nil {
		return nil, status.Errorf(codes.ResourceExhausted, "allocate relay bindings: %v", err)
	}

	// Mark revision RevPreparing with allocated links in Raft.
	hdr := req.GetHeader()
	baseReqID := hdr.GetRequestId()
	if baseReqID == "" {
		baseReqID, _ = pki.GenerateRandomID("prep")
	}
	prepCmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), baseReqID+"-start", hdr.GetExpectedRevision(), hdr != nil && hdr.GetExpectedRevision() > 0, s.now(), state.CmdSetRouteState, state.SetRouteStatePayload{
		RouteID:  rev.RouteID,
		Revision: rev.Revision,
		State:    model.RevPreparing,
		Links:    links,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal preparing cmd: %v", err)
	}
	startRes, err := s.applyStoreCommand(ctx, prepCmd)
	if err != nil {
		return nil, err
	}

	statuses := make([]*pb.ApplyStatus, 0, len(links)+1)
	allApplied := true
	var failDetail string

	// Step 1: Prepare Exit node first.
	exitStatus := s.prepareSingleHop(ctx, exitNode, rev.RouteID, rev.Revision, "exit", model.Binding{})
	statuses = append(statuses, toProtoApplyStatus(exitStatus))
	s.recordApplyStatusBestEffort(ctx, caller.ActorID(), exitStatus)
	if exitStatus.Result != model.ApplyApplied {
		allApplied = false
		failDetail = fmt.Sprintf("exit %s failed: %s", exitNode.NodeID, exitStatus.Detail)
	}

	// Step 2: Prepare Relay hops backwards (tail relay -> ... -> entry relay).
	if allApplied {
		for i := len(links) - 1; i >= 0; i-- {
			b := links[i]
			rn := st.Nodes[b.NodeID]
			hopStatus := s.prepareSingleHop(ctx, rn, rev.RouteID, rev.Revision, "relay", b)
			statuses = append(statuses, toProtoApplyStatus(hopStatus))
			s.recordApplyStatusBestEffort(ctx, caller.ActorID(), hopStatus)
			if hopStatus.Result != model.ApplyApplied {
				allApplied = false
				failDetail = fmt.Sprintf("relay %s failed: %s", rn.NodeID, hopStatus.Detail)
				break
			}
		}
	}

	if !allApplied {
		// Roll back ONLY the failed new revision back to RevSaved with empty Links so reconcilers clean up
		// any partial listeners; NEVER alter ActiveRevision or any previously published revision!
		rbCmd, _ := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), baseReqID+"-rollback", 0, false, s.now(), state.CmdSetRouteState, state.SetRouteStatePayload{
			RouteID:  rev.RouteID,
			Revision: rev.Revision,
			State:    model.RevSaved,
			Links:    nil,
		})
		rbRes, _ := s.applyStoreCommand(ctx, rbCmd)
		return &pb.PrepareRouteResponse{
			Ack: &pb.WriteAck{
				RequestId:         baseReqID,
				CommittedRevision: rbRes.CommittedRevision,
				ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_FAILED,
				Reason:            pb.UIReason_UI_REASON_ROUTE_NOT_READY,
				Detail:            failDetail,
			},
			Statuses: statuses,
		}, nil
	}

	// All hops succeeded! Commit RevReady.
	readyCmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), baseReqID+"-ready", 0, false, s.now(), state.CmdSetRouteState, state.SetRouteStatePayload{
		RouteID:  rev.RouteID,
		Revision: rev.Revision,
		State:    model.RevReady,
		Links:    links,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal ready cmd: %v", err)
	}
	readyRes, err := s.applyStoreCommand(ctx, readyCmd)
	if err != nil {
		return nil, err
	}
	_ = startRes

	return &pb.PrepareRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         baseReqID,
			CommittedRevision: readyRes.CommittedRevision,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		Statuses: statuses,
	}, nil
}

func (s *Server) prepareSingleHop(ctx context.Context, node model.Node, routeID string, rev uint64, role string, b model.Binding) model.ApplyStatus {
	now := s.now()
	if node.NodeID == s.meta.NodeID {
		if dp := s.getDataplane(); dp != nil {
			if err := dp.PrepareHop(role, b); err != nil {
				return model.ApplyStatus{
					RouteID:   routeID,
					Revision:  rev,
					NodeID:    node.NodeID,
					Result:    model.ApplyFailed,
					Reason:    model.ReasonRouteNotReady,
					Detail:    err.Error(),
					AppliedAt: now,
				}
			}
		}
		return model.ApplyStatus{
			RouteID:   routeID,
			Revision:  rev,
			NodeID:    node.NodeID,
			Result:    model.ApplyApplied,
			Detail:    role + " ready (local)",
			AppliedAt: now,
		}
	}

	if len(node.Endpoints) == 0 {
		return model.ApplyStatus{
			RouteID:   routeID,
			Revision:  rev,
			NodeID:    node.NodeID,
			Result:    model.ApplyFailed,
			Reason:    model.ReasonRouteNotReady,
			Detail:    "node has no control endpoint",
			AppliedAt: now,
		}
	}

	hopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cc, err := s.dialNodeMTLS(node.Endpoints[0])
	if err != nil {
		return model.ApplyStatus{
			RouteID:   routeID,
			Revision:  rev,
			NodeID:    node.NodeID,
			Result:    model.ApplyFailed,
			Reason:    model.ReasonEdgeTimeout,
			Detail:    fmt.Sprintf("dial node %s: %v", node.NodeID, err),
			AppliedAt: now,
		}
	}
	defer cc.Close()

	var pbBind *pb.Binding
	if role == "relay" {
		pbBind = toProtoBinding(b)
	}
	resp, err := pb.NewClusterInternalServiceClient(cc).PrepareHop(hopCtx, &pb.PrepareHopRequest{
		RouteId:  routeID,
		Revision: rev,
		Role:     role,
		Binding:  pbBind,
	})
	if err != nil {
		return model.ApplyStatus{
			RouteID:   routeID,
			Revision:  rev,
			NodeID:    node.NodeID,
			Result:    model.ApplyFailed,
			Reason:    model.ReasonEdgeTimeout,
			Detail:    err.Error(),
			AppliedAt: now,
		}
	}
	stProto := resp.GetStatus()
	res := model.ApplyFailed
	if stProto.GetResult() == pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED {
		res = model.ApplyApplied
	}
	return model.ApplyStatus{
		RouteID:   routeID,
		Revision:  rev,
		NodeID:    node.NodeID,
		Result:    res,
		Detail:    stProto.GetDetail(),
		AppliedAt: now,
	}
}

func (s *Server) recordApplyStatusBestEffort(ctx context.Context, actorID string, as model.ApplyStatus) {
	reqID, _ := pki.GenerateRandomID("applyst")
	cmd, err := state.MakeCommand(s.meta.NetworkID, actorID, reqID, 0, false, s.now(), state.CmdRecordApply, state.RecordApplyPayload{
		Status: as,
	})
	if err != nil {
		return
	}
	_, _ = s.applyStoreCommand(ctx, cmd)
}

func allocateRouteBindings(st state.State, rev model.RouteRevision) ([]model.Binding, error) {
	if len(rev.Relays) == 0 {
		return nil, nil
	}
	// If this revision already has links assigned (idempotent re-prepare), reuse its ports.
	if len(rev.Links) == len(rev.Relays) {
		match := true
		for i, l := range rev.Links {
			if l.NodeID != rev.Relays[i] || l.ListenUDP == 0 || l.NextEndpoint == "" {
				match = false
				break
			}
		}
		if match {
			return append([]model.Binding(nil), rev.Links...), nil
		}
	}

	// Collect all UDP ports currently reserved by any non-retired route revision per node AND per host IP
	// (prevents collisions even when multiple lab processes share 127.0.0.1).
	usedByNode := make(map[string]map[uint16]bool)
	usedByHost := make(map[string]map[uint16]bool)
	for _, r := range st.Routes {
		for _, rv := range r.Revisions {
			if rv.State == model.RevRetired {
				continue
			}
			for _, l := range rv.Links {
				if usedByNode[l.NodeID] == nil {
					usedByNode[l.NodeID] = make(map[uint16]bool)
				}
				usedByNode[l.NodeID][l.ListenUDP] = true
				if n, ok := st.Nodes[l.NodeID]; ok {
					h := extractHost(n.Endpoints)
					if usedByHost[h] == nil {
						usedByHost[h] = make(map[uint16]bool)
					}
					usedByHost[h][l.ListenUDP] = true
				}
			}
		}
	}

	pickPort := func(nodeID, host string) (uint16, error) {
		if usedByNode[nodeID] == nil {
			usedByNode[nodeID] = make(map[uint16]bool)
		}
		if usedByHost[host] == nil {
			usedByHost[host] = make(map[uint16]bool)
		}
		for p := defaultRelayPortStart; p <= defaultRelayPortEnd; p++ {
			if !usedByNode[nodeID][p] && !usedByHost[host][p] {
				usedByNode[nodeID][p] = true
				usedByHost[host][p] = true
				return p, nil
			}
		}
		return 0, fmt.Errorf("no free relay UDP ports left on node %q", nodeID)
	}

	nodeHost := func(n model.Node) (string, error) {
		if len(n.Endpoints) == 0 {
			return "", fmt.Errorf("node %q has no endpoints", n.NodeID)
		}
		h, _, err := net.SplitHostPort(n.Endpoints[0])
		if err != nil {
			return n.Endpoints[0], nil
		}
		return h, nil
	}

	exitNode := st.Nodes[rev.ExitID]
	exitHost, err := nodeHost(exitNode)
	if err != nil {
		return nil, err
	}
	exitPort := exitNode.AWGListenPort
	if exitPort == 0 {
		exitPort = defaultExitAWGPort
	}

	links := make([]model.Binding, len(rev.Relays))
	nextNodeID := exitNode.NodeID
	nextEndpoint := net.JoinHostPort(exitHost, fmt.Sprintf("%d", exitPort))

	for i := len(rev.Relays) - 1; i >= 0; i-- {
		rid := rev.Relays[i]
		rn := st.Nodes[rid]
		rHost, err := nodeHost(rn)
		if err != nil {
			return nil, err
		}
		port, err := pickPort(rid, rHost)
		if err != nil {
			return nil, err
		}
		expectedUp := ""
		if i > 0 {
			expectedUp = rev.Relays[i-1]
		}
		links[i] = model.Binding{
			RouteID:          rev.RouteID,
			Revision:         rev.Revision,
			NodeID:           rid,
			ListenUDP:        port,
			ExpectedUpstream: expectedUp,
			NextNodeID:       nextNodeID,
			NextEndpoint:     nextEndpoint,
		}
		nextNodeID = rid
		nextEndpoint = net.JoinHostPort(rHost, fmt.Sprintf("%d", port))
	}
	return links, nil
}

// --- ConnectionsService M05 RPCs ---

// GetPreparedProfile authorizes the requesting device and returns the public AWG profile + entry endpoint.
// If the device's (exit, device, session_slot, public_awg_key) peer is ALREADY registered and valid,
// it serves the profile with ZERO Raft writes (works even while control plane lacks quorum).
func (s *Server) GetPreparedProfile(ctx context.Context, req *pb.GetPreparedProfileRequest) (*pb.GetPreparedProfileResponse, error) {
	caller, _ := callerFromContext(ctx)
	if caller.Kind != CallerDevice {
		return nil, status.Error(codes.PermissionDenied, "only authenticated user devices may request connection profiles")
	}
	if req.GetRouteId() == "" || req.GetClientPublicAwgKey() == "" {
		return nil, status.Error(codes.InvalidArgument, "route_id and client_public_awg_key are required")
	}
	if _, err := awg.ParseKeyBase64(req.GetClientPublicAwgKey()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid client_public_awg_key: %v", err)
	}

	st := s.store.State()
	now := s.now()

	// Enforce post-recovery lockdown (M10 T19): no user data-plane access is granted until owner reconciles & unlocks!
	if st.Network.RecoveryLockdown {
		return nil, status.Error(codes.FailedPrecondition, "RECOVERY_LOCKDOWN: cluster is in post-recovery lockdown; owner must reconcile revocations and unlock before user access is allowed")
	}

	// Check authorization: Owner has access to all routes; regular User requires a valid non-expired Grant.
	var grantExpiry time.Time
	if !caller.IsOwner() {
		g, ok := st.Grants[caller.UserID+":"+req.GetRouteId()]
		if !ok {
			return nil, status.Error(codes.PermissionDenied, "route is not granted to this user")
		}
		if !g.ExpiresAt.IsZero() && now.After(g.ExpiresAt) {
			return nil, status.Errorf(codes.PermissionDenied, "%s: grant for route %q has expired", model.ReasonGrantExpired, req.GetRouteId())
		}
		grantExpiry = g.ExpiresAt
	}

	route, ok := st.Routes[req.GetRouteId()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "route %q not found", req.GetRouteId())
	}
	revNum := req.GetRevision()
	if revNum == 0 {
		revNum = route.ActiveRevision
	}
	if revNum == 0 {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: route %q has no active published revision", model.ReasonRouteNotReady, req.GetRouteId())
	}
	rev, ok := route.Revisions[revNum]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "route %q revision %d not found", req.GetRouteId(), revNum)
	}
	if rev.State != model.RevReady && rev.State != model.RevPublished {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: route %q revision %d is in state %q (must be ready or published)", model.ReasonRouteNotReady, req.GetRouteId(), revNum, rev.State)
	}

	exitNode, ok := st.Nodes[rev.ExitID]
	if !ok {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: exit node %q not found", model.ReasonExitUnreachable, rev.ExitID)
	}

	// Determine entry endpoint: first relay listen port, OR Exit AWG port if 0-relay direct route.
	var entryEndpoint string
	if len(rev.Links) > 0 {
		entryNode := st.Nodes[rev.Links[0].NodeID]
		host := extractHost(entryNode.Endpoints)
		entryEndpoint = net.JoinHostPort(host, fmt.Sprintf("%d", rev.Links[0].ListenUDP))
	} else {
		host := extractHost(exitNode.Endpoints)
		epPort := exitNode.AWGListenPort
		if epPort == 0 {
			epPort = defaultExitAWGPort
		}
		entryEndpoint = net.JoinHostPort(host, fmt.Sprintf("%d", epPort))
	}

	slot := req.GetSessionSlot()
	if slot == "" {
		slot = "default"
	}
	peerKey := exitNode.NodeID + ":" + caller.DeviceID + ":" + slot
	existingPeer, exists := st.Peers[peerKey]

	leaseTTL := s.peerLeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = DefaultPeerLeaseTTL
	}
	desiredValidUntil := now.Add(leaseTTL)
	if !grantExpiry.IsZero() && grantExpiry.Before(desiredValidUntil) {
		desiredValidUntil = grantExpiry
	}
	if dev, ok := st.Devices[caller.DeviceID]; ok && !dev.ExpiresAt.IsZero() && dev.ExpiresAt.Before(desiredValidUntil) {
		desiredValidUntil = dev.ExpiresAt
	}
	if !desiredValidUntil.After(now) {
		return nil, status.Errorf(codes.PermissionDenied, "%s: effective access lease has expired", model.ReasonGrantExpired)
	}

	renewThreshold := leaseTTL / 2
	if renewThreshold > 5*time.Minute {
		renewThreshold = 5 * time.Minute
	}
	if renewThreshold < 2*time.Second {
		renewThreshold = 2 * time.Second
	}

	exitCIDR, resolvedDNS, err := model.ValidateExitConfig(exitNode.ExitTunnelCIDR, exitNode.ExitDNSServer)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: exit %q has invalid tunnel/DNS config: %v", model.ReasonRouteNotReady, exitNode.NodeID, err)
	}

	var peer model.Peer
	// Fast path (M05.4): already prepared with matching key, valid lease outside renewal window
	// (or already at max grant/device expiry), AND tunnel IP still inside Exit's current subnet -> NO Raft write!
	peerInSubnet := exists && existingPeer.TunnelAddress.IsValid() &&
		exitCIDR.Contains(existingPeer.TunnelAddress.Unmap()) &&
		existingPeer.TunnelAddress.Unmap() != exitCIDR.Addr()

	canFastPath := peerInSubnet &&
		existingPeer.PublicAWGKey == req.GetClientPublicAwgKey() &&
		existingPeer.ValidUntil.After(now) &&
		(existingPeer.ValidUntil.After(now.Add(renewThreshold)) || !desiredValidUntil.After(existingPeer.ValidUntil))

	if canFastPath {
		peer = existingPeer
	} else {
		// Allocate unique tunnel IP on this Exit inside exitNode.ExitTunnelCIDR for (device_id, session_slot).
		tunnelAddr := existingPeer.TunnelAddress
		if !peerInSubnet {
			var allocErr error
			tunnelAddr, allocErr = allocateTunnelIP(st, exitNode)
			if allocErr != nil {
				return nil, status.Errorf(codes.ResourceExhausted, "allocate tunnel IP: %v", allocErr)
			}
		}

		peer = model.Peer{
			DeviceID:      caller.DeviceID,
			SessionSlot:   slot,
			ExitID:        exitNode.NodeID,
			PublicAWGKey:  req.GetClientPublicAwgKey(),
			TunnelAddress: tunnelAddr,
			ValidUntil:    desiredValidUntil.UTC(),
		}

		reqID, _ := pki.GenerateRandomID("peer")
		cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, 0, false, now, state.CmdUpsertPeer, state.UpsertPeerPayload{
			Peer: peer,
		})
		if err != nil {
			return nil, status.Errorf(codes.Internal, "marshal upsert_peer: %v", err)
		}
		if _, err := s.applyStoreCommand(ctx, cmd); err != nil {
			// If Raft quorum is temporarily unavailable during a proactive lease renewal window,
			// serve the existing still-valid peer without extending its original ValidUntil deadline.
			// Note: Do NOT swallow NOT_LEADER errors here when a Raft leader exists — returning NOT_LEADER
			// lets the client's LeaderChannel interceptor forward the renewal to the active Raft leader!
			if peerInSubnet && existingPeer.PublicAWGKey == req.GetClientPublicAwgKey() && existingPeer.ValidUntil.After(now) &&
				status.Code(err) == codes.Unavailable {
				peer = existingPeer
			} else {
				return nil, err
			}
		} else {
			// Push peer immediately to Exit node so client handshake succeeds without waiting for poll!
			// In a multi-node Raft cluster where CmdUpsertPeer already committed, if direct unicast TCP
			// from Leader to Exit fails (e.g. asymmetric WAN filter while Raft replicates via intermediate peer),
			// log a warning and still return the profile so the client can attempt its end-to-end AWG handshake.
			if err := s.pushPeerToExit(ctx, exitNode, peer, false); err != nil {
				if _, isCluster := s.clusterStore(); isCluster && exitNode.NodeID != s.meta.NodeID {
					s.logger.Warn("direct SyncPeer push to exit failed after Raft commit; relying on Raft state replication",
						"exit_id", exitNode.NodeID, "device_id", caller.DeviceID, "err", err)
				} else {
					return nil, status.Errorf(codes.Unavailable, "%s: failed to configure peer on exit %q: %v", model.ReasonExitUnreachable, exitNode.NodeID, err)
				}
			}
		}
	}

	prof := awg.DefaultProfile()
	dns := exitNode.ExitDNSServer
	if dns == "" {
		if exitNode.ExitTunnelCIDR != "" {
			dns = resolvedDNS.String()
		} else {
			dns = "203.0.113.10"
		}
	}

	return &pb.GetPreparedProfileResponse{
		Meta:             s.readMeta(s.store.State()),
		RouteId:          route.RouteID,
		Revision:         rev.Revision,
		EntryEndpoint:    entryEndpoint,
		ExitPublicAwgKey: exitNode.AWGPublicKey,
		TunnelAddress:    peer.TunnelAddress.String() + "/32",
		DnsServer:        dns,
		AwgProfile: &pb.AWGProfile{
			ProfileId: prof.Name,
			Jc:        uint32(prof.Jc),
			Jmin:      uint32(prof.Jmin),
			Jmax:      uint32(prof.Jmax),
			S1:        uint32(prof.S1),
			S2:        uint32(prof.S2),
			S3:        uint32(prof.S3),
			S4:        uint32(prof.S4),
			H1:        prof.H1,
			H2:        prof.H2,
			H3:        prof.H3,
			H4:        prof.H4,
		},
		ValidUntilUnixNs: peer.ValidUntil.UnixNano(),
	}, nil
}

// (ReportStatus implemented in topology.go)

// --- ClusterInternalService M05 Hop & Peer Sync RPCs (Node ONLY) ---

func (s *Server) PrepareHop(ctx context.Context, req *pb.PrepareHopRequest) (*pb.PrepareHopResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call PrepareHop")
	}
	var b model.Binding
	if req.GetBinding() != nil {
		b = model.Binding{
			RouteID:          req.GetBinding().GetRouteId(),
			Revision:         req.GetBinding().GetRevision(),
			NodeID:           req.GetBinding().GetNodeId(),
			ListenUDP:        uint16(req.GetBinding().GetListenUdp()),
			ExpectedUpstream: req.GetBinding().GetExpectedUpstream(),
			NextNodeID:       req.GetBinding().GetNextNodeId(),
			NextEndpoint:     req.GetBinding().GetNextEndpoint(),
		}
	}
	now := s.now()
	if dp := s.getDataplane(); dp != nil {
		if err := dp.PrepareHop(req.GetRole(), b); err != nil {
			return &pb.PrepareHopResponse{
				Status: &pb.ApplyStatus{
					RouteId:         req.GetRouteId(),
					Revision:        req.GetRevision(),
					NodeId:          s.meta.NodeID,
					Result:          pb.ApplyResultCode_APPLY_RESULT_CODE_FAILED,
					Reason:          pb.UIReason_UI_REASON_ROUTE_NOT_READY,
					Detail:          err.Error(),
					AppliedAtUnixNs: now.UnixNano(),
				},
			}, nil
		}
	}
	return &pb.PrepareHopResponse{
		Status: &pb.ApplyStatus{
			RouteId:         req.GetRouteId(),
			Revision:        req.GetRevision(),
			NodeId:          s.meta.NodeID,
			Result:          pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
			Detail:          req.GetRole() + " ready",
			AppliedAtUnixNs: now.UnixNano(),
		},
	}, nil
}

func (s *Server) SyncPeer(ctx context.Context, req *pb.SyncPeerRequest) (*pb.SyncPeerResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call SyncPeer")
	}
	dp := s.getDataplane()
	if dp == nil {
		return &pb.SyncPeerResponse{Applied: true, Detail: "no local dataplane"}, nil
	}
	if req.GetRemove() {
		if req.GetSessionSlot() == "" {
			if err := dp.RevokeDevicePeers(ctx, req.GetDeviceId()); err != nil {
				return nil, status.Errorf(codes.Internal, "revoke peers: %v", err)
			}
		} else {
			if err := dp.RemovePeer(req.GetDeviceId(), req.GetSessionSlot()); err != nil {
				return nil, status.Errorf(codes.Internal, "remove peer: %v", err)
			}
		}
		return &pb.SyncPeerResponse{Applied: true, Detail: "peer removed"}, nil
	}

	addr, err := netip.ParseAddr(req.GetTunnelAddress())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid tunnel_address: %v", err)
	}
	peer := model.Peer{
		DeviceID:      req.GetDeviceId(),
		SessionSlot:   req.GetSessionSlot(),
		ExitID:        s.meta.NodeID,
		PublicAWGKey:  req.GetPublicAwgKey(),
		TunnelAddress: addr,
		ValidUntil:    time.Unix(0, req.GetValidUntilUnixNs()).UTC(),
	}
	if err := dp.UpsertPeer(peer); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "upsert peer: %v", err)
	}
	return &pb.SyncPeerResponse{Applied: true, Detail: "peer installed"}, nil
}

func (s *Server) pushPeerToExit(ctx context.Context, exitNode model.Node, peer model.Peer, remove bool) error {
	if exitNode.NodeID == s.meta.NodeID {
		dp := s.getDataplane()
		if dp == nil {
			return nil
		}
		if remove {
			if peer.SessionSlot == "" {
				return dp.RevokeDevicePeers(ctx, peer.DeviceID)
			}
			return dp.RemovePeer(peer.DeviceID, peer.SessionSlot)
		}
		return dp.UpsertPeer(peer)
	}
	if len(exitNode.Endpoints) == 0 {
		return fmt.Errorf("exit node %q has no control endpoint", exitNode.NodeID)
	}
	pushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cc, err := s.dialNodeMTLS(exitNode.Endpoints[0])
	if err != nil {
		return err
	}
	defer cc.Close()
	_, err = pb.NewClusterInternalServiceClient(cc).SyncPeer(pushCtx, &pb.SyncPeerRequest{
		DeviceId:         peer.DeviceID,
		SessionSlot:      peer.SessionSlot,
		PublicAwgKey:     peer.PublicAWGKey,
		TunnelAddress:    peer.TunnelAddress.String(),
		ValidUntilUnixNs: peer.ValidUntil.UnixNano(),
		Remove:           remove,
	})
	return err
}

func (s *Server) fanOutRevokePeers(ctx context.Context, stBefore state.State, deviceID string) {
	exitIDs := make(map[string]struct{})
	for _, p := range stBefore.Peers {
		if p.DeviceID == deviceID {
			exitIDs[p.ExitID] = struct{}{}
		}
	}
	for exitID := range exitIDs {
		node, ok := stBefore.Nodes[exitID]
		if !ok {
			continue
		}
		_ = s.pushPeerToExit(ctx, node, model.Peer{DeviceID: deviceID}, true)
	}
}

func allocateTunnelIP(st state.State, exitNode model.Node) (netip.Addr, error) {
	exitCIDR, _, err := model.ValidateExitConfig(exitNode.ExitTunnelCIDR, exitNode.ExitDNSServer)
	if err != nil {
		return netip.Addr{}, err
	}
	used := make(map[netip.Addr]bool)
	used[exitCIDR.Addr().Unmap()] = true
	for _, p := range st.Peers {
		if p.ExitID == exitNode.NodeID && p.TunnelAddress.IsValid() {
			used[p.TunnelAddress.Unmap()] = true
		}
	}

	netIP := exitCIDR.Masked().Addr().As4()
	netInt := binary.BigEndian.Uint32(netIP[:])
	hostMask := ^uint32(0) >> uint(exitCIDR.Bits())
	bcastInt := netInt | hostMask

	// Start at +10 inside large subnets (/24 or wider) for human readability (e.g. .0.10),
	// or +2 inside smaller subnets (/25../29), wrapping down to +1 if upper space is full.
	firstHost := netInt + 1
	lastHost := bcastInt - 1
	startHost := netInt + 10
	if startHost > lastHost {
		startHost = firstHost
	}

	tryRange := func(lo, hi uint32) (netip.Addr, bool) {
		var b [4]byte
		for ipInt := lo; ipInt <= hi; ipInt++ {
			// Skip .0 and .255 inside wide subnets for clean host addressing.
			if exitCIDR.Bits() <= 24 && (ipInt&0xff == 0 || ipInt&0xff == 255) {
				continue
			}
			binary.BigEndian.PutUint32(b[:], ipInt)
			addr := netip.AddrFrom4(b)
			if !used[addr] {
				return addr, true
			}
		}
		return netip.Addr{}, false
	}

	if addr, ok := tryRange(startHost, lastHost); ok {
		return addr, nil
	}
	if startHost > firstHost {
		if addr, ok := tryRange(firstHost, startHost-1); ok {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("tunnel IP pool %s exhausted on exit %q", exitCIDR.Masked(), exitNode.NodeID)
}

func extractHost(endpoints []string) string {
	if len(endpoints) == 0 {
		return "127.0.0.1"
	}
	h, _, err := net.SplitHostPort(endpoints[0])
	if err != nil {
		return endpoints[0]
	}
	return h
}

func toProtoBinding(b model.Binding) *pb.Binding {
	return &pb.Binding{
		RouteId:          b.RouteID,
		Revision:         b.Revision,
		NodeId:           b.NodeID,
		ListenUdp:        uint32(b.ListenUDP),
		ExpectedUpstream: b.ExpectedUpstream,
		NextNodeId:       b.NextNodeID,
		NextEndpoint:     b.NextEndpoint,
	}
}

func toProtoApplyStatus(as model.ApplyStatus) *pb.ApplyStatus {
	code := pb.ApplyResultCode_APPLY_RESULT_CODE_PENDING
	switch as.Result {
	case model.ApplyApplied:
		code = pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED
	case model.ApplyFailed:
		code = pb.ApplyResultCode_APPLY_RESULT_CODE_FAILED
	}
	return &pb.ApplyStatus{
		RouteId:         as.RouteID,
		Revision:        as.Revision,
		NodeId:          as.NodeID,
		Result:          code,
		Detail:          as.Detail,
		AppliedAtUnixNs: as.AppliedAt.UnixNano(),
	}
}

func toProtoRouteRevisionState(s model.RouteRevisionState) pb.RouteRevisionState {
	switch s {
	case model.RevDraft:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_DRAFT
	case model.RevSaved:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_SAVED
	case model.RevPreparing:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_PREPARING
	case model.RevReady:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_READY
	case model.RevPublished:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_PUBLISHED
	case model.RevRetired:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_RETIRED
	default:
		return pb.RouteRevisionState_ROUTE_REVISION_STATE_UNSPECIFIED
	}
}

func domainReasonToProto(err error) pb.UIReason {
	if err == nil {
		return pb.UIReason_UI_REASON_UNSPECIFIED
	}
	if de, ok := err.(*model.DomainError); ok {
		switch de.Reason {
		case model.ReasonUnsupportedProtocol:
			return pb.UIReason_UI_REASON_UNSUPPORTED_PROTOCOL
		case model.ReasonInvalidRouteGraph:
			return pb.UIReason_UI_REASON_INVALID_ROUTE_GRAPH
		case model.ReasonRouteNotReady:
			return pb.UIReason_UI_REASON_ROUTE_NOT_READY
		case model.ReasonRevisionConflict:
			return pb.UIReason_UI_REASON_REVISION_CONFLICT
		}
	}
	return pb.UIReason_UI_REASON_INVALID_ROUTE_GRAPH
}

func sortedApplyStatusesForRevision(st state.State, routeID string, rev uint64) []*pb.ApplyStatus {
	out := make([]*pb.ApplyStatus, 0)
	for _, as := range st.ApplyStatuses {
		if as.RouteID == routeID && as.Revision == rev {
			out = append(out, toProtoApplyStatus(as))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeId < out[j].NodeId })
	return out
}
