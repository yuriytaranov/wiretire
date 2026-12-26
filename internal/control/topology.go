package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	pb "wiretire/api/v1"
	"wiretire/internal/dataplane"
	"wiretire/internal/model"
	"wiretire/internal/probe"
	"wiretire/internal/state"
	"wiretire/internal/topology"
)

type dataplaneProbeProvider interface {
	ProbeTracker() *probe.Tracker
	ProbeUDPPort() uint16
	RelayBindIP() string
	RelayTrafficSnapshot() []dataplane.RelayTrafficInfo
}

type probeEpochFile struct {
	Epoch uint64 `json:"epoch"`
}

func nextPersistentProbeEpoch(dataDir string, nowFn func() time.Time) uint64 {
	base := uint64(nowFn().UTC().UnixNano())
	if dataDir == "" {
		return base
	}
	p := filepath.Join(dataDir, "probe_epoch.json")
	var prev probeEpochFile
	if raw, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(raw, &prev)
	}
	next := base
	if prev.Epoch >= next {
		next = prev.Epoch + 1
	}
	if raw, err := json.Marshal(probeEpochFile{Epoch: next}); err == nil {
		_ = writeFileAtomic(p, raw, 0o600)
	}
	return next
}

func (s *Server) localProbeUDPPort() uint16 {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	return s.localProbeUDPPortLocked()
}

func (s *Server) localProbeUDPPortLocked() uint16 {
	if dp, ok := s.dataplane.(dataplaneProbeProvider); ok && dp != nil {
		if p := dp.ProbeUDPPort(); p > 0 {
			return p
		}
	}
	if s.probeLis != nil {
		return s.probeLis.Port()
	}
	return 0
}

func (s *Server) localProbeBindIP() string {
	if s.probeBindIP != "" {
		return s.probeBindIP
	}
	if dp, ok := s.getDataplane().(dataplaneProbeProvider); ok {
		if ip := dp.RelayBindIP(); ip != "" {
			return ip
		}
	}
	if len(s.meta.Endpoints) > 0 {
		return extractHost(s.meta.Endpoints)
	}
	return ""
}

// TopologyStore exposes the server's directed observation store (for tests and diagnostics).
func (s *Server) TopologyStore() *topology.Store { return s.topoStore }

// TopologyScheduler exposes the server's directed probe scheduler (for tests and diagnostics).
func (s *Server) TopologyScheduler() *topology.Scheduler { return s.topoSched }

// SetMonitoringEnabled enables or disables periodic background probing on this node (M06.2 testing).
func (s *Server) SetMonitoringEnabled(enabled bool) {
	if s.topoSched != nil {
		s.topoSched.SetEnabled(enabled)
	}
}

// --- serverProber implements topology.Prober ---

type serverProber struct {
	srv *Server
}

func (p *serverProber) ListTargets() []topology.ProbeTarget {
	s := p.srv
	if s.store == nil {
		return nil
	}
	st := s.store.State()
	if !st.Network.BootstrapCompleted {
		return nil
	}

	var targets []topology.ProbeTarget
	seenUDP := make(map[string]bool)

	nodeIDs := model.SortedNodeIDs(st.Nodes)
	for _, dstID := range nodeIDs {
		if dstID == s.meta.NodeID {
			continue
		}
		dst := st.Nodes[dstID]
		if len(dst.Endpoints) == 0 {
			continue
		}
		// 1. Control plane directed target
		targets = append(targets, topology.ProbeTarget{
			Destination:    dstID,
			Channel:        model.ChannelControl,
			TargetEndpoint: dst.Endpoints[0],
		})

		// 2. Active route hop concrete UDP data endpoints from this node -> dstID
		for _, r := range st.Routes {
			for _, rev := range r.Revisions {
				if rev.State != model.RevReady && rev.State != model.RevPublished {
					continue
				}
				for _, b := range rev.Links {
					if b.NodeID == s.meta.NodeID && b.NextNodeID == dstID && b.NextEndpoint != "" {
						k := dstID + "|" + b.NextEndpoint
						if !seenUDP[k] {
							seenUDP[k] = true
							targets = append(targets, topology.ProbeTarget{
								Destination:    dstID,
								Channel:        model.ChannelUDP,
								TargetEndpoint: b.NextEndpoint,
								TargetPort:     extractPort(b.NextEndpoint),
							})
						}
					}
				}
			}
		}

		// 3. Default UDP target for dstID (Exit AWG port if Exit, else non-echoing ProbeUDPPort)
		dstHost := extractHost(dst.Endpoints)
		var defPort uint16
		if dst.AWGListenPort > 0 {
			defPort = dst.AWGListenPort
		} else if dst.ProbeUDPPort > 0 {
			defPort = dst.ProbeUDPPort
		}
		if defPort > 0 && dstHost != "" {
			ep := net.JoinHostPort(dstHost, fmt.Sprintf("%d", defPort))
			k := dstID + "|" + ep
			if !seenUDP[k] {
				seenUDP[k] = true
				targets = append(targets, topology.ProbeTarget{
					Destination:    dstID,
					Channel:        model.ChannelUDP,
					TargetEndpoint: ep,
					TargetPort:     defPort,
				})
			}
		}
	}
	return targets
}

func (p *serverProber) ProbeEdge(ctx context.Context, target topology.ProbeTarget, epoch, seq uint64) topology.ProbeOutcome {
	s := p.srv
	now := s.now()
	st := s.store.State()
	srcNode := st.Nodes[s.meta.NodeID]
	dstNode, ok := st.Nodes[target.Destination]
	ttl := s.topoSched.TTL()

	if !ok || len(dstNode.Endpoints) == 0 {
		return topology.ProbeOutcome{
			Observation: model.LinkObservation{
				Source:         s.meta.NodeID,
				Destination:    target.Destination,
				Channel:        target.Channel,
				TargetEndpoint: target.TargetEndpoint,
				Result:         model.ObsUnknown,
				ObservedAt:     now,
				TTL:            ttl,
				Sequence:       seq,
				Epoch:          epoch,
				ReporterNodeID: s.meta.NodeID,
				Detail:         "destination node or control endpoint not registered",
			},
		}
	}

	switch target.Channel {
	case model.ChannelControl:
		start := time.Now()
		pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cc, err := s.dialNodeMTLS(dstNode.Endpoints[0])
		if err != nil {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:         s.meta.NodeID,
					Destination:    target.Destination,
					Channel:        model.ChannelControl,
					TargetEndpoint: dstNode.Endpoints[0],
					Result:         model.ObsUnreachable,
					Reason:         model.ReasonEdgeTimeout,
					ObservedAt:     s.now(),
					TTL:            ttl,
					Sequence:       seq,
					Epoch:          epoch,
					ReporterNodeID: s.meta.NodeID,
					Detail:         fmt.Sprintf("control dial failed: %v", err),
				},
			}
		}
		defer cc.Close()
		resp, err := pb.NewClusterInternalServiceClient(cc).ClusterStatus(pCtx, &pb.ClusterStatusRequest{})
		rttMs := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:         s.meta.NodeID,
					Destination:    target.Destination,
					Channel:        model.ChannelControl,
					TargetEndpoint: dstNode.Endpoints[0],
					Result:         model.ObsUnreachable,
					Reason:         model.ReasonEdgeTimeout,
					ObservedAt:     s.now(),
					TTL:            ttl,
					RTTMs:          rttMs,
					Sequence:       seq,
					Epoch:          epoch,
					ReporterNodeID: s.meta.NodeID,
					Detail:         fmt.Sprintf("control RPC failed: %v", err),
				},
				WireBytes: 120,
			}
		}
		return topology.ProbeOutcome{
			Observation: model.LinkObservation{
				Source:         s.meta.NodeID,
				Destination:    target.Destination,
				Channel:        model.ChannelControl,
				TargetEndpoint: dstNode.Endpoints[0],
				Result:         model.ObsAvailable,
				ObservedAt:     s.now(),
				TTL:            ttl,
				RTTMs:          rttMs,
				Sequence:       seq,
				Epoch:          epoch,
				ReporterNodeID: s.meta.NodeID,
				Detail:         fmt.Sprintf("control mTLS reachable (raft=%s)", resp.GetRaftState()),
			},
			WireBytes: uint64(proto.Size(resp) + 128),
		}

	case model.ChannelUDP:
		// If either endpoint's transfer role is administratively disabled, report Disabled without sending UDP!
		if !srcNode.Enabled || !dstNode.Enabled {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:         s.meta.NodeID,
					Destination:    target.Destination,
					Channel:        model.ChannelUDP,
					TargetEndpoint: target.TargetEndpoint,
					Result:         model.ObsDisabled,
					ObservedAt:     s.now(),
					TTL:            ttl,
					Sequence:       seq,
					Epoch:          epoch,
					ReporterNodeID: s.meta.NodeID,
					Detail:         "node transfer role administratively disabled",
				},
			}
		}

		// Step 1: Register an authenticated one-way nonce on receiver over mTLS Control Plane.
		nonceHex, err := probe.GenerateNonce()
		if err != nil {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:         s.meta.NodeID,
					Destination:    target.Destination,
					Channel:        model.ChannelUDP,
					TargetEndpoint: target.TargetEndpoint,
					Result:         model.ObsUnknown,
					ObservedAt:     s.now(),
					TTL:            ttl,
					Sequence:       seq,
					Epoch:          epoch,
					ReporterNodeID: s.meta.NodeID,
					Detail:         "failed to generate probe nonce",
				},
			}
		}

		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		cc, err := s.dialNodeMTLS(dstNode.Endpoints[0])
		if err != nil {
			// Cannot reach receiver over control plane -> insufficient evidence for unidirectional UDP claim!
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:                  s.meta.NodeID,
					Destination:             target.Destination,
					Channel:                 model.ChannelUDP,
					TargetEndpoint:          target.TargetEndpoint,
					Result:                  model.ObsUnknown,
					Reason:                  model.ReasonEdgeTimeout,
					ObservedAt:              s.now(),
					TTL:                     ttl,
					Sequence:                seq,
					Epoch:                   epoch,
					ReporterNodeID:          s.meta.NodeID,
					UnidirectionalConfirmed: false,
					Detail:                  "control channel to receiver unreachable; unidirectional UDP status unknown",
				},
			}
		}
		defer cc.Close()
		cli := pb.NewClusterInternalServiceClient(cc)

		regReq := &pb.RegisterUDPProbeRequest{
			NonceHex:     nonceHex,
			SourceNodeId: s.meta.NodeID,
			TargetPort:   uint32(target.TargetPort),
			TtlNs:        int64(10 * time.Second),
		}
		regResp, err := cli.RegisterUDPProbe(pCtx, regReq)
		if err != nil {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:                  s.meta.NodeID,
					Destination:             target.Destination,
					Channel:                 model.ChannelUDP,
					TargetEndpoint:          target.TargetEndpoint,
					Result:                  model.ObsUnknown,
					Reason:                  model.ReasonEdgeTimeout,
					ObservedAt:              s.now(),
					TTL:                     ttl,
					Sequence:                seq,
					Epoch:                   epoch,
					ReporterNodeID:          s.meta.NodeID,
					UnidirectionalConfirmed: false,
					Detail:                  fmt.Sprintf("receiver probe registration failed: %v", err),
				},
			}
		}
		if !regResp.GetNodeEnabled() {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:         s.meta.NodeID,
					Destination:    target.Destination,
					Channel:        model.ChannelUDP,
					TargetEndpoint: target.TargetEndpoint,
					Result:         model.ObsDisabled,
					ObservedAt:     s.now(),
					TTL:            ttl,
					Sequence:       seq,
					Epoch:          epoch,
					ReporterNodeID: s.meta.NodeID,
					Detail:         "destination node transfer role is disabled",
				},
				WireBytes: uint64(proto.Size(regReq) + proto.Size(regResp)),
			}
		}

		// Determine effective UDP endpoint.
		udpTarget := target.TargetEndpoint
		if udpTarget == "" && regResp.GetEffectivePort() > 0 {
			udpTarget = net.JoinHostPort(extractHost(dstNode.Endpoints), fmt.Sprintf("%d", regResp.GetEffectivePort()))
		}

		// Step 2: Source transmits 3 copies of the 36-byte one-way UDP probe directly to receiver's actual port.
		sendStart := time.Now()
		udpBytes, sendErr := probe.SendOneWay(udpTarget, s.localProbeBindIP(), nonceHex, 3, 40*time.Millisecond)
		if sendErr != nil {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:                  s.meta.NodeID,
					Destination:             target.Destination,
					Channel:                 model.ChannelUDP,
					TargetEndpoint:          udpTarget,
					Result:                  model.ObsUnreachable,
					Reason:                  model.ReasonEdgeTimeout,
					ObservedAt:              s.now(),
					TTL:                     ttl,
					Sequence:                seq,
					Epoch:                   epoch,
					ReporterNodeID:          s.meta.NodeID,
					UnidirectionalConfirmed: true,
					Detail:                  fmt.Sprintf("source failed to transmit UDP probe to %s: %v", udpTarget, sendErr),
				},
				WireBytes: uint64(udpBytes + proto.Size(regReq) + proto.Size(regResp)),
			}
		}

		// Allow in-flight datagrams to arrive, then query receiver for explicit receipt confirmation.
		select {
		case <-time.After(120 * time.Millisecond):
		case <-pCtx.Done():
		}

		chkReq := &pb.CheckUDPProbeRequest{NonceHex: nonceHex}
		chkResp, err := cli.CheckUDPProbe(pCtx, chkReq)
		wireBytes := uint64(udpBytes + proto.Size(regReq) + proto.Size(regResp) + proto.Size(chkReq) + proto.Size(chkResp))
		if err != nil {
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:                  s.meta.NodeID,
					Destination:             target.Destination,
					Channel:                 model.ChannelUDP,
					TargetEndpoint:          udpTarget,
					Result:                  model.ObsUnknown,
					Reason:                  model.ReasonEdgeTimeout,
					ObservedAt:              s.now(),
					TTL:                     ttl,
					Sequence:                seq,
					Epoch:                   epoch,
					ReporterNodeID:          s.meta.NodeID,
					UnidirectionalConfirmed: false,
					Detail:                  "control channel lost before receiver could confirm UDP receipt",
				},
				WireBytes: wireBytes,
			}
		}

		if chkResp.GetReceived() {
			oneWayMs := float64(time.Since(sendStart).Microseconds()) / 1000.0
			if chkResp.GetReceivedAtUnixNs() > 0 {
				if d := time.Unix(0, chkResp.GetReceivedAtUnixNs()).Sub(sendStart); d >= 0 && d < 5*time.Second {
					oneWayMs = float64(d.Microseconds()) / 1000.0
				}
			}
			return topology.ProbeOutcome{
				Observation: model.LinkObservation{
					Source:                  s.meta.NodeID,
					Destination:             target.Destination,
					Channel:                 model.ChannelUDP,
					TargetEndpoint:          udpTarget,
					Result:                  model.ObsAvailable,
					ObservedAt:              s.now(),
					TTL:                     ttl,
					RTTMs:                   oneWayMs,
					Sequence:                seq,
					Epoch:                   epoch,
					ReporterNodeID:          s.meta.NodeID,
					UnidirectionalConfirmed: true,
					Detail:                  fmt.Sprintf("one-way UDP %s -> %s (%s) confirmed received by destination", s.meta.NodeID, target.Destination, udpTarget),
				},
				WireBytes: wireBytes,
			}
		}

		// Control plane succeeded, source transmitted 3 packets, receiver confirmed 0 received!
		return topology.ProbeOutcome{
			Observation: model.LinkObservation{
				Source:                  s.meta.NodeID,
				Destination:             target.Destination,
				Channel:                 model.ChannelUDP,
				TargetEndpoint:          udpTarget,
				Result:                  model.ObsUnreachable,
				Reason:                  model.ReasonEdgeTimeout,
				ObservedAt:              s.now(),
				TTL:                     ttl,
				Sequence:                seq,
				Epoch:                   epoch,
				ReporterNodeID:          s.meta.NodeID,
				UnidirectionalConfirmed: true,
				Detail:                  fmt.Sprintf("one-way UDP failure confirmed: %s transmitted to %s, %s received 0 packets (control reachable)", s.meta.NodeID, udpTarget, target.Destination),
			},
			WireBytes: wireBytes,
		}
	}

	return topology.ProbeOutcome{
		Observation: model.LinkObservation{
			Source:         s.meta.NodeID,
			Destination:    target.Destination,
			Channel:        target.Channel,
			TargetEndpoint: target.TargetEndpoint,
			Result:         model.ObsUnknown,
			ObservedAt:     s.now(),
			TTL:            ttl,
			Sequence:       seq,
			Epoch:          epoch,
			ReporterNodeID: s.meta.NodeID,
		},
	}
}

func (p *serverProber) PublishObservation(ctx context.Context, obs model.LinkObservation) uint64 {
	s := p.srv
	st := s.store.State()
	pbObs := toProtoLinkObservation(obs)
	req := &pb.PublishObservationRequest{Observation: pbObs}
	reqSize := uint64(proto.Size(req) + 64)

	var totalBytes uint64
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, n := range st.Nodes {
		if n.NodeID == s.meta.NodeID || len(n.Endpoints) == 0 {
			continue
		}
		ep := n.Endpoints[0]
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			cc, err := s.dialNodeMTLS(endpoint)
			if err != nil {
				return
			}
			defer cc.Close()
			if _, err := pb.NewClusterInternalServiceClient(cc).PublishObservation(pCtx, req); err == nil {
				mu.Lock()
				totalBytes += reqSize
				mu.Unlock()
			}
		}(ep)
	}
	wg.Wait()
	return totalBytes
}

// activeTrafficWatchLoop periodically inspects local managed relay packet counters and refreshes
// ONLY the exact directed UDP edge whose bidirectional traffic advanced (never other edges/directions).
func (s *Server) activeTrafficWatchLoop(ctx context.Context) {
	prev := make(map[string][2]uint64)
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.store == nil {
				return
			}
			dp, ok := s.getDataplane().(dataplaneProbeProvider)
			if !ok || dp == nil {
				continue
			}
			snaps := dp.RelayTrafficSnapshot()
			for _, rs := range snaps {
				k := fmt.Sprintf("%s:%d:%s:%s", rs.RouteID, rs.Revision, rs.NextNodeID, rs.NextEndpoint)
				old := prev[k]
				prev[k] = [2]uint64{rs.PacketsC2N, rs.PacketsN2C}
				// Require BOTH client->next and next->client to advance (real bidirectional exchange).
				if rs.PacketsC2N > old[0] && rs.PacketsN2C > old[1] {
					seq := s.topoSched.NextSeq()
					s.topoStore.RecordActiveTraffic(s.meta.NodeID, rs.NextNodeID, rs.NextEndpoint, s.topoSched.TTL(), s.topoSched.Epoch(), seq)
				}
			}
		}
	}
}

// --- TopologyService RPCs ---

func (s *Server) GetGraph(ctx context.Context, req *pb.GetGraphRequest) (*pb.GetGraphResponse, error) {
	caller, _ := callerFromContext(ctx)
	st := s.store.State()
	var allowed map[string]struct{}
	if caller.IsUser() {
		allowed = s.allowedNodesForUser(st, caller.UserID)
	}
	nodes := make([]*pb.Node, 0, len(st.Nodes))
	for _, n := range st.Nodes {
		if allowed != nil {
			if _, ok := allowed[n.NodeID]; !ok {
				continue
			}
		}
		nodes = append(nodes, toProtoNode(n))
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeId < nodes[j].NodeId })

	obsList, _ := s.topoStore.Snapshot(req.GetFromNodeId(), st.Nodes)
	pbObs := make([]*pb.LinkObservation, 0, len(obsList))
	for _, o := range obsList {
		if allowed != nil {
			_, okS := allowed[o.Source]
			_, okD := allowed[o.Destination]
			if !okS && !okD {
				continue
			}
		}
		pbObs = append(pbObs, toProtoLinkObservation(o))
	}

	return &pb.GetGraphResponse{
		Meta:         s.readMeta(st),
		Nodes:        nodes,
		Observations: pbObs,
	}, nil
}

func (s *Server) CheckEdge(ctx context.Context, req *pb.CheckEdgeRequest) (*pb.CheckEdgeResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() && !caller.IsUser() && !caller.IsNode() {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	srcID := req.GetSourceNodeId()
	dstID := req.GetDestinationNodeId()
	if srcID == "" || dstID == "" {
		return nil, status.Error(codes.InvalidArgument, "source_node_id and destination_node_id are required")
	}
	if srcID == dstID {
		return nil, status.Error(codes.InvalidArgument, "source_node_id and destination_node_id must differ")
	}

	st := s.store.State()
	if caller.IsUser() {
		allowed := s.allowedNodesForUser(st, caller.UserID)
		if _, ok := allowed[srcID]; !ok {
			return nil, status.Error(codes.PermissionDenied, "source node is not granted to this user")
		}
		if _, ok := allowed[dstID]; !ok {
			return nil, status.Error(codes.PermissionDenied, "destination node is not granted to this user")
		}
	}
	srcNode, ok := st.Nodes[srcID]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "source node %q not found", srcID)
	}
	if _, ok := st.Nodes[dstID]; !ok {
		return nil, status.Errorf(codes.NotFound, "destination node %q not found", dstID)
	}

	if srcID == s.meta.NodeID {
		obs := s.executeLocalCheckEdge(ctx, st, dstID, req.GetChannel(), uint16(req.GetTargetPort()), req.GetRouteId(), req.GetRevision())
		return &pb.CheckEdgeResponse{Observation: toProtoLinkObservation(obs)}, nil
	}

	if len(srcNode.Endpoints) == 0 {
		return nil, status.Errorf(codes.Unavailable, "source node %q has no control endpoint", srcID)
	}
	cc, err := s.dialNodeMTLS(srcNode.Endpoints[0])
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "dial source node %q: %v", srcID, err)
	}
	defer cc.Close()
	resp, err := pb.NewClusterInternalServiceClient(cc).ProbeFromNode(ctx, &pb.ProbeFromNodeRequest{
		DestinationNodeId: dstID,
		Channel:           req.GetChannel(),
		TargetPort:        req.GetTargetPort(),
		RouteId:           req.GetRouteId(),
		Revision:          req.GetRevision(),
	})
	if err != nil {
		return nil, err
	}
	if resp.GetObservation() != nil {
		s.topoStore.Upsert(fromProtoLinkObservation(resp.GetObservation()))
	}
	return &pb.CheckEdgeResponse{Observation: resp.GetObservation()}, nil
}

func (s *Server) executeLocalCheckEdge(ctx context.Context, st state.State, dstID string, pbCh pb.ObservationChannel, explicitPort uint16, routeID string, revNum uint64) model.LinkObservation {
	ch := fromProtoObservationChannel(pbCh)
	if ch == "" {
		ch = model.ChannelUDP
	}
	dstNode := st.Nodes[dstID]
	dstHost := extractHost(dstNode.Endpoints)

	var targetEP string
	var targetPort uint16
	switch ch {
	case model.ChannelControl:
		if len(dstNode.Endpoints) > 0 {
			targetEP = dstNode.Endpoints[0]
			targetPort = extractPort(targetEP)
		}
	case model.ChannelUDP:
		if explicitPort > 0 {
			targetPort = explicitPort
		} else if routeID != "" {
			if r, ok := st.Routes[routeID]; ok {
				rn := revNum
				if rn == 0 {
					rn = r.ActiveRevision
					if rn == 0 {
						rn = r.LatestRevision
					}
				}
				if rev, ok := r.Revisions[rn]; ok {
					for _, b := range rev.Links {
						if b.NodeID == s.meta.NodeID && b.NextNodeID == dstID && b.NextEndpoint != "" {
							targetEP = b.NextEndpoint
							targetPort = extractPort(b.NextEndpoint)
							break
						}
					}
				}
			}
		}
		if targetPort == 0 {
			if dstNode.AWGListenPort > 0 {
				targetPort = dstNode.AWGListenPort
			} else if dstNode.ProbeUDPPort > 0 {
				targetPort = dstNode.ProbeUDPPort
			}
		}
		if targetEP == "" && dstHost != "" && targetPort > 0 {
			targetEP = net.JoinHostPort(dstHost, fmt.Sprintf("%d", targetPort))
		}
	}

	return s.topoSched.CheckNow(ctx, topology.ProbeTarget{
		Destination:    dstID,
		Channel:        ch,
		TargetEndpoint: targetEP,
		TargetPort:     targetPort,
	})
}

func (s *Server) WatchChanges(req *pb.WatchChangesRequest, stream pb.TopologyService_WatchChangesServer) error {
	ctx := stream.Context()
	caller, _ := callerFromContext(ctx)

	revokeCh := make(chan error, 1)
	if caller.Kind == CallerDevice {
		unreg := s.streams.Register(caller.DeviceID, func(err error) {
			select {
			case revokeCh <- err:
			default:
			}
		})
		defer unreg()
	}

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()
	stateEvents, unsubState := s.store.Subscribe(subCtx)
	defer unsubState()
	obsEvents, unsubObs := s.topoStore.Subscribe(subCtx)
	defer unsubObs()

	checkDeviceActive := func(st state.State) error {
		if caller.Kind != CallerDevice {
			return nil
		}
		dev, ok := st.Devices[caller.DeviceID]
		if !ok || dev.State == model.DeviceRevoked {
			return status.Errorf(codes.Unauthenticated, "%s: device %q has been revoked", model.ReasonDeviceRevoked, caller.DeviceID)
		}
		if dev.State != model.DeviceActive {
			return status.Error(codes.Unauthenticated, "device is no longer active")
		}
		return nil
	}

	sendFullSnapshot := func() (uint64, error) {
		st := s.store.State()
		if err := checkDeviceActive(st); err != nil {
			return 0, err
		}
		var allowed map[string]struct{}
		if caller.IsUser() {
			allowed = s.allowedNodesForUser(st, caller.UserID)
		}
		nodes := make([]*pb.Node, 0, len(st.Nodes))
		for _, n := range st.Nodes {
			if allowed != nil {
				if _, ok := allowed[n.NodeID]; !ok {
					continue
				}
			}
			nodes = append(nodes, toProtoNode(n))
		}
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeId < nodes[j].NodeId })

		obsList, cursor := s.topoStore.Snapshot("", st.Nodes)
		pbObs := make([]*pb.LinkObservation, 0, len(obsList))
		for _, o := range obsList {
			if allowed != nil {
				_, okS := allowed[o.Source]
				_, okD := allowed[o.Destination]
				if !okS && !okD {
					continue
				}
			}
			pbObs = append(pbObs, toProtoLinkObservation(o))
		}
		err := stream.Send(&pb.WatchChangesEvent{
			Meta:                  s.readMeta(st),
			FullSnapshot:          true,
			Routes:                s.visibleRoutesForCaller(st, caller),
			Nodes:                 nodes,
			Observations:          pbObs,
			NextObservationCursor: cursor,
		})
		return cursor, err
	}

	lastCursor := req.GetObservationCursor()
	if lastCursor > 0 {
		missedEvs, latestCur, needSnap := s.topoStore.Since(lastCursor)
		if !needSnap {
			st := s.store.State()
			if err := checkDeviceActive(st); err != nil {
				return err
			}
			pbObs := make([]*pb.LinkObservation, 0, len(missedEvs))
			for _, ev := range missedEvs {
				pbObs = append(pbObs, toProtoLinkObservation(ev.Observation))
			}
			if err := stream.Send(&pb.WatchChangesEvent{
				Meta:                  s.readMeta(st),
				FullSnapshot:          false,
				Observations:          pbObs,
				NextObservationCursor: latestCur,
			}); err != nil {
				return err
			}
			lastCursor = latestCur
		} else {
			cur, err := sendFullSnapshot()
			if err != nil {
				return err
			}
			lastCursor = cur
		}
	} else {
		cur, err := sendFullSnapshot()
		if err != nil {
			return err
		}
		lastCursor = cur
	}

	for {
		select {
		case <-s.watchCtx.Done():
			return status.Error(codes.Unavailable, "server shutting down")
		case err := <-revokeCh:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-stateEvents:
			if !ok {
				return nil
			}
			cur, err := sendFullSnapshot()
			if err != nil {
				return err
			}
			lastCursor = cur
		case ev, ok := <-obsEvents:
			if !ok {
				return nil
			}
			if ev.Cursor <= lastCursor {
				continue
			}
			// Detect missed observation events (dropped from channel due to slow consumer) -> send full snapshot!
			if ev.Cursor > lastCursor+1 {
				cur, err := sendFullSnapshot()
				if err != nil {
					return err
				}
				lastCursor = cur
				continue
			}
			st := s.store.State()
			if err := checkDeviceActive(st); err != nil {
				return err
			}
			if err := stream.Send(&pb.WatchChangesEvent{
				Meta:                  s.readMeta(st),
				FullSnapshot:          false,
				Observations:          []*pb.LinkObservation{toProtoLinkObservation(ev.Observation)},
				NextObservationCursor: ev.Cursor,
			}); err != nil {
				return err
			}
			lastCursor = ev.Cursor
		}
	}
}

// --- ClusterInternalService M06 Probe & Observation RPCs (Node ONLY) ---

func (s *Server) RegisterUDPProbe(ctx context.Context, req *pb.RegisterUDPProbeRequest) (*pb.RegisterUDPProbeResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call RegisterUDPProbe")
	}
	if req.GetSourceNodeId() != caller.NodeID {
		return nil, status.Errorf(codes.PermissionDenied, "node %q cannot register UDP probe for %q", caller.NodeID, req.GetSourceNodeId())
	}
	st := s.store.State()
	selfNode, exists := st.Nodes[s.meta.NodeID]
	nodeEnabled := !exists || selfNode.Enabled

	targetPort := uint16(req.GetTargetPort())
	if targetPort == 0 {
		if selfNode.AWGListenPort > 0 {
			targetPort = selfNode.AWGListenPort
		} else {
			targetPort = s.localProbeUDPPort()
		}
	}
	if !nodeEnabled {
		return &pb.RegisterUDPProbeResponse{
			Accepted:      false,
			EffectivePort: uint32(targetPort),
			NodeEnabled:   false,
		}, nil
	}
	if err := s.probeTracker.Register(req.GetNonceHex(), caller.NodeID, targetPort, time.Duration(req.GetTtlNs())); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "register udp probe: %v", err)
	}
	return &pb.RegisterUDPProbeResponse{
		Accepted:      true,
		EffectivePort: uint32(targetPort),
		NodeEnabled:   true,
	}, nil
}

func (s *Server) CheckUDPProbe(ctx context.Context, req *pb.CheckUDPProbeRequest) (*pb.CheckUDPProbeResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call CheckUDPProbe")
	}
	rec, recAt, srcAddr, found := s.probeTracker.Check(req.GetNonceHex(), caller.NodeID)
	if !found {
		return nil, status.Error(codes.NotFound, "probe nonce not found or expired")
	}
	var recNs int64
	if !recAt.IsZero() {
		recNs = recAt.UnixNano()
	}
	return &pb.CheckUDPProbeResponse{
		Received:           rec,
		ReceivedAtUnixNs:   recNs,
		ObservedSourceAddr: srcAddr,
	}, nil
}

func (s *Server) ProbeFromNode(ctx context.Context, req *pb.ProbeFromNodeRequest) (*pb.ProbeFromNodeResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call ProbeFromNode")
	}
	st := s.store.State()
	if _, ok := st.Nodes[req.GetDestinationNodeId()]; !ok {
		return nil, status.Errorf(codes.NotFound, "destination node %q not found", req.GetDestinationNodeId())
	}
	obs := s.executeLocalCheckEdge(ctx, st, req.GetDestinationNodeId(), req.GetChannel(), uint16(req.GetTargetPort()), req.GetRouteId(), req.GetRevision())
	return &pb.ProbeFromNodeResponse{Observation: toProtoLinkObservation(obs)}, nil
}

func (s *Server) PublishObservation(ctx context.Context, req *pb.PublishObservationRequest) (*pb.PublishObservationResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may publish node observations")
	}
	obs := req.GetObservation()
	if obs == nil || obs.GetSource() == "" || obs.GetDestination() == "" {
		return nil, status.Error(codes.InvalidArgument, "observation source and destination are required")
	}
	if obs.GetSource() != caller.NodeID {
		return nil, status.Errorf(codes.PermissionDenied, "node %q cannot publish observation with source %q", caller.NodeID, obs.GetSource())
	}
	lo := fromProtoLinkObservation(obs)
	if lo.ObservedAt.IsZero() {
		lo.ObservedAt = s.now()
	}
	if lo.TTL <= 0 {
		lo.TTL = s.topoSched.TTL()
	}
	lo.ReporterNodeID = caller.NodeID
	s.topoStore.Upsert(lo)
	return &pb.PublishObservationResponse{}, nil
}

// ReportStatus records a device's own end-to-end AWG connection observation (ChannelAWG)
// without ever altering server-to-server Control or UDP observations.
func (s *Server) ReportStatus(ctx context.Context, req *pb.ReportConnectionStatusRequest) (*pb.ReportConnectionStatusResponse, error) {
	caller, ok := callerFromContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "authentication required")
	}
	if caller.Kind == CallerDevice && req.GetRouteId() != "" {
		res := model.ObsUnknown
		switch req.GetState() {
		case "connected", "available":
			res = model.ObsAvailable
		case "degraded":
			res = model.ObsDegraded
		case "failed", "unreachable", "error":
			res = model.ObsUnreachable
		}
		obsAt := s.now()
		if req.GetObservedAtUnixNs() > 0 {
			obsAt = time.Unix(0, req.GetObservedAtUnixNs()).UTC()
		}
		s.topoStore.Upsert(model.LinkObservation{
			Source:         "device:" + caller.DeviceID,
			Destination:    fmt.Sprintf("route:%s@%d", req.GetRouteId(), req.GetRevision()),
			Channel:        model.ChannelAWG,
			Result:         res,
			Reason:         fromProtoUIReason(req.GetReason()),
			ObservedAt:     obsAt,
			TTL:            s.topoSched.TTL(),
			Sequence:       s.topoSched.NextSeq(),
			Epoch:          s.topoSched.Epoch(),
			ReporterNodeID: "device:" + caller.DeviceID,
			Detail:         fmt.Sprintf("client end-to-end AWG status=%s", req.GetState()),
		})
	}
	return &pb.ReportConnectionStatusResponse{}, nil
}

// --- Proto conversion helpers for LinkObservation ---

func extractPort(endpoint string) uint16 {
	_, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return 0
	}
	var p uint16
	_, _ = fmt.Sscanf(portStr, "%d", &p)
	return p
}

func toProtoObservationResult(r model.ObservationResult) pb.ObservationResult {
	switch r {
	case model.ObsAvailable:
		return pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE
	case model.ObsDegraded:
		return pb.ObservationResult_OBSERVATION_RESULT_DEGRADED
	case model.ObsUnreachable:
		return pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE
	case model.ObsDisabled:
		return pb.ObservationResult_OBSERVATION_RESULT_DISABLED
	default:
		return pb.ObservationResult_OBSERVATION_RESULT_UNKNOWN
	}
}

func fromProtoObservationResult(r pb.ObservationResult) model.ObservationResult {
	switch r {
	case pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE:
		return model.ObsAvailable
	case pb.ObservationResult_OBSERVATION_RESULT_DEGRADED:
		return model.ObsDegraded
	case pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE:
		return model.ObsUnreachable
	case pb.ObservationResult_OBSERVATION_RESULT_DISABLED:
		return model.ObsDisabled
	default:
		return model.ObsUnknown
	}
}

func toProtoObservationChannel(c model.ObservationChannel) pb.ObservationChannel {
	switch c {
	case model.ChannelControl:
		return pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL
	case model.ChannelUDP:
		return pb.ObservationChannel_OBSERVATION_CHANNEL_UDP
	case model.ChannelAWG:
		return pb.ObservationChannel_OBSERVATION_CHANNEL_AWG
	default:
		return pb.ObservationChannel_OBSERVATION_CHANNEL_UNSPECIFIED
	}
}

func fromProtoObservationChannel(c pb.ObservationChannel) model.ObservationChannel {
	switch c {
	case pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL:
		return model.ChannelControl
	case pb.ObservationChannel_OBSERVATION_CHANNEL_UDP:
		return model.ChannelUDP
	case pb.ObservationChannel_OBSERVATION_CHANNEL_AWG:
		return model.ChannelAWG
	default:
		return ""
	}
}

func toProtoUIReason(r model.UIReason) pb.UIReason {
	switch r {
	case model.ReasonEdgeTimeout:
		return pb.UIReason_UI_REASON_EDGE_TIMEOUT
	case model.ReasonExitUnreachable:
		return pb.UIReason_UI_REASON_EXIT_UNREACHABLE
	case model.ReasonStaleObservation:
		return pb.UIReason_UI_REASON_STALE_OBSERVATION
	case model.ReasonLocalPortInUse:
		return pb.UIReason_UI_REASON_LOCAL_PORT_IN_USE
	case model.ReasonRouteNotReady:
		return pb.UIReason_UI_REASON_ROUTE_NOT_READY
	case model.ReasonGrantExpired:
		return pb.UIReason_UI_REASON_GRANT_EXPIRED
	case model.ReasonRevisionConflict:
		return pb.UIReason_UI_REASON_REVISION_CONFLICT
	case model.ReasonDeviceRevoked:
		return pb.UIReason_UI_REASON_DEVICE_REVOKED
	case model.ReasonUnsupportedProtocol:
		return pb.UIReason_UI_REASON_UNSUPPORTED_PROTOCOL
	case model.ReasonInvalidRouteGraph:
		return pb.UIReason_UI_REASON_INVALID_ROUTE_GRAPH
	case model.ReasonQuorumUnavailable:
		return pb.UIReason_UI_REASON_QUORUM_UNAVAILABLE
	default:
		return pb.UIReason_UI_REASON_UNSPECIFIED
	}
}

func fromProtoUIReason(r pb.UIReason) model.UIReason {
	switch r {
	case pb.UIReason_UI_REASON_EDGE_TIMEOUT:
		return model.ReasonEdgeTimeout
	case pb.UIReason_UI_REASON_EXIT_UNREACHABLE:
		return model.ReasonExitUnreachable
	case pb.UIReason_UI_REASON_STALE_OBSERVATION:
		return model.ReasonStaleObservation
	case pb.UIReason_UI_REASON_LOCAL_PORT_IN_USE:
		return model.ReasonLocalPortInUse
	case pb.UIReason_UI_REASON_ROUTE_NOT_READY:
		return model.ReasonRouteNotReady
	case pb.UIReason_UI_REASON_GRANT_EXPIRED:
		return model.ReasonGrantExpired
	case pb.UIReason_UI_REASON_REVISION_CONFLICT:
		return model.ReasonRevisionConflict
	case pb.UIReason_UI_REASON_DEVICE_REVOKED:
		return model.ReasonDeviceRevoked
	case pb.UIReason_UI_REASON_UNSUPPORTED_PROTOCOL:
		return model.ReasonUnsupportedProtocol
	case pb.UIReason_UI_REASON_INVALID_ROUTE_GRAPH:
		return model.ReasonInvalidRouteGraph
	case pb.UIReason_UI_REASON_QUORUM_UNAVAILABLE:
		return model.ReasonQuorumUnavailable
	default:
		return model.ReasonNone
	}
}

func toProtoLinkObservation(o model.LinkObservation) *pb.LinkObservation {
	var obsNs int64
	if !o.ObservedAt.IsZero() {
		obsNs = o.ObservedAt.UnixNano()
	}
	return &pb.LinkObservation{
		Source:                  o.Source,
		Destination:             o.Destination,
		Channel:                 toProtoObservationChannel(o.Channel),
		TargetEndpoint:          o.TargetEndpoint,
		Result:                  toProtoObservationResult(o.Result),
		Reason:                  toProtoUIReason(o.Reason),
		ObservedAtUnixNs:        obsNs,
		TtlNs:                   int64(o.TTL),
		RttMs:                   o.RTTMs,
		Sequence:                o.Sequence,
		ReporterNodeId:          o.ReporterNodeID,
		UnidirectionalConfirmed: o.UnidirectionalConfirmed,
		Detail:                  o.Detail,
		Epoch:                   o.Epoch,
	}
}

func fromProtoLinkObservation(o *pb.LinkObservation) model.LinkObservation {
	var obsAt time.Time
	if o.GetObservedAtUnixNs() > 0 {
		obsAt = time.Unix(0, o.GetObservedAtUnixNs()).UTC()
	}
	return model.LinkObservation{
		Source:                  o.GetSource(),
		Destination:             o.GetDestination(),
		Channel:                 fromProtoObservationChannel(o.GetChannel()),
		TargetEndpoint:          o.GetTargetEndpoint(),
		Result:                  fromProtoObservationResult(o.GetResult()),
		Reason:                  fromProtoUIReason(o.GetReason()),
		ObservedAt:              obsAt,
		TTL:                     time.Duration(o.GetTtlNs()),
		RTTMs:                   o.GetRttMs(),
		Sequence:                o.GetSequence(),
		ReporterNodeID:          o.GetReporterNodeId(),
		UnidirectionalConfirmed: o.GetUnidirectionalConfirmed(),
		Detail:                  o.GetDetail(),
		Epoch:                   o.GetEpoch(),
	}
}
