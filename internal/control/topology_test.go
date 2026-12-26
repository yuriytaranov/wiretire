package control

import (
	"context"
	"testing"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
)

func TestM06_DirectedControlUDPProbesDisabledAndStaleExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	// 3-node Raft cluster: relay-a, relay-b, exit-a (all have local non-echoing UDP probe listeners).
	n1, ownerDir := startRaftNode1(t, "m06-unit-net", "relay-a")
	n2 := joinRaftNode(t, ownerDir, n1, "relay-b")
	n3 := joinRaftNode(t, ownerDir, n2, "exit-a")

	cc, prof, err := DialClientDirEndpoint(ownerDir, n1.ctrlAddr, nil)
	if err != nil {
		t.Fatalf("Dial relay-a: %v", err)
	}
	defer cc.Close()
	tCli := pb.NewTopologyServiceClient(cc)
	rCli := pb.NewRoutesServiceClient(cc)
	nCli := pb.NewNodesServiceClient(cc)

	// Save & prepare a route 'work' (relay-a -> exit-a) to verify probes never alter routes/revisions!
	if _, err := rCli.Save(ctx, &pb.SaveRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "m06-save-work"},
		RouteId:  "work",
		Name:     "Работа",
		Revision: &pb.RouteRevision{Relays: []string{"relay-a"}, ExitId: "exit-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	}); err != nil {
		t.Fatalf("Save work: %v", err)
	}
	if _, err := rCli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "m06-prep-work"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Prepare work: %v", err)
	}
	if _, err := rCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "m06-pub-work"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Publish work: %v", err)
	}
	revBeforeProbes := n1.srv.Store().ConfigRevision()

	// 1. CheckEdge Control and UDP on relay-a -> exit-a (local) AND relay-b -> exit-a (forwarded via ProbeFromNode!).
	chkCtrl, err := tCli.CheckEdge(ctx, &pb.CheckEdgeRequest{
		SourceNodeId:      "relay-a",
		DestinationNodeId: "exit-a",
		Channel:           pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL,
	})
	if err != nil || chkCtrl.GetObservation().GetResult() != pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE {
		t.Fatalf("CheckEdge control relay-a->exit-a failed: resp=%+v err=%v", chkCtrl, err)
	}

	chkUDP, err := tCli.CheckEdge(ctx, &pb.CheckEdgeRequest{
		SourceNodeId:      "relay-a",
		DestinationNodeId: "exit-a",
		Channel:           pb.ObservationChannel_OBSERVATION_CHANNEL_UDP,
	})
	if err != nil ||
		chkUDP.GetObservation().GetResult() != pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE ||
		!chkUDP.GetObservation().GetUnidirectionalConfirmed() {
		t.Fatalf("CheckEdge UDP relay-a->exit-a failed: resp=%+v err=%v", chkUDP, err)
	}

	// Cross-node CheckEdge: client connected ONLY to relay-a asks for relay-b -> exit-a!
	chkROtoSG, err := tCli.CheckEdge(ctx, &pb.CheckEdgeRequest{
		SourceNodeId:      "relay-b",
		DestinationNodeId: "exit-a",
		Channel:           pb.ObservationChannel_OBSERVATION_CHANNEL_UDP,
	})
	if err != nil ||
		chkROtoSG.GetObservation().GetSource() != "relay-b" ||
		chkROtoSG.GetObservation().GetResult() != pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE ||
		!chkROtoSG.GetObservation().GetUnidirectionalConfirmed() {
		t.Fatalf("CheckEdge UDP relay-b->exit-a failed: resp=%+v err=%v", chkROtoSG, err)
	}

	// 2. Verify unidirectional UDP failure detection when probing an unreachable/blackholed UDP port
	// while Control Plane stays 100% reachable!
	chkBadUDP, err := tCli.CheckEdge(ctx, &pb.CheckEdgeRequest{
		SourceNodeId:      "relay-a",
		DestinationNodeId: "exit-a",
		Channel:           pb.ObservationChannel_OBSERVATION_CHANNEL_UDP,
		TargetPort:        59999, // closed/wrong port -> 0 packets received by exit-a while control RPC succeeds!
	})
	if err != nil {
		t.Fatalf("CheckEdge bad UDP port RPC error: %v", err)
	}
	if chkBadUDP.GetObservation().GetResult() != pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE ||
		!chkBadUDP.GetObservation().GetUnidirectionalConfirmed() ||
		chkBadUDP.GetObservation().GetReason() != pb.UIReason_UI_REASON_EDGE_TIMEOUT {
		t.Fatalf("expected confirmed unidirectional UNREACHABLE (EDGE_TIMEOUT) on closed port, got %+v", chkBadUDP.GetObservation())
	}

	// Verify Control layer for relay-a->exit-a is STILL Available and route revision did NOT change (M06.3)!
	graph, err := tCli.GetGraph(ctx, &pb.GetGraphRequest{FromNodeId: "relay-a"})
	if err != nil {
		t.Fatalf("GetGraph: %v", err)
	}
	sawCtrlOK, sawBadUDPDown := false, false
	for _, o := range graph.GetObservations() {
		if o.GetSource() == "relay-a" && o.GetDestination() == "exit-a" {
			if o.GetChannel() == pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL && o.GetResult() == pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE {
				sawCtrlOK = true
			}
			if o.GetChannel() == pb.ObservationChannel_OBSERVATION_CHANNEL_UDP && o.GetResult() == pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE {
				sawBadUDPDown = true
			}
		}
	}
	if !sawCtrlOK || !sawBadUDPDown {
		t.Fatalf("expected separated control=AVAILABLE and udp=UNREACHABLE in GetGraph, got %+v", graph.GetObservations())
	}
	if n1.srv.Store().ConfigRevision() != revBeforeProbes {
		t.Fatalf("probes mutated cluster ConfigRevision (%d -> %d)", revBeforeProbes, n1.srv.Store().ConfigRevision())
	}
	workRoute := n1.srv.Store().State().Routes["work"]
	if workRoute.ActiveRevision != 1 || workRoute.Revisions[1].ExitID != "exit-a" || len(workRoute.Revisions[1].Relays) != 1 {
		t.Fatalf("probes altered route 'work': %+v", workRoute)
	}

	// 3. M06.2: Disabling transfer role on relay-b yields DISABLED for UDP edges touching relay-b
	// while keeping Raft voters == 3!
	if _, err := nCli.SetEnabled(ctx, &pb.SetNodeEnabledRequest{
		Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "m06-dis-ro"},
		NodeId:  "relay-b",
		Enabled: false,
	}); err != nil {
		t.Fatalf("SetEnabled(relay-b, false): %v", err)
	}
	if err := n1.srv.WaitUntilSynced(ctx, n1.srv.Store().ConfigRevision()); err != nil {
		t.Fatalf("sync: %v", err)
	}
	graphDis, err := tCli.GetGraph(ctx, &pb.GetGraphRequest{FromNodeId: "relay-b"})
	if err != nil {
		t.Fatalf("GetGraph relay-b: %v", err)
	}
	foundDisabled := false
	for _, o := range graphDis.GetObservations() {
		if o.GetChannel() == pb.ObservationChannel_OBSERVATION_CHANNEL_UDP && o.GetResult() == pb.ObservationResult_OBSERVATION_RESULT_DISABLED {
			foundDisabled = true
		}
	}
	if !foundDisabled {
		t.Fatalf("expected DISABLED on UDP edges from disabled node relay-b, got %+v", graphDis.GetObservations())
	}
	cs, err := pb.NewClusterInternalServiceClient(cc).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil || len(cs.GetVoters()) != 3 {
		t.Fatalf("disabling transfer role changed Raft voters! cs=%+v err=%v", cs, err)
	}

	// 4. Stale/old-epoch observation pushed directly MUST NOT overwrite fresh failure!
	n1.srv.TopologyStore().Upsert(model.LinkObservation{
		Source:         "relay-a",
		Destination:    "exit-a",
		Channel:        model.ChannelUDP,
		TargetEndpoint: chkBadUDP.GetObservation().GetTargetEndpoint(),
		Result:         model.ObsAvailable,
		ObservedAt:     time.Now().UTC(),
		TTL:            time.Minute,
		Epoch:          1, // strictly older epoch
		Sequence:       99999,
	})
	graphAfterStale, _ := tCli.GetGraph(ctx, &pb.GetGraphRequest{FromNodeId: "relay-a"})
	for _, o := range graphAfterStale.GetObservations() {
		if o.GetTargetEndpoint() == chkBadUDP.GetObservation().GetTargetEndpoint() && o.GetResult() != pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE {
			t.Fatalf("stale old-epoch observation resurrected green status! got %+v", o)
		}
	}
	_ = n3
}
