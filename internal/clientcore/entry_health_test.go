package clientcore

import (
	"testing"
	"time"

	pb "wiretire/api/v1"
)

func TestLocalEntryHealthMultiIPFallbackAndUnreachableMarking(t *testing.T) {
	now := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	c := &Core{
		nowFn: func() time.Time { return now },
		nodes: map[string]*pb.Node{
			"relay-a": {
				NodeId:    "relay-a",
				Label:     "Relay A",
				Endpoints: []string{"198.51.100.10:27443", "198.51.100.10:7443", "203.0.113.10:27443", "relay-a.example.test:7443"},
				Enabled:   true,
			},
		},
		routes: map[string]*pb.Route{
			"r1": {
				RouteId:        "r1",
				ActiveRevision: 1,
				Revisions: []*pb.RouteRevision{
					{Revision: 1, Relays: []string{"relay-a"}, ExitId: "exit-a"},
				},
			},
		},
		subs: make(map[uint64]chan CoreSnapshot),
	}

	nodeID, cands := c.candidateEntryEndpoints("r1", 1, "198.51.100.10:20000", nil)
	if nodeID != "relay-a" {
		t.Fatalf("expected entryNodeID=relay-a, got %q", nodeID)
	}
	if len(cands) != 2 || cands[0] != "198.51.100.10:20000" || cands[1] != "203.0.113.10:20000" {
		t.Fatalf("expected deduplicated literal IP candidates, got %v", cands)
	}

	// Simulate IP #1 UDP-blocked on this client's ISP, IP #2 working:
	c.recordEntryCandidateFailure("relay-a", "198.51.100.10:20000")
	c.recordEntryCandidateSuccess("relay-a", "203.0.113.10:20000")

	_, reordered := c.candidateEntryEndpoints("r1", 1, "198.51.100.10:20000", nil)
	if len(reordered) != 2 || reordered[0] != "203.0.113.10:20000" || reordered[1] != "198.51.100.10:20000" {
		t.Fatalf("expected working IP 203.0.113.10 promoted to first candidate, got %v", reordered)
	}
	hMap := c.buildLocalEntryHealthMapLocked()
	h := hMap["relay-a"]
	if h.EntryUnreachable || h.PreferredEntryIP != "203.0.113.10" || len(h.BlockedEntryIPs) != 1 || h.BlockedEntryIPs[0] != "198.51.100.10" {
		t.Fatalf("unexpected local entry health after fallback success: %+v", h)
	}

	// Simulate ALL IPs of relay-a blocked on this client's ISP:
	c.recordEntryCandidateFailure("relay-a", "203.0.113.10:20000")
	c.recordEntryNodeAllFailed("relay-a")
	hMap = c.buildLocalEntryHealthMapLocked()
	if !hMap["relay-a"].EntryUnreachable {
		t.Fatalf("expected relay-a marked EntryUnreachable=true locally, got %+v", hMap["relay-a"])
	}

	// Network switch clears client-local observations:
	c.ResetLocalEntryHealth()
	if got := c.buildLocalEntryHealthMapLocked(); len(got) != 0 {
		t.Fatalf("expected ResetLocalEntryHealth to clear local map, got %+v", got)
	}
}
