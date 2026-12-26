package wiretirev1

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestProtoRoundTripDeterministic(t *testing.T) {
	req := &SaveRouteRequest{
		Header: &WriteHeader{
			NetworkId:        "lab-wiretire",
			RequestId:        "req-42",
			ExpectedRevision: 3,
		},
		RouteId: "work",
		Name:    "Работа",
		Revision: &RouteRevision{
			RouteId:  "work",
			Revision: 2,
			Relays:   []string{"relay-a", "relay-b"},
			ExitId:   "exit-a",
			Protocol: Protocol_PROTOCOL_AMNEZIAWG,
			State:    RouteRevisionState_ROUTE_REVISION_STATE_SAVED,
		},
	}
	mo := proto.MarshalOptions{Deterministic: true}
	b1, err := mo.Marshal(req)
	if err != nil {
		t.Fatalf("marshal 1: %v", err)
	}
	b2, err := mo.Marshal(req)
	if err != nil {
		t.Fatalf("marshal 2: %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("deterministic proto marshal produced different bytes")
	}

	var decoded SaveRouteRequest
	if err := proto.Unmarshal(b1, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !proto.Equal(req, &decoded) {
		t.Fatalf("decoded proto differs from original")
	}
}
