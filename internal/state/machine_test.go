package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
	"wiretire/internal/model"
)

func mustCmd(t *testing.T, netID, actor, reqID string, expRev uint64, checkRev bool, ts time.Time, typ CommandType, payload any) Command {
	t.Helper()
	cmd, err := MakeCommand(netID, actor, reqID, expRev, checkRev, ts, typ, payload)
	if err != nil {
		t.Fatalf("MakeCommand(%s): %v", typ, err)
	}
	return cmd
}

func TestDeterminismSnapshotAndTailReplay_M02_1(t *testing.T) {
	baseTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	cmds := []Command{
		mustCmd(t, "lab-wiretire", "owner", "req-1", 0, true, baseTime, CmdUpsertNode, UpsertNodePayload{
			Node: model.Node{NodeID: "relay-a", Label: "Узел A", Endpoints: []string{"192.0.2.11:7443"}, Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: true, Controller: true}},
		}),
		mustCmd(t, "lab-wiretire", "owner", "req-2", 1, true, baseTime.Add(time.Second), CmdUpsertNode, UpsertNodePayload{
			Node: model.Node{NodeID: "relay-b", Label: "Узел B", Endpoints: []string{"192.0.2.12:7443"}, Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: true, Controller: true}},
		}),
		mustCmd(t, "lab-wiretire", "owner", "req-3", 2, true, baseTime.Add(2*time.Second), CmdUpsertNode, UpsertNodePayload{
			Node: model.Node{NodeID: "exit-a", Label: "Узел C", Endpoints: []string{"198.51.100.21:7443"}, Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: true, Controller: true}},
		}),
		mustCmd(t, "lab-wiretire", "owner", "req-4", 3, true, baseTime.Add(3*time.Second), CmdSaveRoute, SaveRoutePayload{
			RouteID: "work", Name: "Работа",
			Revision: model.RouteRevision{Relays: []string{"relay-a"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
		}),
		mustCmd(t, "lab-wiretire", "owner", "req-5", 4, true, baseTime.Add(4*time.Second), CmdSaveRoute, SaveRoutePayload{
			RouteID: "work", Name: "Работа",
			Revision: model.RouteRevision{Relays: []string{"relay-a", "relay-b"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
		}),
		mustCmd(t, "lab-wiretire", "owner", "req-6", 5, true, baseTime.Add(5*time.Second), CmdSetRouteState, SetRouteStatePayload{
			RouteID: "work", Revision: 2, State: model.RevReady,
		}),
		mustCmd(t, "lab-wiretire", "owner", "req-7", 6, true, baseTime.Add(6*time.Second), CmdPublishRoute, PublishRoutePayload{
			RouteID: "work", Revision: 2,
		}),
	}

	// Machine A and Machine B replay all commands from scratch -> must match byte-for-byte.
	mA := NewMachine("lab-wiretire", "owner")
	mB := NewMachine("lab-wiretire", "owner")
	for _, c := range cmds {
		if _, err := mA.Apply(c); err != nil {
			t.Fatalf("mA apply %s: %v", c.RequestID, err)
		}
		if _, err := mB.Apply(c); err != nil {
			t.Fatalf("mB apply %s: %v", c.RequestID, err)
		}
	}
	snapA, err := mA.MarshalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	snapB, err := mB.MarshalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapA, snapB) {
		t.Fatalf("snapshots from two replicas differ!\nA=%s\nB=%s", snapA, snapB)
	}

	// Snapshot at command 4, restore into fresh Machine C, replay tail 5..7 -> must match full replay byte-for-byte.
	mHalf := NewMachine("lab-wiretire", "owner")
	for _, c := range cmds[:4] {
		if _, err := mHalf.Apply(c); err != nil {
			t.Fatal(err)
		}
	}
	midSnap, err := mHalf.MarshalSnapshot()
	if err != nil {
		t.Fatal(err)
	}

	mC := NewMachine("other", "")
	if err := mC.RestoreSnapshot(midSnap); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	for _, c := range cmds[4:] {
		if _, err := mC.Apply(c); err != nil {
			t.Fatalf("mC tail apply %s: %v", c.RequestID, err)
		}
	}
	snapC, err := mC.MarshalSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapA, snapC) {
		t.Fatalf("snapshot+tail replay differs from scratch!\nFull=%s\nRestored=%s", snapA, snapC)
	}
}

func TestDeduplicationAndOptimisticConcurrency_M02_2(t *testing.T) {
	ts := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := NewMachine("lab-wiretire", "owner")
	_, _ = m.Apply(mustCmd(t, "lab-wiretire", "owner", "n1", 0, true, ts, CmdUpsertNode, UpsertNodePayload{
		Node: model.Node{NodeID: "relay-a", Enabled: true, Capabilities: model.NodeCapabilities{Relay: true}},
	}))
	_, _ = m.Apply(mustCmd(t, "lab-wiretire", "owner", "n2", 1, true, ts, CmdUpsertNode, UpsertNodePayload{
		Node: model.Node{NodeID: "exit-a", Enabled: true, Capabilities: model.NodeCapabilities{Exit: true}},
	}))

	saveCmd := mustCmd(t, "lab-wiretire", "owner", "save-work-1", 2, true, ts, CmdSaveRoute, SaveRoutePayload{
		RouteID: "work", Name: "Работа",
		Revision: model.RouteRevision{Relays: []string{"relay-a"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
	})
	res1, err := m.Apply(saveCmd)
	if err != nil {
		t.Fatalf("first save failed: %v", err)
	}
	if res1.Deduplicated || res1.CommittedRevision != 3 || res1.RouteRevision != 1 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Exact retry with same RequestID must NOT create revision 2 or bump ConfigRevision.
	resRetry, err := m.Apply(saveCmd)
	if err != nil {
		t.Fatalf("idempotent retry failed: %v", err)
	}
	if !resRetry.Deduplicated || resRetry.CommittedRevision != 3 || resRetry.RouteRevision != 1 {
		t.Fatalf("unexpected resRetry: %+v", resRetry)
	}
	if m.ConfigRevision() != 3 || m.State().Routes["work"].LatestRevision != 1 {
		t.Fatalf("retry mutated state: cfgRev=%d routeRev=%d", m.ConfigRevision(), m.State().Routes["work"].LatestRevision)
	}

	// Reusing RequestID with a DIFFERENT body must be rejected.
	tampered := mustCmd(t, "lab-wiretire", "owner", "save-work-1", 3, true, ts, CmdSaveRoute, SaveRoutePayload{
		RouteID: "work", Name: "Подмена",
		Revision: model.RouteRevision{Relays: []string{"relay-a"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
	})
	if _, err := m.Apply(tampered); !errors.Is(err, model.ErrRequestIDConflict) {
		t.Fatalf("expected ErrRequestIDConflict, got %v", err)
	}

	// Competing writers with same expected_revision=3: first succeeds, second fails with ErrRevisionConflict.
	writer1 := mustCmd(t, "lab-wiretire", "owner", "w1", 3, true, ts, CmdRenameRoute, RenameRoutePayload{RouteID: "work", NewName: "Работа-1"})
	writer2 := mustCmd(t, "lab-wiretire", "owner", "w2", 3, true, ts, CmdRenameRoute, RenameRoutePayload{RouteID: "work", NewName: "Работа-2"})
	if _, err := m.Apply(writer1); err != nil {
		t.Fatalf("writer1 failed: %v", err)
	}
	if _, err := m.Apply(writer2); !errors.Is(err, model.ErrRevisionConflict) {
		t.Fatalf("expected ErrRevisionConflict for competing writer2, got %v", err)
	}
	if got := m.State().Routes["work"].Name; got != "Работа-1" {
		t.Fatalf("first write lost: route name=%q", got)
	}
}

func TestValidationAndSeparation_M02_3(t *testing.T) {
	ts := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := NewMachine("lab-wiretire", "owner")
	_, _ = m.Apply(mustCmd(t, "lab-wiretire", "owner", "u-guest", 0, false, ts, CmdUpsertUser, UpsertUserPayload{
		User: model.User{UserID: "guest", Role: model.RoleUser, Enabled: true},
	}))
	for _, n := range []model.Node{
		{NodeID: "relay-a", Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: false}},
		{NodeID: "relay-b", Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: true}},
		{NodeID: "exit-a", Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: true}},
	} {
		_, _ = m.Apply(mustCmd(t, "lab-wiretire", "owner", "n-"+n.NodeID, 0, false, ts, CmdUpsertNode, UpsertNodePayload{Node: n}))
	}

	cases := []struct {
		name    string
		actor   string
		payload SaveRoutePayload
		wantErr error
	}{
		{
			name:  "missing exit",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:  "bad1",
				Revision: model.RouteRevision{Relays: []string{"relay-a"}, ExitID: "", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: model.ErrMissingExit,
		},
		{
			name:  "cycle in relays",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:  "bad2",
				Revision: model.RouteRevision{Relays: []string{"relay-a", "relay-b", "relay-a"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: model.ErrCycleOrDuplicateNode,
		},
		{
			name:  "exit repeated in relays",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:  "bad3",
				Revision: model.RouteRevision{Relays: []string{"relay-a", "exit-a"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: model.ErrCycleOrDuplicateNode,
		},
		{
			name:  "unsupported protocol xray",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:  "bad4",
				Revision: model.RouteRevision{Relays: []string{"relay-a"}, ExitID: "exit-a", Protocol: "xray"},
			},
			wantErr: model.ErrUnsupportedProtocol,
		},
		{
			name:  "exit without exit capability",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:  "bad5",
				Revision: model.RouteRevision{Relays: []string{"relay-b"}, ExitID: "relay-a", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: model.ErrNodeCapability,
		},
		{
			name:  "guest user cannot modify shared routes",
			actor: "guest",
			payload: SaveRoutePayload{
				RouteID:  "bad6",
				Revision: model.RouteRevision{Relays: []string{"relay-a"}, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: model.ErrPermissionDenied,
		},
		{
			name:  "direct route disallowed when allow_direct=false",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:     "bad7",
				AllowDirect: false,
				Revision:    model.RouteRevision{Relays: nil, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: model.ErrInvalidArgument,
		},
		{
			name:  "direct route allowed when allow_direct=true",
			actor: "owner",
			payload: SaveRoutePayload{
				RouteID:     "direct-ok",
				AllowDirect: true,
				Revision:    model.RouteRevision{Relays: nil, ExitID: "exit-a", Protocol: model.ProtocolAmneziaWG},
			},
			wantErr: nil,
		},
	}

	for i, tc := range cases {
		cmd := mustCmd(t, "lab-wiretire", tc.actor, "val-"+tc.name, 0, false, ts.Add(time.Duration(i)*time.Second), CmdSaveRoute, tc.payload)
		_, err := m.Apply(cmd)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.name, err)
			}
		} else if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
		}
	}

	// Verify shared route JSON contains NO Android policy fields or local SOCKS ports.
	routeJSON, err := json.Marshal(m.State().Routes["direct-ok"])
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"android_policy", "packages", "socks_port", "autostart"} {
		if strings.Contains(string(routeJSON), forbidden) {
			t.Fatalf("shared route JSON leaked local field %q: %s", forbidden, routeJSON)
		}
	}
}

func TestLegacyV0Migration(t *testing.T) {
	v0JSON := []byte(`{
		"schema_version": 0,
		"network_id": "legacy-net",
		"revision": 7,
		"nodes": [
			{"id": "relay-a", "name": "Узел A", "host": "192.0.2.11", "controller": true, "enabled": true}
		],
		"users": [
			{"user_id": "owner", "role": "owner", "enabled": true}
		]
	}`)

	// Direct restore MUST refuse implicit upgrade.
	m := NewMachine("legacy-net", "")
	if err := m.RestoreSnapshot(v0JSON); !errors.Is(err, model.ErrUnsupportedSchemaVersion) {
		t.Fatalf("expected ErrUnsupportedSchemaVersion on implicit load, got %v", err)
	}

	// Explicit migration produces valid v1 snapshot that restores cleanly.
	v1JSON, err := MigrateV0ToV1(v0JSON)
	if err != nil {
		t.Fatalf("MigrateV0ToV1: %v", err)
	}
	if err := m.RestoreSnapshot(v1JSON); err != nil {
		t.Fatalf("RestoreSnapshot migrated v1: %v", err)
	}
	st := m.State()
	if st.Network.SchemaVersion != model.CurrentSchemaVersion || st.Network.ConfigRevision != 7 {
		t.Fatalf("unexpected migrated network: %+v", st.Network)
	}
	if len(st.Nodes["relay-a"].Endpoints) != 1 || st.Nodes["relay-a"].Endpoints[0] != "192.0.2.11" {
		t.Fatalf("unexpected migrated node: %+v", st.Nodes["relay-a"])
	}
}

func TestExamplesYAMLFixtures(t *testing.T) {
	netPath := filepath.Join("..", "..", "examples", "network.yaml")
	devPath := filepath.Join("..", "..", "examples", "devices.yaml")

	netBytes, err := os.ReadFile(netPath)
	if err != nil {
		t.Fatalf("read network.yaml: %v", err)
	}
	var netFix struct {
		NetworkID string `yaml:"network_id"`
		Protocol  string `yaml:"protocol"`
		Nodes     []struct {
			ID         string `yaml:"id"`
			Name       string `yaml:"name"`
			Host       string `yaml:"host"`
			Controller bool   `yaml:"controller"`
			Enabled    bool   `yaml:"enabled"`
		} `yaml:"nodes"`
		Users []struct {
			ID   string         `yaml:"id"`
			Role model.UserRole `yaml:"role"`
		} `yaml:"users"`
		Routes []struct {
			ID             string `yaml:"id"`
			Name           string `yaml:"name"`
			ActiveRevision uint64 `yaml:"active_revision"`
			GrantedTo      []string `yaml:"granted_to"`
			Revisions      []struct {
				Revision uint64                   `yaml:"revision"`
				Relays   []string                 `yaml:"relays"`
				ExitID   string                   `yaml:"exit_id"`
				State    model.RouteRevisionState `yaml:"state"`
			} `yaml:"revisions"`
		} `yaml:"routes"`
		Observations []struct {
			Source      string                   `yaml:"source"`
			Destination string                   `yaml:"destination"`
			Channel     model.ObservationChannel `yaml:"channel"`
			TargetPort  uint16                   `yaml:"target_port"`
			Result      model.ObservationResult  `yaml:"result"`
		} `yaml:"observations"`
	}
	if err := yaml.Unmarshal(netBytes, &netFix); err != nil {
		t.Fatalf("parse network.yaml: %v", err)
	}

	ts := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	m := NewMachine(netFix.NetworkID, "owner")
	for _, u := range netFix.Users {
		_, err := m.Apply(mustCmd(t, netFix.NetworkID, "owner", "u-"+u.ID, 0, false, ts, CmdUpsertUser, UpsertUserPayload{
			User: model.User{UserID: u.ID, Role: u.Role, Enabled: true},
		}))
		if err != nil {
			t.Fatalf("upsert user %s: %v", u.ID, err)
		}
	}
	for _, n := range netFix.Nodes {
		_, err := m.Apply(mustCmd(t, netFix.NetworkID, "owner", "n-"+n.ID, 0, false, ts, CmdUpsertNode, UpsertNodePayload{
			Node: model.Node{
				NodeID:       n.ID,
				Label:        n.Name,
				Endpoints:    []string{n.Host},
				Enabled:      n.Enabled,
				Capabilities: model.NodeCapabilities{Relay: true, Exit: true, Controller: n.Controller},
				RaftVoter:    n.Controller,
			},
		}))
		if err != nil {
			t.Fatalf("upsert node %s: %v", n.ID, err)
		}
	}
	for _, r := range netFix.Routes {
		for _, rev := range r.Revisions {
			_, err := m.Apply(mustCmd(t, netFix.NetworkID, "owner", "r-"+r.ID+"-"+string(rune('0'+rev.Revision)), 0, false, ts, CmdSaveRoute, SaveRoutePayload{
				RouteID: r.ID,
				Name:    r.Name,
				Revision: model.RouteRevision{
					Relays:   rev.Relays,
					ExitID:   rev.ExitID,
					Protocol: netFix.Protocol,
					State:    rev.State,
				},
			}))
			if err != nil {
				t.Fatalf("save route %s rev %d: %v", r.ID, rev.Revision, err)
			}
		}
	}

	// Verify directed observations: relay-a->exit-a (unreachable) != exit-a->relay-a (available), and TTL expiry -> unknown.
	obsMap := make(map[model.ObservationKey]model.LinkObservation)
	for i, o := range netFix.Observations {
		lo := model.LinkObservation{
			Source:      o.Source,
			Destination: o.Destination,
			Channel:     o.Channel,
			Result:      o.Result,
			ObservedAt:  ts,
			TTL:         30 * time.Second,
			Sequence:    uint64(i + 1),
		}
		obsMap[lo.Key()] = lo
	}
	fwd := obsMap[model.ObservationKey{Source: "relay-a", Destination: "exit-a", Channel: model.ChannelUDP}]
	revObs := obsMap[model.ObservationKey{Source: "exit-a", Destination: "relay-a", Channel: model.ChannelUDP}]
	if fwd.EffectiveResult(ts.Add(5*time.Second)) != model.ObsUnreachable || revObs.EffectiveResult(ts.Add(5*time.Second)) != model.ObsAvailable {
		t.Fatalf("directed observations not preserved: fwd=%+v rev=%+v", fwd, revObs)
	}
	if fwd.EffectiveResult(ts.Add(31*time.Second)) != model.ObsUnknown {
		t.Fatal("expired observation did not become unknown")
	}

	// Validate examples/devices.yaml local bindings & shared Android policy.
	devBytes, err := os.ReadFile(devPath)
	if err != nil {
		t.Fatalf("read devices.yaml: %v", err)
	}
	var devFix struct {
		Devices []model.LocalDeviceConfig `yaml:"devices"`
	}
	if err := yaml.Unmarshal(devBytes, &devFix); err != nil {
		t.Fatalf("parse devices.yaml: %v", err)
	}
	if len(devFix.Devices) != 3 {
		t.Fatalf("expected 3 devices in devices.yaml, got %d", len(devFix.Devices))
	}
	for _, d := range devFix.Devices {
		if err := d.Validate(); err != nil {
			t.Fatalf("device %q failed validation: %v", d.DeviceID, err)
		}
	}
}
