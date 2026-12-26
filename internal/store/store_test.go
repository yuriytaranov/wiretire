package store

import (
	"context"
	"testing"
	"time"

	"wiretire/internal/model"
	"wiretire/internal/state"
)

func TestSingleNodeStorePersistenceAndCompaction(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 24, 15, 30, 0, 0, time.UTC)

	st, err := OpenSingleNodeStore(dir, "net-persist")
	if err != nil {
		t.Fatalf("OpenSingleNodeStore: %v", err)
	}

	subCtx, cancelSub := context.WithCancel(context.Background())
	defer cancelSub()
	events, unsub := st.Subscribe(subCtx)
	defer unsub()

	bootCmd, err := state.MakeCommand("net-persist", state.SystemActorBootstrap, "boot-1", 0, true, now, state.CmdBootstrapNetwork, state.BootstrapNetworkPayload{
		TrustRootPEM: "-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n",
		Owner:        model.User{UserID: "owner", Role: model.RoleOwner, Enabled: true},
		OwnerDevice:  model.Device{DeviceID: "desktop-1", UserID: "owner", PublicIdentity: "fp-owner-1", ExpiresAt: now.Add(24 * time.Hour), State: model.DeviceActive},
		InitialNode:  model.Node{NodeID: "relay-a", Label: "Узел A", Endpoints: []string{"127.0.0.1:7443"}, Enabled: true, Capabilities: model.NodeCapabilities{Relay: true, Exit: true, Controller: true}, IdentityRef: "fp-node-1", RaftVoter: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.Apply(context.Background(), bootCmd)
	if err != nil || res.CommittedRevision != 1 {
		t.Fatalf("Apply bootstrap: res=%+v err=%v", res, err)
	}

	select {
	case ev := <-events:
		if ev.ConfigRevision != 1 || ev.CommandType != state.CmdBootstrapNetwork {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for store event")
	}

	// Add an invite and compact.
	invCmd, err := state.MakeCommand("net-persist", "owner", "inv-req-1", 1, true, now.Add(time.Second), state.CmdCreateInvite, state.CreateInvitePayload{
		Invite: model.Invite{
			InviteID:        "inv-1",
			Kind:            model.InviteDevice,
			TargetUserID:    "owner",
			TokenHashSHA256: "abc123hash",
			ExpiresAt:       now.Add(5 * time.Minute),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Apply(context.Background(), invCmd); err != nil {
		t.Fatalf("Apply invite: %v", err)
	}
	if err := st.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}

	// Add one more command AFTER compaction (WAL tail).
	userCmd, err := state.MakeCommand("net-persist", "owner", "u-guest", 2, true, now.Add(2*time.Second), state.CmdUpsertUser, state.UpsertUserPayload{
		User: model.User{UserID: "guest", Role: model.RoleUser, Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Apply(context.Background(), userCmd); err != nil {
		t.Fatalf("Apply user: %v", err)
	}

	snapBefore, err := st.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen from disk and verify exact state & dedup preservation.
	st2, err := OpenSingleNodeStore(dir, "net-persist")
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	if st2.ConfigRevision() != 3 {
		t.Fatalf("expected revision 3 after restart, got %d", st2.ConfigRevision())
	}
	snapAfter, err := st2.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if string(snapBefore) != string(snapAfter) {
		t.Fatalf("snapshot mismatch after restart!\nbefore=%s\nafter=%s", snapBefore, snapAfter)
	}

	// Re-applying already committed command after restart must deduplicate.
	resDup, err := st2.Apply(context.Background(), userCmd)
	if err != nil || !resDup.Deduplicated || resDup.CommittedRevision != 3 {
		t.Fatalf("expected deduplicated replay after restart, got res=%+v err=%v", resDup, err)
	}
}
