package store

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/raft"

	"wiretire/internal/model"
	"wiretire/internal/pki"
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

type staticRaftTLSProvider struct {
	netID string
	id    string
	cert  tls.Certificate
	roots []string
	nodes map[string]model.Node
	now   time.Time
}

func (p *staticRaftTLSProvider) NetworkID() string                       { return p.netID }
func (p *staticRaftTLSProvider) NodeID() string                          { return p.id }
func (p *staticRaftTLSProvider) NodeTLSKeyPair() (tls.Certificate, bool) { return p.cert, true }
func (p *staticRaftTLSProvider) TrustRootsPEM() []string                 { return p.roots }
func (p *staticRaftTLSProvider) AllowedNodes() (map[string]model.Node, bool) {
	return p.nodes, true
}
func (p *staticRaftTLSProvider) Now() time.Time { return p.now }

func TestMTLSStreamLayer_StalledHandshakesDoNotBlockHealthyPeers(t *testing.T) {
	now := time.Now().UTC()
	ca, err := pki.NewCA("raft-hol-net", now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	makeNodeCert := func(nodeID string) (tls.Certificate, string) {
		pub, priv, gerr := pki.GenerateKeyPair()
		if gerr != nil {
			t.Fatal(gerr)
		}
		certPEM, _, serr := ca.SignNodeKey(pub, nodeID, nil, []net.IP{net.ParseIP("127.0.0.1")}, now, 24*time.Hour)
		if serr != nil {
			t.Fatal(serr)
		}
		keyPEM, _ := pki.MarshalPrivateKeyPEM(priv)
		pair, xerr := tls.X509KeyPair(certPEM, keyPEM)
		if xerr != nil {
			t.Fatal(xerr)
		}
		fp, _ := pki.FingerprintPublicKey(pub)
		return pair, fp
	}

	certA, fpA := makeNodeCert("relay-a")
	certB, fpB := makeNodeCert("relay-b")
	nodes := map[string]model.Node{
		"relay-a": {NodeID: "relay-a", IdentityRef: fpA, Enabled: true},
		"relay-b": {NodeID: "relay-b", IdentityRef: fpB, Enabled: true},
	}
	roots := []string{string(ca.CertPEM)}

	layerA, err := NewMTLSStreamLayer("127.0.0.1:0", "", &staticRaftTLSProvider{
		netID: "raft-hol-net", id: "relay-a", cert: certA, roots: roots, nodes: nodes, now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer layerA.Close()

	layerB, err := NewMTLSStreamLayer("127.0.0.1:0", "", &staticRaftTLSProvider{
		netID: "raft-hol-net", id: "relay-b", cert: certB, roots: roots, nodes: nodes, now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer layerB.Close()

	// Open 10 stalled TCP connections to layerA that send partial bytes and freeze mid-handshake.
	var stalled []net.Conn
	for i := 0; i < 10; i++ {
		c, derr := net.Dial("tcp", layerA.Addr().String())
		if derr != nil {
			t.Fatal(derr)
		}
		_, _ = c.Write([]byte{0x16, 0x03, 0x01})
		stalled = append(stalled, c)
	}
	defer func() {
		for _, c := range stalled {
			_ = c.Close()
		}
	}()

	// Healthy peer relay-b must still complete its mTLS handshake and be returned by Accept() immediately (< 1s, not 50s!).
	acceptedCh := make(chan net.Conn, 1)
	go func() {
		conn, aerr := layerA.Accept()
		if aerr == nil {
			acceptedCh <- conn
		}
	}()

	start := time.Now()
	clientConn, err := layerB.Dial(raft.ServerAddress(layerA.Addr().String()), 1*time.Second)
	if err != nil {
		t.Fatalf("healthy peer Dial blocked behind stalled handshakes: %v", err)
	}
	defer clientConn.Close()

	select {
	case srvConn := <-acceptedCh:
		_ = srvConn.Close()
	case <-time.After(1 * time.Second):
		t.Fatal("Accept() was head-of-line blocked by stalled TLS handshakes")
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("healthy handshake took too long (%s)", elapsed)
	}

	// Close() must abort remaining stalled handshakes promptly.
	closeStart := time.Now()
	if err := layerA.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(closeStart); elapsed > 500*time.Millisecond {
		t.Fatalf("Close() hung on stalled handshakes (%s)", elapsed)
	}
}
