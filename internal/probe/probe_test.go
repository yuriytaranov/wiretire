package probe

import (
	"net"
	"testing"
	"time"
)

func TestProbeTrackerAndNonEchoingListener(t *testing.T) {
	tr := NewTracker(nil)
	lis, err := StartListener("127.0.0.1:0", tr)
	if err != nil {
		t.Fatalf("StartListener: %v", err)
	}
	defer lis.Close()

	nonce, err := GenerateNonce()
	if err != nil {
		t.Fatalf("GenerateNonce: %v", err)
	}
	if err := tr.Register(nonce, "relay-a", lis.Port(), 5*time.Second); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Before sending: received must be false.
	rec, _, _, found := tr.Check(nonce, "relay-a")
	if !found || rec {
		t.Fatalf("expected found=true received=false before send, got found=%v rec=%v", found, rec)
	}

	// Another node cannot query relay-a's nonce.
	if _, _, _, f2 := tr.Check(nonce, "relay-b"); f2 {
		t.Fatal("foreign node should not be allowed to check another node's probe nonce")
	}

	// Send one-way probe and verify zero UDP echo is ever sent back!
	raddr, _ := net.ResolveUDPAddr("udp", lis.Addr().String())
	c, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer c.Close()
	pkt, err := BuildPacket(nonce)
	if err != nil {
		t.Fatalf("BuildPacket: %v", err)
	}
	if _, err := c.Write(pkt); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Verify listener sends NO echo reply.
	_ = c.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	buf := make([]byte, 64)
	if n, err := c.Read(buf); err == nil && n > 0 {
		t.Fatalf("probe listener illegally echoed %d bytes!", n)
	}

	// Receipt must now be confirmed for relay-a.
	rec, recAt, src, found := tr.Check(nonce, "relay-a")
	if !found || !rec || recAt.IsZero() || src == "" {
		t.Fatalf("expected receipt confirmed, got found=%v rec=%v at=%v src=%q", found, rec, recAt, src)
	}
}
