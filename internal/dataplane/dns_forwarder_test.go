package dataplane

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"wiretire/internal/socks5"
	"wiretire/internal/testsvc"
)

type stdDialer struct{}

func (stdDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func TestExitDNSForwarder_ForwardsAuthorizedSubnet(t *testing.T) {
	upstream, err := testsvc.StartDNSServer("127.0.0.1:0", map[string][]netip.Addr{
		"pilot-exit.wiretire.test": {netip.MustParseAddr("198.51.100.77")},
	})
	if err != nil {
		t.Fatalf("StartDNSServer: %v", err)
	}
	defer upstream.Close()

	// Bind on ephemeral loopback port (port 53 requires root; test the forwarding engine on :0).
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	fwd := &exitDNSForwarder{
		pc:        pc,
		upstreams: []string{upstream.Addr()},
		allowed:   netip.MustParsePrefix("127.0.0.0/8"),
		ctx:       ctx,
		cancel:    cancel,
	}
	fwd.wg.Add(1)
	go fwd.serveLoop()
	defer fwd.Close()

	qCtx, qCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer qCancel()
	ip, err := socks5.ResolveAInTunnel(qCtx, stdDialer{}, pc.LocalAddr().String(), "pilot-exit.wiretire.test")
	if err != nil {
		t.Fatalf("ResolveAInTunnel via exitDNSForwarder: %v", err)
	}
	if ip.String() != "198.51.100.77" {
		t.Fatalf("unexpected resolved IP: got %s, want 198.51.100.77", ip)
	}
}
