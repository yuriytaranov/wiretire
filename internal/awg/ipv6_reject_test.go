package awg

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

type fakePacketTUN struct {
	mu      sync.Mutex
	inPkts  [][]byte
	outPkts [][]byte
	events  chan tun.Event
}

func newFakePacketTUN(in ...[]byte) *fakePacketTUN {
	return &fakePacketTUN{
		inPkts: in,
		events: make(chan tun.Event),
	}
}

func (f *fakePacketTUN) File() *os.File          { return nil }
func (f *fakePacketTUN) MTU() (int, error)       { return 1280, nil }
func (f *fakePacketTUN) Name() (string, error)   { return "tun-test0", nil }
func (f *fakePacketTUN) Events() <-chan tun.Event { return f.events }
func (f *fakePacketTUN) Close() error            { close(f.events); return nil }
func (f *fakePacketTUN) BatchSize() int          { return 1 }

func (f *fakePacketTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.inPkts) == 0 {
		return 0, os.ErrClosed
	}
	pkt := f.inPkts[0]
	f.inPkts = f.inPkts[1:]
	copy(bufs[0][offset:], pkt)
	sizes[0] = len(pkt)
	return 1, nil
}

func (f *fakePacketTUN) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if offset < 16 {
		// Guard against missing virtioNetHdr / transport headroom before offset.
		return 0, os.ErrInvalid
	}
	for _, b := range bufs {
		cp := append([]byte(nil), b[offset:]...)
		f.outPkts = append(f.outPkts, cp)
	}
	return len(bufs), nil
}

func makeTestIPv6Packet(srcStr, dstStr string, nextHdr byte, payload []byte) []byte {
	src := netip.MustParseAddr(srcStr).As16()
	dst := netip.MustParseAddr(dstStr).As16()
	pkt := make([]byte, 40+len(payload))
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	pkt[6] = nextHdr
	pkt[7] = 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	copy(pkt[40:], payload)
	return pkt
}

func TestIPv6RejectingTUN_SynthesizesICMPv6AdminProhibitedAndPassesIPv4(t *testing.T) {
	// 1. Outbound TCPv6 SYN from fd00:7774::2 -> 2001:db8::443 (must be rejected with ICMPv6 Type 1 Code 1)
	tcpSyn := make([]byte, 20)
	binary.BigEndian.PutUint16(tcpSyn[0:2], 52500)
	binary.BigEndian.PutUint16(tcpSyn[2:4], 443)
	tcpSyn[12] = 0x50
	tcpSyn[13] = 0x02 // SYN
	ipv6SynPkt := makeTestIPv6Packet("fd00:7774::2", "2001:db8::1", 6, tcpSyn)

	// 2. Multicast Router Solicitation fe80::1 -> ff02::2 (must be dropped silently with NO ICMPv6 error!)
	rsPkt := makeTestIPv6Packet("fe80::1", "ff02::2", 58, []byte{133, 0, 0, 0, 0, 0, 0, 0})

	// 3. Inbound/looped ICMPv6 error Type 1 Code 1 (must NEVER trigger another ICMPv6 error!)
	icmpErrPkt := makeTestIPv6Packet("fd00:7774::2", "2001:db8::1", 58, []byte{1, 1, 0, 0, 0, 0, 0, 0})

	// 4. Normal IPv4 packet (must pass straight through to amneziawg-go!)
	ipv4Pkt := make([]byte, 28)
	ipv4Pkt[0] = 0x45
	binary.BigEndian.PutUint16(ipv4Pkt[2:4], 28)

	ft := newFakePacketTUN(ipv6SynPkt, rsPkt, icmpErrPkt, ipv4Pkt)
	wrapped := wrapIPv6RejectingTUN(ft)

	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	n, err := wrapped.Read(bufs, sizes, 32)
	if err != nil || n != 1 || sizes[0] != len(ipv4Pkt) {
		t.Fatalf("expected Read to filter all 3 IPv6 packets and return the IPv4 packet: n=%d sz=%d err=%v", n, sizes[0], err)
	}
	if (bufs[0][32] >> 4) != 4 {
		t.Fatalf("expected IPv4 packet, got version %d", bufs[0][32]>>4)
	}

	// Verify exactly ONE ICMPv6 Destination Unreachable (Code 1) reply was written back to TUN (for tcpSyn only).
	if len(ft.outPkts) != 1 {
		t.Fatalf("expected exactly 1 ICMPv6 reply written to TUN, got %d", len(ft.outPkts))
	}
	reply := ft.outPkts[0]
	if len(reply) != 40+8+len(ipv6SynPkt) {
		t.Fatalf("unexpected ICMPv6 reply length %d", len(reply))
	}
	if (reply[0]>>4) != 6 || reply[6] != 58 {
		t.Fatalf("expected IPv6/ICMPv6 header, got v=%d nh=%d", reply[0]>>4, reply[6])
	}
	dstAddr, _ := netip.AddrFromSlice(reply[24:40])
	if dstAddr != netip.MustParseAddr("fd00:7774::2") {
		t.Fatalf("expected ICMPv6 reply destination fd00:7774::2, got %s", dstAddr)
	}
	icmpBody := reply[40:]
	if icmpBody[0] != 1 || icmpBody[1] != 1 {
		t.Fatalf("expected ICMPv6 Type=1 Code=1, got type=%d code=%d", icmpBody[0], icmpBody[1])
	}
	// Checksum verification over received ICMPv6 message (including checksum field) must yield 0.
	if rem := icmpv6Checksum(reply[8:24], reply[24:40], icmpBody); rem != 0 {
		t.Fatalf("invalid ICMPv6 checksum: remainder=0x%04x", rem)
	}
}
