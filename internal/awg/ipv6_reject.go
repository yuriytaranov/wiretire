package awg

import (
	"bytes"
	"encoding/binary"
	"os"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

const (
	ipv6HeaderLen          = 40
	icmpv6HeaderLen        = 8
	ipv6MinMTU             = 1280
	icmpv6Proto            = 58
	icmpv6DestUnreachType  = 1
	icmpv6AdminProhibCode  = 1 // fatal=1 in Linux icmpv6_err_convert -> aborts TCP_SYN_SENT immediately
	tunWriteHeadroomOffset = 32
)

var (
	tunIPv6CaptureGateway    = [16]byte{0xfd, 0x00, 0x77, 0x74, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	tunIPv6CaptureGatewayAlt = [16]byte{0xfd, 0x00, 0x77, 0x74, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe}
	ipv6Unspecified          = [16]byte{}
)

// ipv6RejectingTUN wraps a tun.Device on IPv4-only VPN tunnels where ::/0 is captured into TUN
// to prevent IPv6 leaks. Instead of passing IPv6 packets to amneziawg-go (which silently drops
// them when AllowedIPs is 0.0.0.0/0, leaving client TCPv6 SYN_SENT sockets hanging for 15-60s),
// it drops IPv6 packets immediately and synthesizes an RFC 4443 ICMPv6 Destination Unreachable
// (Code 1: Administratively Prohibited) reply back into the TUN so the OS kernel immediately
// fails AF_INET6 connects in <1ms and falls back to IPv4.
type ipv6RejectingTUN struct {
	inner   tun.Device
	writeMu sync.Mutex
}

func wrapIPv6RejectingTUN(inner tun.Device) tun.Device {
	if inner == nil {
		return nil
	}
	return &ipv6RejectingTUN{inner: inner}
}

func (w *ipv6RejectingTUN) File() *os.File         { return w.inner.File() }
func (w *ipv6RejectingTUN) MTU() (int, error)      { return w.inner.MTU() }
func (w *ipv6RejectingTUN) Name() (string, error)  { return w.inner.Name() }
func (w *ipv6RejectingTUN) Events() <-chan tun.Event { return w.inner.Events() }
func (w *ipv6RejectingTUN) Close() error           { return w.inner.Close() }
func (w *ipv6RejectingTUN) BatchSize() int         { return w.inner.BatchSize() }

func (w *ipv6RejectingTUN) Write(bufs [][]byte, offset int) (int, error) {
	return w.inner.Write(bufs, offset)
}

func (w *ipv6RejectingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := w.inner.Read(bufs, sizes, offset)
		kept := 0
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz <= 0 || offset+sz > len(bufs[i]) {
				continue
			}
			pkt := bufs[i][offset : offset+sz]
			if (pkt[0] >> 4) == 6 {
				if reply, ok := buildICMPv6AdminProhibited(pkt); ok {
					w.writeICMPv6Reply(reply)
				}
				continue
			}
			if kept != i {
				copy(bufs[kept][offset:offset+sz], pkt)
			}
			sizes[kept] = sz
			kept++
		}
		if kept > 0 || err != nil {
			return kept, err
		}
	}
}

func (w *ipv6RejectingTUN) writeICMPv6Reply(ipv6Pkt []byte) {
	buf := make([]byte, tunWriteHeadroomOffset+len(ipv6Pkt))
	copy(buf[tunWriteHeadroomOffset:], ipv6Pkt)
	w.writeMu.Lock()
	_, _ = w.inner.Write([][]byte{buf}, tunWriteHeadroomOffset)
	w.writeMu.Unlock()
}

// buildICMPv6AdminProhibited constructs an RFC 4443 ICMPv6 Type 1 Code 1 reply for a captured
// outbound IPv6 packet, or returns false if RFC 4443 §2.4(e) forbids generating an error reply.
func buildICMPv6AdminProhibited(orig []byte) ([]byte, bool) {
	if len(orig) < ipv6HeaderLen || (orig[0]>>4) != 6 {
		return nil, false
	}
	origSrc := orig[8:24]
	origDst := orig[24:40]

	// RFC 4443 §2.4(e): never reply to multicast destination, unspecified source/dest,
	// multicast source, or link-local source (RS/NS/ND traffic).
	if origDst[0] == 0xff || bytes.Equal(origDst, ipv6Unspecified[:]) {
		return nil, false
	}
	if origSrc[0] == 0xff || bytes.Equal(origSrc, ipv6Unspecified[:]) {
		return nil, false
	}
	if origSrc[0] == 0xfe && (origSrc[1]&0xc0) == 0x80 {
		return nil, false
	}

	// Walk standard IPv6 extension headers to inspect upper-layer protocol & non-initial fragments.
	nextHdr := orig[6]
	pos := ipv6HeaderLen
	for {
		switch nextHdr {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if pos+2 > len(orig) {
				return nil, false
			}
			extLen := (int(orig[pos+1]) + 1) * 8
			if pos+extLen > len(orig) {
				return nil, false
			}
			nextHdr = orig[pos]
			pos += extLen
			continue
		case 44: // Fragment header (8 bytes)
			if pos+8 > len(orig) {
				return nil, false
			}
			fragOff := binary.BigEndian.Uint16(orig[pos+2:pos+4]) & 0xfff8
			if fragOff != 0 {
				// RFC 4443 §2.4(e.4): never send ICMPv6 error for non-initial fragment.
				return nil, false
			}
			nextHdr = orig[pos]
			pos += 8
			continue
		}
		break
	}

	// RFC 4443 §2.4(e.1/e.2): never send ICMPv6 error in response to an ICMPv6 error (<128)
	// or ND redirect (137).
	if nextHdr == icmpv6Proto {
		if pos+1 > len(orig) {
			return nil, false
		}
		icmpType := orig[pos]
		if icmpType < 128 || icmpType == 137 {
			return nil, false
		}
	}

	gw := tunIPv6CaptureGateway
	if bytes.Equal(origSrc, gw[:]) {
		gw = tunIPv6CaptureGatewayAlt
	}

	maxQuoted := ipv6MinMTU - ipv6HeaderLen - icmpv6HeaderLen
	quotedLen := len(orig)
	if quotedLen > maxQuoted {
		quotedLen = maxQuoted
	}
	icmpLen := icmpv6HeaderLen + quotedLen
	out := make([]byte, ipv6HeaderLen+icmpLen)

	// IPv6 header
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(icmpLen))
	out[6] = icmpv6Proto
	out[7] = 64
	copy(out[8:24], gw[:])
	copy(out[24:40], origSrc)

	// ICMPv6 Destination Unreachable (Type=1, Code=1 Administratively Prohibited)
	icmp := out[ipv6HeaderLen:]
	icmp[0] = icmpv6DestUnreachType
	icmp[1] = icmpv6AdminProhibCode
	// icmp[2:4] checksum filled below; icmp[4:8] unused = 0
	copy(icmp[icmpv6HeaderLen:], orig[:quotedLen])

	csum := icmpv6Checksum(out[8:24], out[24:40], icmp)
	binary.BigEndian.PutUint16(icmp[2:4], csum)
	return out, true
}

func icmpv6Checksum(src, dst, icmp []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	icmpLen := uint32(len(icmp))
	sum += (icmpLen >> 16) + (icmpLen & 0xffff)
	sum += uint32(icmpv6Proto)

	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	if len(icmp)%2 == 1 {
		sum += uint32(icmp[len(icmp)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
