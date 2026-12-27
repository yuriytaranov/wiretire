//go:build linux

package relay

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const pktinfoOOBSize = 128

// pktinfoSticky stores the exact local server IP (and interface index for IPv6) on which a
// client's UDP datagram arrived so wildcard (0.0.0.0 / [::]) relays always reply from that same IP.
type pktinfoSticky struct {
	addr    netip.Addr
	ifIndex uint32
}

func enableUDPPktInfo(conn *net.UDPConn) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var enabled bool
	_ = raw.Control(func(fd uintptr) {
		if unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1) == nil {
			enabled = true
		}
		if unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1) == nil {
			enabled = true
		}
	})
	return enabled
}

func readUDPWithPktInfo(conn *net.UDPConn, pktinfoEnabled bool, buf, oob []byte) (int, netip.AddrPort, pktinfoSticky, error) {
	if !pktinfoEnabled {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		return n, src, pktinfoSticky{}, err
	}
	n, oobn, _, src, err := conn.ReadMsgUDPAddrPort(buf, oob)
	if err != nil {
		return n, src, pktinfoSticky{}, err
	}
	return n, src, parsePktInfoOOB(oob[:oobn]), nil
}

func parsePktInfoOOB(oob []byte) pktinfoSticky {
	if len(oob) == 0 {
		return pktinfoSticky{}
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return pktinfoSticky{}
	}
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(unix.Inet4Pktinfo{})) {
			pi := *(*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			// Header destination IP (ipi_addr) is the exact local IPv4 alias the client targeted.
			ip := netip.AddrFrom4(pi.Addr)
			if !ip.IsValid() || ip.IsUnspecified() {
				ip = netip.AddrFrom4(pi.Spec_dst)
			}
			if ip.IsValid() && !ip.IsUnspecified() {
				return pktinfoSticky{addr: ip}
			}
		}
		if m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(unix.Inet6Pktinfo{})) {
			pi := *(*unix.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			ip := netip.AddrFrom16(pi.Addr).Unmap()
			if ip.IsValid() && !ip.IsUnspecified() {
				return pktinfoSticky{addr: ip, ifIndex: pi.Ifindex}
			}
		}
	}
	return pktinfoSticky{}
}

func writeUDPWithPktInfo(conn *net.UDPConn, pktinfoEnabled bool, payload []byte, dst netip.AddrPort, sticky pktinfoSticky, oobScratch []byte) (int, error) {
	if !pktinfoEnabled || !sticky.addr.IsValid() || sticky.addr.IsUnspecified() {
		return conn.WriteToUDPAddrPort(payload, dst)
	}
	oob := buildPktInfoOOB(sticky, oobScratch)
	if len(oob) == 0 {
		return conn.WriteToUDPAddrPort(payload, dst)
	}
	n, _, err := conn.WriteMsgUDPAddrPort(payload, oob, dst)
	if err != nil {
		// Graceful fallback if local alias IP changed while mapping was live.
		return conn.WriteToUDPAddrPort(payload, dst)
	}
	return n, nil
}

func buildPktInfoOOB(sticky pktinfoSticky, scratch []byte) []byte {
	addr := sticky.addr.Unmap()
	if addr.Is4() {
		const dataLen = int(unsafe.Sizeof(unix.Inet4Pktinfo{}))
		space := unix.CmsgSpace(dataLen)
		if len(scratch) < space {
			scratch = make([]byte, space)
		} else {
			clear(scratch[:space])
		}
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&scratch[0]))
		hdr.Level = unix.IPPROTO_IP
		hdr.Type = unix.IP_PKTINFO
		hdr.SetLen(unix.CmsgLen(dataLen))
		pi := (*unix.Inet4Pktinfo)(unsafe.Pointer(&scratch[unix.CmsgLen(0)]))
		pi.Spec_dst = addr.As4()
		return scratch[:space]
	}
	if addr.Is6() {
		const dataLen = int(unsafe.Sizeof(unix.Inet6Pktinfo{}))
		space := unix.CmsgSpace(dataLen)
		if len(scratch) < space {
			scratch = make([]byte, space)
		} else {
			clear(scratch[:space])
		}
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&scratch[0]))
		hdr.Level = unix.IPPROTO_IPV6
		hdr.Type = unix.IPV6_PKTINFO
		hdr.SetLen(unix.CmsgLen(dataLen))
		pi := (*unix.Inet6Pktinfo)(unsafe.Pointer(&scratch[unix.CmsgLen(0)]))
		pi.Addr = addr.As16()
		pi.Ifindex = sticky.ifIndex
		return scratch[:space]
	}
	return nil
}
