//go:build linux

package awg

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"golang.org/x/sys/unix"
)

func defaultAWGDeviceBind(listenPort uint16) conn.Bind {
	if listenPort > 0 {
		return NewLinuxStickyBind()
	}
	return conn.NewDefaultBind()
}

// LinuxStickyBind implements amneziawg-go's conn.Bind for wildcard server/exit listeners on Linux,
// preserving the exact local IPv4/IPv6 header destination address (pi.Addr -> pi.Spec_dst) on replies.
//
// Upstream wireguard-go/amneziawg-go echoes the kernel's incoming in_pktinfo verbatim on sendmsg;
// on multi-IP Linux hosts where a secondary public IPv4 is configured as a /32 alias, the kernel's
// fib_compute_spec_dst populates incoming pi.Spec_dst with the primary /24 address instead of the /32
// alias, causing replies to egress from the wrong source IP. Copying incoming pi.Addr into outgoing
// pi.Spec_dst ensures replies always originate from the exact IP the client contacted without DNAT.
type LinuxStickyBind struct {
	mu     sync.Mutex
	ipv4   *net.UDPConn
	ipv6   *net.UDPConn
	fwmark uint32
}

var _ conn.Bind = (*LinuxStickyBind)(nil)

// NewLinuxStickyBind returns a Linux IP_PKTINFO/IPV6_PKTINFO-preserving conn.Bind.
func NewLinuxStickyBind() *LinuxStickyBind {
	return &LinuxStickyBind{}
}

func (b *LinuxStickyBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.ipv4 != nil || b.ipv6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	var tries int
again:
	port := int(uport)
	v4conn, actualPort, err := listenStickyUDP("udp4", port, b.fwmark)
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, 0, err
	}
	if v4conn != nil {
		port = actualPort
	}

	v6conn, actualPort6, err := listenStickyUDP("udp6", port, b.fwmark)
	if uport == 0 && errors.Is(err, syscall.EADDRINUSE) && tries < 50 {
		if v4conn != nil {
			_ = v4conn.Close()
		}
		tries++
		goto again
	}
	if err != nil && !errors.Is(err, syscall.EAFNOSUPPORT) && !errors.Is(err, syscall.EPROTONOSUPPORT) {
		// If IPv6 is disabled via sysctl (disable_ipv6=1), EADDRNOTAVAIL/EAFNOSUPPORT can occur; keep IPv4 working.
		if v4conn == nil {
			return nil, 0, err
		}
		v6conn = nil
	} else if v6conn != nil && port == 0 {
		port = actualPort6
	}

	var fns []conn.ReceiveFunc
	if v4conn != nil {
		b.ipv4 = v4conn
		fns = append(fns, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			return receiveStickyUDP(v4conn, packets, sizes, eps)
		})
	}
	if v6conn != nil {
		b.ipv6 = v6conn
		fns = append(fns, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			return receiveStickyUDP(v6conn, packets, sizes, eps)
		})
	}
	if len(fns) == 0 {
		return nil, 0, syscall.EAFNOSUPPORT
	}
	return fns, uint16(port), nil
}

func listenStickyUDP(network string, port int, fwmark uint32) (*net.UDPConn, int, error) {
	lc := net.ListenConfig{
		Control: func(netw, _ string, c syscall.RawConn) error {
			var opErr error
			_ = c.Control(func(fd uintptr) {
				if netw == "udp6" {
					opErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1)
					if opErr != nil {
						return
					}
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
				}
				if fwmark != 0 {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(fwmark))
				}
			})
			return opErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, ":"+strconv.Itoa(port))
	if err != nil {
		return nil, 0, err
	}
	uc := pc.(*net.UDPConn)
	ua, err := net.ResolveUDPAddr(uc.LocalAddr().Network(), uc.LocalAddr().String())
	if err != nil {
		_ = uc.Close()
		return nil, 0, err
	}
	return uc, ua.Port, nil
}

func receiveStickyUDP(uc *net.UDPConn, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	var oob [128]byte
	for {
		n, oobn, _, srcAddrPort, err := uc.ReadMsgUDPAddrPort(packets[0], oob[:])
		if err != nil {
			return 0, err
		}
		dst := netip.AddrPortFrom(srcAddrPort.Addr().Unmap(), srcAddrPort.Port())
		localSrc, ifIdx := parseStickyPktInfo(oob[:oobn])
		sizes[0] = n
		eps[0] = &linuxStickyEndpoint{
			dst:     dst,
			src:     localSrc,
			ifIndex: ifIdx,
		}
		return 1, nil
	}
}

func parseStickyPktInfo(oob []byte) (netip.Addr, uint32) {
	if len(oob) == 0 {
		return netip.Addr{}, 0
	}
	msgs, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.Addr{}, 0
	}
	for _, m := range msgs {
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(unix.Inet4Pktinfo{})) {
			pi := *(*unix.Inet4Pktinfo)(unsafe.Pointer(&m.Data[0]))
			ip := netip.AddrFrom4(pi.Addr)
			if !ip.IsValid() || ip.IsUnspecified() {
				ip = netip.AddrFrom4(pi.Spec_dst)
			}
			if ip.IsValid() && !ip.IsUnspecified() {
				return ip, uint32(pi.Ifindex)
			}
		}
		if m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= int(unsafe.Sizeof(unix.Inet6Pktinfo{})) {
			pi := *(*unix.Inet6Pktinfo)(unsafe.Pointer(&m.Data[0]))
			ip := netip.AddrFrom16(pi.Addr).Unmap()
			if ip.IsValid() && !ip.IsUnspecified() {
				return ip, pi.Ifindex
			}
		}
	}
	return netip.Addr{}, 0
}

func buildStickyPktInfoOOB(src netip.Addr, ifIndex uint32, scratch []byte) []byte {
	if !src.IsValid() || src.IsUnspecified() {
		return nil
	}
	addr := src.Unmap()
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
		pi.Ifindex = ifIndex
		return scratch[:space]
	}
	return nil
}

func (b *LinuxStickyBind) Close() error {
	b.mu.Lock()
	v4 := b.ipv4
	v6 := b.ipv6
	b.ipv4 = nil
	b.ipv6 = nil
	b.mu.Unlock()

	var err1, err2 error
	if v4 != nil {
		err1 = v4.Close()
	}
	if v6 != nil {
		err2 = v6.Close()
	}
	if err1 != nil {
		return err1
	}
	return err2
}

func (b *LinuxStickyBind) SetMark(mark uint32) error {
	b.mu.Lock()
	b.fwmark = mark
	v4 := b.ipv4
	v6 := b.ipv6
	b.mu.Unlock()

	setSockMark := func(uc *net.UDPConn) error {
		if uc == nil {
			return nil
		}
		rc, err := uc.SyscallConn()
		if err != nil {
			return err
		}
		var opErr error
		if cerr := rc.Control(func(fd uintptr) {
			opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); cerr != nil {
			return cerr
		}
		return opErr
	}
	if err := setSockMark(v4); err != nil {
		return err
	}
	return setSockMark(v6)
}

func (b *LinuxStickyBind) Send(bufs [][]byte, endpoint conn.Endpoint) error {
	var dst netip.AddrPort
	var src netip.Addr
	var ifIdx uint32
	if sep, ok := endpoint.(*linuxStickyEndpoint); ok {
		dst = sep.dst
		src = sep.src
		ifIdx = sep.ifIndex
	} else {
		ap, err := netip.ParseAddrPort(endpoint.DstToString())
		if err != nil {
			return conn.ErrWrongEndpointType
		}
		dst = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}

	b.mu.Lock()
	uc := b.ipv4
	if dst.Addr().Is6() {
		uc = b.ipv6
	}
	b.mu.Unlock()
	if uc == nil {
		return syscall.EAFNOSUPPORT
	}

	var scratch [128]byte
	oob := buildStickyPktInfoOOB(src, ifIdx, scratch[:])
	for _, buf := range bufs {
		if len(oob) > 0 {
			if _, _, err := uc.WriteMsgUDPAddrPort(buf, oob, dst); err == nil {
				continue
			}
		}
		if _, err := uc.WriteToUDPAddrPort(buf, dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *LinuxStickyBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &linuxStickyEndpoint{
		dst: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()),
	}, nil
}

func (b *LinuxStickyBind) BatchSize() int { return 1 }

type linuxStickyEndpoint struct {
	dst     netip.AddrPort
	src     netip.Addr
	ifIndex uint32
}

func (e *linuxStickyEndpoint) ClearSrc() {
	e.src = netip.Addr{}
	e.ifIndex = 0
}

func (e *linuxStickyEndpoint) SrcToString() string {
	if !e.src.IsValid() {
		return ""
	}
	return e.src.String()
}

func (e *linuxStickyEndpoint) DstToString() string { return e.dst.String() }

func (e *linuxStickyEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}

func (e *linuxStickyEndpoint) DstIP() netip.Addr { return e.dst.Addr() }
func (e *linuxStickyEndpoint) SrcIP() netip.Addr { return e.src }
