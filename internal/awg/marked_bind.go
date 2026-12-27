package awg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// MarkedUDPFactory allocates a UDP socket (e.g., via privileged syshelper SCM_RIGHTS
// with SO_MARK=0x5754 and SO_BINDTODEVICE set to the current physical underlay interface).
type MarkedUDPFactory func() (*net.UDPConn, error)

// MarkedUDPBind implements amneziawg-go's conn.Bind using a helper-provisioned marked UDP socket
// so unprivileged WireTire tunnels (both System VPN and independent SOCKS5) route their outer
// AWG transport directly over the physical underlay interface without nesting inside the TUN.
// It also supports live Rebind() when the underlying physical network interface changes.
type MarkedUDPBind struct {
	factory MarkedUDPFactory

	mu     sync.Mutex
	pc     *net.UDPConn
	port   uint16
	closed bool
	// generation bumps on Rebind so recvLoop seamlessly switches to the newly bound socket
	// without causing amneziawg-go to treat a controlled rebind as permanent bind closure.
	rebindCh chan struct{}
}

var _ conn.Bind = (*MarkedUDPBind)(nil)

// NewMarkedUDPBind creates a conn.Bind backed by factory.
func NewMarkedUDPBind(factory MarkedUDPFactory) *MarkedUDPBind {
	return &MarkedUDPBind{
		factory:  factory,
		rebindCh: make(chan struct{}, 4),
	}
}

func (b *MarkedUDPBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pc != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	pc, err := b.factory()
	if err != nil {
		return nil, 0, fmt.Errorf("allocate marked UDP socket: %w", err)
	}
	var port uint16
	if ua, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(ua.Port)
	}
	b.pc = pc
	b.port = port
	b.closed = false
	return []conn.ReceiveFunc{b.receiveIPv4}, port, nil
}

// Rebind replaces the underlying marked UDP socket (for example after underlay interface switch eth0 -> eth1)
// without tearing down the amneziawg-go device or switching routes.
func (b *MarkedUDPBind) Rebind() error {
	newPC, err := b.factory()
	if err != nil {
		return fmt.Errorf("rebind marked UDP socket: %w", err)
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = newPC.Close()
		return net.ErrClosed
	}
	oldPC := b.pc
	b.pc = newPC
	if ua, ok := newPC.LocalAddr().(*net.UDPAddr); ok {
		b.port = uint16(ua.Port)
	}
	b.mu.Unlock()

	if oldPC != nil {
		_ = oldPC.Close()
	}
	select {
	case b.rebindCh <- struct{}{}:
	default:
	}
	return nil
}

// LocalPort returns the currently bound local UDP port of the marked socket.
func (b *MarkedUDPBind) LocalPort() uint16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.port
}

func (b *MarkedUDPBind) receiveIPv4(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return 0, net.ErrClosed
		}
		pc := b.pc
		b.mu.Unlock()
		if pc == nil {
			return 0, net.ErrClosed
		}

		n, addrPort, err := pc.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			b.mu.Lock()
			closed := b.closed
			swapped := b.pc != pc
			b.mu.Unlock()
			if closed {
				return 0, net.ErrClosed
			}
			if swapped {
				// Socket was intentionally swapped by Rebind(); continue reading on the new socket!
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			// On Windows WinSock, unconnected UDP sockets can surface transient ICMP Port Unreachable
			// as WSAECONNRESET / ECONNREFUSED where net.Error.Temporary() is false; ignore and keep receiving
			// so amneziawg-go's RoutineReceiveIncoming never exits permanently on transient NAT/ICMP resets.
			if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
				strings.Contains(strings.ToLower(err.Error()), "forcibly closed by the remote host") {
				continue
			}
			return 0, err
		}
		sizes[0] = n
		eps[0] = &markedEndpoint{dst: addrPort}
		return 1, nil
	}
}

func (b *MarkedUDPBind) Close() error {
	b.mu.Lock()
	b.closed = true
	pc := b.pc
	b.pc = nil
	b.mu.Unlock()
	if pc != nil {
		return pc.Close()
	}
	return nil
}

// SetMark is a no-op because SO_MARK is already applied by the privileged syshelper before FD handoff.
func (b *MarkedUDPBind) SetMark(_ uint32) error { return nil }

func (b *MarkedUDPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	mep, ok := ep.(*markedEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	if b.closed || b.pc == nil {
		b.mu.Unlock()
		return net.ErrClosed
	}
	pc := b.pc
	b.mu.Unlock()

	for _, buf := range bufs {
		if _, err := pc.WriteToUDPAddrPort(buf, mep.dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *MarkedUDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &markedEndpoint{dst: ap}, nil
}

func (b *MarkedUDPBind) BatchSize() int { return 1 }

type markedEndpoint struct {
	dst netip.AddrPort
}

func (e *markedEndpoint) ClearSrc()           {}
func (e *markedEndpoint) SrcToString() string { return "" }
func (e *markedEndpoint) DstToString() string { return e.dst.String() }
func (e *markedEndpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}
func (e *markedEndpoint) DstIP() netip.Addr { return e.dst.Addr() }
func (e *markedEndpoint) SrcIP() netip.Addr { return netip.Addr{} }
