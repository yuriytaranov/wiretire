package socks5

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	socksVersion5 = 0x05

	authNoAuth       = 0x00
	authNoAcceptable = 0xFF

	cmdConnect      = 0x01
	cmdBind         = 0x02
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded            = 0x00
	repGeneralFailure       = 0x01
	repNetworkUnreachable   = 0x03
	repHostUnreachable      = 0x04
	repConnectionRefused    = 0x05
	repCommandNotSupported  = 0x07
	repAddrTypeNotSupported = 0x08
)

// TunnelDialer abstracts the isolated userspace IP stack of ONE AmneziaWG tunnel (e.g. *netstack.Net).
// It MUST NEVER fall back to the host OS network stack or OS DNS resolver.
type TunnelDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Config configures a loopback-only SOCKS5 proxy bound to a single WireTire route tunnel.
type Config struct {
	ListenAddr       string // MUST be loopback (e.g. "127.0.0.1:1081")
	DialTimeout      time.Duration
	DNSTimeout       time.Duration
	IdleTimeout      time.Duration
	HalfCloseTimeout time.Duration // max wait for reverse direction after SHUT_WR (default 15s)
	GetUpstream      func() (dialer TunnelDialer, dnsServer string, ready bool)
	OnDialFailure    func(err error)
}

// Stats exposes operational counters for verification and socket-cleanup assertions.
type Stats struct {
	ActiveConnections    int64  `json:"active_connections"`
	TotalConnections     uint64 `json:"total_connections"`
	ConnectSucceeded     uint64 `json:"connect_succeeded"`
	ConnectFailed        uint64 `json:"connect_failed"`
	RejectedUnsupported  uint64 `json:"rejected_unsupported"`
	RejectedIPv6         uint64 `json:"rejected_ipv6"`
	DNSQueriesInTunnel   uint64 `json:"dns_queries_in_tunnel"`
}

// Server is a loopback-only RFC 1928 SOCKS5 server that routes TCP CONNECT and domain DNS
// exclusively through the configured isolated AmneziaWG netstack tunnel.
type Server struct {
	cfg Config
	ln  net.Listener

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup

	activeConns atomic.Int64
	totalConns  atomic.Uint64
	connOK      atomic.Uint64
	connFail    atomic.Uint64
	rejUnsup    atomic.Uint64
	rejIPv6     atomic.Uint64
	dnsQueries  atomic.Uint64
}

// Start validates loopback-only binding, reserves the TCP listener, and starts serving SOCKS5.
func Start(cfg Config) (*Server, error) {
	if cfg.ListenAddr == "" {
		return nil, errors.New("socks5 listen address is required")
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid socks5 listen address %q: %w", cfg.ListenAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("socks5 listener MUST bind to loopback only, refusing %q", cfg.ListenAddr)
	}
	if cfg.GetUpstream == nil {
		return nil, errors.New("socks5 GetUpstream callback is required")
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 4 * time.Second
	}
	if cfg.DNSTimeout <= 0 {
		cfg.DNSTimeout = 3 * time.Second
	}
	if cfg.HalfCloseTimeout <= 0 {
		if cfg.IdleTimeout > 0 {
			cfg.HalfCloseTimeout = cfg.IdleTimeout
		} else {
			cfg.HalfCloseTimeout = 15 * time.Second
		}
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:    cfg,
		ln:     ln,
		ctx:    ctx,
		cancel: cancel,
		conns:  make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Addr returns the bound loopback TCP address (e.g. "127.0.0.1:1081").
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Port returns the bound loopback TCP port.
func (s *Server) Port() uint16 {
	if s.ln == nil {
		return 0
	}
	return uint16(s.ln.Addr().(*net.TCPAddr).Port)
}

func (s *Server) Stats() Stats {
	return Stats{
		ActiveConnections:   s.activeConns.Load(),
		TotalConnections:    s.totalConns.Load(),
		ConnectSucceeded:    s.connOK.Load(),
		ConnectFailed:       s.connFail.Load(),
		RejectedUnsupported: s.rejUnsup.Load(),
		RejectedIPv6:        s.rejIPv6.Load(),
		DNSQueriesInTunnel:  s.dnsQueries.Load(),
	}
}

// Close stops accepting new connections, cancels and closes all active proxy connections, and waits.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()

	err := s.ln.Close()
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()

		s.totalConns.Add(1)
		s.activeConns.Add(1)
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				s.activeConns.Add(-1)
			}()
			s.handleConn(conn)
		}(c)
	}
}

func (s *Server) handleConn(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))

	// 1. Method greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVersion5 {
		return
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = c.Write([]byte{socksVersion5, authNoAcceptable})
		return
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == authNoAuth {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = c.Write([]byte{socksVersion5, authNoAcceptable})
		return
	}
	if _, err := c.Write([]byte{socksVersion5, authNoAuth}); err != nil {
		return
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR(...) DST.PORT(2)
	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socksVersion5 {
		return
	}
	cmd := reqHdr[1]
	atyp := reqHdr[3]

	var dstIP netip.Addr
	var dstDomain string
	switch atyp {
	case atypIPv4:
		var raw [4]byte
		if _, err := io.ReadFull(c, raw[:]); err != nil {
			return
		}
		dstIP = netip.AddrFrom4(raw)
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
			return
		}
		nameBuf := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(c, nameBuf); err != nil {
			return
		}
		dstDomain = strings.TrimSpace(string(nameBuf))
	case atypIPv6:
		var raw [16]byte
		if _, err := io.ReadFull(c, raw[:]); err != nil {
			return
		}
		var portRaw [2]byte
		_, _ = io.ReadFull(c, portRaw[:])
		s.rejIPv6.Add(1)
		// Explicitly reject IPv6 in v1 (never silently leak via host IPv6!).
		writeReply(c, repAddrTypeNotSupported, netip.AddrPort{})
		return
	default:
		s.rejUnsup.Add(1)
		writeReply(c, repAddrTypeNotSupported, netip.AddrPort{})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	dstPort := binary.BigEndian.Uint16(portBuf[:])

	if cmd != cmdConnect {
		s.rejUnsup.Add(1)
		writeReply(c, repCommandNotSupported, netip.AddrPort{})
		return
	}

	// 3. Acquire active isolated AWG tunnel dialer (NEVER fall back to OS dialer!).
	dialer, dnsServer, ready := s.cfg.GetUpstream()
	if !ready || dialer == nil {
		s.connFail.Add(1)
		writeReply(c, repHostUnreachable, netip.AddrPort{})
		return
	}

	// 4. Resolve domain strictly INSIDE this tunnel via Exit DNS if ATYP == DOMAINNAME.
	targetIP := dstIP
	if dstDomain != "" {
		if parsed, err := netip.ParseAddr(dstDomain); err == nil {
			if parsed.Is6() {
				s.rejIPv6.Add(1)
				writeReply(c, repAddrTypeNotSupported, netip.AddrPort{})
				return
			}
			targetIP = parsed
		} else {
			if dnsServer == "" {
				s.connFail.Add(1)
				writeReply(c, repHostUnreachable, netip.AddrPort{})
				return
			}
			s.dnsQueries.Add(1)
			dnsCtx, cancelDNS := context.WithTimeout(s.ctx, s.cfg.DNSTimeout)
			resolved, err := ResolveAInTunnel(dnsCtx, dialer, dnsServer, dstDomain)
			cancelDNS()
			if err != nil {
				s.connFail.Add(1)
				if s.cfg.OnDialFailure != nil {
					s.cfg.OnDialFailure(fmt.Errorf("in-tunnel DNS %q via %s: %w", dstDomain, dnsServer, err))
				}
				writeReply(c, repHostUnreachable, netip.AddrPort{})
				return
			}
			targetIP = resolved
		}
	}

	// 5. Dial TCP destination strictly INSIDE this tunnel's netstack.
	dialCtx, cancelDial := context.WithTimeout(s.ctx, s.cfg.DialTimeout)
	targetAddr := net.JoinHostPort(targetIP.String(), fmt.Sprintf("%d", dstPort))
	up, err := dialer.DialContext(dialCtx, "tcp4", targetAddr)
	cancelDial()
	if err != nil {
		s.connFail.Add(1)
		if s.cfg.OnDialFailure != nil {
			s.cfg.OnDialFailure(fmt.Errorf("in-tunnel TCP dial %s: %w", targetAddr, err))
		}
		writeReply(c, repHostUnreachable, netip.AddrPort{})
		return
	}
	defer up.Close()

	// Clear handshake deadline for active TCP relay.
	_ = c.SetDeadline(time.Time{})
	s.connOK.Add(1)

	var bnd netip.AddrPort
	if la, ok := up.LocalAddr().(*net.TCPAddr); ok {
		bnd = la.AddrPort()
	}
	if err := writeReply(c, repSucceeded, bnd); err != nil {
		return
	}

	// Bidirectional copy with full TCP half-close support (e.g., client sends SHUT_WR and waits
	// for remote server response over high-RTT WAN) while bounding hung exchanges and honoring
	// immediate cancellation when the SOCKS5 server shuts down.
	c2uDone := make(chan struct{}, 1)
	u2cDone := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(up, c)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		c2uDone <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, up)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		u2cDone <- struct{}{}
	}()

	waitRemaining := func(otherDone <-chan struct{}, peerToBound net.Conn) {
		timer := time.NewTimer(s.cfg.HalfCloseTimeout)
		defer timer.Stop()
		select {
		case <-otherDone:
		case <-s.ctx.Done():
			_ = up.Close()
			_ = c.Close()
			<-otherDone
		case <-timer.C:
			_ = peerToBound.SetReadDeadline(time.Now())
			_ = up.Close()
			_ = c.Close()
			<-otherDone
		}
	}

	select {
	case <-s.ctx.Done():
		_ = up.Close()
		_ = c.Close()
		<-c2uDone
		<-u2cDone
	case <-c2uDone:
		// Client closed write side (SHUT_WR); allow upstream time to finish reading EOF and send its reply.
		waitRemaining(u2cDone, up)
	case <-u2cDone:
		// Upstream closed write side; allow client time to finish sending or close.
		waitRemaining(c2uDone, c)
	}
}

func writeReply(c net.Conn, rep byte, bindAddr netip.AddrPort) error {
	var resp [10]byte
	resp[0] = socksVersion5
	resp[1] = rep
	resp[2] = 0x00
	resp[3] = atypIPv4
	if bindAddr.IsValid() && bindAddr.Addr().Unmap().Is4() {
		ip4 := bindAddr.Addr().Unmap().As4()
		copy(resp[4:8], ip4[:])
		binary.BigEndian.PutUint16(resp[8:10], bindAddr.Port())
	}
	_, err := c.Write(resp[:])
	return err
}

// ResolveAInTunnel performs a minimal RFC 1035 UDP DNS A-record query strictly through the
// provided isolated TunnelDialer to dnsServerIP:53 (NEVER touches the host OS DNS resolver).
func ResolveAInTunnel(ctx context.Context, dialer TunnelDialer, dnsServer, domain string) (netip.Addr, error) {
	if dialer == nil {
		return netip.Addr{}, errors.New("tunnel dialer is nil")
	}
	if !strings.Contains(dnsServer, ":") {
		dnsServer = net.JoinHostPort(dnsServer, "53")
	}
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return netip.Addr{}, errors.New("empty domain")
	}

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	query, err := buildDNSQueryA(txID, domain)
	if err != nil {
		return netip.Addr{}, err
	}

	conn, err := dialer.DialContext(ctx, "udp4", dnsServer)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}

	if _, err := conn.Write(query); err != nil {
		return netip.Addr{}, err
	}
	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		return netip.Addr{}, err
	}
	return parseDNSResponseA(txID, resp[:n])
}

func buildDNSQueryA(txID uint16, domain string) ([]byte, error) {
	labels := strings.Split(domain, ".")
	buf := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // standard recursive query
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT = 1
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", lbl, domain)
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, []byte(lbl)...)
	}
	buf = append(buf, 0x00) // root terminator
	buf = append(buf, 0x00, 0x01) // QTYPE = A (1)
	buf = append(buf, 0x00, 0x01) // QCLASS = IN (1)
	return buf, nil
}

func parseDNSResponseA(expectedID uint16, msg []byte) (netip.Addr, error) {
	if len(msg) < 12 {
		return netip.Addr{}, errors.New("dns response too short")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != expectedID {
		return netip.Addr{}, errors.New("dns transaction id mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	rcode := flags & 0x000F
	if rcode != 0 {
		return netip.Addr{}, fmt.Errorf("dns error rcode=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, off)
		if err != nil || next+4 > len(msg) {
			return netip.Addr{}, errors.New("malformed dns question")
		}
		off = next + 4
	}
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(msg, off)
		if err != nil || next+10 > len(msg) {
			return netip.Addr{}, errors.New("malformed dns answer header")
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rclass := binary.BigEndian.Uint16(msg[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(msg) {
			return netip.Addr{}, errors.New("truncated dns rdata")
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			var ip4 [4]byte
			copy(ip4[:], msg[rdataStart:rdataStart+4])
			return netip.AddrFrom4(ip4), nil
		}
		off = rdataStart + rdlen
	}
	return netip.Addr{}, errors.New("no A record in dns response")
}

func skipDNSName(msg []byte, off int) (int, error) {
	for steps := 0; steps < 64 && off < len(msg); steps++ {
		l := msg[off]
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, errors.New("truncated dns compression pointer")
			}
			return off + 2, nil
		}
		off += 1 + int(l)
	}
	return 0, errors.New("invalid dns name")
}
