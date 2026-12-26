package dataplane

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// exitDNSForwarder is a lightweight built-in UDP DNS forwarder bound strictly to the Exit TUN IP:53
// when an Exit node is configured with --exit-dns equal to its own TUN address (or "auto").
// It removes any need for external temporary DNS scripts on Exit nodes while keeping lab tests
// that specify an external DNS server IP (e.g. 203.0.113.10) completely untouched.
type exitDNSForwarder struct {
	pc        *net.UDPConn
	upstreams []string
	allowed   netip.Prefix
	logger    *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func startExitDNSForwarder(bindIP netip.Addr, allowedSubnet netip.Prefix, upstreams []string, logger *slog.Logger) (*exitDNSForwarder, error) {
	if logger == nil {
		logger = slog.Default()
	}
	resolvedUpstreams := normalizeDNSUpstreams(upstreams)
	if len(resolvedUpstreams) == 0 {
		resolvedUpstreams = discoverHostDNSUpstreams("/etc/resolv.conf")
	}
	if len(resolvedUpstreams) == 0 {
		resolvedUpstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}

	laddr := &net.UDPAddr{IP: bindIP.AsSlice(), Port: 53}
	pc, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, fmt.Errorf("bind built-in exit DNS forwarder on %s:53: %w", bindIP, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	f := &exitDNSForwarder{
		pc:        pc,
		upstreams: resolvedUpstreams,
		allowed:   allowedSubnet.Masked(),
		logger:    logger,
		ctx:       ctx,
		cancel:    cancel,
	}
	f.wg.Add(1)
	go f.serveLoop()
	logger.Info("dataplane built-in exit DNS forwarder started",
		"listen", pc.LocalAddr().String(),
		"allowed_subnet", f.allowed.String(),
		"upstreams", resolvedUpstreams,
	)
	return f, nil
}

func (f *exitDNSForwarder) Close() error {
	f.cancel()
	err := f.pc.Close()
	f.wg.Wait()
	return err
}

func (f *exitDNSForwarder) serveLoop() {
	defer f.wg.Done()
	buf := make([]byte, 4096)
	sem := make(chan struct{}, 128)
	for {
		n, src, err := f.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-f.ctx.Done():
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					continue
				}
				return
			}
		}
		if n < 12 || !f.allowed.Contains(src.Addr().Unmap()) {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		select {
		case sem <- struct{}{}:
			f.wg.Add(1)
			go func(query []byte, clientAddr netip.AddrPort) {
				defer f.wg.Done()
				defer func() { <-sem }()
				f.handleQuery(query, clientAddr)
			}(pkt, src)
		default:
			// Backpressure: drop excess concurrent queries cleanly.
		}
	}
}

func (f *exitDNSForwarder) handleQuery(query []byte, clientAddr netip.AddrPort) {
	resp, err := f.forwardQuery(query)
	if err != nil {
		// Return SERVFAIL so the client gets a prompt DNS error instead of waiting for full timeout.
		if len(query) >= 12 {
			sf := make([]byte, len(query))
			copy(sf, query)
			sf[2] = (sf[2] | 0x80) &^ 0x02 // QR=1, TC=0
			sf[3] = (sf[3] & 0xF0) | 0x82  // RA=1, RCODE=2 (SERVFAIL)
			_, _ = f.pc.WriteToUDPAddrPort(sf, clientAddr)
		}
		return
	}
	_, _ = f.pc.WriteToUDPAddrPort(resp, clientAddr)
}

func (f *exitDNSForwarder) forwardQuery(query []byte) ([]byte, error) {
	var lastErr error
	for _, up := range f.upstreams {
		if f.ctx.Err() != nil {
			return nil, f.ctx.Err()
		}
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, err := d.DialContext(f.ctx, "udp", up)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
		_, err = conn.Write(query)
		if err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if n >= 12 && buf[0] == query[0] && buf[1] == query[1] {
			return buf[:n], nil
		}
		lastErr = fmt.Errorf("mismatched DNS reply from %s", up)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream DNS servers configured")
	}
	return nil, lastErr
}

func normalizeDNSUpstreams(raw []string) []string {
	var out []string
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if !strings.Contains(s, ":") {
			s = net.JoinHostPort(s, "53")
		}
		out = append(out, s)
	}
	return out
}

func discoverHostDNSUpstreams(resolvPath string) []string {
	raw, err := os.ReadFile(resolvPath)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		// Keep loopback stubs like 127.0.0.53 (systemd-resolved on Exit) ONLY as a valid local upstream;
		// note that Exit itself CAN dial 127.0.0.53 locally even though VPN clients cannot!
		out = append(out, net.JoinHostPort(ip.String(), "53"))
	}
	return out
}
