package relay

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultMaxMappings         = 4096
	DefaultNewMappingRate      = 200.0
	DefaultNewMappingBurst     = 64
	DefaultIdleTimeout         = 60 * time.Second
	DefaultReapInterval        = 2 * time.Second
	DefaultMaxPacketSize       = 65507
	DefaultSocketBufferBytes   = 2 * 1024 * 1024
	maxReadProbeOverheadBytes  = 1 // read buffer is MaxPacketSize+1 to detect oversized/truncated packets
)

// Config configures a single fixed-target UDP datagram relay binding.
// The relay never parses, modifies, or decrypts AmneziaWG payloads and never holds AWG keys.
type Config struct {
	ListenAddr           string        // local UDP bind address (e.g. "192.0.2.11:20001")
	NextAddr             string        // fixed next-hop UDP address (e.g. "192.0.2.12:30001")
	MaxMappings          int           // hard cap on concurrent client addr:port -> outbound socket mappings
	NewMappingRatePerSec float64       // token-bucket refill rate for creating new mappings
	NewMappingBurst      int           // token-bucket burst size for new mappings
	IdleTimeout          time.Duration // inactivity TTL before closing outbound socket & removing mapping
	ReapInterval         time.Duration // interval for idle mapping cleanup
	MaxPacketSize        int           // max accepted UDP datagram bytes (larger packets dropped, never truncated)
	SocketBufferBytes    int           // SO_RCVBUF / SO_SNDBUF hint (0 = default)
	ProbeInterceptor     func(localPort uint16, pkt []byte, srcAddr string) bool
}

func (c *Config) normalize() error {
	if c.ListenAddr == "" {
		return errors.New("listen address is required")
	}
	if c.NextAddr == "" {
		return errors.New("next address is required")
	}
	if c.MaxMappings <= 0 {
		c.MaxMappings = DefaultMaxMappings
	}
	if c.NewMappingRatePerSec <= 0 {
		c.NewMappingRatePerSec = DefaultNewMappingRate
	}
	if c.NewMappingBurst <= 0 {
		c.NewMappingBurst = DefaultNewMappingBurst
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.ReapInterval <= 0 {
		c.ReapInterval = DefaultReapInterval
		if c.ReapInterval > c.IdleTimeout/2 {
			c.ReapInterval = max(10*time.Millisecond, c.IdleTimeout/4)
		}
	}
	if c.MaxPacketSize <= 0 || c.MaxPacketSize > 65507 {
		c.MaxPacketSize = DefaultMaxPacketSize
	}
	if c.SocketBufferBytes == 0 {
		c.SocketBufferBytes = DefaultSocketBufferBytes
	}
	return nil
}

// Stats holds lock-free operational counters for a Relay instance.
type Stats struct {
	ActiveMappings               int64  `json:"active_mappings"`
	TotalMappingsCreated         uint64 `json:"total_mappings_created"`
	MappingsEvictedIdle          uint64 `json:"mappings_evicted_idle"`
	MappingsRejectedLimit        uint64 `json:"mappings_rejected_limit"`
	MappingsRejectedRate         uint64 `json:"mappings_rejected_rate"`
	PacketsClientToNext          uint64 `json:"packets_client_to_next"`
	BytesClientToNext            uint64 `json:"bytes_client_to_next"`
	PacketsNextToClient          uint64 `json:"packets_next_to_client"`
	BytesNextToClient            uint64 `json:"bytes_next_to_client"`
	PacketsDroppedForeignUp      uint64 `json:"packets_dropped_foreign_upstream"`
	PacketsDroppedOversize       uint64 `json:"packets_dropped_oversize"`
	ReadErrors                   uint64 `json:"read_errors"`
	WriteErrors                  uint64 `json:"write_errors"`
}

type mapping struct {
	clientAddr netip.AddrPort
	outConn    *net.UDPConn
	lastSeenNs atomic.Int64
	stickyDst  atomic.Value // stores pktinfoSticky when relay listens on wildcard 0.0.0.0 / [::]
	closed     atomic.Bool
}

// Relay forwards UDP datagrams between a fixed listening port and a fixed next-hop UDP endpoint.
// Every unique client (IP, port) gets a dedicated ephemeral outbound UDP socket so return traffic
// is unambiguously routed back even when multiple clients share a single NAT IP.
type Relay struct {
	cfg            Config
	listen         *net.UDPConn
	pktinfoEnabled bool
	nextAddr       netip.AddrPort
	nextUDP        *net.UDPAddr
	bindIP         net.IP

	mu        sync.RWMutex
	mappings  map[netip.AddrPort]*mapping
	closed    bool

	// Token bucket for new mapping creation (guarded by mu).
	tokens     float64
	lastRefill time.Time

	stopCh chan struct{}
	wg     sync.WaitGroup

	// Counters
	activeMappings        atomic.Int64
	totalMappingsCreated  atomic.Uint64
	mappingsEvictedIdle   atomic.Uint64
	mappingsRejectedLimit atomic.Uint64
	mappingsRejectedRate  atomic.Uint64
	packetsC2N            atomic.Uint64
	bytesC2N              atomic.Uint64
	packetsN2C            atomic.Uint64
	bytesN2C              atomic.Uint64
	packetsDropForeign    atomic.Uint64
	packetsDropOversize   atomic.Uint64
	readErrors            atomic.Uint64
	writeErrors           atomic.Uint64
}

// Start binds the relay listener and starts forwarding datagrams to cfg.NextAddr.
func Start(cfg Config) (*Relay, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}

	listenUDP, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve listen addr %q: %w", cfg.ListenAddr, err)
	}
	nextUDP, err := net.ResolveUDPAddr("udp", cfg.NextAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve next addr %q: %w", cfg.NextAddr, err)
	}
	nextAP, ok := netip.AddrFromSlice(nextUDP.IP)
	if !ok {
		return nil, fmt.Errorf("invalid next IP %v", nextUDP.IP)
	}
	nextAddrPort := netip.AddrPortFrom(nextAP.Unmap(), uint16(nextUDP.Port))

	ln, err := net.ListenUDP("udp", listenUDP)
	if err != nil {
		return nil, fmt.Errorf("listen udp %q: %w", cfg.ListenAddr, err)
	}
	if cfg.SocketBufferBytes > 0 {
		_ = ln.SetReadBuffer(cfg.SocketBufferBytes)
		_ = ln.SetWriteBuffer(cfg.SocketBufferBytes)
	}
	usePktInfo := false
	if listenUDP.IP == nil || listenUDP.IP.IsUnspecified() {
		usePktInfo = enableUDPPktInfo(ln)
	}

	r := &Relay{
		cfg:            cfg,
		listen:         ln,
		pktinfoEnabled: usePktInfo,
		nextAddr:       nextAddrPort,
		nextUDP:        nextUDP,
		mappings:       make(map[netip.AddrPort]*mapping),
		tokens:         float64(cfg.NewMappingBurst),
		lastRefill:     time.Now(),
		stopCh:         make(chan struct{}),
	}

	r.wg.Add(2)
	go r.ingressLoop()
	go r.reapLoop()
	return r, nil
}

// ListenAddr returns the actual bound local UDP address (useful when ListenAddr uses port 0).
func (r *Relay) ListenAddr() netip.AddrPort {
	ap := r.listen.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// NextAddr returns the fixed configured upstream address.
func (r *Relay) NextAddr() netip.AddrPort {
	return r.nextAddr
}

// Stats returns a point-in-time snapshot of relay counters.
func (r *Relay) Stats() Stats {
	return Stats{
		ActiveMappings:          r.activeMappings.Load(),
		TotalMappingsCreated:    r.totalMappingsCreated.Load(),
		MappingsEvictedIdle:     r.mappingsEvictedIdle.Load(),
		MappingsRejectedLimit:   r.mappingsRejectedLimit.Load(),
		MappingsRejectedRate:    r.mappingsRejectedRate.Load(),
		PacketsClientToNext:     r.packetsC2N.Load(),
		BytesClientToNext:       r.bytesC2N.Load(),
		PacketsNextToClient:     r.packetsN2C.Load(),
		BytesNextToClient:       r.bytesN2C.Load(),
		PacketsDroppedForeignUp: r.packetsDropForeign.Load(),
		PacketsDroppedOversize:  r.packetsDropOversize.Load(),
		ReadErrors:              r.readErrors.Load(),
		WriteErrors:             r.writeErrors.Load(),
	}
}

// Close stops the relay, closes the listener and all outbound sockets, and waits for all goroutines.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.stopCh)
	toClose := make([]*mapping, 0, len(r.mappings))
	for k, m := range r.mappings {
		toClose = append(toClose, m)
		delete(r.mappings, k)
	}
	r.mu.Unlock()

	err := r.listen.Close()
	for _, m := range toClose {
		r.closeMapping(m)
	}
	r.wg.Wait()
	return err
}

func (r *Relay) closeMapping(m *mapping) {
	if m.closed.CompareAndSwap(false, true) {
		r.activeMappings.Add(-1)
		_ = m.outConn.Close()
	}
}

func (r *Relay) ingressLoop() {
	defer r.wg.Done()
	// Allocate MaxPacketSize+1 so any datagram exceeding MaxPacketSize is detected and dropped rather than truncated.
	buf := make([]byte, r.cfg.MaxPacketSize+maxReadProbeOverheadBytes)
	var oob []byte
	if r.pktinfoEnabled && pktinfoOOBSize > 0 {
		oob = make([]byte, pktinfoOOBSize)
	}
	for {
		n, rawSrc, sticky, err := readUDPWithPktInfo(r.listen, r.pktinfoEnabled, buf, oob)
		if err != nil {
			select {
			case <-r.stopCh:
				return
			default:
				r.readErrors.Add(1)
				continue
			}
		}
		if n > r.cfg.MaxPacketSize {
			r.packetsDropOversize.Add(1)
			continue
		}
		if r.cfg.ProbeInterceptor != nil && n == 36 && buf[0] == 'W' && buf[1] == 'T' && buf[2] == 'P' && buf[3] == 'B' {
			localPort := uint16(r.listen.LocalAddr().(*net.UDPAddr).Port)
			if r.cfg.ProbeInterceptor(localPort, buf[:n], rawSrc.String()) {
				continue
			}
		}
		unmappedSrc := netip.AddrPortFrom(rawSrc.Addr().Unmap(), rawSrc.Port())
		m := r.getOrCreateMapping(unmappedSrc, rawSrc, sticky)
		if m == nil {
			continue
		}
		if sticky.addr.IsValid() {
			m.stickyDst.Store(sticky)
		}
		m.lastSeenNs.Store(time.Now().UnixNano())
		written, err := m.outConn.WriteToUDPAddrPort(buf[:n], r.nextAddr)
		if err != nil {
			if !m.closed.Load() {
				r.writeErrors.Add(1)
			}
			continue
		}
		r.packetsC2N.Add(1)
		r.bytesC2N.Add(uint64(written))
	}
}

func (r *Relay) getOrCreateMapping(clientKey, replyTarget netip.AddrPort, initialSticky pktinfoSticky) *mapping {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil
	}
	m, ok := r.mappings[clientKey]
	r.mu.RUnlock()
	if ok {
		return m
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	if m, ok = r.mappings[clientKey]; ok {
		return m
	}

	// Enforce hard mapping limit.
	if len(r.mappings) >= r.cfg.MaxMappings {
		r.mappingsRejectedLimit.Add(1)
		return nil
	}

	// Enforce token-bucket rate limit on new mappings.
	now := time.Now()
	elapsed := now.Sub(r.lastRefill).Seconds()
	if elapsed > 0 {
		r.tokens += elapsed * r.cfg.NewMappingRatePerSec
		maxBurst := float64(r.cfg.NewMappingBurst)
		if r.tokens > maxBurst {
			r.tokens = maxBurst
		}
		r.lastRefill = now
	}
	if r.tokens < 1.0 {
		r.mappingsRejectedRate.Add(1)
		return nil
	}
	r.tokens -= 1.0

	// Open a dedicated unconnected UDP socket on an ephemeral local port matching nextAddr family.
	// Using an unconnected socket allows us to observe and count packets from any foreign upstream
	// and explicitly discard them without leaking them back to the client.
	network := "udp4"
	if r.nextAddr.Addr().Is6() {
		network = "udp6"
	}
	outConn, err := net.ListenUDP(network, &net.UDPAddr{IP: r.bindIP, Port: 0})
	if err != nil {
		r.writeErrors.Add(1)
		return nil
	}
	if r.cfg.SocketBufferBytes > 0 {
		_ = outConn.SetReadBuffer(r.cfg.SocketBufferBytes)
		_ = outConn.SetWriteBuffer(r.cfg.SocketBufferBytes)
	}

	m = &mapping{
		clientAddr: replyTarget,
		outConn:    outConn,
	}
	if initialSticky.addr.IsValid() {
		m.stickyDst.Store(initialSticky)
	}
	m.lastSeenNs.Store(now.UnixNano())
	r.mappings[clientKey] = m
	r.activeMappings.Add(1)
	r.totalMappingsCreated.Add(1)

	r.wg.Add(1)
	go r.egressLoop(m)
	return m
}

func (r *Relay) egressLoop(m *mapping) {
	defer r.wg.Done()
	buf := make([]byte, r.cfg.MaxPacketSize+maxReadProbeOverheadBytes)
	var oobScratch []byte
	if r.pktinfoEnabled && pktinfoOOBSize > 0 {
		oobScratch = make([]byte, pktinfoOOBSize)
	}
	for {
		n, src, err := m.outConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		// Strictly accept return datagrams ONLY from the configured next-hop endpoint.
		if src != r.nextAddr {
			r.packetsDropForeign.Add(1)
			continue
		}
		if n > r.cfg.MaxPacketSize {
			r.packetsDropOversize.Add(1)
			continue
		}
		m.lastSeenNs.Store(time.Now().UnixNano())
		var sticky pktinfoSticky
		if v := m.stickyDst.Load(); v != nil {
			sticky, _ = v.(pktinfoSticky)
		}
		written, err := writeUDPWithPktInfo(r.listen, r.pktinfoEnabled, buf[:n], m.clientAddr, sticky, oobScratch)
		if err != nil {
			select {
			case <-r.stopCh:
				return
			default:
				r.writeErrors.Add(1)
				continue
			}
		}
		r.packetsN2C.Add(1)
		r.bytesN2C.Add(uint64(written))
	}
}

func (r *Relay) reapLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.cfg.ReapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.stopCh:
			return
		case now := <-ticker.C:
			cutoff := now.Add(-r.cfg.IdleTimeout).UnixNano()
			var expired []*mapping
			r.mu.Lock()
			for k, m := range r.mappings {
				if m.lastSeenNs.Load() < cutoff {
					delete(r.mappings, k)
					expired = append(expired, m)
				}
			}
			r.mu.Unlock()
			for _, m := range expired {
				r.closeMapping(m)
				r.mappingsEvictedIdle.Add(1)
			}
		}
	}
}
