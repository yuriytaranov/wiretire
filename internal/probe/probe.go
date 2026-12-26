package probe

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// MagicPrefix marks an authenticated one-way WireTire UDP reachability probe.
	// Probes are strictly non-echoing (receiver records receipt only for a pre-registered
	// mTLS-authenticated nonce and NEVER transmits any UDP reply).
	MagicPrefix     = "WTPB"
	NonceBytes      = 32
	PacketLen       = 4 + NonceBytes // 36 bytes
	MaxPending      = 2048
	DefaultProbeTTL = 15 * time.Second
	MaxProbeTTL     = 60 * time.Second
)

// GenerateNonce creates a cryptographically random 32-byte probe nonce (hex-encoded).
func GenerateNonce() (string, error) {
	var raw [NonceBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// BuildPacket encodes a 36-byte one-way probe datagram for nonceHex.
func BuildPacket(nonceHex string) ([]byte, error) {
	raw, err := hex.DecodeString(nonceHex)
	if err != nil || len(raw) != NonceBytes {
		return nil, errors.New("nonce_hex must be 64 hex chars (32 bytes)")
	}
	pkt := make([]byte, PacketLen)
	copy(pkt[0:4], MagicPrefix)
	copy(pkt[4:], raw)
	return pkt, nil
}

// IsProbePacket performs a cheap O(1) prefix+length check before lock acquisition.
func IsProbePacket(pkt []byte) bool {
	return len(pkt) == PacketLen && pkt[0] == 'W' && pkt[1] == 'T' && pkt[2] == 'P' && pkt[3] == 'B'
}

type probeEntry struct {
	sourceNodeID string
	targetPort   uint16
	expiresAt    time.Time
	received     bool
	receivedAt   time.Time
	observedSrc  string
}

// Tracker stores pre-registered mTLS-authenticated probe nonces on a receiving node.
// It enables strict unidirectional A -> B UDP verification without opening any public echo service.
type Tracker struct {
	nowFn func() time.Time

	mu      sync.Mutex
	entries map[[NonceBytes]byte]*probeEntry
}

func NewTracker(nowFn func() time.Time) *Tracker {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Tracker{
		nowFn:   nowFn,
		entries: make(map[[NonceBytes]byte]*probeEntry),
	}
}

// Register pre-authorizes a single one-way UDP probe from sourceNodeID targeting targetPort.
func (t *Tracker) Register(nonceHex, sourceNodeID string, targetPort uint16, ttl time.Duration) error {
	if sourceNodeID == "" {
		return errors.New("source_node_id is required")
	}
	raw, err := hex.DecodeString(nonceHex)
	if err != nil || len(raw) != NonceBytes {
		return errors.New("nonce_hex must be 64 hex chars (32 bytes)")
	}
	var key [NonceBytes]byte
	copy(key[:], raw)

	if ttl <= 0 {
		ttl = DefaultProbeTTL
	}
	if ttl > MaxProbeTTL {
		ttl = MaxProbeTTL
	}

	now := t.nowFn().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	if len(t.entries) >= MaxPending {
		return errors.New("probe tracker capacity exceeded")
	}
	t.entries[key] = &probeEntry{
		sourceNodeID: sourceNodeID,
		targetPort:   targetPort,
		expiresAt:    now.Add(ttl),
	}
	return nil
}

// Inspect checks whether pkt is an active registered probe packet arriving on localPort.
// Returns true if the packet was intercepted as a probe (caller MUST drop it without forwarding or echoing).
func (t *Tracker) Inspect(localPort uint16, pkt []byte, srcAddr string) bool {
	if !IsProbePacket(pkt) {
		return false
	}
	var key [NonceBytes]byte
	copy(key[:], pkt[4:PacketLen])

	now := t.nowFn().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.entries[key]
	if !ok {
		return false
	}
	if now.After(e.expiresAt) {
		delete(t.entries, key)
		return false
	}
	if e.targetPort != 0 && localPort != 0 && e.targetPort != localPort {
		return false
	}
	if !e.received {
		e.received = true
		e.receivedAt = now
		e.observedSrc = srcAddr
	}
	return true
}

// Check queries receipt status for nonceHex, enforcing that requesterNodeID matches the registering source.
func (t *Tracker) Check(nonceHex, requesterNodeID string) (received bool, receivedAt time.Time, observedSrc string, found bool) {
	raw, err := hex.DecodeString(nonceHex)
	if err != nil || len(raw) != NonceBytes {
		return false, time.Time{}, "", false
	}
	var key [NonceBytes]byte
	copy(key[:], raw)

	now := t.nowFn().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	e, ok := t.entries[key]
	if !ok || e.sourceNodeID != requesterNodeID {
		return false, time.Time{}, "", false
	}
	return e.received, e.receivedAt, e.observedSrc, true
}

func (t *Tracker) pruneLocked(now time.Time) {
	for k, e := range t.entries {
		if now.After(e.expiresAt) {
			delete(t.entries, k)
		}
	}
}

// Listener is a strictly non-echoing UDP sink used for un-prepared node-to-node UDP probes.
// It NEVER transmits any UDP packet; unrecognized packets are silently discarded.
type Listener struct {
	conn    *net.UDPConn
	port    uint16
	tracker *Tracker
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

func StartListener(listenAddr string, tracker *Tracker) (*Listener, error) {
	if tracker == nil {
		return nil, errors.New("probe tracker is required")
	}
	addr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve probe listen addr %q: %w", listenAddr, err)
	}
	c, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen probe udp %q: %w", listenAddr, err)
	}
	actualPort := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	l := &Listener{
		conn:    c,
		port:    actualPort,
		tracker: tracker,
		stopCh:  make(chan struct{}),
	}
	l.wg.Add(1)
	go l.readLoop()
	return l, nil
}

func (l *Listener) Port() uint16 { return l.port }

func (l *Listener) Addr() netip.AddrPort {
	ap := l.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (l *Listener) readLoop() {
	defer l.wg.Done()
	buf := make([]byte, 128)
	for {
		n, src, err := l.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-l.stopCh:
				return
			default:
				continue
			}
		}
		l.tracker.Inspect(l.port, buf[:n], src.String())
	}
}

func (l *Listener) Close() error {
	select {
	case <-l.stopCh:
		return nil
	default:
		close(l.stopCh)
	}
	err := l.conn.Close()
	l.wg.Wait()
	return err
}

// SendOneWay transmits count copies of an authenticated probe packet to targetEndpoint
// optionally binding source IP bindIP (empty = OS route selection). Returns bytes transmitted.
func SendOneWay(targetEndpoint, bindIP, nonceHex string, count int, gap time.Duration) (int, error) {
	pkt, err := BuildPacket(nonceHex)
	if err != nil {
		return 0, err
	}
	raddr, err := net.ResolveUDPAddr("udp", targetEndpoint)
	if err != nil {
		return 0, fmt.Errorf("resolve target %q: %w", targetEndpoint, err)
	}
	var laddr *net.UDPAddr
	if bindIP != "" {
		ip := net.ParseIP(bindIP)
		if ip != nil && !ip.IsUnspecified() {
			laddr = &net.UDPAddr{IP: ip, Port: 0}
		}
	}
	c, err := net.DialUDP("udp", laddr, raddr)
	if err != nil {
		return 0, fmt.Errorf("dial udp %q: %w", targetEndpoint, err)
	}
	defer c.Close()

	if count <= 0 {
		count = 1
	}
	totalBytes := 0
	for i := 0; i < count; i++ {
		n, werr := c.Write(pkt)
		if werr != nil {
			return totalBytes, werr
		}
		totalBytes += n
		if i+1 < count && gap > 0 {
			time.Sleep(gap)
		}
	}
	return totalBytes, nil
}
