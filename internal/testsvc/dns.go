package testsvc

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsClassIN  uint16 = 1
)

// DNSQueryLogEntry records a single DNS query handled by DNSServer.
type DNSQueryLogEntry struct {
	TimestampUTC string `json:"ts"`
	Proto        string `json:"proto"` // "udp" or "tcp"
	Client       string `json:"client"`
	QName        string `json:"qname"`
	QType        string `json:"qtype"`
	Answers      int    `json:"answers"`
}

// DNSOptions configures an authoritative UDP (+ optional TCP) DNS server with optional query logging.
type DNSOptions struct {
	ListenAddr string
	EnableTCP  bool
	Records    map[string][]netip.Addr // supports exact names and wildcard prefixes like "*.nl.lab.test"
	QueryLog   string                  // optional JSONL file path logging every query
}

// DNSServer is a lightweight authoritative UDP/TCP DNS server for isolated lab tests.
// It serves unique records (and wildcards) unknown to external resolvers.
type DNSServer struct {
	pc       net.PacketConn
	tcpLn    net.Listener
	records  map[string][]netip.Addr
	logPath  string
	logMu    sync.Mutex
	logFile  *os.File
	wg       sync.WaitGroup
	mu       sync.RWMutex
	queries  uint64
}

// StartDNSServer starts a UDP DNS server on listenAddr serving the given hostname -> IP mappings.
func StartDNSServer(listenAddr string, records map[string][]netip.Addr) (*DNSServer, error) {
	return StartDNSServerWithOptions(DNSOptions{
		ListenAddr: listenAddr,
		EnableTCP:  false,
		Records:    records,
	})
}

// StartDNSServerWithOptions starts a UDP (and optionally TCP) DNS server with wildcard and query-log support.
func StartDNSServerWithOptions(opts DNSOptions) (*DNSServer, error) {
	pc, err := net.ListenPacket("udp", opts.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp dns on %s: %w", opts.ListenAddr, err)
	}
	var tcpLn net.Listener
	if opts.EnableTCP {
		tcpLn, err = net.Listen("tcp", opts.ListenAddr)
		if err != nil {
			_ = pc.Close()
			return nil, fmt.Errorf("listen tcp dns on %s: %w", opts.ListenAddr, err)
		}
	}
	var logFile *os.File
	if opts.QueryLog != "" {
		logFile, err = os.OpenFile(opts.QueryLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			_ = pc.Close()
			if tcpLn != nil {
				_ = tcpLn.Close()
			}
			return nil, fmt.Errorf("open dns query log %s: %w", opts.QueryLog, err)
		}
	}

	norm := make(map[string][]netip.Addr, len(opts.Records))
	for k, v := range opts.Records {
		norm[normalizeDomain(k)] = append([]netip.Addr(nil), v...)
	}
	s := &DNSServer{
		pc:      pc,
		tcpLn:   tcpLn,
		records: norm,
		logPath: opts.QueryLog,
		logFile: logFile,
	}
	s.wg.Add(1)
	go s.serveUDP()
	if tcpLn != nil {
		s.wg.Add(1)
		go s.serveTCP()
	}
	return s, nil
}

func normalizeDomain(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Addr returns the bound UDP address.
func (s *DNSServer) Addr() string {
	return s.pc.LocalAddr().String()
}

// QueryCount returns the total number of DNS queries handled.
func (s *DNSServer) QueryCount() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.queries
}

// Close stops the DNS server and waits for its loop to exit.
func (s *DNSServer) Close() error {
	err := s.pc.Close()
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	s.wg.Wait()
	if s.logFile != nil {
		_ = s.logFile.Close()
	}
	return err
}

func (s *DNSServer) lookupRecords(qname string) ([]netip.Addr, bool) {
	norm := normalizeDomain(qname)
	if addrs, ok := s.records[norm]; ok {
		return addrs, true
	}
	// Wildcard suffix match: e.g. "probe-123.nl.lab.test" matches "*.nl.lab.test"
	parts := strings.Split(norm, ".")
	for i := 1; i < len(parts); i++ {
		wild := "*." + strings.Join(parts[i:], ".")
		if addrs, ok := s.records[wild]; ok {
			return addrs, true
		}
	}
	return nil, false
}

func (s *DNSServer) logQuery(proto, client, qname string, qtype uint16, answers int) {
	if s.logFile == nil {
		return
	}
	qt := fmt.Sprintf("TYPE%d", qtype)
	switch qtype {
	case dnsTypeA:
		qt = "A"
	case dnsTypeAAAA:
		qt = "AAAA"
	}
	entry := DNSQueryLogEntry{
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Proto:        proto,
		Client:       client,
		QName:        normalizeDomain(qname),
		QType:        qt,
		Answers:      answers,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	s.logMu.Lock()
	_, _ = s.logFile.Write(append(raw, '\n'))
	s.logMu.Unlock()
}

func (s *DNSServer) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 1500)
	for {
		n, addr, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		resp, qname, qtype, ansCount, ok := s.buildResponse(buf[:n])
		if !ok {
			continue
		}
		s.mu.Lock()
		s.queries++
		s.mu.Unlock()
		s.logQuery("udp", addr.String(), qname, qtype, ansCount)
		_, _ = s.pc.WriteTo(resp, addr)
	}
}

func (s *DNSServer) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			return
		}
		go s.handleTCPConn(conn)
	}
}

func (s *DNSServer) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > 4096 {
			return
		}
		req := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		resp, qname, qtype, ansCount, ok := s.buildResponse(req)
		if !ok {
			return
		}
		s.mu.Lock()
		s.queries++
		s.mu.Unlock()
		s.logQuery("tcp", conn.RemoteAddr().String(), qname, qtype, ansCount)
		var outLen [2]byte
		binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
		if _, err := conn.Write(append(outLen[:], resp...)); err != nil {
			return
		}
	}
}

func (s *DNSServer) buildResponse(req []byte) ([]byte, string, uint16, int, bool) {
	if len(req) < 12 {
		return nil, "", 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(req[4:6])
	if qdCount == 0 {
		return nil, "", 0, 0, false
	}
	qname, nextOff, ok := parseQName(req, 12)
	if !ok || nextOff+4 > len(req) {
		return nil, "", 0, 0, false
	}
	qtype := binary.BigEndian.Uint16(req[nextOff : nextOff+2])
	qclass := binary.BigEndian.Uint16(req[nextOff+2 : nextOff+4])
	questionEnd := nextOff + 4

	addrs, exists := s.lookupRecords(qname)

	// Build DNS response header.
	resp := make([]byte, 0, 512)
	resp = append(resp, req[0], req[1]) // ID
	flags := uint16(0x8400)             // QR=1, AA=1
	if req[2]&0x01 != 0 {
		flags |= 0x0100 // copy RD
	}

	var matched []netip.Addr
	if exists && qclass == dnsClassIN {
		for _, ip := range addrs {
			if qtype == dnsTypeA && ip.Is4() {
				matched = append(matched, ip)
			} else if qtype == dnsTypeAAAA && ip.Is6() {
				matched = append(matched, ip)
			}
		}
	}
	if !exists {
		flags |= 3 // NXDOMAIN
	}

	resp = binary.BigEndian.AppendUint16(resp, flags)
	resp = binary.BigEndian.AppendUint16(resp, 1)                    // QDCOUNT
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(matched))) // ANCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 0)                    // NSCOUNT
	resp = binary.BigEndian.AppendUint16(resp, 0)                    // ARCOUNT
	resp = append(resp, req[12:questionEnd]...)                      // Question

	for _, ip := range matched {
		resp = append(resp, 0xc0, 0x0c) // pointer to QNAME at offset 12
		if ip.Is4() {
			b4 := ip.As4()
			resp = binary.BigEndian.AppendUint16(resp, dnsTypeA)
			resp = binary.BigEndian.AppendUint16(resp, dnsClassIN)
			resp = binary.BigEndian.AppendUint32(resp, 5) // short TTL 5s for lab tests
			resp = binary.BigEndian.AppendUint16(resp, 4)
			resp = append(resp, b4[:]...)
		} else {
			b16 := ip.As16()
			resp = binary.BigEndian.AppendUint16(resp, dnsTypeAAAA)
			resp = binary.BigEndian.AppendUint16(resp, dnsClassIN)
			resp = binary.BigEndian.AppendUint32(resp, 5)
			resp = binary.BigEndian.AppendUint16(resp, 16)
			resp = append(resp, b16[:]...)
		}
	}
	return resp, qname, qtype, len(matched), true
}

func parseQName(msg []byte, offset int) (string, int, bool) {
	var labels []string
	for {
		if offset >= len(msg) {
			return "", 0, false
		}
		l := int(msg[offset])
		offset++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || offset+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[offset:offset+l]))
		offset += l
	}
	return strings.Join(labels, "."), offset, true
}
