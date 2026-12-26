package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"wiretire/internal/testsvc"
)

type localTestDialer struct{}

func (localTestDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func TestSOCKS5_LoopbackEnforcementConnectDomainIPv6UnsupportedAndOutage(t *testing.T) {
	// 1. Refuse non-loopback bind!
	if _, err := Start(Config{
		ListenAddr:  "0.0.0.0:1089",
		GetUpstream: func() (TunnelDialer, string, bool) { return localTestDialer{}, "", true },
	}); err == nil {
		t.Fatal("expected non-loopback bind 0.0.0.0 to be rejected")
	}

	// Start local HTTP echo + custom DNS server.
	echoSrv, err := testsvc.StartEchoServer("127.0.0.1:0", "socks-test")
	if err != nil {
		t.Fatalf("StartEchoServer: %v", err)
	}
	defer echoSrv.Close()
	echoAP := netip.MustParseAddrPort(echoSrv.Addr())

	dnsSrv, err := testsvc.StartDNSServer("127.0.0.1:0", map[string][]netip.Addr{
		"secret-exit.lab.test": {netip.MustParseAddr("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("StartDNSServer: %v", err)
	}
	defer dnsSrv.Close()

	upstreamReady := true
	srv, err := Start(Config{
		ListenAddr:  "127.0.0.1:0",
		DialTimeout: 2 * time.Second,
		DNSTimeout:  2 * time.Second,
		GetUpstream: func() (TunnelDialer, string, bool) {
			return localTestDialer{}, dnsSrv.Addr(), upstreamReady
		},
	})
	if err != nil {
		t.Fatalf("Start socks5: %v", err)
	}
	defer srv.Close()

	// 2. TCP CONNECT by domain name (socks5h): resolves secret-exit.lab.test via custom DNS!
	dialViaSOCKS := func(atyp byte, addrBytes []byte, port uint16, cmd byte) (net.Conn, byte, error) {
		c, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
		if err != nil {
			return nil, 0, err
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			_ = c.Close()
			return nil, 0, err
		}
		req := []byte{0x05, cmd, 0x00, atyp}
		req = append(req, addrBytes...)
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], port)
		req = append(req, p[:]...)
		_, _ = c.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			_ = c.Close()
			return nil, 0, err
		}
		return c, rep[1], nil
	}

	echoPort := echoAP.Port()

	// Domain CONNECT
	dom := "secret-exit.lab.test"
	domPayload := append([]byte{byte(len(dom))}, []byte(dom)...)
	c, rep, err := dialViaSOCKS(atypDomain, domPayload, echoPort, cmdConnect)
	if err != nil || rep != repSucceeded {
		t.Fatalf("domain CONNECT failed: rep=%d err=%v", rep, err)
	}
	_, _ = c.Write([]byte("GET /echo?marker=s5dom HTTP/1.1\r\nHost: secret-exit.lab.test\r\nConnection: close\r\n\r\n"))
	body, _ := io.ReadAll(c)
	_ = c.Close()
	if len(body) == 0 || !containsStr(string(body), "s5dom") {
		t.Fatalf("unexpected HTTP body through domain SOCKS5: %q", string(body))
	}

	// IPv4 CONNECT
	c2, rep2, err := dialViaSOCKS(atypIPv4, []byte{127, 0, 0, 1}, echoPort, cmdConnect)
	if err != nil || rep2 != repSucceeded {
		t.Fatalf("IPv4 CONNECT failed: rep=%d err=%v", rep2, err)
	}
	_ = c2.Close()

	// IPv6 CONNECT -> explicitly rejected (repAddrTypeNotSupported = 0x08)
	c3, rep3, err := dialViaSOCKS(atypIPv6, make([]byte, 16), echoPort, cmdConnect)
	if err != nil || rep3 != repAddrTypeNotSupported {
		t.Fatalf("expected IPv6 rejected with 0x08, got rep=%d err=%v", rep3, err)
	}
	_ = c3.Close()

	// Unsupported UDP ASSOCIATE -> explicitly rejected (repCommandNotSupported = 0x07)
	c4, rep4, err := dialViaSOCKS(atypIPv4, []byte{127, 0, 0, 1}, echoPort, cmdUDPAssociate)
	if err != nil || rep4 != repCommandNotSupported {
		t.Fatalf("expected UDP ASSOCIATE rejected with 0x07, got rep=%d err=%v", rep4, err)
	}
	_ = c4.Close()

	// Upstream down -> listener stays alive on same port and returns controlled error (0x04), NO OS fallback!
	upstreamReady = false
	c5, rep5, err := dialViaSOCKS(atypIPv4, []byte{127, 0, 0, 1}, echoPort, cmdConnect)
	if err != nil || rep5 != repHostUnreachable {
		t.Fatalf("expected HostUnreachable (0x04) when upstream down, got rep=%d err=%v", rep5, err)
	}
	_ = c5.Close()

	// Recovery -> works again on same port!
	upstreamReady = true
	c6, rep6, err := dialViaSOCKS(atypDomain, domPayload, echoPort, cmdConnect)
	if err != nil || rep6 != repSucceeded {
		t.Fatalf("expected recovery CONNECT to succeed, got rep=%d err=%v", rep6, err)
	}
	_ = c6.Close()

	// Verify active connections return to 0 cleanly!
	time.Sleep(100 * time.Millisecond)
	st := srv.Stats()
	if st.ActiveConnections != 0 || st.DNSQueriesInTunnel != 2 || st.RejectedIPv6 != 1 || st.RejectedUnsupported != 1 {
		t.Fatalf("unexpected SOCKS5 stats: %+v", st)
	}
	_ = http.StatusOK
}

// TestSOCKS5_HalfCloseDelayedResponseAndCancelHung verifies the pilot fix for SHUT_WR:
// 1. Client uploads bytes, calls CloseWrite() (SHUT_WR), receiver reads to EOF, waits 500ms,
//    then returns byte count + tag -> client receives the complete response through SOCKS5.
// 2. Hung receiver (never responds after SHUT_WR) is bounded by HalfCloseTimeout AND immediately
//    cancelled on server Close(), leaving ActiveConnections == 0.
func TestSOCKS5_HalfCloseDelayedResponseAndCancelHung(t *testing.T) {
	// Receiver that reads until EOF, sleeps 500ms, then writes "BYTES=<n> TAG=shutwr-ok\n".
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen delayed receiver: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				raw, _ := io.ReadAll(conn)
				time.Sleep(500 * time.Millisecond)
				reply := "BYTES=" + itoa(len(raw)) + " TAG=shutwr-ok\n"
				_, _ = conn.Write([]byte(reply))
			}(c)
		}
	}()

	// Hung receiver that reads until EOF and then blocks until connection closes.
	hungLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hung receiver: %v", err)
	}
	defer hungLn.Close()
	hungRelease := make(chan struct{})
	defer close(hungRelease)
	go func() {
		for {
			c, err := hungLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
				<-hungRelease
			}(c)
		}
	}()

	srv, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		DialTimeout:      2 * time.Second,
		HalfCloseTimeout: 3 * time.Second,
		GetUpstream: func() (TunnelDialer, string, bool) {
			return localTestDialer{}, "", true
		},
	})
	if err != nil {
		t.Fatalf("Start socks5: %v", err)
	}
	defer srv.Close()

	dialSOCKS := func(port uint16) *net.TCPConn {
		t.Helper()
		c, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial socks5: %v", err)
		}
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			t.Fatalf("read greet: %v", err)
		}
		var req [10]byte
		req[0], req[1], req[2], req[3] = 0x05, cmdConnect, 0x00, atypIPv4
		copy(req[4:8], []byte{127, 0, 0, 1})
		binary.BigEndian.PutUint16(req[8:10], port)
		_, _ = c.Write(req[:])
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != repSucceeded {
			t.Fatalf("connect reply rep=%d err=%v", rep[1], err)
		}
		return c.(*net.TCPConn)
	}

	// Case 1: Delayed response (500ms after SHUT_WR) MUST arrive intact!
	targetPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	tc := dialSOCKS(targetPort)
	payload := make([]byte, 64*1024+123)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if _, err := tc.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := tc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite (SHUT_WR): %v", err)
	}
	_ = tc.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBytes, err := io.ReadAll(tc)
	_ = tc.Close()
	if err != nil {
		t.Fatalf("read delayed reply after SHUT_WR: %v", err)
	}
	want := "BYTES=" + itoa(len(payload)) + " TAG=shutwr-ok\n"
	if string(respBytes) != want {
		t.Fatalf("delayed reply mismatch: got %q, want %q", string(respBytes), want)
	}

	// Case 2: Hung exchange after SHUT_WR is cancelled cleanly by HalfCloseTimeout.
	shortSrv, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		DialTimeout:      2 * time.Second,
		HalfCloseTimeout: 300 * time.Millisecond,
		GetUpstream: func() (TunnelDialer, string, bool) {
			return localTestDialer{}, "", true
		},
	})
	if err != nil {
		t.Fatalf("Start shortSrv: %v", err)
	}
	hungPort := uint16(hungLn.Addr().(*net.TCPAddr).Port)
	hc, err := net.DialTimeout("tcp", shortSrv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial shortSrv: %v", err)
	}
	_, _ = hc.Write([]byte{0x05, 0x01, 0x00})
	var g [2]byte
	_, _ = io.ReadFull(hc, g[:])
	var r [10]byte
	r[0], r[1], r[2], r[3] = 0x05, cmdConnect, 0x00, atypIPv4
	copy(r[4:8], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(r[8:10], hungPort)
	_, _ = hc.Write(r[:])
	var rp [10]byte
	_, _ = io.ReadFull(hc, rp[:])
	_, _ = hc.Write([]byte("hello-hung"))
	_ = hc.(*net.TCPConn).CloseWrite()
	startWait := time.Now()
	_, _ = io.ReadAll(hc)
	_ = hc.Close()
	if elapsed := time.Since(startWait); elapsed < 200*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("expected hung exchange timeout around 300ms, got %v", elapsed)
	}
	time.Sleep(100 * time.Millisecond)
	if st := shortSrv.Stats(); st.ActiveConnections != 0 {
		t.Fatalf("expected ActiveConnections==0 after hung timeout, got %d", st.ActiveConnections)
	}
	_ = shortSrv.Close()

	// Case 3: Immediate cancellation of a hung exchange when SOCKS5 server closes.
	cancelSrv, err := Start(Config{
		ListenAddr:       "127.0.0.1:0",
		DialTimeout:      2 * time.Second,
		HalfCloseTimeout: 10 * time.Second,
		GetUpstream: func() (TunnelDialer, string, bool) {
			return localTestDialer{}, "", true
		},
	})
	if err != nil {
		t.Fatalf("Start cancelSrv: %v", err)
	}
	cc, err := net.DialTimeout("tcp", cancelSrv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial cancelSrv: %v", err)
	}
	_, _ = cc.Write([]byte{0x05, 0x01, 0x00})
	_, _ = io.ReadFull(cc, g[:])
	_, _ = cc.Write(r[:])
	_, _ = io.ReadFull(cc, rp[:])
	_, _ = cc.Write([]byte("hello-cancel"))
	_ = cc.(*net.TCPConn).CloseWrite()
	time.Sleep(50 * time.Millisecond)
	cancelStart := time.Now()
	if err := cancelSrv.Close(); err != nil {
		t.Fatalf("cancelSrv.Close: %v", err)
	}
	_ = cc.Close()
	if elapsed := time.Since(cancelStart); elapsed > 1*time.Second {
		t.Fatalf("expected immediate cancellation of hung exchange on Close(), took %v", elapsed)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
