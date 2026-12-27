package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"wiretire/internal/awg"
	"wiretire/internal/testsvc"
)

func TestRelayTwoHopsExactBytesAndTwoClientsSameIP(t *testing.T) {
	// Echo UDP backend mimicking upstream: returns exact received bytes back to sender.
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := upstream.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = upstream.WriteToUDP(buf[:n], addr)
		}
	}()

	r2, err := Start(Config{
		ListenAddr:  "127.0.0.1:0",
		NextAddr:    upstream.LocalAddr().String(),
		IdleTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("start r2: %v", err)
	}
	defer r2.Close()

	r1, err := Start(Config{
		ListenAddr:  "127.0.0.1:0",
		NextAddr:    r2.ListenAddr().String(),
		IdleTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("start r1: %v", err)
	}
	defer r1.Close()

	// Two clients on the SAME IP (127.0.0.1) with different source ports, 120 unique markers each in parallel.
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for clientID := 0; clientID < 2; clientID++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0}, net.UDPAddrFromAddrPort(r1.ListenAddr()))
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()

			buf := make([]byte, 4096)
			for i := 0; i < 120; i++ {
				payload := []byte(fmt.Sprintf("client-%d-marker-%04d-bytes-%x", id, i, bytes.Repeat([]byte{byte(i)}, (i%200)+1)))
				if _, err := c.Write(payload); err != nil {
					errCh <- fmt.Errorf("client %d write %d: %w", id, i, err)
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := c.Read(buf)
				if err != nil {
					errCh <- fmt.Errorf("client %d read %d: %w", id, i, err)
					return
				}
				if !bytes.Equal(buf[:n], payload) {
					errCh <- fmt.Errorf("client %d packet %d mismatch: got %q want %q", id, i, buf[:n], payload)
					return
				}
			}
		}(clientID)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	s1 := r1.Stats()
	if s1.ActiveMappings != 2 || s1.PacketsClientToNext != 240 || s1.PacketsNextToClient != 240 {
		t.Fatalf("unexpected r1 stats: %+v", s1)
	}
}

func TestRelayForeignUpstreamRejectedAndOversizeDropped(t *testing.T) {
	// Capture outbound port observed by legitimate upstream.
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	r, err := Start(Config{
		ListenAddr:    "127.0.0.1:0",
		NextAddr:      upstream.LocalAddr().String(),
		MaxPacketSize: 512,
		IdleTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r.ListenAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Send oversize packet (> 512 bytes): must be dropped, never truncated.
	oversize := bytes.Repeat([]byte("A"), 600)
	if _, err := client.Write(oversize); err != nil {
		t.Fatal(err)
	}
	// Send valid packet.
	if _, err := client.Write([]byte("valid-packet")); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 1024)
	_ = upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, relayOutAddr, err := upstream.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("upstream read: %v", err)
	}
	if string(buf[:n]) != "valid-packet" {
		t.Fatalf("expected valid-packet (oversize dropped), got %q", buf[:n])
	}

	// Spoof return packet from a foreign UDP socket directly to relay's outbound port.
	foreign, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if _, err := foreign.WriteToUDP([]byte("spoofed-evil"), relayOutAddr); err != nil {
		t.Fatal(err)
	}

	// Client must NOT receive spoofed packet.
	_ = client.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, err := client.Read(buf); err == nil {
		t.Fatalf("client received spoofed packet: %q", buf[:n])
	}

	// Legitimate upstream reply must still arrive cleanly.
	if _, err := upstream.WriteToUDP([]byte("legit-reply"), relayOutAddr); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("client read legit reply: %v", err)
	}
	if string(buf[:n]) != "legit-reply" {
		t.Fatalf("unexpected reply %q", buf[:n])
	}

	st := r.Stats()
	if st.PacketsDroppedForeignUp == 0 {
		t.Fatalf("expected PacketsDroppedForeignUp > 0, got %+v", st)
	}
	if st.PacketsDroppedOversize == 0 {
		t.Fatalf("expected PacketsDroppedOversize > 0, got %+v", st)
	}
}

func TestRelayLimitsIdleReapAndCleanShutdown(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := upstream.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = upstream.WriteToUDP(buf[:n], addr)
		}
	}()

	r, err := Start(Config{
		ListenAddr:           "127.0.0.1:0",
		NextAddr:             upstream.LocalAddr().String(),
		MaxMappings:          2,
		NewMappingRatePerSec: 1000,
		NewMappingBurst:      10,
		IdleTimeout:          150 * time.Millisecond,
		ReapInterval:         30 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Open 4 distinct client sockets; only 2 should be admitted, 2 rejected without crashing.
	clients := make([]*net.UDPConn, 4)
	for i := range clients {
		c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(r.ListenAddr()))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		clients[i] = c
		_, _ = c.Write([]byte(fmt.Sprintf("hi-%d", i)))
	}

	// Wait briefly for ingress loop to process all 4 packets.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := r.Stats()
		if st.ActiveMappings == 2 && st.MappingsRejectedLimit >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := r.Stats()
	if st.ActiveMappings != 2 || st.MappingsRejectedLimit < 2 {
		t.Fatalf("expected 2 active mappings and >=2 limit rejections, got %+v", st)
	}

	// Wait for idle timeout to reap all mappings back to 0.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.Stats().ActiveMappings == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	st = r.Stats()
	if st.ActiveMappings != 0 || st.MappingsEvictedIdle < 2 {
		t.Fatalf("expected mappings reaped to 0, got %+v", st)
	}
}

func TestTwoRealAWGClientsThroughTwoRelaysNetstack(t *testing.T) {
	// End-to-end real AmneziaWG (2 clients -> Relay 1 -> Relay 2 -> Exit) over userspace netstack.
	// Verifies 100 unique markers per client in parallel + relay 2 stop & restart recovery.
	exitPriv, _ := awg.GeneratePrivateKey()
	c1Priv, _ := awg.GeneratePrivateKey()
	c2Priv, _ := awg.GeneratePrivateKey()
	prof := awg.DefaultProfile()

	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitPort := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	exitTun, err := awg.StartNetstack(awg.DeviceConfig{
		InterfaceName:  "exit",
		MTU:            awg.DefaultMTU,
		PrivateKey:     exitPriv,
		ListenPort:     exitPort,
		Profile:        prof,
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.88.0.1")},
		LogLevel:       device.LogLevelSilent,
		Peers: []awg.PeerConfig{
			{PublicKey: c1Priv.PublicKey(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.88.0.2/32")}},
			{PublicKey: c2Priv.PublicKey(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.88.0.3/32")}},
		},
	})
	if err != nil {
		t.Fatalf("start exit: %v", err)
	}
	defer exitTun.Close()

	ln, err := exitTun.Net().ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.88.0.1"), Port: 8080})
	if err != nil {
		t.Fatal(err)
	}
	echo := testsvc.StartEchoServerOnListener(ln, "exit-a-exit")
	defer echo.Close()

	r2, err := Start(Config{
		ListenAddr:  "127.0.0.1:0",
		NextAddr:    fmt.Sprintf("127.0.0.1:%d", exitPort),
		IdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	r2Addr := r2.ListenAddr().String()

	r1, err := Start(Config{
		ListenAddr:  "127.0.0.1:0",
		NextAddr:    r2Addr,
		IdleTimeout: 30 * time.Second,
	})
	if err != nil {
		_ = r2.Close()
		t.Fatal(err)
	}
	defer r1.Close()

	startClient := func(name string, priv awg.Key, ip string) (*awg.Tunnel, *http.Client) {
		tun, err := awg.StartNetstack(awg.DeviceConfig{
			InterfaceName:  name,
			MTU:            awg.DefaultMTU,
			PrivateKey:     priv,
			Profile:        prof,
			LocalAddresses: []netip.Addr{netip.MustParseAddr(ip)},
			LogLevel:       device.LogLevelSilent,
			Peers: []awg.PeerConfig{{
				PublicKey:           exitPriv.PublicKey(),
				Endpoint:            r1.ListenAddr().String(),
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("10.88.0.0/24")},
				PersistentKeepalive: 5,
			}},
		})
		if err != nil {
			t.Fatalf("start client %s: %v", name, err)
		}
		hc := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return tun.Net().DialContext(ctx, network, addr)
				},
			},
		}
		return tun, hc
	}

	c1Tun, c1HTTP := startClient("client1", c1Priv, "10.88.0.2")
	defer c1Tun.Close()
	c2Tun, c2HTTP := startClient("client2", c2Priv, "10.88.0.3")
	defer c2Tun.Close()

	// Parallel 20 unique markers per client through 2 relays in-process (fast under -race).
	// The full >=100 markers/client real-TUN acceptance run executes in test/lab/netns/m01_verify.sh.
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	runBatch := func(tag, expectedIP string, hc *http.Client) {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			marker := fmt.Sprintf("%s-%03d", tag, i)
			resp, err := hc.Get("http://10.88.0.1:8080/echo?marker=" + marker)
			if err != nil {
				errCh <- fmt.Errorf("%s req %d: %w", tag, i, err)
				return
			}
			var er testsvc.EchoResponse
			decErr := json.NewDecoder(resp.Body).Decode(&er)
			resp.Body.Close()
			if decErr != nil {
				errCh <- fmt.Errorf("%s decode %d: %w", tag, i, decErr)
				return
			}
			if er.Marker != marker || er.RemoteIP != expectedIP {
				errCh <- fmt.Errorf("%s mismatch: got %+v want marker=%s ip=%s", tag, er, marker, expectedIP)
				return
			}
		}
	}
	wg.Add(2)
	go runBatch("c1", "10.88.0.2", c1HTTP)
	go runBatch("c2", "10.88.0.3", c2HTTP)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		_ = r2.Close()
		t.Fatal(err)
	}

	// Stop Relay 2: traffic must fail (no direct fallback).
	_ = r2.Close()
	c1HTTP.Transport.(*http.Transport).CloseIdleConnections()
	shortClient := &http.Client{
		Timeout: 800 * time.Millisecond,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return c1Tun.Net().DialContext(ctx, network, addr)
			},
		},
	}
	if _, err := shortClient.Get("http://10.88.0.1:8080/echo?marker=must-fail"); err == nil {
		t.Fatal("expected failure while relay 2 is stopped")
	}

	// Restart Relay 2 on the same address: same route must recover.
	r2New, err := Start(Config{
		ListenAddr:  r2Addr,
		NextAddr:    fmt.Sprintf("127.0.0.1:%d", exitPort),
		IdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("restart r2 on %s: %v", r2Addr, err)
	}
	defer r2New.Close()

	var recovered bool
	for attempt := 0; attempt < 5; attempt++ {
		resp, err := c1HTTP.Get("http://10.88.0.1:8080/echo?marker=recovered")
		if err == nil {
			var er testsvc.EchoResponse
			_ = json.NewDecoder(resp.Body).Decode(&er)
			resp.Body.Close()
			if er.Marker == "recovered" && er.RemoteIP == "10.88.0.2" {
				recovered = true
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("route did not recover after restarting relay 2")
	}
}

func TestWildcardRelayPreservesReplySourceIP(t *testing.T) {
	// Echo UDP upstream on 127.0.0.1:ephemeral
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := up.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = up.WriteToUDP(buf[:n], addr)
		}
	}()

	// Wildcard relay on 0.0.0.0:0 (dual-stack *:port on Linux)
	rel, err := Start(Config{
		ListenAddr:  "0.0.0.0:0",
		NextAddr:    up.LocalAddr().String(),
		IdleTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rel.Close()
	port := rel.ListenAddr().Port()

	// Test primary loopback 127.0.0.1 and, if routable (Linux lo covers 127.0.0.0/8), secondary alias 127.0.0.2!
	targets := []string{"127.0.0.1"}
	if probeLn, perr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2"), Port: 0}); perr == nil {
		_ = probeLn.Close()
		targets = append(targets, "127.0.0.2")
	}

	for _, targetIP := range targets {
		cli, cerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if cerr != nil {
			t.Fatal(cerr)
		}
		dst := netip.MustParseAddrPort(fmt.Sprintf("%s:%d", targetIP, port))
		msg := []byte("ping-" + targetIP)
		if _, werr := cli.WriteToUDPAddrPort(msg, dst); werr != nil {
			_ = cli.Close()
			t.Fatalf("write to %s: %v", dst, werr)
		}
		_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
		rbuf := make([]byte, 256)
		n, replyFrom, rerr := cli.ReadFromUDPAddrPort(rbuf)
		_ = cli.Close()
		if rerr != nil {
			t.Fatalf("read reply from %s: %v", dst, rerr)
		}
		if string(rbuf[:n]) != string(msg) {
			t.Fatalf("payload mismatch: got %q want %q", rbuf[:n], msg)
		}
		gotSrcIP := replyFrom.Addr().Unmap().String()
		if gotSrcIP != targetIP {
			t.Fatalf("wildcard relay replied from wrong source IP: sent to %s, got reply from %s", targetIP, gotSrcIP)
		}
	}
}
