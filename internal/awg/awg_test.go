package awg

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"wiretire/internal/testsvc"
)

func TestKeyGenerationAndEncoding(t *testing.T) {
	priv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	if priv.IsZero() {
		t.Fatal("private key is zero")
	}
	pub := priv.PublicKey()
	if pub.IsZero() || pub == priv {
		t.Fatal("invalid derived public key")
	}

	b64, err := ParseKeyBase64(pub.Base64())
	if err != nil || b64 != pub {
		t.Fatalf("base64 roundtrip failed: err=%v", err)
	}
	hx, err := ParseKeyHex(pub.Hex())
	if err != nil || hx != pub {
		t.Fatalf("hex roundtrip failed: err=%v", err)
	}

	priv.Zero()
	if !priv.IsZero() {
		t.Fatal("Zero did not clear key")
	}
}

func TestProfileValidation(t *testing.T) {
	p := DefaultProfile()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultProfile invalid: %v", err)
	}

	badCollision := p
	badCollision.S1 = 10
	badCollision.S2 = 66 // S1 + 56 == S2 forbidden by AWG
	if err := badCollision.Validate(); err == nil {
		t.Fatal("expected error when S1+56 == S2")
	}

	badDupHeader := p
	badDupHeader.H2 = badDupHeader.H1
	if err := badDupHeader.Validate(); err == nil {
		t.Fatal("expected error for duplicate H headers")
	}
}

func TestNetstackRealAWGDirectHandshakeAndHTTP(t *testing.T) {
	// Unprivileged multi-device sanity check with real amneziawg-go v3 over loopback UDP.
	// Note: this validates library wiring and clean shutdown; full network isolation proof runs in Linux netns.
	exitPriv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	prof := DefaultProfile()

	// Pick an ephemeral free UDP port for the exit listener.
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exitPort := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	_ = probe.Close()

	exitTun, err := StartNetstack(DeviceConfig{
		InterfaceName:  "awg-exit-test",
		MTU:            DefaultMTU,
		PrivateKey:     exitPriv,
		ListenPort:     exitPort,
		Profile:        prof,
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.77.0.1")},
		LogLevel:       device.LogLevelSilent,
		Peers: []PeerConfig{{
			PublicKey:  clientPriv.PublicKey(),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")},
		}},
	})
	if err != nil {
		t.Fatalf("StartNetstack exit: %v", err)
	}
	defer func() { _ = exitTun.Close() }()

	// Verify RedactedStatus never leaks private key.
	status, err := exitTun.RedactedStatus()
	if err != nil {
		t.Fatalf("RedactedStatus: %v", err)
	}
	if strings.Contains(status, exitPriv.Hex()) || strings.Contains(status, "private_key=") {
		t.Fatal("RedactedStatus leaked private key")
	}

	// Start controlled HTTP echo server inside Exit's netstack.
	ln, err := exitTun.Net().ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.77.0.1"), Port: 8080})
	if err != nil {
		t.Fatalf("exit netstack ListenTCP: %v", err)
	}
	echoSrv := testsvc.StartEchoServerOnListener(ln, "exit-unit-test")
	defer func() { _ = echoSrv.Close() }()

	clientTun, err := StartNetstack(DeviceConfig{
		InterfaceName:  "awg-client-test",
		MTU:            DefaultMTU,
		PrivateKey:     clientPriv,
		Profile:        prof,
		LocalAddresses: []netip.Addr{netip.MustParseAddr("10.77.0.2")},
		LogLevel:       device.LogLevelSilent,
		Peers: []PeerConfig{{
			PublicKey:  exitPriv.PublicKey(),
			Endpoint:   fmt.Sprintf("127.0.0.1:%d", exitPort),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
		}},
	})
	if err != nil {
		t.Fatalf("StartNetstack client: %v", err)
	}
	defer func() { _ = clientTun.Close() }()

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return clientTun.Net().DialContext(ctx, network, addr)
			},
		},
	}

	resp, err := httpClient.Get("http://10.77.0.1:8080/echo?marker=awg-unit-ok")
	if err != nil {
		t.Fatalf("HTTP through AWG tunnel failed: %v", err)
	}
	defer resp.Body.Close()

	var body testsvc.EchoResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode echo response: %v", err)
	}
	if body.Marker != "awg-unit-ok" || body.RemoteIP != "10.77.0.2" {
		t.Fatalf("unexpected echo response: %+v", body)
	}
}
