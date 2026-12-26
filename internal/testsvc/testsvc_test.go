package testsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestEchoServerAndDNSServer(t *testing.T) {
	echo, err := StartEchoServer("127.0.0.1:0", "lab-echo")
	if err != nil {
		t.Fatalf("StartEchoServer: %v", err)
	}
	defer func() { _ = echo.Close() }()

	resp, err := http.Get(fmt.Sprintf("http://%s/echo?marker=m-123", echo.Addr()))
	if err != nil {
		t.Fatalf("GET /echo: %v", err)
	}
	defer resp.Body.Close()

	var er EchoResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if er.Marker != "m-123" || er.ServiceID != "lab-echo" || er.RemoteIP != "127.0.0.1" {
		t.Fatalf("unexpected response: %+v", er)
	}

	dnsSrv, err := StartDNSServer("127.0.0.1:0", map[string][]netip.Addr{
		"echo.lab.test":   {netip.MustParseAddr("203.0.113.10")},
		"marker.lab.test": {netip.MustParseAddr("203.0.113.99"), netip.MustParseAddr("2001:db8::99")},
	})
	if err != nil {
		t.Fatalf("StartDNSServer: %v", err)
	}
	defer func() { _ = dnsSrv.Close() }()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", dnsSrv.Addr())
		},
	}

	ips, err := resolver.LookupIP(context.Background(), "ip4", "echo.lab.test")
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.10" {
		t.Fatalf("LookupIP echo.lab.test got %v, err=%v", ips, err)
	}
	ips6, err := resolver.LookupIP(context.Background(), "ip6", "marker.lab.test")
	if err != nil || len(ips6) != 1 || ips6[0].String() != "2001:db8::99" {
		t.Fatalf("LookupIP ip6 marker.lab.test got %v, err=%v", ips6, err)
	}
	if _, err := resolver.LookupIP(context.Background(), "ip4", "unknown.lab.test"); err == nil {
		t.Fatal("expected NXDOMAIN error for unknown.lab.test")
	}
	if dnsSrv.QueryCount() < 3 {
		t.Fatalf("expected >= 3 DNS queries, got %d", dnsSrv.QueryCount())
	}
}
