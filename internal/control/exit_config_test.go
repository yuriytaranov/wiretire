package control

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/model"
)

func TestExitSubnetAndDNS_ValidationAndDynamicUpdate(t *testing.T) {
	// 1. ValidateExitConfig rejects invalid/unsupported combinations early.
	badCases := []struct {
		cidr string
		dns  string
	}{
		{"10.199.0.1/32", "10.199.0.1"},      // /32 has no peer addresses
		{"10.199.0.0/16", "10.199.0.1"},      // network address as TUN host
		{"10.199.255.255/16", "10.199.0.1"},  // broadcast address as TUN host
		{"fd00::1/64", "10.199.0.1"},         // IPv6 unsupported
		{"10.199.0.1/16", "127.0.0.1"},       // loopback DNS unreachable over TUN
		{"10.199.0.1/16", "127.0.0.53"},      // loopback stub DNS unreachable over TUN
		{"10.199.0.1/16", "not-an-ip"},       // invalid DNS
	}
	for _, tc := range badCases {
		if _, _, err := model.ValidateExitConfig(tc.cidr, tc.dns); err == nil {
			t.Errorf("expected ValidateExitConfig(%q, %q) to fail, but succeeded", tc.cidr, tc.dns)
		}
	}

	pfx, dns, err := model.ValidateExitConfig("10.199.0.1/16", "auto")
	if err != nil {
		t.Fatalf("ValidateExitConfig auto: %v", err)
	}
	if pfx.String() != "10.199.0.1/16" || dns.String() != "10.199.0.1" {
		t.Fatalf("unexpected auto config: pfx=%s dns=%s", pfx, dns)
	}

	// 2. End-to-end control server test:
	// Start Exit with 10.99.0.1/16, publish route rev=1, verify client gets 10.99.0.10/32.
	// Then update Exit to 10.199.0.1/16 + DNS 10.199.0.1 via SyncNodeConfig WITHOUT recreating network:
	// - Route ActiveRevision stays 1 (not silently altered!)
	// - Next GetPreparedProfile allocates peer IP inside 10.199.0.0/16 and returns dns=10.199.0.1!
	tmp := t.TempDir()
	srvDir := filepath.Join(tmp, "srv")
	ownerDir := filepath.Join(tmp, "owner")

	initRes, err := InitServer(InitOptions{
		DataDir:   srvDir,
		NetworkID: "net-exitcfg",
		NodeID:    "sg",
		Label:     "ExitA",
		Endpoints: []string{"127.0.0.1:0"},
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}

	exitPriv, _ := awg.GeneratePrivateKey()
	srv, err := NewServer(ServerOptions{
		DataDir:          srvDir,
		EnableMonitoring: false,
		DataplaneInfoFunc: func() (string, uint16, string) {
			return exitPriv.PublicKey().Base64(), 51820, "10.99.0.1"
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	addr, err := srv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	initRes.BootstrapBundle.Endpoint = addr
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := BootstrapOwnerFlow(ctx, BootstrapFlowOptions{
		ClientDir:   ownerDir,
		Bundle:      initRes.BootstrapBundle,
		OwnerUserID: "owner",
		DeviceID:    "admin-1",
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	cc, prof, err := DialClientDir(ownerDir, nil)
	if err != nil {
		t.Fatalf("DialClientDir: %v", err)
	}
	defer cc.Close()

	// Create, prepare, and publish a direct route to sg.
	routesCli := pb.NewRoutesServiceClient(cc)
	if _, err := routesCli.Save(ctx, &pb.SaveRouteRequest{
		Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "save-1"},
		RouteId:     "work",
		Name:        "Работа",
		AllowDirect: true,
		Revision:    &pb.RouteRevision{ExitId: "sg", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := routesCli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "prep-1"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if _, err := routesCli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub-1"},
		RouteId:  "work",
		Revision: 1,
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	clientPriv, _ := awg.GeneratePrivateKey()
	connCli := pb.NewConnectionsServiceClient(cc)
	p1, err := connCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		SessionSlot:        "slot1",
		ClientPublicAwgKey: clientPriv.PublicKey().Base64(),
	})
	if err != nil {
		t.Fatalf("GetPreparedProfile 1: %v", err)
	}
	if !strings.HasPrefix(p1.GetTunnelAddress(), "10.99.") || p1.GetDnsServer() != "10.99.0.1" {
		t.Fatalf("expected 10.99.x/32 and dns 10.99.0.1, got tun=%s dns=%s", p1.GetTunnelAddress(), p1.GetDnsServer())
	}

	// Now change sg's subnet & DNS to 10.199.0.1/16 + 10.199.0.1 without recreating the network!
	clusterCli := pb.NewClusterInternalServiceClient(cc)
	syncResp, err := clusterCli.SyncNodeConfig(ctx, &pb.SyncNodeConfigRequest{
		NodeId:         "sg",
		ExitTunnelCidr: "10.199.0.1/16",
		ExitDnsServer:  "10.199.0.1",
	})
	if err != nil || !syncResp.GetUpdated() {
		t.Fatalf("SyncNodeConfig: resp=%v err=%v", syncResp, err)
	}

	// Route active_revision MUST remain 1 (never silently altered)!
	lr, err := routesCli.ListRoutes(ctx, &pb.ListRoutesRequest{})
	if err != nil || len(lr.GetRoutes()) != 1 || lr.GetRoutes()[0].GetActiveRevision() != 1 || lr.GetRoutes()[0].GetLatestRevision() != 1 {
		t.Fatalf("route revision unexpectedly changed after Exit subnet update: %+v err=%v", lr.GetRoutes(), err)
	}

	// Next GetPreparedProfile MUST allocate inside 10.199.0.0/16 and return DNS 10.199.0.1!
	p2, err := connCli.GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		SessionSlot:        "slot1",
		ClientPublicAwgKey: clientPriv.PublicKey().Base64(),
	})
	if err != nil {
		t.Fatalf("GetPreparedProfile 2: %v", err)
	}
	pfx199 := netip.MustParsePrefix("10.199.0.0/16")
	tunPfx, err := netip.ParsePrefix(p2.GetTunnelAddress())
	if err != nil || !pfx199.Contains(tunPfx.Addr()) || tunPfx.Addr().String() == "10.199.0.1" {
		t.Fatalf("expected peer IP inside 10.199.0.0/16 (not .0.1), got %s", p2.GetTunnelAddress())
	}
	if p2.GetDnsServer() != "10.199.0.1" {
		t.Fatalf("expected updated DNS 10.199.0.1, got %s", p2.GetDnsServer())
	}

	// Invalid update via SyncNodeConfig is rejected cleanly.
	if _, err := clusterCli.SyncNodeConfig(ctx, &pb.SyncNodeConfigRequest{
		NodeId:         "sg",
		ExitTunnelCidr: "10.199.0.1/32",
	}); err == nil {
		t.Fatal("expected /32 exit_tunnel_cidr to be rejected by SyncNodeConfig")
	}
}
