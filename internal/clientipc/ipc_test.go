package clientipc

import (
	"context"
	"net"
	"testing"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/clientcore"
	"wiretire/internal/control"
	"wiretire/internal/socks5"
)

type noopTun struct{}

func (noopTun) Dialer() socks5.TunnelDialer                        { return nil }
func (noopTun) Verify(context.Context, string, string) (string, error) { return "203.0.113.21", nil }
func (noopTun) Close() error                                       { return nil }

func TestIPCServerClientRoundTripWatchAndShutdown(t *testing.T) {
	dataDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	initRes, err := control.InitServer(control.InitOptions{
		DataDir:   dataDir,
		NetworkID: "ipc-test-net",
		NodeID:    "relay-a",
		Endpoints: []string{addr},
	})
	if err != nil {
		t.Fatal(err)
	}
	exitPriv, _ := awg.GeneratePrivateKey()
	srv, err := control.NewServer(control.ServerOptions{
		DataDir: dataDir,
		DataplaneInfoFunc: func() (string, uint16, string) {
			return exitPriv.PublicKey().Base64(), 51820, "203.0.113.10"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(addr); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	ownerDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	initRes.BootstrapBundle.Endpoint = addr
	if _, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "dev-ipc",
		NodeEndpoints: []string{addr},
	}); err != nil {
		t.Fatal(err)
	}

	cc, prof, _ := control.DialClientDir(ownerDir, nil)
	rCli := pb.NewRoutesServiceClient(cc)
	_, _ = rCli.Save(ctx, &pb.SaveRouteRequest{
		Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "s1"},
		RouteId:     "work",
		Name:        "Работа",
		AllowDirect: true,
		Revision:    &pb.RouteRevision{ExitId: "relay-a", Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG},
	})
	_, _ = rCli.Prepare(ctx, &pb.PrepareRouteRequest{Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "p1"}, RouteId: "work", Revision: 1})
	_, _ = rCli.Publish(ctx, &pb.PublishRouteRequest{Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: "pub1"}, RouteId: "work", Revision: 1})
	_ = cc.Close()

	core, err := clientcore.Open(clientcore.Options{
		ConfigDir: ownerDir,
		TunnelFactory: func(context.Context, awg.DeviceConfig) (clientcore.TunnelHandle, error) {
			return noopTun{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer core.Shutdown(ctx)

	stopCalled := make(chan struct{}, 1)
	ipcSrv, err := StartServer(ownerDir, core, func() {
		select {
		case stopCalled <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ipcSrv.Close()

	cli := NewClient(ownerDir)
	if !cli.Ping(ctx) {
		t.Fatal("Ping failed")
	}

	// Start watch stream before connect.
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	snapsCh := make(chan clientcore.CoreSnapshot, 10)
	go func() {
		_ = cli.Watch(watchCtx, func(s clientcore.CoreSnapshot) bool {
			snapsCh <- s
			return true
		})
	}()
	// Initial snapshot
	select {
	case s := <-snapsCh:
		if s.DeviceID != "dev-ipc" {
			t.Fatalf("unexpected initial watch snapshot: %+v", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial watch snapshot")
	}

	// Connect via IPC
	connSnap, err := cli.Connect(ctx, clientcore.ConnectRequest{RouteRef: "Работа", Mode: clientcore.ModeVerify})
	if err != nil || connSnap.VPNState != clientcore.VPNConnected {
		t.Fatalf("IPC Connect failed: snap=%+v err=%v", connSnap, err)
	}
	// Disconnect via IPC
	discSnap, err := cli.Disconnect(ctx, "work")
	if err != nil || discSnap.VPNState != clientcore.VPNOff {
		t.Fatalf("IPC Disconnect failed: snap=%+v err=%v", discSnap, err)
	}
	// Shutdown trigger
	if err := cli.Shutdown(ctx); err != nil {
		t.Fatalf("IPC Shutdown failed: %v", err)
	}
	select {
	case <-stopCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected onStop callback on IPC Shutdown")
	}
}
