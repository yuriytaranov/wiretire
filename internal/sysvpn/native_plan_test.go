package sysvpn

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

type mockCommandRunner struct {
	recorded []CommandSpec
}

func (m *mockCommandRunner) Run(_ context.Context, spec CommandSpec) (string, error) {
	m.recorded = append(m.recorded, spec)
	return "", nil
}

type mockDetector struct {
	info UnderlayInfo
	err  error
}

func (d mockDetector) CheckPrivileges() error { return d.err }
func (d mockDetector) DetectUnderlay(_ context.Context, _ CommandRunner) (UnderlayInfo, error) {
	return d.info, nil
}
func (d mockDetector) OpenBoundUDP(_ context.Context, _ UnderlayInfo, _ string, _ uint16) (*net.UDPConn, error) {
	addr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	return net.ListenUDP("udp4", addr)
}
func (d mockDetector) DialBoundTCP(ctx context.Context, _ UnderlayInfo, addr string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", addr)
}

func TestNativeControllerDarwinLifecycleAndCrashRecovery(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "macos_state.json")
	runner := &mockCommandRunner{}
	det := mockDetector{
		info: UnderlayInfo{
			InterfaceName:  "en0",
			InterfaceIndex: 4,
			GatewayIP:      "192.0.2.1",
			HardwarePort:   "Wi-Fi",
			PreviousDNS:    []string{"192.0.2.53"},
		},
	}

	ctrl, err := NewNativeController(NativeControllerOptions{
		Platform:      "darwin",
		StateFilePath: stateFile,
		Runner:        runner,
		Detector:      det,
	})
	if err != nil {
		t.Fatalf("NewNativeController(darwin): %v", err)
	}

	ctx := context.Background()
	st, err := ctrl.PrepareKillSwitch(ctx, HelperRequest{
		RunID:          "run-test1",
		Generation:     1,
		RouteID:        "work",
		AllowedEntries: []string{"198.51.100.10:7443"},
	})
	if err != nil {
		t.Fatalf("PrepareKillSwitch: %v", err)
	}
	if !st.KillSwitchActive || !st.TrafficBlocked {
		t.Fatalf("expected kill-switch armed & traffic blocked, got %+v", st)
	}

	if _, err := ctrl.ConfigureCreatedTUN(ctx, "utun9", HelperRequest{
		RunID:      "run-test1",
		Generation: 1,
		RouteID:    "work",
		TunnelCIDR: "10.99.0.2/32",
		MTU:        1280,
	}); err != nil {
		t.Fatalf("ConfigureCreatedTUN: %v", err)
	}
	if _, err := ctrl.ApplyRoutes(ctx, HelperRequest{RunID: "run-test1", Generation: 1, RouteID: "work"}); err != nil {
		t.Fatalf("ApplyRoutes: %v", err)
	}
	if _, err := ctrl.ApplyDNS(ctx, HelperRequest{RunID: "run-test1", Generation: 1, RouteID: "work", DNSServer: "10.99.0.1"}); err != nil {
		t.Fatalf("ApplyDNS: %v", err)
	}
	st, err = ctrl.Activate(ctx, HelperRequest{RunID: "run-test1", Generation: 1, RouteID: "work"})
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if st.Stage != StageActive || st.TrafficBlocked {
		t.Fatalf("expected active non-blocked state, got %+v", st)
	}

	// Simulate crash recovery on next service startup without calling Teardown first:
	recoveryRunner := &mockCommandRunner{}
	_, err = NewNativeController(NativeControllerOptions{
		Platform:      "darwin",
		StateFilePath: stateFile,
		Runner:        recoveryRunner,
		Detector:      det,
	})
	if err != nil {
		t.Fatalf("recovery NewNativeController: %v", err)
	}
	var sawRestoreDNS, sawDeleteEntry, sawFlushPF bool
	for _, c := range recoveryRunner.recorded {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if strings.Contains(joined, "networksetup -setdnsservers Wi-Fi 192.0.2.53") {
			sawRestoreDNS = true
		}
		if strings.Contains(joined, "route -n delete -host 198.51.100.10") {
			sawDeleteEntry = true
		}
		if strings.Contains(joined, "pfctl -a com.wiretire -F all") {
			sawFlushPF = true
		}
	}
	if !sawRestoreDNS || !sawDeleteEntry || !sawFlushPF {
		t.Fatalf("incomplete darwin crash rollback: dns=%v entry=%v pf=%v cmds=%+v",
			sawRestoreDNS, sawDeleteEntry, sawFlushPF, recoveryRunner.recorded)
	}
}

func TestNativeControllerWindowsLifecycleAndTeardown(t *testing.T) {
	tmp := t.TempDir()
	stateFile := filepath.Join(tmp, "win_state.json")
	runner := &mockCommandRunner{}
	det := mockDetector{
		info: UnderlayInfo{
			InterfaceName:  "Ethernet",
			InterfaceIndex: 12,
			GatewayIP:      "203.0.113.1",
		},
	}

	ctrl, err := NewNativeController(NativeControllerOptions{
		Platform:      "windows",
		StateFilePath: stateFile,
		Runner:        runner,
		Detector:      det,
	})
	if err != nil {
		t.Fatalf("NewNativeController(windows): %v", err)
	}

	ctx := context.Background()
	if _, err := ctrl.PrepareKillSwitch(ctx, HelperRequest{
		RunID:          "run-win1",
		Generation:     1,
		RouteID:        "daily",
		AllowedEntries: []string{"198.51.100.20"},
	}); err != nil {
		t.Fatalf("PrepareKillSwitch(win): %v", err)
	}
	if _, err := ctrl.ConfigureCreatedTUN(ctx, "WireTire", HelperRequest{
		RunID:      "run-win1",
		Generation: 1,
		RouteID:    "daily",
		TunnelCIDR: "10.88.0.5/32",
		MTU:        1280,
	}); err != nil {
		t.Fatalf("ConfigureCreatedTUN(win): %v", err)
	}
	if _, err := ctrl.ApplyRoutes(ctx, HelperRequest{RunID: "run-win1", Generation: 1, RouteID: "daily"}); err != nil {
		t.Fatalf("ApplyRoutes(win): %v", err)
	}
	if _, err := ctrl.ApplyDNS(ctx, HelperRequest{RunID: "run-win1", Generation: 1, RouteID: "daily", DNSServer: "10.88.0.1"}); err != nil {
		t.Fatalf("ApplyDNS(win): %v", err)
	}
	if _, err := ctrl.Teardown(ctx, HelperRequest{RunID: "run-win1", Generation: 1, RouteID: "daily"}); err != nil {
		t.Fatalf("Teardown(win): %v", err)
	}

	var sawWinDNS, sawWinSplitRoute, sawWinFWCleanup bool
	for _, c := range runner.recorded {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if strings.Contains(joined, "dnsservers name=WireTire source=static address=10.88.0.1") {
			sawWinDNS = true
		}
		if strings.Contains(joined, "add route 0.0.0.0/1 interface=WireTire") {
			sawWinSplitRoute = true
		}
		if strings.Contains(joined, "delete rule name=WireTire-KillSwitch-BlockIPv6") {
			sawWinFWCleanup = true
		}
	}
	if !sawWinDNS || !sawWinSplitRoute || !sawWinFWCleanup {
		t.Fatalf("missing expected Windows sysvpn commands: dns=%v route=%v fw_clean=%v",
			sawWinDNS, sawWinSplitRoute, sawWinFWCleanup)
	}
}
