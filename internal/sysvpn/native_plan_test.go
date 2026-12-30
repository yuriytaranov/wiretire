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

func TestNativeControllerExternalVPNConflictAndLANPreservation(t *testing.T) {
	tmp := t.TempDir()
	runner := &mockCommandRunner{}
	conflictDet := mockDetector{
		info: UnderlayInfo{
			InterfaceName:     "en0",
			InterfaceIndex:    4,
			GatewayIP:         "192.168.10.1",
			HardwarePort:      "Wi-Fi",
			ActiveExternalTUN: "utun7",
		},
	}
	ctrl, err := NewNativeController(NativeControllerOptions{
		Platform:      "darwin",
		StateFilePath: filepath.Join(tmp, "conflict.json"),
		Runner:        runner,
		Detector:      conflictDet,
	})
	if err != nil {
		t.Fatalf("NewNativeController: %v", err)
	}
	_, err = ctrl.PrepareKillSwitch(context.Background(), HelperRequest{
		RunID:          "run-conflict",
		Generation:     1,
		RouteID:        "exit-a",
		AllowedEntries: []string{"198.51.100.10:27443"},
	})
	if err == nil || !strings.Contains(err.Error(), "utun7") {
		t.Fatalf("expected external VPN conflict error mentioning utun7, got: %v", err)
	}

	// Verify private LAN routes (192.168.0.0/16, 172.16.0.0/12), link-local/mDNS IPv6 exemptions, and interface-scoped delete.
	ksPlan, err := BuildKillSwitchPlan("darwin", []string{"198.51.100.10"}, UnderlayInfo{GatewayIP: "192.168.10.1"})
	if err != nil {
		t.Fatalf("BuildKillSwitchPlan: %v", err)
	}
	var sawPFLANIPv6 bool
	for _, c := range ksPlan {
		if c.Name == "pfctl" && strings.Contains(c.Stdin, "fe80::/10") && strings.Contains(c.Stdin, "ff02::/16") {
			sawPFLANIPv6 = true
		}
	}
	if !sawPFLANIPv6 {
		t.Fatalf("expected pf rule to preserve LAN link-local and mDNS IPv6: %+v", ksPlan)
	}

	rPlan, err := BuildRoutesPlan("darwin", "utun9", "10.99.0.2", UnderlayInfo{GatewayIP: "192.168.10.1"})
	if err != nil {
		t.Fatalf("BuildRoutesPlan: %v", err)
	}
	var sawLAN192, sawScopedDel bool
	for _, c := range rPlan {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if strings.Contains(joined, "route -n add -net 192.168.0.0/16 192.168.10.1") {
			sawLAN192 = true
		}
		if strings.Contains(joined, "route -n delete -net 0.0.0.0/1 -interface utun9") {
			sawScopedDel = true
		}
	}
	if !sawLAN192 || !sawScopedDel {
		t.Fatalf("expected LAN 192.168.0.0/16 route and interface-scoped delete, got: %+v", rPlan)
	}

	// Verify sanitizePreviousDNS never restores a stale tunnel Exit DNS IP back onto Wi-Fi.
	td := BuildTeardownPlan(PersistedNativeState{
		Platform:    "darwin",
		TUNName:     "utun4",
		TunnelIP:    "10.193.0.11",
		DNSServer:   "10.193.0.1",
		DNSModified: true,
		Underlay: UnderlayInfo{
			HardwarePort: "Wi-Fi",
			PreviousDNS:  []string{"10.193.0.1"},
		},
	})
	var sawEmptyRestore bool
	for _, c := range td {
		if c.Name == "networksetup" && strings.Join(c.Args, " ") == "-setdnsservers Wi-Fi Empty" {
			sawEmptyRestore = true
		}
	}
	if !sawEmptyRestore {
		t.Fatalf("expected teardown to reset self-poisoned tunnel DNS back to Empty (DHCP), got: %+v", td)
	}
}

type mutableDetector struct {
	info UnderlayInfo
}

func (d *mutableDetector) CheckPrivileges() error { return nil }
func (d *mutableDetector) DetectUnderlay(_ context.Context, _ CommandRunner) (UnderlayInfo, error) {
	return d.info, nil
}
func (d *mutableDetector) OpenBoundUDP(_ context.Context, _ UnderlayInfo, _ string, _ uint16) (*net.UDPConn, error) {
	addr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	return net.ListenUDP("udp4", addr)
}
func (d *mutableDetector) DialBoundTCP(ctx context.Context, _ UnderlayInfo, addr string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", addr)
}

func TestNativeControllerRefreshUnderlayRepinsEntriesOnSameInterfaceGatewayChange(t *testing.T) {
	tmp := t.TempDir()
	runner := &mockCommandRunner{}
	det := &mutableDetector{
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
		StateFilePath: filepath.Join(tmp, "wake_gw.json"),
		Runner:        runner,
		Detector:      det,
	})
	if err != nil {
		t.Fatalf("NewNativeController: %v", err)
	}

	ctx := context.Background()
	// When VPN is StageOff, RefreshUnderlay must not arm pf or install host routes.
	if _, err := ctrl.RefreshUnderlay(ctx, "run-idle", 1); err != nil {
		t.Fatalf("RefreshUnderlay(off): %v", err)
	}
	if len(runner.recorded) != 0 {
		t.Fatalf("expected zero commands while StageOff, got %+v", runner.recorded)
	}

	if _, err := ctrl.PrepareKillSwitch(ctx, HelperRequest{
		RunID:          "run-wake",
		Generation:     1,
		RouteID:        "work",
		AllowedEntries: []string{"198.51.100.10:27443"},
	}); err != nil {
		t.Fatalf("PrepareKillSwitch: %v", err)
	}
	if _, err := ctrl.ConfigureCreatedTUN(ctx, "utun5", HelperRequest{
		RunID:      "run-wake",
		Generation: 1,
		RouteID:    "work",
		TunnelCIDR: "10.99.0.2/32",
		MTU:        1280,
	}); err != nil {
		t.Fatalf("ConfigureCreatedTUN: %v", err)
	}
	if _, err := ctrl.ApplyDNS(ctx, HelperRequest{
		RunID:      "run-wake",
		Generation: 1,
		RouteID:    "work",
		DNSServer:  "10.99.0.1",
	}); err != nil {
		t.Fatalf("ApplyDNS: %v", err)
	}

	runner.recorded = nil
	// Simulate waking up on a different Wi-Fi network (still en0, new gateway 203.0.113.1, Wi-Fi DNS still showing tunnel DNS).
	det.info.GatewayIP = "203.0.113.1"
	det.info.PreviousDNS = []string{"10.99.0.1"}

	st, err := ctrl.RefreshUnderlay(ctx, "run-wake", 1)
	if err != nil {
		t.Fatalf("RefreshUnderlay(active): %v", err)
	}
	if st.UnderlayGateway != "203.0.113.1" {
		t.Fatalf("expected updated UnderlayGateway 203.0.113.1, got %q", st.UnderlayGateway)
	}

	var sawRepinnedRoute bool
	for _, c := range runner.recorded {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if strings.Contains(joined, "route -n add -host 198.51.100.10 203.0.113.1") {
			sawRepinnedRoute = true
		}
	}
	if !sawRepinnedRoute {
		t.Fatalf("expected entry host route repinned to new gateway 203.0.113.1 on same en0, got %+v", runner.recorded)
	}

	// Verify original pre-VPN DNS (192.0.2.53) was preserved across RefreshUnderlay!
	runner.recorded = nil
	if _, err := ctrl.Teardown(ctx, HelperRequest{RunID: "run-wake", Generation: 1, RouteID: "work"}); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	var sawRestoredOrigDNS bool
	for _, c := range runner.recorded {
		joined := c.Name + " " + strings.Join(c.Args, " ")
		if strings.Contains(joined, "networksetup -setdnsservers Wi-Fi 192.0.2.53") {
			sawRestoredOrigDNS = true
		}
	}
	if !sawRestoredOrigDNS {
		t.Fatalf("expected original pre-VPN DNS 192.0.2.53 restored on teardown, got %+v", runner.recorded)
	}
}
