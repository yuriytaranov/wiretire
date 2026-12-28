package sysvpn

import (
	"slices"
	"testing"
)

func TestValidateHelperRequestRejectsUnsafeInputs(t *testing.T) {
	bad := []struct {
		name string
		req  HelperRequest
	}{
		{
			name: "unsupported action / shell injection",
			req:  HelperRequest{Action: Action("sh -c id"), RunID: "run1", Generation: 1},
		},
		{
			name: "shell metacharacters in route_id",
			req:  HelperRequest{Action: ActionPrepareKillSwitch, RunID: "run1", Generation: 1, RouteID: "daily;rm -rf /", AllowedEntries: []string{"192.0.2.11"}},
		},
		{
			name: "path traversal in run_id",
			req:  HelperRequest{Action: ActionPrepareKillSwitch, RunID: "../etc/passwd", Generation: 1, RouteID: "daily", AllowedEntries: []string{"192.0.2.11"}},
		},
		{
			name: "zero generation",
			req:  HelperRequest{Action: ActionPrepareKillSwitch, RunID: "run1", Generation: 0, RouteID: "daily", AllowedEntries: []string{"192.0.2.11"}},
		},
		{
			name: "loopback in allowed_entries",
			req:  HelperRequest{Action: ActionPrepareKillSwitch, RunID: "run1", Generation: 1, RouteID: "daily", AllowedEntries: []string{"127.0.0.1"}},
		},
		{
			name: "ipv6 or hostname in allowed_entries",
			req:  HelperRequest{Action: ActionPrepareKillSwitch, RunID: "run1", Generation: 1, RouteID: "daily", AllowedEntries: []string{"evil.example.com"}},
		},
		{
			name: "invalid CIDR in open_tun",
			req:  HelperRequest{Action: ActionOpenTUN, RunID: "run1", Generation: 1, RouteID: "daily", TunnelCIDR: "0.0.0.0/0"},
		},
		{
			name: "out of range MTU",
			req:  HelperRequest{Action: ActionOpenTUN, RunID: "run1", Generation: 1, RouteID: "daily", TunnelCIDR: "10.99.0.10/32", MTU: 9000},
		},
		{
			name: "invalid DNS server",
			req:  HelperRequest{Action: ActionApplyDNS, RunID: "run1", Generation: 1, RouteID: "daily", DNSServer: "8.8.8.8\nnameserver 1.1.1.1"},
		},
		{
			name: "shell in block_reason",
			req:  HelperRequest{Action: ActionBlockTunnel, RunID: "run1", Generation: 1, BlockReason: "expired; reboot"},
		},
		{
			name: "zero port in allowed_udp_ports",
			req:  HelperRequest{Action: ActionPrepareKillSwitch, RunID: "run1", Generation: 1, RouteID: "daily", AllowedEntries: []string{"192.0.2.11"}, AllowedUDPPorts: []uint16{38582, 0}},
		},
		{
			name: "dial_marked_tcp zero port",
			req:  HelperRequest{Action: ActionDialMarkedTCP, RunID: "run1", TargetIP: "192.0.2.11", TargetPort: 0},
		},
	}

	for _, tc := range bad {
		if err := ValidateHelperRequest(tc.req); err == nil {
			t.Fatalf("expected error for %s, got nil", tc.name)
		}
	}

	// Positive cases
	good := []HelperRequest{
		{Action: ActionHealth},
		{Action: ActionPrepareKillSwitch, RunID: "run-abc_1", Generation: 1, RouteID: "daily", AllowedEntries: []string{"192.0.2.11:20000"}, AllowedUDPPorts: []uint16{38582, 20000}},
		{Action: ActionOpenTUN, RunID: "run-abc_1", Generation: 1, RouteID: "daily", TunnelCIDR: "10.99.0.10/32", MTU: 1280},
		{Action: ActionApplyRoutes, RunID: "run-abc_1", Generation: 1, RouteID: "daily"},
		{Action: ActionApplyDNS, RunID: "run-abc_1", Generation: 1, RouteID: "daily", DNSServer: "203.0.113.11"},
		{Action: ActionActivate, RunID: "run-abc_1", Generation: 1, RouteID: "daily"},
		{Action: ActionBlockTunnel, RunID: "run-abc_1", Generation: 1, BlockReason: "grant_expired"},
		{Action: ActionTeardown, RunID: "run-abc_1", Generation: 2},
		{Action: ActionOpenMarkedUDP, RunID: "run-abc_1", TargetIP: "192.0.2.11", TargetPort: 20000},
		{Action: ActionDialMarkedTCP, RunID: "run-abc_1", TargetIP: "192.0.2.11", TargetPort: 7443},
	}
	for _, req := range good {
		if err := ValidateHelperRequest(req); err != nil {
			t.Fatalf("unexpected error for valid action %s: %v", req.Action, err)
		}
	}
}

func TestExtraAWGUDPPortsAndFormatting(t *testing.T) {
	got := ExtraAWGUDPPorts([]uint16{38582, 20000, 29999, 51820, 35899, 38582})
	want := []uint16{35899, 38582, 51820}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtraAWGUDPPorts got %v, want %v", got, want)
	}
	if spec := FormatAWGUDPPortSpec([]uint16{38582, 20000}); spec != "20000-29999,38582,51820" {
		t.Fatalf("FormatAWGUDPPortSpec got %q, want %q", spec, "20000-29999,38582,51820")
	}
	if spec := FormatAWGUDPPortSpec(nil); spec != "20000-29999,51820" {
		t.Fatalf("FormatAWGUDPPortSpec(nil) got %q, want %q", spec, "20000-29999,51820")
	}
}
