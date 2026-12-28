//go:build linux

package sysvpn

import (
	"strings"
	"testing"
)

func TestRenderNFTKillSwitchIncludesCustomEntryUDPPorts(t *testing.T) {
	script, err := renderNFTKillSwitch("wiretire_sysvpn", "wt0", DefaultFWMark, []string{"192.0.2.16"}, 27443, []uint16{38582, 20000}, true)
	if err != nil {
		t.Fatalf("renderNFTKillSwitch: %v", err)
	}
	if !strings.Contains(script, "meta mark 0x5754 ip daddr { 192.0.2.16 } udp dport 20000-29999 accept") {
		t.Fatalf("missing relay range rule:\n%s", script)
	}
	if !strings.Contains(script, "meta mark 0x5754 ip daddr { 192.0.2.16 } udp dport { 38582, 51820 } accept") {
		t.Fatalf("missing custom AWG UDP port set rule:\n%s", script)
	}

	// Default case without custom ports preserves single-port rule format.
	defaultScript, err := renderNFTKillSwitch("wiretire_sysvpn", "wt0", DefaultFWMark, []string{"192.0.2.16"}, 27443, nil, false)
	if err != nil {
		t.Fatalf("renderNFTKillSwitch default: %v", err)
	}
	if !strings.Contains(defaultScript, "meta mark 0x5754 ip daddr { 192.0.2.16 } udp dport 51820 accept") {
		t.Fatalf("missing default 51820 rule:\n%s", defaultScript)
	}
}
