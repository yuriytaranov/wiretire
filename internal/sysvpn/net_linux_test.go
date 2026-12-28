//go:build linux

package sysvpn

import (
	"slices"
	"strings"
	"testing"
)

func TestRenderNFTKillSwitchIncludesCustomEntryUDPPortsAndLAN(t *testing.T) {
	script, err := renderNFTKillSwitch(
		"wiretire_sysvpn",
		"wt0",
		DefaultFWMark,
		[]string{"192.0.2.16"},
		27443,
		[]uint16{38582, 20000},
		underlayLAN{Interface: "eth0", Subnets: []string{"192.168.5.0/24"}},
		true,
	)
	if err != nil {
		t.Fatalf("renderNFTKillSwitch: %v", err)
	}
	for _, want := range []string{
		"ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
		"meta mark 0x5754 ip daddr { 192.0.2.16 } udp dport 20000-29999 accept",
		"meta mark 0x5754 ip daddr { 192.0.2.16 } udp dport { 38582, 51820 } accept",
		"oifname \"eth0\" ip daddr { 192.168.5.0/24 } udp dport 53 counter reject with icmp admin-prohibited",
		"oifname \"eth0\" ip daddr { 192.168.5.0/24 } tcp dport 53 counter reject with icmp admin-prohibited",
		"oifname \"eth0\" ip daddr { 192.168.5.0/24 } accept",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing rule %q in:\n%s", want, script)
		}
	}

	// Default case without custom ports or LAN CIDRs preserves single-port rule format.
	defaultScript, err := renderNFTKillSwitch("wiretire_sysvpn", "wt0", DefaultFWMark, []string{"192.0.2.16"}, 27443, nil, underlayLAN{}, false)
	if err != nil {
		t.Fatalf("renderNFTKillSwitch default: %v", err)
	}
	if !strings.Contains(defaultScript, "meta mark 0x5754 ip daddr { 192.0.2.16 } udp dport 51820 accept") {
		t.Fatalf("missing default 51820 rule:\n%s", defaultScript)
	}
	if strings.Contains(defaultScript, "udp dport 67-68 accept") || strings.Contains(defaultScript, "38582") || strings.Contains(defaultScript, "wt0") {
		t.Fatalf("unexpected exception while blocked:\n%s", defaultScript)
	}
}

func TestPrivateLinkSubnets(t *testing.T) {
	routes := `192.168.5.0/24 proto kernel scope link src 192.168.5.10
10.0.0.0/8 scope link
172.16.0.0/12 scope link
192.168.5.0/24 scope link
192.168.0.0/13 scope link
172.16.0.0/11 scope link
10.99.0.0/16 via 192.168.5.1
10.100.0.0/16 scope link linkdown
203.0.113.0/24 scope link
default dev eth0
fe80::/64
invalid`
	want := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.5.0/24"}
	if got := privateLinkSubnets(routes); !slices.Equal(got, want) {
		t.Fatalf("private link prefixes = %v, want %v", got, want)
	}
}
