package sysvpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CommandSpec represents one deterministic external OS network command with no shell evaluation.
type CommandSpec struct {
	Name   string   `json:"name"`
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin,omitempty"`
	Ignore bool     `json:"ignore_error,omitempty"`
}

// CommandRunner executes external OS network commands (replaceable in unit tests so macOS/Windows
// routing, DNS, and firewall command plans are verified without mutating the development host).
type CommandRunner interface {
	Run(ctx context.Context, spec CommandSpec) (string, error)
}

type ExecCommandRunner struct{}

func (ExecCommandRunner) Run(ctx context.Context, spec CommandSpec) (string, error) {
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if spec.Stdin != "" {
		cmd.Stdin = strings.NewReader(spec.Stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil && !spec.Ignore {
		return string(out), fmt.Errorf("%s %s: %w (%s)", spec.Name, strings.Join(spec.Args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// UnderlayInfo describes the active physical network path underneath the VPN tunnel.
type UnderlayInfo struct {
	InterfaceName     string
	InterfaceIndex    int
	GatewayIP         string
	HardwarePort      string   // macOS networksetup service name (e.g. "Wi-Fi", "Ethernet")
	PreviousDNS       []string // saved pre-VPN DNS servers ("Empty" when DHCP)
	ActiveExternalTUN string   // non-empty if a utun interface already owns 0.0.0.0/1 or default route
}

// UnderlayDetector discovers the physical gateway/interface and binds sockets directly to it.
type UnderlayDetector interface {
	CheckPrivileges() error
	DetectUnderlay(ctx context.Context, runner CommandRunner) (UnderlayInfo, error)
	OpenBoundUDP(ctx context.Context, info UnderlayInfo, targetIP string, targetPort uint16) (*net.UDPConn, error)
	DialBoundTCP(ctx context.Context, info UnderlayInfo, addr string) (net.Conn, error)
}

// PersistedNativeState is atomically written before mutating routes/DNS/firewall so a crash or power
// loss is cleanly rolled back on next service startup without touching non-WireTire network rules.
type PersistedNativeState struct {
	Platform       string       `json:"platform"` // "darwin" | "windows"
	RunID          string       `json:"run_id"`
	Generation     uint64       `json:"generation"`
	RouteID        string       `json:"route_id"`
	Stage          Stage        `json:"stage"`
	TUNName        string       `json:"tun_name"`
	TunnelIP       string       `json:"tunnel_ip"`
	DNSServer      string       `json:"dns_server"`
	AllowedEntries []string     `json:"allowed_entries"`
	Underlay       UnderlayInfo `json:"underlay"`
	DNSModified    bool         `json:"dns_modified"`
	RoutesApplied  bool         `json:"routes_applied"`
	FirewallArmed  bool         `json:"firewall_armed"`
	UpdatedAt      time.Time    `json:"updated_at"`
}

const (
	darwinPFAnchor     = "com.wiretire"
	windowsFWRuleIPv6  = "WireTire-KillSwitch-BlockIPv6"
	windowsFWRuleBlock = "WireTire-KillSwitch-BlockUnencrypted"
	windowsTUNName     = "WireTire"
)

// BuildKillSwitchPlan generates the pre-tunnel kill-switch & physical entry host-route commands.
func BuildKillSwitchPlan(platform string, entries []string, underlay UnderlayInfo) ([]CommandSpec, error) {
	validEntries, err := ValidateEntryIPs(entries)
	if err != nil {
		return nil, err
	}
	if underlay.GatewayIP != "" {
		if _, err := ValidateIPv4(underlay.GatewayIP); err != nil {
			return nil, fmt.Errorf("underlay gateway: %w", err)
		}
	}

	var cmds []CommandSpec
	switch platform {
	case "darwin":
		if underlay.GatewayIP != "" {
			for _, ep := range validEntries {
				cmds = append(cmds,
					CommandSpec{Name: "route", Args: []string{"-n", "delete", "-host", ep}, Ignore: true},
					CommandSpec{Name: "route", Args: []string{"-n", "add", "-host", ep, underlay.GatewayIP}},
				)
			}
		}
		// Block WAN IPv6 egress via dedicated com.wiretire pf anchor to prevent IPv6 bypass leaks
		// while preserving loopback, link-local (fe80::/10), local ULA (fc00::/7), and mDNS/Bonjour multicast (ff01::/16, ff02::/16) for LAN devices.
		pfRules := "pass out quick inet6 from any to { ::1, fe80::/10, fc00::/7, ff01::/16, ff02::/16 }\nblock drop out quick inet6 all\n"
		cmds = append(cmds, CommandSpec{
			Name:   "pfctl",
			Args:   []string{"-a", darwinPFAnchor, "-f", "-"},
			Stdin:  pfRules,
			Ignore: true,
		})

	case "windows":
		if underlay.GatewayIP != "" {
			for _, ep := range validEntries {
				args := []string{"add", ep, "mask", "255.255.255.255", underlay.GatewayIP, "metric", "1"}
				if underlay.InterfaceIndex > 0 {
					args = append(args, "if", fmt.Sprintf("%d", underlay.InterfaceIndex))
				}
				cmds = append(cmds,
					CommandSpec{Name: "route", Args: []string{"delete", ep, "mask", "255.255.255.255"}, Ignore: true},
					CommandSpec{Name: "route", Args: args},
				)
			}
		}
		// Dedicated WireTire-named Windows Firewall rule blocking outbound global WAN IPv6 while preserving local LAN IPv6.
		cmds = append(cmds,
			CommandSpec{
				Name:   "netsh",
				Args:   []string{"advfirewall", "firewall", "delete", "rule", "name=" + windowsFWRuleIPv6},
				Ignore: true,
			},
			CommandSpec{
				Name: "netsh",
				Args: []string{
					"advfirewall", "firewall", "add", "rule",
					"name=" + windowsFWRuleIPv6,
					"dir=out", "action=block", "protocol=ipv6",
					"remoteip=2000::/3",
				},
				Ignore: true,
			},
		)
	default:
		return nil, fmt.Errorf("unsupported native sysvpn platform %q", platform)
	}
	return cmds, nil
}

// BuildTUNAddressPlan configures the OS TUN interface IPv4 address and MTU after creation.
func BuildTUNAddressPlan(platform, tunName, tunnelCIDR string, mtu int) ([]CommandSpec, string, error) {
	pfx, err := ValidateIPv4CIDR(tunnelCIDR)
	if err != nil {
		return nil, "", err
	}
	ipStr := pfx.Addr().String()
	if mtu <= 0 {
		mtu = DefaultMTU
	}

	switch platform {
	case "darwin":
		return []CommandSpec{
			{
				Name: "ifconfig",
				Args: []string{tunName, "inet", ipStr, ipStr, "netmask", "255.255.255.255", "mtu", fmt.Sprintf("%d", mtu), "up"},
			},
		}, ipStr, nil
	case "windows":
		return []CommandSpec{
			{
				Name: "netsh",
				Args: []string{"interface", "ipv4", "set", "address", fmt.Sprintf("name=%s", tunName), "source=static", fmt.Sprintf("addr=%s", ipStr), "mask=255.255.255.255"},
			},
			{
				Name:   "netsh",
				Args:   []string{"interface", "ipv4", "set", "subinterface", tunName, fmt.Sprintf("mtu=%d", mtu), "store=active"},
				Ignore: true,
			},
		}, ipStr, nil
	default:
		return nil, "", fmt.Errorf("unsupported platform %q", platform)
	}
}

// isPrivateLANIPv4 reports whether ipStr is a private RFC1918 LAN gateway address.
func isPrivateLANIPv4(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	return ip != nil && ip.To4() != nil && ip.IsPrivate()
}

// BuildRoutesPlan generates split-default IPv4 routing (0.0.0.0/1 + 128.0.0.0/1) over the TUN
// without deleting the underlying DHCP default route so rollback/recovery is always non-destructive,
// and preserves RFC1918 LAN subnets (192.168.0.0/16, 172.16.0.0/12) via the local LAN gateway.
func BuildRoutesPlan(platform, tunName, tunnelIP string, underlay ...UnderlayInfo) ([]CommandSpec, error) {
	if _, err := ValidateIPv4(tunnelIP); err != nil {
		return nil, err
	}
	var ul UnderlayInfo
	if len(underlay) > 0 {
		ul = underlay[0]
	}
	switch platform {
	case "darwin":
		var cmds []CommandSpec
		if tunName != "" {
			cmds = append(cmds,
				CommandSpec{Name: "route", Args: []string{"-n", "delete", "-net", "0.0.0.0/1", "-interface", tunName}, Ignore: true},
				CommandSpec{Name: "route", Args: []string{"-n", "delete", "-net", "128.0.0.0/1", "-interface", tunName}, Ignore: true},
			)
		}
		cmds = append(cmds,
			CommandSpec{Name: "route", Args: []string{"-n", "add", "-net", "0.0.0.0/1", "-interface", tunName}},
			CommandSpec{Name: "route", Args: []string{"-n", "add", "-net", "128.0.0.0/1", "-interface", tunName}},
		)
		if isPrivateLANIPv4(ul.GatewayIP) {
			for _, lanCIDR := range []string{"192.168.0.0/16", "172.16.0.0/12"} {
				cmds = append(cmds, CommandSpec{
					Name:   "route",
					Args:   []string{"-n", "add", "-net", lanCIDR, ul.GatewayIP},
					Ignore: true,
				})
			}
		}
		return cmds, nil
	case "windows":
		cmds := []CommandSpec{
			{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "0.0.0.0/1", fmt.Sprintf("interface=%s", tunName)}, Ignore: true},
			{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "128.0.0.0/1", fmt.Sprintf("interface=%s", tunName)}, Ignore: true},
			{Name: "netsh", Args: []string{"interface", "ipv4", "add", "route", "0.0.0.0/1", fmt.Sprintf("interface=%s", tunName), "nexthop=0.0.0.0", "metric=5", "store=active"}},
			{Name: "netsh", Args: []string{"interface", "ipv4", "add", "route", "128.0.0.0/1", fmt.Sprintf("interface=%s", tunName), "nexthop=0.0.0.0", "metric=5", "store=active"}},
		}
		if isPrivateLANIPv4(ul.GatewayIP) {
			for _, pair := range [][2]string{{"192.168.0.0", "255.255.0.0"}, {"172.16.0.0", "255.240.0.0"}} {
				args := []string{"add", pair[0], "mask", pair[1], ul.GatewayIP, "metric", "2"}
				if ul.InterfaceIndex > 0 {
					args = append(args, "if", fmt.Sprintf("%d", ul.InterfaceIndex))
				}
				cmds = append(cmds, CommandSpec{Name: "route", Args: args, Ignore: true})
			}
		}
		return cmds, nil
	default:
		return nil, fmt.Errorf("unsupported platform %q", platform)
	}
}

// BuildDNSPlan configures the Exit DNS server over the active tunnel.
func BuildDNSPlan(platform, tunName, dnsServer string, underlay UnderlayInfo) ([]CommandSpec, error) {
	if _, err := ValidateIPv4(dnsServer); err != nil {
		return nil, err
	}
	switch platform {
	case "darwin":
		if strings.TrimSpace(underlay.HardwarePort) == "" {
			return nil, &HelperError{Code: "UNSUPPORTED_DNS_BACKEND", Message: "no active macOS network service detected for DNS configuration"}
		}
		return []CommandSpec{
			{Name: "networksetup", Args: []string{"-setdnsservers", underlay.HardwarePort, dnsServer}},
			{Name: "dscacheutil", Args: []string{"-flushcache"}, Ignore: true},
			{Name: "killall", Args: []string{"-HUP", "mDNSResponder"}, Ignore: true},
		}, nil
	case "windows":
		return []CommandSpec{
			{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", fmt.Sprintf("%s/32", dnsServer), fmt.Sprintf("interface=%s", tunName)}, Ignore: true},
			{Name: "netsh", Args: []string{"interface", "ipv4", "add", "route", fmt.Sprintf("%s/32", dnsServer), fmt.Sprintf("interface=%s", tunName), "nexthop=0.0.0.0", "metric=1", "store=active"}, Ignore: true},
			{Name: "netsh", Args: []string{"interface", "ipv4", "set", "dnsservers", fmt.Sprintf("name=%s", tunName), "source=static", fmt.Sprintf("address=%s", dnsServer), "register=none", "validate=no"}},
			{Name: "ipconfig", Args: []string{"/flushdns"}, Ignore: true},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported platform %q", platform)
	}
}

// sanitizePreviousDNS removes the VPN's own Exit DNS or tunnel /16 address from captured pre-VPN DNS
// so disconnecting after an unclean restart or reinstall never leaves Wi-Fi pointed at a closed tunnel IP.
func sanitizePreviousDNS(prev []string, vpnDNS, tunnelIP string) []string {
	tunIP := net.ParseIP(strings.TrimSpace(tunnelIP)).To4()
	dnsIP := net.ParseIP(strings.TrimSpace(vpnDNS)).To4()
	var clean []string
	for _, raw := range prev {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s).To4()
		if ip != nil {
			if dnsIP != nil && ip.Equal(dnsIP) {
				continue
			}
			if tunIP != nil && ip[0] == 10 && tunIP[0] == 10 && ip[1] == tunIP[1] {
				continue
			}
		} else if s == strings.TrimSpace(vpnDNS) {
			continue
		}
		clean = append(clean, s)
	}
	return clean
}

// BuildTeardownPlan rolls back ONLY WireTire-owned routes, DNS overrides, and firewall rules.
func BuildTeardownPlan(st PersistedNativeState) []CommandSpec {
	var cmds []CommandSpec
	switch st.Platform {
	case "darwin":
		if st.RoutesApplied {
			del0Args := []string{"-n", "delete", "-net", "0.0.0.0/1"}
			del128Args := []string{"-n", "delete", "-net", "128.0.0.0/1"}
			if st.TUNName != "" {
				del0Args = append(del0Args, "-interface", st.TUNName)
				del128Args = append(del128Args, "-interface", st.TUNName)
			}
			cmds = append(cmds,
				CommandSpec{Name: "route", Args: del0Args, Ignore: true},
				CommandSpec{Name: "route", Args: del128Args, Ignore: true},
			)
			if isPrivateLANIPv4(st.Underlay.GatewayIP) {
				for _, lanCIDR := range []string{"192.168.0.0/16", "172.16.0.0/12"} {
					cmds = append(cmds, CommandSpec{
						Name:   "route",
						Args:   []string{"-n", "delete", "-net", lanCIDR, st.Underlay.GatewayIP},
						Ignore: true,
					})
				}
			}
		}
		if st.DNSModified && st.Underlay.HardwarePort != "" {
			dnsArgs := []string{"-setdnsservers", st.Underlay.HardwarePort}
			restored := sanitizePreviousDNS(st.Underlay.PreviousDNS, st.DNSServer, st.TunnelIP)
			if len(restored) == 0 {
				dnsArgs = append(dnsArgs, "Empty")
			} else {
				dnsArgs = append(dnsArgs, restored...)
			}
			cmds = append(cmds,
				CommandSpec{Name: "networksetup", Args: dnsArgs, Ignore: true},
				CommandSpec{Name: "dscacheutil", Args: []string{"-flushcache"}, Ignore: true},
				CommandSpec{Name: "killall", Args: []string{"-HUP", "mDNSResponder"}, Ignore: true},
			)
		}
		for _, ep := range st.AllowedEntries {
			cmds = append(cmds, CommandSpec{Name: "route", Args: []string{"-n", "delete", "-host", ep}, Ignore: true})
		}
		if st.FirewallArmed {
			cmds = append(cmds, CommandSpec{Name: "pfctl", Args: []string{"-a", darwinPFAnchor, "-F", "all"}, Ignore: true})
		}

	case "windows":
		tunName := st.TUNName
		if tunName == "" {
			tunName = windowsTUNName
		}
		if st.RoutesApplied {
			cmds = append(cmds,
				CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "0.0.0.0/1", fmt.Sprintf("interface=%s", tunName)}, Ignore: true},
				CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "128.0.0.0/1", fmt.Sprintf("interface=%s", tunName)}, Ignore: true},
			)
			if isPrivateLANIPv4(st.Underlay.GatewayIP) {
				cmds = append(cmds,
					CommandSpec{Name: "route", Args: []string{"delete", "192.168.0.0", "mask", "255.255.0.0", st.Underlay.GatewayIP}, Ignore: true},
					CommandSpec{Name: "route", Args: []string{"delete", "172.16.0.0", "mask", "255.240.0.0", st.Underlay.GatewayIP}, Ignore: true},
				)
			}
		}
		if st.DNSModified {
			if st.DNSServer != "" {
				cmds = append(cmds, CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", fmt.Sprintf("%s/32", st.DNSServer), fmt.Sprintf("interface=%s", tunName)}, Ignore: true})
			}
			cmds = append(cmds, CommandSpec{Name: "ipconfig", Args: []string{"/flushdns"}, Ignore: true})
		}
		for _, ep := range st.AllowedEntries {
			cmds = append(cmds, CommandSpec{Name: "route", Args: []string{"delete", ep, "mask", "255.255.255.255"}, Ignore: true})
		}
		if st.FirewallArmed {
			cmds = append(cmds,
				CommandSpec{Name: "netsh", Args: []string{"advfirewall", "firewall", "delete", "rule", "name=" + windowsFWRuleIPv6}, Ignore: true},
				CommandSpec{Name: "netsh", Args: []string{"advfirewall", "firewall", "delete", "rule", "name=" + windowsFWRuleBlock}, Ignore: true},
			)
		}
	}
	return cmds
}

// NativeControllerOptions configures an in-process privileged System VPN controller (macOS & Windows).
type NativeControllerOptions struct {
	Platform      string // "darwin" | "windows"
	StateFilePath string
	Runner        CommandRunner
	Detector      UnderlayDetector
	Logger        *slog.Logger
}

// NativeController implements DirectTUNController for macOS and Windows system services.
type NativeController struct {
	mu       sync.Mutex
	platform string
	stateFile string
	runner   CommandRunner
	detector UnderlayDetector
	logger   *slog.Logger
	state    PersistedNativeState
	events   []ProtectionEvent
}

func NewNativeController(opts NativeControllerOptions) (*NativeController, error) {
	if opts.Runner == nil {
		opts.Runner = ExecCommandRunner{}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if opts.Detector == nil {
		opts.Detector = defaultUnderlayDetector()
	}
	if err := opts.Detector.CheckPrivileges(); err != nil {
		return nil, &HelperError{Code: "PERMISSION_DENIED", Message: err.Error()}
	}
	nc := &NativeController{
		platform:  opts.Platform,
		stateFile: opts.StateFilePath,
		runner:    opts.Runner,
		detector:  opts.Detector,
		logger:    opts.Logger,
		state: PersistedNativeState{
			Platform: opts.Platform,
			Stage:    StageOff,
		},
	}
	nc.recoverStaleState()
	return nc, nil
}

func (n *NativeController) UsesDirectTUN() bool { return true }

func (n *NativeController) PreferredTUNName() string {
	if n.platform == "windows" {
		return windowsTUNName
	}
	return "utun"
}

func (n *NativeController) recoverStaleState() {
	if n.stateFile == "" {
		return
	}
	raw, err := os.ReadFile(n.stateFile)
	if err != nil {
		return
	}
	var old PersistedNativeState
	if json.Unmarshal(raw, &old) == nil && old.Stage != "" && old.Stage != StageOff {
		n.logger.Info("rolling back stale WireTire system VPN state from previous run", "stage", old.Stage, "route_id", old.RouteID)
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		for _, spec := range BuildTeardownPlan(old) {
			_, _ = n.runner.Run(ctx, spec)
		}
		cancel()
	}
	_ = os.Remove(n.stateFile)
}

func (n *NativeController) persistLocked() {
	if n.stateFile == "" {
		return
	}
	n.state.UpdatedAt = time.Now().UTC()
	if err := os.MkdirAll(filepath.Dir(n.stateFile), 0o700); err != nil {
		return
	}
	raw, err := json.MarshalIndent(n.state, "", "  ")
	if err != nil {
		return
	}
	tmp := n.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, n.stateFile)
	}
}

func (n *NativeController) recordEventLocked(stage Stage, action, routeID, detail string) {
	ev := ProtectionEvent{
		Timestamp: time.Now().UTC(),
		Stage:     stage,
		Action:    action,
		RouteID:   routeID,
		Detail:    detail,
	}
	n.events = append(n.events, ev)
	if len(n.events) > 32 {
		n.events = append([]ProtectionEvent(nil), n.events[len(n.events)-32:]...)
	}
}

func (n *NativeController) statusLocked() HelperStatus {
	ks := n.state.FirewallArmed
	blocked := n.state.Stage == StageKillSwitchArmed || n.state.Stage == StageBlocked
	dnsMech := "netsh"
	if n.platform == "darwin" {
		dnsMech = "networksetup"
	}
	return HelperStatus{
		OK:                true,
		HelperPID:         os.Getpid(),
		RunID:             n.state.RunID,
		Generation:        n.state.Generation,
		RouteID:           n.state.RouteID,
		Stage:             n.state.Stage,
		KillSwitchActive:  ks,
		TrafficBlocked:    blocked,
		TUNName:           n.state.TUNName,
		TunnelCIDR:        n.state.TunnelIP,
		DNSServer:         n.state.DNSServer,
		DNSMechanism:      dnsMech,
		AllowedEntries:    append([]string(nil), n.state.AllowedEntries...),
		UnderlayInterface: n.state.Underlay.InterfaceName,
		UnderlayGateway:   n.state.Underlay.GatewayIP,
		Events:            append([]ProtectionEvent(nil), n.events...),
	}
}

func (n *NativeController) runSpecsLocked(ctx context.Context, specs []CommandSpec) error {
	for _, s := range specs {
		if _, err := n.runner.Run(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

func (n *NativeController) Health(_ context.Context) (HelperStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.statusLocked(), nil
}

func (n *NativeController) PrepareKillSwitch(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionPrepareKillSwitch
	if err := ValidateHelperRequest(req); err != nil {
		return HelperStatus{}, &HelperError{Code: "INVALID_ARGUMENT", Message: err.Error()}
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	if err := n.detector.CheckPrivileges(); err != nil {
		return HelperStatus{}, &HelperError{Code: "PERMISSION_DENIED", Message: err.Error()}
	}
	underlay, err := n.detector.DetectUnderlay(ctx, n.runner)
	if err != nil {
		return HelperStatus{}, &HelperError{Code: "INTERNAL", Message: fmt.Sprintf("detect physical underlay: %v", err)}
	}
	if underlay.ActiveExternalTUN != "" && underlay.ActiveExternalTUN != n.state.TUNName {
		return HelperStatus{}, &HelperError{
			Code:    "CONFLICT",
			Message: fmt.Sprintf("в системе уже активен другой полнотуннельный VPN (%s). Отключите внешний VPN перед включением основного VPN WireTire или используйте режим SOCKS5", underlay.ActiveExternalTUN),
		}
	}
	entries, err := ValidateEntryIPs(req.AllowedEntries)
	if err != nil {
		return HelperStatus{}, &HelperError{Code: "INVALID_ARGUMENT", Message: err.Error()}
	}
	specs, err := BuildKillSwitchPlan(n.platform, entries, underlay)
	if err != nil {
		return HelperStatus{}, err
	}

	// On Windows route replacement/retry, clean up any previous Wintun split routes and stale /32 Exit DNS
	// route BEFORE overwriting n.state so old Exit routes never linger across route switches.
	if n.platform == "windows" && (n.state.RoutesApplied || n.state.DNSModified) {
		prevTUN := n.state.TUNName
		if prevTUN == "" {
			prevTUN = windowsTUNName
		}
		_, _ = n.runner.Run(ctx, CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "0.0.0.0/1", fmt.Sprintf("interface=%s", prevTUN)}, Ignore: true})
		_, _ = n.runner.Run(ctx, CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "128.0.0.0/1", fmt.Sprintf("interface=%s", prevTUN)}, Ignore: true})
		if n.state.DNSServer != "" {
			_, _ = n.runner.Run(ctx, CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", fmt.Sprintf("%s/32", n.state.DNSServer), fmt.Sprintf("interface=%s", prevTUN)}, Ignore: true})
		}
	}

	// Persist journal BEFORE applying firewall/entry host routes so crash rollback is guaranteed.
	n.state = PersistedNativeState{
		Platform:       n.platform,
		RunID:          req.RunID,
		Generation:     req.Generation,
		RouteID:        req.RouteID,
		Stage:          StageKillSwitchArmed,
		AllowedEntries: entries,
		Underlay:       underlay,
		FirewallArmed:  true,
	}
	n.persistLocked()

	if err := n.runSpecsLocked(ctx, specs); err != nil {
		return HelperStatus{}, err
	}
	n.recordEventLocked(StageKillSwitchArmed, "prepare_killswitch", req.RouteID, underlay.InterfaceName)
	return n.statusLocked(), nil
}

func (n *NativeController) OpenTUN(_ context.Context, _ HelperRequest) (*os.File, HelperStatus, error) {
	return nil, HelperStatus{}, errors.New("NativeController uses in-process DirectTUNController instead of SCM_RIGHTS OpenTUN")
}

func (n *NativeController) ConfigureCreatedTUN(ctx context.Context, tunName string, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionOpenTUN
	if err := ValidateHelperRequest(req); err != nil {
		return HelperStatus{}, &HelperError{Code: "INVALID_ARGUMENT", Message: err.Error()}
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	specs, ipStr, err := BuildTUNAddressPlan(n.platform, tunName, req.TunnelCIDR, req.MTU)
	if err != nil {
		return HelperStatus{}, err
	}
	_, isRealExec := n.runner.(ExecCommandRunner)
	if n.platform == "windows" && isRealExec {
		if ok, derr := configurePlatformTUNDirect(tunName, ipStr, req.MTU); ok {
			if derr != nil {
				return HelperStatus{}, derr
			}
			mtu := req.MTU
			if mtu <= 0 {
				mtu = DefaultMTU
			}
			_, _ = n.runner.Run(ctx, CommandSpec{
				Name:   "netsh",
				Args:   []string{"interface", "ipv4", "set", "subinterface", tunName, fmt.Sprintf("mtu=%d", mtu), "store=active"},
				Ignore: true,
			})
		} else if rerr := n.runSpecsLocked(ctx, specs); rerr != nil {
			return HelperStatus{}, rerr
		}
	} else if err := n.runSpecsLocked(ctx, specs); err != nil {
		return HelperStatus{}, err
	}
	n.state.TUNName = tunName
	n.state.TunnelIP = ipStr
	n.state.Stage = StageTUNCreated
	n.persistLocked()
	n.recordEventLocked(StageTUNCreated, "configure_tun", req.RouteID, tunName+" "+ipStr)
	return n.statusLocked(), nil
}

func (n *NativeController) ApplyRoutes(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionApplyRoutes
	if err := ValidateHelperRequest(req); err != nil {
		return HelperStatus{}, &HelperError{Code: "INVALID_ARGUMENT", Message: err.Error()}
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	specs, err := BuildRoutesPlan(n.platform, n.state.TUNName, n.state.TunnelIP, n.state.Underlay)
	if err != nil {
		return HelperStatus{}, err
	}
	n.state.RoutesApplied = true
	n.state.Stage = StageRoutesApplied
	n.persistLocked()
	if err := n.runSpecsLocked(ctx, specs); err != nil {
		return HelperStatus{}, err
	}
	n.recordEventLocked(StageRoutesApplied, "apply_routes", req.RouteID, n.state.TUNName)
	return n.statusLocked(), nil
}

func (n *NativeController) ApplyDNS(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionApplyDNS
	if err := ValidateHelperRequest(req); err != nil {
		return HelperStatus{}, &HelperError{Code: "INVALID_ARGUMENT", Message: err.Error()}
	}
	n.mu.Lock()
	defer n.mu.Unlock()

	specs, err := BuildDNSPlan(n.platform, n.state.TUNName, req.DNSServer, n.state.Underlay)
	if err != nil {
		return HelperStatus{}, err
	}
	n.state.Underlay.PreviousDNS = sanitizePreviousDNS(n.state.Underlay.PreviousDNS, req.DNSServer, n.state.TunnelIP)
	n.state.DNSServer = req.DNSServer
	n.state.DNSModified = true
	n.state.Stage = StageDNSApplied
	n.persistLocked()
	if err := n.runSpecsLocked(ctx, specs); err != nil {
		return HelperStatus{}, err
	}
	n.recordEventLocked(StageDNSApplied, "apply_dns", req.RouteID, req.DNSServer)
	return n.statusLocked(), nil
}

func (n *NativeController) Activate(_ context.Context, req HelperRequest) (HelperStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.state.Stage = StageActive
	n.persistLocked()
	n.recordEventLocked(StageActive, "activate", req.RouteID, n.state.TUNName)
	return n.statusLocked(), nil
}

func (n *NativeController) BlockTunnel(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.platform == "windows" {
		// Remove split tunnel routes if TUN closed while keeping IPv6 block & entry pins intact.
		if n.state.RoutesApplied && n.state.TUNName != "" {
			_, _ = n.runner.Run(ctx, CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "0.0.0.0/1", fmt.Sprintf("interface=%s", n.state.TUNName)}, Ignore: true})
			_, _ = n.runner.Run(ctx, CommandSpec{Name: "netsh", Args: []string{"interface", "ipv4", "delete", "route", "128.0.0.0/1", fmt.Sprintf("interface=%s", n.state.TUNName)}, Ignore: true})
		}
	}
	n.state.Stage = StageBlocked
	n.persistLocked()
	n.recordEventLocked(StageBlocked, "block_tunnel", n.state.RouteID, req.BlockReason)
	st := n.statusLocked()
	st.BlockReason = req.BlockReason
	st.TrafficBlocked = true
	return st, nil
}

func (n *NativeController) Teardown(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, spec := range BuildTeardownPlan(n.state) {
		_, _ = n.runner.Run(ctx, spec)
	}
	if n.stateFile != "" {
		_ = os.Remove(n.stateFile)
	}
	n.state = PersistedNativeState{
		Platform: n.platform,
		Stage:    StageOff,
	}
	n.recordEventLocked(StageOff, "teardown", req.RouteID, "clean")
	return n.statusLocked(), nil
}

func (n *NativeController) RefreshUnderlay(ctx context.Context, _ string, _ uint64) (HelperStatus, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	info, err := n.detector.DetectUnderlay(ctx, n.runner)
	if err == nil && info.InterfaceName != "" && !strings.HasPrefix(info.InterfaceName, "utun") && info.InterfaceName != n.state.TUNName {
		underlayChanged := n.state.Underlay.InterfaceName != info.InterfaceName || n.state.Underlay.GatewayIP != info.GatewayIP
		if n.state.FirewallArmed && underlayChanged && len(n.state.AllowedEntries) > 0 && info.GatewayIP != "" {
			// Re-pin entry host routes to the newly switched physical gateway (e.g. Wi-Fi <-> Ethernet or new Wi-Fi subnet after sleep).
			if specs, perr := BuildKillSwitchPlan(n.platform, n.state.AllowedEntries, info); perr == nil {
				_ = n.runSpecsLocked(ctx, specs)
			}
		}
		// Preserve saved pre-VPN DNS from initial capture!
		prevDNS := n.state.Underlay.PreviousDNS
		prevPort := n.state.Underlay.HardwarePort
		n.state.Underlay = info
		if len(prevDNS) > 0 && n.state.DNSModified {
			n.state.Underlay.PreviousDNS = prevDNS
		}
		if prevPort != "" && n.state.DNSModified && n.state.Underlay.HardwarePort == "" {
			n.state.Underlay.HardwarePort = prevPort
		}
		if underlayChanged && n.state.Stage != StageOff {
			n.persistLocked()
		}
	}
	return n.statusLocked(), nil
}

func (n *NativeController) OpenMarkedUDP(ctx context.Context, _ string, _ uint64, targetIP string, targetPort uint16) (*net.UDPConn, string, error) {
	n.mu.Lock()
	info := n.state.Underlay
	if info.InterfaceName == "" {
		if detected, err := n.detector.DetectUnderlay(ctx, n.runner); err == nil {
			info = detected
			n.state.Underlay = detected
		}
	}
	n.mu.Unlock()

	uc, err := n.detector.OpenBoundUDP(ctx, info, targetIP, targetPort)
	if err != nil {
		return nil, "", err
	}
	return uc, info.InterfaceName, nil
}

func (n *NativeController) DialMarkedTCP(ctx context.Context, _ string, _ uint64, addr string) (net.Conn, string, error) {
	n.mu.Lock()
	info := n.state.Underlay
	if info.InterfaceName == "" {
		if detected, err := n.detector.DetectUnderlay(ctx, n.runner); err == nil {
			info = detected
			n.state.Underlay = detected
		}
	}
	n.mu.Unlock()

	conn, err := n.detector.DialBoundTCP(ctx, info, addr)
	if err != nil {
		return nil, "", err
	}
	return conn, info.InterfaceName, nil
}
