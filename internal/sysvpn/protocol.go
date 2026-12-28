package sysvpn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultFWMark     uint32 = 0x5754 // "WT" (22356)
	DefaultRouteTable int    = 51820
	DefaultRulePrio   int    = 1000
	DefaultTUNName    string = "wt0"
	DefaultNFTTable   string = "wiretire_sysvpn"
	DefaultMTU        int    = 1280
)

// Stage identifies the exact protection/lifecycle stage of the Linux system VPN helper.
type Stage string

const (
	StageOff              Stage = "off"
	StageKillSwitchArmed  Stage = "killswitch_armed"
	StageTUNCreated       Stage = "tun_created"
	StageRoutesApplied    Stage = "routes_applied"
	StageDNSApplied       Stage = "dns_applied"
	StageActive           Stage = "active"
	StageBlocked          Stage = "blocked"
)

// Action enumerates the ONLY allowed narrow operations on the privileged helper IPC.
// Arbitrary shell commands, file paths, and raw firewall/route rules are strictly forbidden.
type Action string

const (
	ActionHealth            Action = "health"
	ActionPrepareKillSwitch Action = "prepare_killswitch"
	ActionOpenTUN           Action = "open_tun"
	ActionApplyRoutes       Action = "apply_routes"
	ActionApplyDNS          Action = "apply_dns"
	ActionActivate          Action = "activate"
	ActionBlockTunnel       Action = "block_tunnel"
	ActionTeardown          Action = "teardown"
	ActionOpenMarkedUDP     Action = "open_marked_udp"
	ActionDialMarkedTCP     Action = "dial_marked_tcp"
	ActionRefreshUnderlay   Action = "refresh_underlay"
)

// ProtectionEvent records an exact timestamped transition at a security boundary
// (used by status/watch and automated leak/crash tests).
type ProtectionEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Stage     Stage     `json:"stage"`
	Action    string    `json:"action"`
	RouteID   string    `json:"route_id,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// HelperRequest is the narrow typed IPC message sent from unprivileged clientcore to wiretire-syshelper.
type HelperRequest struct {
	Action          Action   `json:"action"`
	RunID           string   `json:"run_id,omitempty"`
	Generation      uint64   `json:"generation,omitempty"`
	Takeover        bool     `json:"takeover,omitempty"` // explicit takeover after daemon crash/restart
	Replace         bool     `json:"replace,omitempty"`  // explicit replacement of active system route
	RouteID         string   `json:"route_id,omitempty"`
	TunnelCIDR      string   `json:"tunnel_cidr,omitempty"`      // e.g. "10.99.0.10/32"
	MTU             int      `json:"mtu,omitempty"`              // 1280..1500
	DNSServer       string   `json:"dns_server,omitempty"`       // IPv4 address, e.g. "203.0.113.11"
	AllowedEntries  []string `json:"allowed_entries,omitempty"`   // IPv4 addresses of allowed entry node(s)
	AllowedUDPPorts []uint16 `json:"allowed_udp_ports,omitempty"` // explicit AWG/relay UDP ports in addition to 20000-29999 and 51820
	ControlPort     uint16   `json:"control_port,omitempty"`      // default 7443
	TargetIP        string   `json:"target_ip,omitempty"`        // for dial_marked_tcp / open_marked_udp
	TargetPort      uint16   `json:"target_port,omitempty"`      // for dial_marked_tcp / open_marked_udp
	BlockReason     string   `json:"block_reason,omitempty"`     // e.g. "grant_expired", "exit_unreachable"
	ForceClearState bool     `json:"force_clear_state,omitempty"`
}

// HelperStatus summarizes the current helper state, owned objects, and protection boundary.
type HelperStatus struct {
	OK                          bool              `json:"ok"`
	HelperPID                   int               `json:"helper_pid"`
	AllowedUID                  uint32            `json:"allowed_uid"`
	RunID                       string            `json:"run_id,omitempty"`
	Generation                  uint64            `json:"generation,omitempty"`
	RouteID                     string            `json:"route_id,omitempty"`
	Stage                       Stage             `json:"stage"`
	KillSwitchActive            bool              `json:"kill_switch_active"`
	TrafficBlocked              bool              `json:"traffic_blocked"`
	BlockReason                 string            `json:"block_reason,omitempty"`
	TUNName                     string            `json:"tun_name,omitempty"`
	TunnelCIDR                  string            `json:"tunnel_cidr,omitempty"`
	DNSServer                   string            `json:"dns_server,omitempty"`
	DNSMechanism                string            `json:"dns_mechanism,omitempty"`
	DNSPreservedExternalUpdate  bool              `json:"dns_preserved_external_update,omitempty"`
	AllowedEntries              []string          `json:"allowed_entries,omitempty"`
	UnderlayInterface           string            `json:"underlay_interface,omitempty"`
	UnderlayGateway             string            `json:"underlay_gateway,omitempty"`
	FWMark                      uint32            `json:"fwmark"`
	RouteTable                  int               `json:"route_table"`
	NFTTable                    string            `json:"nft_table"`
	ServiceExceptions           []string          `json:"service_exceptions,omitempty"`
	Events                      []ProtectionEvent `json:"events,omitempty"`
}

// HelperResponse is the narrow typed JSON reply returned over the Unix socket (optionally with SCM_RIGHTS fd).
type HelperResponse struct {
	OK          bool          `json:"ok"`
	Code        string        `json:"code,omitempty"` // PERMISSION_DENIED, INVALID_ARGUMENT, STALE_REQUEST, ALREADY_ACTIVE, INTERNAL
	Error       string        `json:"error,omitempty"`
	Status      *HelperStatus `json:"status,omitempty"`
	BoundIface  string        `json:"bound_iface,omitempty"`
	HasFD       bool          `json:"has_fd,omitempty"`
}

var (
	reSafeID     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	reSafeReason = regexp.MustCompile(`^[a-zA-Z0-9_.: -]{0,128}$`)
)

func ValidateRouteID(id string) error {
	if !reSafeID.MatchString(id) {
		return fmt.Errorf("invalid route_id %q: must match %s", id, reSafeID.String())
	}
	return nil
}

func ValidateRunID(id string) error {
	if !reSafeID.MatchString(id) {
		return fmt.Errorf("invalid run_id %q: must match %s", id, reSafeID.String())
	}
	return nil
}

func ValidateIPv4(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 address %q", s)
	}
	return ip, nil
}

func ValidateIPv4CIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		ip, err := ValidateIPv4(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(ip, 32), nil
	}
	pfx, err := netip.ParsePrefix(s)
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 8 || pfx.Bits() > 32 {
		return netip.Prefix{}, fmt.Errorf("invalid IPv4 CIDR %q", s)
	}
	return pfx, nil
}

// ValidateEntryIPs parses and normalizes allowed remote entry IPs (IPv4 only, no CIDR/shell/hostnames).
func ValidateEntryIPs(entries []string) ([]string, error) {
	if len(entries) == 0 {
		return nil, errors.New("at least one allowed entry IPv4 address is required")
	}
	if len(entries) > 64 {
		return nil, errors.New("too many allowed entry IPs (max 32)")
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		host := strings.TrimSpace(raw)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		ip, err := ValidateIPv4(host)
		if err != nil {
			return nil, fmt.Errorf("allowed_entries: %w", err)
		}
		if ip.IsLoopback() {
			return nil, fmt.Errorf("allowed_entries: loopback %s is not a valid remote entry", ip)
		}
		s := ip.String()
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if len(out) > 32 {
		return nil, errors.New("too many allowed entry IPs (max 32)")
	}
	return out, nil
}

// ValidateUDPPorts validates, deduplicates, and sorts explicit allowed UDP entry ports.
func ValidateUDPPorts(ports []uint16) ([]uint16, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	if len(ports) > 64 {
		return nil, errors.New("too many allowed UDP ports (max 32)")
	}
	seen := make(map[uint16]struct{}, len(ports))
	out := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p == 0 {
			return nil, errors.New("allowed_udp_ports: port must be > 0")
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) > 32 {
		return nil, errors.New("too many allowed UDP ports (max 32)")
	}
	slices.Sort(out)
	return out, nil
}

// ExtraAWGUDPPorts returns the sorted deduplicated list of single UDP ports outside the
// built-in relay range (20000-29999), always including the default AWG port 51820.
func ExtraAWGUDPPorts(ports []uint16) []uint16 {
	seen := map[uint16]struct{}{51820: {}}
	out := []uint16{51820}
	for _, p := range ports {
		if p == 0 || (p >= 20000 && p <= 29999) {
			continue
		}
		if _, dup := seen[p]; !dup {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

// FormatAWGUDPPortSpec formats the human-readable UDP port list for status output.
func FormatAWGUDPPortSpec(ports []uint16) string {
	extra := ExtraAWGUDPPorts(ports)
	parts := make([]string, 0, 1+len(extra))
	parts = append(parts, "20000-29999")
	for _, p := range extra {
		parts = append(parts, strconv.FormatUint(uint64(p), 10))
	}
	return strings.Join(parts, ",")
}

// ValidateHelperRequest strictly validates every field of an incoming HelperRequest before any OS call.
func ValidateHelperRequest(req HelperRequest) error {
	switch req.Action {
	case ActionHealth:
		return nil
	case ActionPrepareKillSwitch:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 {
			return errors.New("generation must be > 0")
		}
		if err := ValidateRouteID(req.RouteID); err != nil {
			return err
		}
		if _, err := ValidateEntryIPs(req.AllowedEntries); err != nil {
			return err
		}
		if _, err := ValidateUDPPorts(req.AllowedUDPPorts); err != nil {
			return err
		}
		return nil
	case ActionOpenTUN:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 {
			return errors.New("generation must be > 0")
		}
		if err := ValidateRouteID(req.RouteID); err != nil {
			return err
		}
		if _, err := ValidateIPv4CIDR(req.TunnelCIDR); err != nil {
			return err
		}
		if req.MTU != 0 && (req.MTU < 1200 || req.MTU > 1500) {
			return fmt.Errorf("invalid mtu %d (allowed 1200..1500)", req.MTU)
		}
		return nil
	case ActionApplyRoutes:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 {
			return errors.New("generation must be > 0")
		}
		if err := ValidateRouteID(req.RouteID); err != nil {
			return err
		}
		return nil
	case ActionApplyDNS:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 {
			return errors.New("generation must be > 0")
		}
		if err := ValidateRouteID(req.RouteID); err != nil {
			return err
		}
		if _, err := ValidateIPv4(req.DNSServer); err != nil {
			return fmt.Errorf("dns_server: %w", err)
		}
		return nil
	case ActionActivate:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 {
			return errors.New("generation must be > 0")
		}
		if err := ValidateRouteID(req.RouteID); err != nil {
			return err
		}
		return nil
	case ActionBlockTunnel:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 {
			return errors.New("generation must be > 0")
		}
		if !reSafeReason.MatchString(req.BlockReason) {
			return fmt.Errorf("invalid block_reason %q", req.BlockReason)
		}
		return nil
	case ActionTeardown:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.Generation == 0 && !req.Takeover {
			return errors.New("generation must be > 0 (or takeover=true)")
		}
		return nil
	case ActionOpenMarkedUDP:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if req.TargetIP != "" {
			if _, err := ValidateIPv4(req.TargetIP); err != nil {
				return fmt.Errorf("target_ip: %w", err)
			}
		}
		return nil
	case ActionDialMarkedTCP:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		if _, err := ValidateIPv4(req.TargetIP); err != nil {
			return fmt.Errorf("target_ip: %w", err)
		}
		if req.TargetPort == 0 {
			return errors.New("target_port must be > 0")
		}
		return nil
	case ActionRefreshUnderlay:
		if err := ValidateRunID(req.RunID); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("unsupported helper action %q", req.Action)
	}
}
