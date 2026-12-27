package clientcore

import (
	"time"

	"wiretire/internal/model"
	"wiretire/internal/sysvpn"
)

type ControlState string

const (
	ControlConnecting  ControlState = "connecting"
	ControlConnected   ControlState = "connected"
	ControlDegraded    ControlState = "degraded"
	ControlUnreachable ControlState = "unreachable"
	ControlRevoked     ControlState = "revoked"
)

type VPNState string

const (
	VPNOff          VPNState = "off"
	VPNConnecting   VPNState = "connecting"
	VPNVerifying    VPNState = "verifying"
	VPNConnected    VPNState = "connected"
	VPNRetrying     VPNState = "retrying"
	VPNBlocked      VPNState = "blocked"
	VPNError        VPNState = "error"
	VPNAuthRequired VPNState = "auth_required"
)

type DesiredState string

const (
	DesiredOff       DesiredState = "off"
	DesiredConnected DesiredState = "connected"
)

type RunMode string

const (
	ModeOff    RunMode = "off"
	ModeVerify RunMode = "verify"
	ModeSOCKS5 RunMode = "socks5"
	ModeSystem RunMode = "system"
)

// VerifiedExit identifies the cryptographically verified Exit node for an active tunnel.
type VerifiedExit struct {
	NodeID      string    `json:"node_id"`
	PublicKeyFP string    `json:"public_key_fp,omitempty"`
	EgressIP    string    `json:"egress_ip,omitempty"`
	VerifiedAt  time.Time `json:"verified_at,omitempty"`
}

// ProblemEdge identifies a specific failing directed hop along a route (from M06 observations).
type ProblemEdge struct {
	Source                  string                   `json:"source"`
	Destination             string                   `json:"destination"`
	Channel                 model.ObservationChannel `json:"channel"`
	TargetEndpoint          string                   `json:"target_endpoint,omitempty"`
	Result                  model.ObservationResult  `json:"result"`
	Reason                  model.UIReason           `json:"reason,omitempty"`
	UnidirectionalConfirmed bool                     `json:"unidirectional_confirmed,omitempty"`
	Detail                  string                   `json:"detail,omitempty"`
	ObservedAt              time.Time                `json:"observed_at,omitempty"`
}

// RouteSessionSnapshot is the safe, secret-free status of one route on this device.
type RouteSessionSnapshot struct {
	RouteID               string        `json:"route_id"`
	RouteName             string        `json:"route_name"`
	Relays                []string      `json:"relays,omitempty"`
	ExitID                string        `json:"exit_id"`
	PinnedRevision        uint64        `json:"pinned_revision"`
	ActiveRevision        uint64        `json:"active_revision"`
	LatestRevision        uint64        `json:"latest_revision"`
	Mode                  RunMode       `json:"mode"`
	DesiredState          DesiredState  `json:"desired_state"`
	ActualState           VPNState      `json:"actual_state"`
	SocksPort             uint16        `json:"socks_port,omitempty"`
	SocksAddr             string        `json:"socks_addr,omitempty"`
	Autostart             bool          `json:"autostart"`
	AutostartMode         RunMode       `json:"autostart_mode,omitempty"`
	IsPrimarySystem       bool          `json:"is_primary_system,omitempty"`
	VPNState              VPNState      `json:"vpn_state"`
	TrafficBlocked        bool          `json:"traffic_blocked"`
	BlockReason           string        `json:"block_reason,omitempty"`
	KillSwitchActive      bool          `json:"kill_switch_active,omitempty"`
	ProtectionBoundary    sysvpn.Stage  `json:"protection_boundary,omitempty"`
	SystemTUN             string        `json:"system_tun,omitempty"`
	UnderlayInterface     string        `json:"underlay_interface,omitempty"`
	OuterLocalUDPPort     uint16        `json:"outer_local_udp_port,omitempty"`
	HumanSummary          string        `json:"human_summary,omitempty"`
	Generation            uint64        `json:"generation"`
	EntryEndpoint         string        `json:"entry_endpoint,omitempty"`
	TunnelAddress         string        `json:"tunnel_address,omitempty"`
	DNSServer             string        `json:"dns_server,omitempty"`
	VerifiedExit          *VerifiedExit `json:"verified_exit,omitempty"`
	ProblemEdge           *ProblemEdge  `json:"problem_edge,omitempty"`
	ObservedAt            time.Time     `json:"observed_at"`
	LeaseIssuedAt         time.Time     `json:"lease_issued_at,omitempty"`
	LeaseValidUntil       time.Time     `json:"lease_valid_until,omitempty"`
	LeaseRenewalCount     int           `json:"lease_renewal_count,omitempty"`
	LeaseCompletedPeriods int           `json:"lease_completed_periods,omitempty"`
	LastErrorReason       model.UIReason `json:"last_error_reason,omitempty"`
	LastError             string        `json:"last_error,omitempty"`
	RetryCount            int           `json:"retry_count,omitempty"`
}

// LocalEntryNodeHealth captures strictly device-local UDP entry reachability for a node
// on the client's current ISP/network (NEVER synced to Raft or other users).
type LocalEntryNodeHealth struct {
	EntryUnreachable bool     `json:"entry_unreachable,omitempty"`
	PreferredEntryIP string   `json:"preferred_entry_ip,omitempty"`
	BlockedEntryIPs  []string `json:"blocked_entry_ips,omitempty"`
}

// CoreSnapshot is the full device-level status snapshot returned by status --json and WatchState.
// It NEVER includes private keys, tokens, CA material, or raw UAPI configs.
type CoreSnapshot struct {
	DeviceID             string                          `json:"device_id"`
	UserID               string                          `json:"user_id"`
	NetworkID            string                          `json:"network_id"`
	RunID                string                          `json:"run_id,omitempty"`
	ControlEndpoint      string                          `json:"control_endpoint"`
	AllowedRemoteEntries []string                        `json:"allowed_remote_entries,omitempty"`
	ControlState         ControlState                    `json:"control_state"`
	ControlObservedAt    time.Time                       `json:"control_observed_at"`
	ControlLastError     string                          `json:"control_last_error,omitempty"`
	ConfigRevision       uint64                          `json:"config_revision"`
	ObservedAt           time.Time                       `json:"observed_at"`
	PrimarySystemRouteID string                          `json:"primary_system_route_id,omitempty"`
	SystemVPNRouteID     string                          `json:"system_vpn_route_id,omitempty"`
	KillSwitchActive     bool                            `json:"kill_switch_active"`
	TrafficBlocked       bool                            `json:"traffic_blocked"`
	BlockReason          string                          `json:"block_reason,omitempty"`
	ProtectionBoundary   sysvpn.Stage                    `json:"protection_boundary,omitempty"`
	UnderlayInterface    string                          `json:"underlay_interface,omitempty"`
	HelperPID            int                             `json:"helper_pid,omitempty"`
	ServiceExceptions    []string                        `json:"service_exceptions,omitempty"`
	ProtectionEvents     []sysvpn.ProtectionEvent        `json:"protection_events,omitempty"`
	LocalEntryHealth     map[string]LocalEntryNodeHealth `json:"local_entry_health,omitempty"`
	HumanSummary         string                          `json:"human_summary,omitempty"`
	Routes               []RouteSessionSnapshot          `json:"routes"`
	AndroidPolicy        *model.AndroidPolicy            `json:"android_policy,omitempty"`
}

// ConnectRequest specifies how to start a route on this device.
type ConnectRequest struct {
	RouteRef      string        `json:"route_ref"`               // route_id or route name
	Revision      uint64        `json:"revision,omitempty"`      // 0 = pinned or active revision
	Mode          RunMode       `json:"mode,omitempty"`          // "verify" (M07), "socks5" (M08), or "system" (M09)
	SocksPort     uint16        `json:"socks_port,omitempty"`    // 0 = reuse saved port or assign default >= 23480
	Replace       bool          `json:"replace,omitempty"`       // explicit replacement of active system VPN route
	Autostart     *bool         `json:"autostart,omitempty"`     // optional update to local autostart flag
	VerifyURL     string        `json:"verify_url,omitempty"`    // optional controlled HTTP URL inside tunnel
	VerifyDNSName string        `json:"verify_dns_name,omitempty"` // optional hostname to verify via tunnel DNS
	WaitTimeout   time.Duration `json:"wait_timeout,omitempty"`  // optional wait for initial connect attempt
}

// RouteCheckResult separates control-plane, directed UDP hop, and AWG verification layers for a route.
type RouteCheckResult struct {
	RouteID      string                  `json:"route_id"`
	RouteName    string                  `json:"route_name"`
	Revision     uint64                  `json:"revision"`
	Relays       []string                `json:"relays"`
	ExitID       string                  `json:"exit_id"`
	Hops         []HopDiagnostic         `json:"hops"`
	AWGResult    model.ObservationResult `json:"awg_result"`
	AWGDetail    string                  `json:"awg_detail,omitempty"`
	VerifiedExit *VerifiedExit           `json:"verified_exit,omitempty"`
	ObservedAt   time.Time               `json:"observed_at"`
}

type HopDiagnostic struct {
	From                   string                  `json:"from"`
	To                     string                  `json:"to"`
	ControlResult          model.ObservationResult `json:"control_result"`
	ControlRTTMs           float64                 `json:"control_rtt_ms,omitempty"`
	ControlDetail          string                  `json:"control_detail,omitempty"`
	UDPResult              model.ObservationResult `json:"udp_result"`
	UDPEndpoint            string                  `json:"udp_endpoint,omitempty"`
	UDPRTTMs               float64                 `json:"udp_rtt_ms,omitempty"`
	UDPUnidirectionalProof bool                    `json:"udp_unidirectional_confirmed"`
	UDPReason              model.UIReason          `json:"udp_reason,omitempty"`
	UDPDetail              string                  `json:"udp_detail,omitempty"`
	ObservedAt             time.Time               `json:"observed_at,omitempty"`
}
