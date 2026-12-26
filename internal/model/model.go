package model

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

const (
	// CurrentSchemaVersion is the active persisted state schema version.
	// Implicit upgrades from older versions are forbidden; use explicit migration converters.
	CurrentSchemaVersion uint32 = 1

	// ProtocolAmneziaWG is the sole data-plane protocol supported in WireTire v1.
	ProtocolAmneziaWG = "amneziawg"
)

type UserRole string

const (
	RoleOwner UserRole = "owner"
	RoleUser  UserRole = "user"
)

type DeviceState string

const (
	DevicePending DeviceState = "pending"
	DeviceActive  DeviceState = "active"
	DeviceRevoked DeviceState = "revoked"
)

type RouteRevisionState string

const (
	RevDraft     RouteRevisionState = "draft"
	RevSaved     RouteRevisionState = "saved"
	RevPreparing RouteRevisionState = "preparing"
	RevReady     RouteRevisionState = "ready"
	RevPublished RouteRevisionState = "published"
	RevRetired   RouteRevisionState = "retired"
)

type ApplyResult string

const (
	ApplyPending ApplyResult = "pending"
	ApplyApplied ApplyResult = "applied"
	ApplyFailed  ApplyResult = "failed"
)

type ObservationResult string

const (
	ObsUnknown     ObservationResult = "unknown"
	ObsAvailable   ObservationResult = "available"
	ObsDegraded    ObservationResult = "degraded"
	ObsUnreachable ObservationResult = "unreachable"
	ObsDisabled    ObservationResult = "disabled"
)

type ObservationChannel string

const (
	ChannelControl ObservationChannel = "control"
	ChannelUDP     ObservationChannel = "udp"
	ChannelAWG     ObservationChannel = "awg"
)

// Network holds cluster-wide identity and public trust roots (never private CA keys).
type Network struct {
	NetworkID              string   `json:"network_id"`
	GenerationID           string   `json:"generation_id,omitempty"`
	SchemaVersion          uint32   `json:"schema_version"`
	ConfigRevision         uint64   `json:"config_revision"`
	TrustRoots             []string `json:"trust_roots,omitempty"`
	BootstrapCompleted     bool     `json:"bootstrap_completed,omitempty"`
	RecoveryLockdown       bool     `json:"recovery_lockdown,omitempty"`
	RestoredFromRevision   uint64   `json:"restored_from_revision,omitempty"`
	RestoredFromGeneration string   `json:"restored_from_generation,omitempty"`
}

type InviteKind string

const (
	InviteDevice InviteKind = "device"
	InviteNode   InviteKind = "node"
)

type InviteState string

const (
	InvitePending  InviteState = "pending"
	InviteClaimed  InviteState = "claimed"
	InviteConsumed InviteState = "consumed"
	InviteRevoked  InviteState = "revoked"
)

// Invite holds ONLY the SHA-256 hash of a one-time enrollment token (never the raw secret token).
type Invite struct {
	InviteID             string      `json:"invite_id"`
	NetworkID            string      `json:"network_id"`
	Kind                 InviteKind  `json:"kind"`
	TargetUserID         string      `json:"target_user_id,omitempty"`
	TokenHashSHA256      string      `json:"token_hash_sha256"`
	CreatedBy            string      `json:"created_by"`
	CreatedAt            time.Time   `json:"created_at"`
	ExpiresAt            time.Time   `json:"expires_at"`
	State                InviteState `json:"state"`
	ClaimedByApplicantID string      `json:"claimed_by_applicant_id,omitempty"`
	ClaimedPublicKeyFP   string      `json:"claimed_public_key_fp,omitempty"`
	EnrollmentID         string      `json:"enrollment_id,omitempty"`
}

type EnrollmentState string

const (
	EnrollPendingApproval EnrollmentState = "pending_approval"
	EnrollApproved        EnrollmentState = "approved"
	EnrollRejected        EnrollmentState = "rejected"
)

// Enrollment holds ONLY public CSR and signed certificate data (never private keys).
type Enrollment struct {
	EnrollmentID         string          `json:"enrollment_id"`
	InviteID             string          `json:"invite_id"`
	NetworkID            string          `json:"network_id"`
	Kind                 InviteKind      `json:"kind"`
	TargetUserID         string          `json:"target_user_id,omitempty"`
	ApplicantID          string          `json:"applicant_id"`
	CSRPEM               string          `json:"csr_pem"`
	PublicKeyFingerprint string          `json:"public_key_fingerprint"`
	State                EnrollmentState `json:"state"`
	SubmittedAt          time.Time       `json:"submitted_at"`
	ExpiresAt            time.Time       `json:"expires_at"`
	ApprovedBy           string          `json:"approved_by,omitempty"`
	ApprovedAt           time.Time       `json:"approved_at,omitempty"`
	SignedCertPEM        string          `json:"signed_cert_pem,omitempty"`
	RaftAddr             string          `json:"raft_addr,omitempty"`
	Endpoints            []string        `json:"endpoints,omitempty"`
	Label                string          `json:"label,omitempty"`
}

type NodeCapabilities struct {
	Relay      bool `json:"relay"`
	Exit       bool `json:"exit"`
	Controller bool `json:"controller"`
}

// Node represents a managed Linux server participating in the WireTire network.
type Node struct {
	NodeID       string           `json:"node_id"`
	Label        string           `json:"label"`
	Endpoints    []string         `json:"endpoints"`
	Enabled      bool             `json:"enabled"`
	Capabilities NodeCapabilities `json:"capabilities"`
	IdentityRef  string           `json:"identity_ref,omitempty"`
	// RaftVoter is an informational projection; real voting membership is owned by Raft configuration.
	RaftVoter     bool   `json:"raft_voter"`
	RaftAddr      string `json:"raft_addr,omitempty"`
	AWGPublicKey   string `json:"awg_public_key,omitempty"`
	AWGListenPort  uint16 `json:"awg_listen_port,omitempty"`
	ExitTunnelCIDR string `json:"exit_tunnel_cidr,omitempty"`
	ExitDNSServer  string `json:"exit_dns_server,omitempty"`
	ProbeUDPPort   uint16 `json:"probe_udp_port,omitempty"`
}

type User struct {
	UserID  string   `json:"user_id"`
	Role    UserRole `json:"role"`
	Enabled bool     `json:"enabled"`
}

// Device holds ONLY public device identity metadata; private keys never enter Raft or shared state.
type Device struct {
	DeviceID       string      `json:"device_id"`
	UserID         string      `json:"user_id"`
	PublicIdentity string      `json:"public_identity"`
	ExpiresAt      time.Time   `json:"expires_at"`
	State          DeviceState `json:"state"`
}

// Binding is a fixed-target UDP forwarding rule on a single relay node for a route revision.
type Binding struct {
	RouteID          string `json:"route_id"`
	Revision         uint64 `json:"revision"`
	NodeID           string `json:"node_id"`
	ListenUDP        uint16 `json:"listen_udp"`
	ExpectedUpstream string `json:"expected_upstream,omitempty"`
	NextNodeID       string `json:"next_node_id"`
	NextEndpoint     string `json:"next_endpoint"`
}

// RouteRevision is an immutable versioned definition of an ordered manual route.
// Note: local client settings (SOCKS port, autostart, Android per-app policy) are intentionally excluded.
type RouteRevision struct {
	RouteID       string             `json:"route_id"`
	Revision      uint64             `json:"revision"`
	Relays        []string           `json:"relays"`
	ExitID        string             `json:"exit_id"`
	Protocol      string             `json:"protocol"`
	AWGProfileRef string             `json:"awg_profile_ref,omitempty"`
	State         RouteRevisionState `json:"state"`
	Links         []Binding          `json:"links,omitempty"`
}

// Route is a named manual route whose RouteID stays stable across renames and revisions.
type Route struct {
	RouteID        string                   `json:"route_id"`
	Name           string                   `json:"name"`
	OwnerID        string                   `json:"owner_id"`
	ActiveRevision uint64                   `json:"active_revision"`
	LatestRevision uint64                   `json:"latest_revision"`
	Revisions      map[uint64]RouteRevision `json:"revisions"`
}

type GrantPermission string

const (
	PermUse  GrantPermission = "use"
	PermEdit GrantPermission = "edit"
)

// Grant separates route usage permissions from route modification permissions.
type Grant struct {
	PrincipalID string            `json:"principal_id"`
	RouteID     string            `json:"route_id"`
	Permissions []GrantPermission `json:"permissions"`
	ExpiresAt   time.Time         `json:"expires_at"`
}

// Peer records the public AmneziaWG peer allocation for an active device session slot on an Exit.
type Peer struct {
	DeviceID      string     `json:"device_id"`
	SessionSlot   string     `json:"session_slot"`
	ExitID        string     `json:"exit_id"`
	PublicAWGKey  string     `json:"public_awg_key"`
	TunnelAddress netip.Addr `json:"tunnel_address"`
	ValidUntil    time.Time  `json:"valid_until"`
}

// ApplyStatus tracks node-level readiness separately from desired route configuration.
type ApplyStatus struct {
	RouteID   string      `json:"route_id"`
	Revision  uint64      `json:"revision"`
	NodeID    string      `json:"node_id"`
	Result    ApplyResult `json:"result"`
	Reason    UIReason    `json:"reason,omitempty"`
	Detail    string      `json:"detail,omitempty"`
	AppliedAt time.Time   `json:"applied_at"`
}

// LinkObservation is a strictly directed ephemeral reachability measurement.
// An observation for A -> B MUST NEVER be mirrored onto B -> A.
type LinkObservation struct {
	Source                  string             `json:"source"`
	Destination             string             `json:"destination"`
	Channel                 ObservationChannel `json:"channel"`
	TargetEndpoint          string             `json:"target_endpoint,omitempty"`
	Result                  ObservationResult  `json:"result"`
	Reason                  UIReason           `json:"reason,omitempty"`
	ObservedAt              time.Time          `json:"observed_at"`
	TTL                     time.Duration      `json:"ttl"`
	RTTMs                   float64            `json:"rtt_ms,omitempty"`
	Sequence                uint64             `json:"sequence"`
	ReporterNodeID          string             `json:"reporter_node_id,omitempty"`
	UnidirectionalConfirmed bool               `json:"unidirectional_confirmed,omitempty"`
	Detail                  string             `json:"detail,omitempty"`
	Epoch                   uint64             `json:"epoch,omitempty"`
}

// EffectiveResult returns ObsUnknown when the observation's TTL has expired relative to now.
func (o LinkObservation) EffectiveResult(now time.Time) ObservationResult {
	if o.Result == ObsDisabled {
		return ObsDisabled
	}
	if o.TTL <= 0 || o.ObservedAt.IsZero() || now.After(o.ObservedAt.Add(o.TTL)) {
		return ObsUnknown
	}
	return o.Result
}

// ObservationKey uniquely identifies a directed measurement edge.
type ObservationKey struct {
	Source         string
	Destination    string
	Channel        ObservationChannel
	TargetEndpoint string
}

func (o LinkObservation) Key() ObservationKey {
	return ObservationKey{
		Source:         o.Source,
		Destination:    o.Destination,
		Channel:        o.Channel,
		TargetEndpoint: o.TargetEndpoint,
	}
}

// ValidateRouteRevision checks structural invariants of a route revision.
// Note: unknown link reachability is NOT a structural error (drafts may be saved while an edge is down).
func ValidateRouteRevision(rev RouteRevision, nodes map[string]Node, allowDirect bool) error {
	if rev.Protocol != ProtocolAmneziaWG {
		return NewDomainError(3, ReasonUnsupportedProtocol, ErrUnsupportedProtocol,
			fmt.Sprintf("protocol %q is not supported; only %q is allowed", rev.Protocol, ProtocolAmneziaWG))
	}
	if rev.ExitID == "" {
		return NewDomainError(3, ReasonInvalidRouteGraph, ErrMissingExit, "exit_id must not be empty")
	}
	if len(rev.Relays) == 0 && !allowDirect {
		return NewDomainError(3, ReasonInvalidRouteGraph, ErrInvalidArgument, "direct route without relays is not permitted for this profile")
	}

	seen := make(map[string]struct{}, len(rev.Relays)+1)
	for _, rID := range rev.Relays {
		if rID == "" {
			return NewDomainError(3, ReasonInvalidRouteGraph, ErrInvalidArgument, "relay node_id must not be empty")
		}
		if _, dup := seen[rID]; dup {
			return NewDomainError(3, ReasonInvalidRouteGraph, ErrCycleOrDuplicateNode,
				fmt.Sprintf("duplicate relay node %q creates a cycle", rID))
		}
		seen[rID] = struct{}{}

		node, ok := nodes[rID]
		if !ok {
			return NewDomainError(3, ReasonInvalidRouteGraph, ErrNodeNotFound,
				fmt.Sprintf("relay node %q does not exist", rID))
		}
		if !node.Capabilities.Relay {
			return NewDomainError(3, ReasonInvalidRouteGraph, ErrNodeCapability,
				fmt.Sprintf("node %q does not have relay capability", rID))
		}
	}

	if _, dup := seen[rev.ExitID]; dup {
		return NewDomainError(3, ReasonInvalidRouteGraph, ErrCycleOrDuplicateNode,
			fmt.Sprintf("exit node %q also appears in relays", rev.ExitID))
	}
	exitNode, ok := nodes[rev.ExitID]
	if !ok {
		return NewDomainError(3, ReasonInvalidRouteGraph, ErrNodeNotFound,
			fmt.Sprintf("exit node %q does not exist", rev.ExitID))
	}
	if !exitNode.Capabilities.Exit {
		return NewDomainError(3, ReasonInvalidRouteGraph, ErrNodeCapability,
			fmt.Sprintf("node %q does not have exit capability", rev.ExitID))
	}
	return nil
}

// DefaultExitTunnelCIDR is used when an Exit node does not specify --exit-tunnel-cidr.
const DefaultExitTunnelCIDR = "10.99.0.1/16"

// ValidateExitConfig validates an Exit node's tunnel CIDR and advertised DNS server.
// - tunnelCIDR must be an IPv4 host CIDR with prefix length 8..29 (at least 4 usable peer IPs).
// - dnsServer may be empty or "auto" (resolves to the Exit TUN IP), otherwise a valid non-loopback IPv4.
func ValidateExitConfig(tunnelCIDR, dnsServer string) (netip.Prefix, netip.Addr, error) {
	rawCIDR := tunnelCIDR
	if rawCIDR == "" {
		rawCIDR = DefaultExitTunnelCIDR
	}
	pfx, err := netip.ParsePrefix(rawCIDR)
	if err != nil {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("invalid exit_tunnel_cidr %q: %w", rawCIDR, err)
	}
	if !pfx.Addr().Is4() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("exit_tunnel_cidr %q must be an IPv4 CIDR", rawCIDR)
	}
	if pfx.Bits() < 8 || pfx.Bits() > 29 {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("exit_tunnel_cidr %q prefix /%d unsupported (allowed /8../29 so peer pool has usable addresses)", rawCIDR, pfx.Bits())
	}
	netAddr := pfx.Masked().Addr()
	bcast := prefixBroadcastIPv4(pfx)
	if pfx.Addr() == netAddr || pfx.Addr() == bcast {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("exit_tunnel_cidr %q host address %s cannot be network (%s) or broadcast (%s)", rawCIDR, pfx.Addr(), netAddr, bcast)
	}
	if pfx.Addr().IsLoopback() || pfx.Addr().IsUnspecified() || pfx.Addr().IsMulticast() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("exit_tunnel_cidr %q uses non-routable host address %s", rawCIDR, pfx.Addr())
	}

	var dnsAddr netip.Addr
	if dnsServer == "" || dnsServer == "auto" {
		dnsAddr = pfx.Addr()
	} else {
		dnsAddr, err = netip.ParseAddr(dnsServer)
		if err != nil || !dnsAddr.Is4() {
			return netip.Prefix{}, netip.Addr{}, fmt.Errorf("invalid exit_dns %q: must be an IPv4 address or 'auto'", dnsServer)
		}
		if dnsAddr.IsLoopback() || dnsAddr.IsUnspecified() || dnsAddr.IsMulticast() {
			return netip.Prefix{}, netip.Addr{}, fmt.Errorf("unsupported exit_dns %q: clients over TUN cannot reach loopback/unspecified/multicast DNS", dnsServer)
		}
		if pfx.Contains(dnsAddr) && (dnsAddr == netAddr || dnsAddr == bcast) {
			return netip.Prefix{}, netip.Addr{}, fmt.Errorf("unsupported exit_dns %q: cannot be network or broadcast address of %s", dnsServer, pfx)
		}
	}
	return pfx, dnsAddr, nil
}

func prefixBroadcastIPv4(pfx netip.Prefix) netip.Addr {
	m := pfx.Masked().Addr().As4()
	hostMask := ^uint32(0) >> uint(pfx.Bits())
	ip := uint32(m[0])<<24 | uint32(m[1])<<16 | uint32(m[2])<<8 | uint32(m[3])
	bc := ip | hostMask
	return netip.AddrFrom4([4]byte{byte(bc >> 24), byte(bc >> 16), byte(bc >> 8), byte(bc)})
}

// SortedNodeIDs returns node IDs in canonical sorted order.
func SortedNodeIDs(m map[string]Node) []string {
	out := make([]string, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
