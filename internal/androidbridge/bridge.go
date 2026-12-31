package androidbridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/control"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
)

// ProtectFunc calls Android VpnService.protect(fd) BEFORE socket connect/bind.
type ProtectFunc func(fd int) bool

type androidTunnelHandle interface {
	HandshakeStatus() (lastHandshakeSec int64, txBytes uint64, rxBytes uint64, err error)
	UpdatePeer(p awg.PeerConfig) error
	ForceHandshake(p awg.PeerConfig) error
	Close() error
}

type androidUDPBind interface {
	conn.Bind
	Rebind() error
}

// Engine is the single stateful Go core instance embedded inside the Android app process.
// It owns enrollment, control-plane RPCs (strictly via entry node + protected sockets),
// route editing/checking, and the single active AmneziaWG tunnel over the Android TUN fd.
// It NEVER touches Android's local per-app package list (which stays strictly local on device).
type Engine struct {
	mu             sync.Mutex
	protectFn      ProtectFunc
	configDir      string
	allowedEntries []string

	cc         *grpc.ClientConn
	ccEp       string
	ccLastUsed time.Time

	// Active tunnel state (at most one active route on Android)
	tun                 androidTunnelHandle
	udpBind             androidUDPBind
	tunHoldFD           int
	hasTunHoldFD        bool
	tunWakeCh           chan struct{}
	tunNetChanged       bool
	tunNeedsReestablish bool
	tunTerminal         bool
	tunEntryNodeID      string
	tunCancel           context.CancelFunc
	tunDone             chan struct{}
	tunState            string // off | connecting | connected | retrying | auth_required | error
	tunRouteID          string
	tunRouteName        string
	tunRevision         uint64
	tunEntryEP          string
	tunAddr             string
	tunDNS              string
	tunExitID           string
	tunValidTo          time.Time
	tunLastErr          string
	tunErrReason        string
	tunObserved         time.Time

	ctrlState    string // unknown | connected | degraded | unreachable | revoked
	ctrlLastErr  string
	ctrlObserved time.Time

	// Cached last prepared profile between PrepareTunnel and StartTunnel
	preparedProf        *pb.GetPreparedProfileResponse
	preparedKey         awg.Key
	preparedEntryNodeID string
	knownNodeEndpoints  map[string][]string

	// Strictly device-local UDP entry IP & entry-node reachability observations (never synced to server)
	entryIPStatus        map[string]androidEntryIPRecord
	entryNodeUnreachable map[string]time.Time

	// Sanitized operational tunnel log ring buffer (persisted to configDir/tunnel.log)
	logMu      sync.Mutex
	recentLogs []string
	logsLoaded bool

	// Optional unit-test hooks (nil in production)
	nowFn            func() time.Time
	watchdogInterval time.Duration
	rebindCooldown   time.Duration
	retryingGrace    time.Duration
	handshakeTimeout time.Duration
	tunnelStarter    func(cfg awg.DeviceConfig, fd int) (androidTunnelHandle, error)
	udpBindFactory   func(fn ProtectFunc) androidUDPBind
}

type androidEntryIPRecord struct {
	usable    bool
	checkedAt time.Time
}

const androidLocalEntryHealthTTL = 15 * time.Minute

var (
	defaultOnce   sync.Once
	defaultEngine *Engine
)

// Default returns the process-wide Android Go bridge Engine.
func Default() *Engine {
	defaultOnce.Do(func() {
		defaultEngine = &Engine{
			tunState:  "off",
			ctrlState: "unknown",
		}
	})
	return defaultEngine
}

// SetProtectFunc registers Android VpnService.protect(fd) callback.
func (e *Engine) SetProtectFunc(fn ProtectFunc) {
	e.mu.Lock()
	e.protectFn = fn
	e.mu.Unlock()
}

// Init configures the app-private WireTire directory and optional allowed entry IP restrictions.
func (e *Engine) Init(configDir string, allowedEntriesCSV string) error {
	if strings.TrimSpace(configDir) == "" {
		return errors.New("configDir is required")
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	e.mu.Lock()
	e.configDir = configDir
	e.allowedEntries = parseCSV(allowedEntriesCSV)
	e.mu.Unlock()
	return nil
}

// --- JSON DTOs for Kotlin UI ---

type InvitePreview struct {
	NetworkID         string   `json:"network_id"`
	InviteID          string   `json:"invite_id"`
	Kind              string   `json:"kind"`
	TargetUserID      string   `json:"target_user_id"`
	TargetDeviceID    string   `json:"target_device_id,omitempty"`
	Endpoint          string   `json:"endpoint"`
	Endpoints         []string `json:"endpoints,omitempty"`
	ServerFingerprint string `json:"server_fingerprint"`
	ExpiresAt         string `json:"expires_at"`
	Expired           bool   `json:"expired"`
}

type JoinSubmitResult struct {
	EnrollmentID         string `json:"enrollment_id"`
	NetworkID            string `json:"network_id"`
	DeviceID             string `json:"device_id"`
	Endpoint             string `json:"endpoint"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	Status               string `json:"status"`
}

type JoinCompleteResult struct {
	Status    string `json:"status"` // pending_approval | approved | rejected
	NetworkID string `json:"network_id,omitempty"`
	UserID    string `json:"user_id,omitempty"`
	DeviceID  string `json:"device_id,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
}

type NodeDTO struct {
	NodeID           string   `json:"node_id"`
	Label            string   `json:"label"`
	Endpoints        []string `json:"endpoints"`
	Enabled          bool     `json:"enabled"`
	RaftVoter        bool     `json:"raft_voter"`
	CanRelay         bool     `json:"can_relay"`
	CanExit          bool     `json:"can_exit"`
	CanController    bool     `json:"can_controller"`
	ExitTunnelCIDR   string   `json:"exit_tunnel_cidr,omitempty"`
	ExitDNS          string   `json:"exit_dns,omitempty"`
	EntryUnreachable bool     `json:"entry_unreachable,omitempty"`
	PreferredEntryIP string   `json:"preferred_entry_ip,omitempty"`
	BlockedEntryIPs  []string `json:"blocked_entry_ips,omitempty"`
}

type RouteRevDTO struct {
	Revision uint64   `json:"revision"`
	Relays   []string `json:"relays"`
	ExitID   string   `json:"exit_id"`
	State    string   `json:"state"`
}

type RouteDTO struct {
	RouteID        string        `json:"route_id"`
	Name           string        `json:"name"`
	OwnerID        string        `json:"owner_id"`
	ActiveRevision uint64        `json:"active_revision"`
	LatestRevision uint64        `json:"latest_revision"`
	Revisions      []RouteRevDTO `json:"revisions"`
}

type ObservationDTO struct {
	Source                  string  `json:"source"`
	Destination             string  `json:"destination"`
	Channel                 string  `json:"channel"`
	TargetEndpoint          string  `json:"target_endpoint"`
	Result                  string  `json:"result"`
	Reason                  string  `json:"reason,omitempty"`
	RTTMs                   float64 `json:"rtt_ms"`
	ObservedAtUnixSec       int64   `json:"observed_at_unix_sec"`
	AgeSec                  int64   `json:"age_sec"`
	UnidirectionalConfirmed bool    `json:"unidirectional_confirmed"`
	Detail                  string  `json:"detail,omitempty"`
}

type DeviceDTO struct {
	DeviceID       string `json:"device_id"`
	UserID         string `json:"user_id"`
	State          string `json:"state"`
	PublicIdentity string `json:"public_identity"`
	ExpiresAt      string `json:"expires_at"`
}

type UserDTO struct {
	UserID  string `json:"user_id"`
	Role    string `json:"role"`
	Enabled bool   `json:"enabled"`
}

type GrantDTO struct {
	PrincipalID string   `json:"principal_id"`
	RouteID     string   `json:"route_id"`
	Permissions []string `json:"permissions"`
	ExpiresAt   string   `json:"expires_at,omitempty"`
}

type PendingEnrollmentDTO struct {
	EnrollmentID         string `json:"enrollment_id"`
	Kind                 string `json:"kind"`
	TargetUserID         string `json:"target_user_id"`
	ApplicantID          string `json:"applicant_id"`
	PublicKeyFingerprint string `json:"public_key_fingerprint"`
	Status               string `json:"status"`
}

type TunnelDTO struct {
	State          string `json:"state"`
	RouteID        string `json:"route_id,omitempty"`
	RouteName      string `json:"route_name,omitempty"`
	PinnedRevision uint64 `json:"pinned_revision,omitempty"`
	EntryEndpoint  string `json:"entry_endpoint,omitempty"`
	TunnelAddress  string `json:"tunnel_address,omitempty"`
	DNSServer      string `json:"dns_server,omitempty"`
	ExitID         string `json:"exit_id,omitempty"`
	ValidUntil     string `json:"valid_until,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	LastErrorCode  string `json:"last_error_code,omitempty"`
	ObservedAt     string `json:"observed_at,omitempty"`
}

type StateSnapshot struct {
	Enrolled           bool                   `json:"enrolled"`
	PendingEnrollment  *JoinSubmitResult      `json:"pending_enrollment,omitempty"`
	HasLocalCA         bool                   `json:"has_local_ca"`
	NetworkID          string                 `json:"network_id,omitempty"`
	UserID             string                 `json:"user_id,omitempty"`
	Role               string                 `json:"role,omitempty"`
	DeviceID           string                 `json:"device_id,omitempty"`
	Endpoint           string                 `json:"endpoint,omitempty"`
	AllowedEntries     []string               `json:"allowed_entries,omitempty"`
	ControlState       string                 `json:"control_state"`
	ControlLastError   string                 `json:"control_last_error,omitempty"`
	ControlObservedAt  string                 `json:"control_observed_at,omitempty"`
	ConfigRevision     uint64                 `json:"config_revision"`
	HasQuorum          bool                   `json:"has_quorum"`
	LeaderID           string                 `json:"leader_id,omitempty"`
	Tunnel             TunnelDTO              `json:"tunnel"`
	Nodes              []NodeDTO              `json:"nodes"`
	Routes             []RouteDTO             `json:"routes"`
	Observations       []ObservationDTO       `json:"observations"`
	Devices            []DeviceDTO            `json:"devices"`
	Users              []UserDTO              `json:"users"`
	Grants             []GrantDTO             `json:"grants"`
	PendingEnrollments []PendingEnrollmentDTO `json:"pending_enrollments"`
	RecentLogs         []string               `json:"recent_logs,omitempty"`
}

type PreparedTunnelDTO struct {
	RouteID          string `json:"route_id"`
	RouteName        string `json:"route_name"`
	Revision         uint64 `json:"revision"`
	EntryEndpoint    string `json:"entry_endpoint"`
	ExitID           string `json:"exit_id"`
	ExitPublicKey    string `json:"exit_public_key"`
	TunnelAddress    string `json:"tunnel_address"` // e.g. 10.199.0.10/32
	DNSServer        string `json:"dns_server"`
	MTU              int    `json:"mtu"`
	ValidUntilUnixNs int64  `json:"valid_until_unix_ns"`
	ValidUntil       string `json:"valid_until"`
}

type HopCheckDTO struct {
	From            string  `json:"from"`
	To              string  `json:"to"`
	ControlResult   string  `json:"control_result"`
	ControlRTTMs    float64 `json:"control_rtt_ms"`
	ControlDetail   string  `json:"control_detail"`
	UDPResult       string  `json:"udp_result"`
	UDPEndpoint     string  `json:"udp_endpoint"`
	UDPRTTMs        float64 `json:"udp_rtt_ms"`
	UDPUniConfirmed bool    `json:"udp_uni_confirmed"`
	UDPReason       string  `json:"udp_reason"`
	UDPDetail       string  `json:"udp_detail"`
}

type RouteCheckDTO struct {
	RouteID   string        `json:"route_id"`
	RouteName string        `json:"route_name"`
	Revision  uint64        `json:"revision"`
	Relays    []string      `json:"relays"`
	ExitID    string        `json:"exit_id"`
	Hops      []HopCheckDTO `json:"hops"`
	AllOK     bool          `json:"all_ok"`
	FailedHop string        `json:"failed_hop,omitempty"`
}

// --- Enrollment operations ---

func (e *Engine) ParseInvite(rawURI string) (*InvitePreview, error) {
	b, err := pki.DecodeInviteBundle(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, err
	}
	return &InvitePreview{
		NetworkID:         b.NetworkID,
		InviteID:          b.InviteID,
		Kind:              b.Kind,
		TargetUserID:      b.TargetUserID,
		TargetDeviceID:    b.TargetDeviceID,
		Endpoint:          b.Endpoint,
		Endpoints:         b.AllEndpoints(),
		ServerFingerprint: b.ServerFingerprint,
		ExpiresAt:         b.ExpiresAt.UTC().Format(time.RFC3339),
		Expired:           !b.ExpiresAt.IsZero() && time.Now().UTC().After(b.ExpiresAt),
	}, nil
}

func (e *Engine) JoinSubmit(configDir, rawURI, deviceID string) (*JoinSubmitResult, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if strings.TrimSpace(deviceID) == "" {
		return nil, errors.New("device_id is required")
	}
	bundle, err := pki.DecodeInviteBundle(strings.TrimSpace(rawURI))
	if err != nil {
		return nil, fmt.Errorf("invalid invite: %w", err)
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pending, err := control.JoinDeviceFlow(ctx, configDir, bundle, strings.TrimSpace(deviceID), nil)
	if err != nil {
		return nil, err
	}
	// Pin entry host(s) from the invite so this Android client only dials invited cluster controller hosts (M12.4)!
	var allowedHosts []string
	seenHosts := make(map[string]bool)
	for _, ep := range bundle.AllEndpoints() {
		if h := hostOf(ep); h != "" && !seenHosts[h] {
			seenHosts[h] = true
			allowedHosts = append(allowedHosts, h)
		}
	}
	if len(allowedHosts) > 0 {
		_ = saveAllowedEntries(configDir, allowedHosts)
		e.mu.Lock()
		e.allowedEntries = allowedHosts
		e.mu.Unlock()
	}
	return &JoinSubmitResult{
		EnrollmentID:         pending.EnrollmentID,
		NetworkID:            pending.NetworkID,
		DeviceID:             pending.DeviceID,
		Endpoint:             pending.Endpoint,
		PublicKeyFingerprint: pending.PublicKeyFingerprint,
		Status:               "pending_approval",
	}, nil
}

func (e *Engine) JoinComplete(configDir string) (*JoinCompleteResult, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	prof, st, err := control.CompleteDeviceJoin(ctx, configDir, nil)
	if err != nil {
		return nil, err
	}
	res := &JoinCompleteResult{Status: st}
	if prof != nil {
		res.NetworkID = prof.NetworkID
		res.UserID = prof.UserID
		res.DeviceID = prof.DeviceID
		res.Endpoint = prof.Endpoint
		var allowedHosts []string
		seenHosts := make(map[string]bool)
		for _, ep := range prof.CandidateEndpoints("") {
			if h := hostOf(ep); h != "" && !seenHosts[h] {
				seenHosts[h] = true
				allowedHosts = append(allowedHosts, h)
			}
		}
		if len(allowedHosts) > 0 {
			_ = saveAllowedEntries(configDir, allowedHosts)
		}
		e.resetConn()
	}
	return res, nil
}

// --- Connection helpers (strictly entry-pinned + VpnService.protect) ---

func (e *Engine) getConfigDir() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.configDir
}

func (e *Engine) resetConn() {
	e.mu.Lock()
	cc := e.cc
	e.cc = nil
	e.ccEp = ""
	e.ccLastUsed = time.Time{}
	e.mu.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
}

func (e *Engine) touchConnUsed() {
	now := e.now().UTC()
	e.mu.Lock()
	if e.cc != nil {
		e.ccLastUsed = now
	}
	e.mu.Unlock()
}

func (e *Engine) getAllowedEntries(configDir string, prof control.ClientProfile) []string {
	e.mu.Lock()
	entries := append([]string(nil), e.allowedEntries...)
	e.mu.Unlock()
	if len(entries) > 0 {
		return entries
	}
	if persisted := loadAllowedEntries(configDir); len(persisted) > 0 {
		return persisted
	}
	if h := hostOf(prof.Endpoint); h != "" {
		return []string{h}
	}
	return nil
}

func (e *Engine) dialControl(configDir string) (*grpc.ClientConn, control.ClientProfile, error) {
	cc, prof, _, err := e.dialControlWithInfo(configDir)
	return cc, prof, err
}

func (e *Engine) dialControlWithInfo(configDir string) (*grpc.ClientConn, control.ClientProfile, bool, error) {
	prof, err := control.LoadClientProfile(configDir)
	if err != nil {
		return nil, control.ClientProfile{}, false, err
	}
	allowed := e.getAllowedEntries(configDir, prof)
	anyAllowed := false
	for _, ep := range prof.CandidateEndpoints("") {
		if endpointAllowed(ep, allowed) {
			anyAllowed = true
			break
		}
	}
	if !anyAllowed {
		return nil, control.ClientProfile{}, false, fmt.Errorf("control endpoints %v blocked by allowed_entries %v", prof.CandidateEndpoints(""), allowed)
	}

	now := e.now().UTC()
	var staleToClose *grpc.ClientConn
	e.mu.Lock()
	if e.cc != nil && e.ccEp == prof.Endpoint {
		if !e.ccLastUsed.IsZero() && now.Sub(e.ccLastUsed) > 45*time.Second {
			// Proactively replace long-idle pre-sleep TCP socket so post-wake refreshes
			// don't wait on a NAT-dropped connection.
			staleToClose = e.cc
			e.cc = nil
			e.ccEp = ""
			e.ccLastUsed = time.Time{}
		} else {
			cc := e.cc
			e.mu.Unlock()
			return cc, prof, true, nil
		}
	}
	pfn := e.protectFn
	e.mu.Unlock()
	if staleToClose != nil {
		_ = staleToClose.Close()
	}

	dialFn := newProtectedDialer(pfn)
	cc, _, err := control.DialClientDirAllowedWithDialer(configDir, "", allowed, nil, dialFn)
	if err != nil {
		return nil, control.ClientProfile{}, false, err
	}
	e.mu.Lock()
	if e.cc != nil {
		_ = e.cc.Close()
	}
	e.cc = cc
	e.ccEp = prof.Endpoint
	e.ccLastUsed = now
	e.mu.Unlock()
	return cc, prof, false, nil
}

// --- State Snapshot ---

func (e *Engine) GetState(configDir string) (*StateSnapshot, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	e.PokeWatchdog()
	snap := &StateSnapshot{
		Nodes:              []NodeDTO{},
		Routes:             []RouteDTO{},
		Observations:       []ObservationDTO{},
		Devices:            []DeviceDTO{},
		Users:              []UserDTO{},
		Grants:             []GrantDTO{},
		PendingEnrollments: []PendingEnrollmentDTO{},
		RecentLogs:         e.loadRecentLogs(configDir),
	}
	if _, err := os.Stat(filepath.Join(configDir, "ca.key")); err == nil {
		snap.HasLocalCA = true
	}

	e.mu.Lock()
	snap.Tunnel = e.tunnelDTOLocked()
	snap.ControlState = e.ctrlState
	snap.ControlLastError = e.ctrlLastErr
	if !e.ctrlObserved.IsZero() {
		snap.ControlObservedAt = e.ctrlObserved.UTC().Format(time.RFC3339)
	}
	e.mu.Unlock()

	prof, err := control.LoadClientProfile(configDir)
	if err != nil {
		// Check if there is a pending enrollment awaiting approval.
		if raw, rerr := os.ReadFile(filepath.Join(configDir, "pending_enrollment.json")); rerr == nil {
			var pj control.PendingEnrollmentState
			if json.Unmarshal(raw, &pj) == nil && pj.EnrollmentID != "" {
				snap.PendingEnrollment = &JoinSubmitResult{
					EnrollmentID:         pj.EnrollmentID,
					NetworkID:            pj.NetworkID,
					DeviceID:             pj.DeviceID,
					Endpoint:             pj.Endpoint,
					PublicKeyFingerprint: pj.PublicKeyFingerprint,
					Status:               "pending_approval",
				}
			}
		}
		return snap, nil
	}

	snap.Enrolled = true
	snap.NetworkID = prof.NetworkID
	snap.UserID = prof.UserID
	snap.DeviceID = prof.DeviceID
	snap.Endpoint = prof.Endpoint
	snap.AllowedEntries = e.getAllowedEntries(configDir, prof)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	cc, _, wasCached, derr := e.dialControlWithInfo(configDir)
	if derr != nil {
		e.recordControlErr(derr)
		snap.ControlState = "unreachable"
		snap.ControlLastError = derr.Error()
		snap.ControlObservedAt = time.Now().UTC().Format(time.RFC3339)
		return snap, nil
	}

	listCtx := ctx
	var listCancel context.CancelFunc
	if wasCached {
		listCtx, listCancel = context.WithTimeout(context.Background(), 3*time.Second)
	}
	rResp, rErr := pb.NewRoutesServiceClient(cc).ListRoutes(listCtx, &pb.ListRoutesRequest{})
	if listCancel != nil {
		listCancel()
	}
	if rErr != nil && wasCached && !isAuthOrRevokeRejection(rErr) {
		// Stale cached TCP connection after device sleep or NAT drop -> reset and dial once fresh!
		e.resetConn()
		if cc2, _, _, derr2 := e.dialControlWithInfo(configDir); derr2 == nil {
			cc = cc2
			retryCtx, retryCancel := context.WithTimeout(context.Background(), 5*time.Second)
			rResp, rErr = pb.NewRoutesServiceClient(cc).ListRoutes(retryCtx, &pb.ListRoutesRequest{})
			retryCancel()
		}
	}
	if rErr != nil {
		e.recordControlErr(rErr)
		e.mu.Lock()
		snap.ControlState = e.ctrlState
		snap.ControlLastError = e.ctrlLastErr
		snap.ControlObservedAt = e.ctrlObserved.UTC().Format(time.RFC3339)
		e.mu.Unlock()
		return snap, nil
	}
	e.touchConnUsed()

	now := time.Now().UTC()
	ctrlSt := "connected"
	if rResp.GetMeta() != nil {
		snap.ConfigRevision = rResp.GetMeta().GetConfigRevision()
		if rResp.GetMeta().GetStale() {
			ctrlSt = "degraded"
		}
	}
	e.mu.Lock()
	e.ctrlState = ctrlSt
	e.ctrlLastErr = ""
	e.ctrlObserved = now
	e.mu.Unlock()
	snap.ControlState = ctrlSt
	snap.ControlLastError = ""
	snap.ControlObservedAt = now.Format(time.RFC3339)

	for _, r := range rResp.GetRoutes() {
		rd := RouteDTO{
			RouteID:        r.GetRouteId(),
			Name:           r.GetName(),
			OwnerID:        r.GetOwnerId(),
			ActiveRevision: r.GetActiveRevision(),
			LatestRevision: r.GetLatestRevision(),
		}
		for _, rv := range r.GetRevisions() {
			rd.Revisions = append(rd.Revisions, RouteRevDTO{
				Revision: rv.GetRevision(),
				Relays:   append([]string(nil), rv.GetRelays()...),
				ExitID:   rv.GetExitId(),
				State:    strings.ToLower(strings.TrimPrefix(rv.GetState().String(), "ROUTE_REVISION_STATE_")),
			})
		}
		snap.Routes = append(snap.Routes, rd)
	}
	sort.Slice(snap.Routes, func(i, j int) bool { return snap.Routes[i].RouteID < snap.Routes[j].RouteID })

	if gResp, gErr := pb.NewTopologyServiceClient(cc).GetGraph(ctx, &pb.GetGraphRequest{}); gErr == nil {
		control.SyncProfileEndpoints(configDir, gResp.GetNodes())
		// When enrolled via a multi-node invite (len(AllowedEntries) > 1), reconcile AllowedEntries
		// against currently registered nodes (adding new controllers and pruning removed nodes)
		// while preserving single-host pinning when only 1 host is pinned.
		if len(snap.AllowedEntries) > 1 {
			activeHosts := make(map[string]string)
			var orderedActive []string
			for _, n := range gResp.GetNodes() {
				if !n.GetEnabled() {
					continue
				}
				for _, ep := range n.GetEndpoints() {
					rawHost := hostOf(ep)
					low := strings.ToLower(rawHost)
					if low != "" && activeHosts[low] == "" {
						activeHosts[low] = rawHost
						orderedActive = append(orderedActive, rawHost)
					}
				}
			}
			if len(orderedActive) > 0 {
				seenHosts := make(map[string]bool, len(orderedActive))
				var mergedHosts []string
				for _, h := range snap.AllowedEntries {
					low := strings.ToLower(strings.TrimSpace(h))
					if canonical, ok := activeHosts[low]; ok && !seenHosts[low] {
						seenHosts[low] = true
						mergedHosts = append(mergedHosts, canonical)
					}
				}
				for _, rawHost := range orderedActive {
					low := strings.ToLower(rawHost)
					if !seenHosts[low] {
						seenHosts[low] = true
						mergedHosts = append(mergedHosts, rawHost)
					}
				}
				changed := len(mergedHosts) != len(snap.AllowedEntries)
				if !changed {
					for i := range mergedHosts {
						if mergedHosts[i] != snap.AllowedEntries[i] {
							changed = true
							break
						}
					}
				}
				if changed && len(mergedHosts) > 0 {
					_ = saveAllowedEntries(configDir, mergedHosts)
					e.mu.Lock()
					e.allowedEntries = mergedHosts
					e.mu.Unlock()
					snap.AllowedEntries = mergedHosts
				}
			}
		}
		e.mu.Lock()
		if e.knownNodeEndpoints == nil {
			e.knownNodeEndpoints = make(map[string][]string, len(gResp.GetNodes()))
		}
		for _, n := range gResp.GetNodes() {
			e.knownNodeEndpoints[n.GetNodeId()] = append([]string(nil), n.GetEndpoints()...)
		}
		e.mu.Unlock()

		for _, n := range gResp.GetNodes() {
			unreach, prefIP, blockedIPs := e.localNodeEntryHealth(n.GetNodeId(), now)
			snap.Nodes = append(snap.Nodes, NodeDTO{
				NodeID:           n.GetNodeId(),
				Label:            n.GetLabel(),
				Endpoints:        append([]string(nil), n.GetEndpoints()...),
				Enabled:          n.GetEnabled(),
				RaftVoter:        n.GetRaftVoter(),
				CanRelay:         n.GetCapabilities().GetRelay(),
				CanExit:          n.GetCapabilities().GetExit() && n.GetAwgPublicKey() != "",
				CanController:    n.GetCapabilities().GetController(),
				ExitTunnelCIDR:   n.GetExitTunnelCidr(),
				ExitDNS:          n.GetExitDnsServer(),
				EntryUnreachable: unreach,
				PreferredEntryIP: prefIP,
				BlockedEntryIPs:  blockedIPs,
			})
		}
		sort.Slice(snap.Nodes, func(i, j int) bool { return snap.Nodes[i].NodeID < snap.Nodes[j].NodeID })

		for _, o := range gResp.GetObservations() {
			obsSec := o.GetObservedAtUnixNs() / int64(time.Second)
			ageSec := int64(0)
			if obsSec > 0 {
				ageSec = now.Unix() - obsSec
				if ageSec < 0 {
					ageSec = 0
				}
			}
			snap.Observations = append(snap.Observations, ObservationDTO{
				Source:                  o.GetSource(),
				Destination:             o.GetDestination(),
				Channel:                 strings.ToLower(strings.TrimPrefix(o.GetChannel().String(), "OBSERVATION_CHANNEL_")),
				TargetEndpoint:          o.GetTargetEndpoint(),
				Result:                  strings.ToLower(strings.TrimPrefix(o.GetResult().String(), "OBSERVATION_RESULT_")),
				Reason:                  strings.TrimPrefix(o.GetReason().String(), "UI_REASON_"),
				RTTMs:                   o.GetRttMs(),
				ObservedAtUnixSec:       obsSec,
				AgeSec:                  ageSec,
				UnidirectionalConfirmed: o.GetUnidirectionalConfirmed(),
				Detail:                  o.GetDetail(),
			})
		}
	}

	// Detect owner role & fetch cluster/users/devices/grants/pending (regular users gracefully get own devices + role=user).
	snap.Role = "user"
	if csResp, csErr := pb.NewClusterInternalServiceClient(cc).ClusterStatus(ctx, &pb.ClusterStatusRequest{}); csErr == nil {
		snap.Role = "owner"
		snap.HasQuorum = csResp.GetHasQuorum()
		snap.LeaderID = csResp.GetLeaderId()
	}
	if uResp, uErr := pb.NewUsersServiceClient(cc).ListUsers(ctx, &pb.ListUsersRequest{}); uErr == nil {
		snap.Role = "owner"
		for _, u := range uResp.GetUsers() {
			roleStr := "user"
			if u.GetRole() == pb.UserRole_USER_ROLE_OWNER {
				roleStr = "owner"
			}
			snap.Users = append(snap.Users, UserDTO{
				UserID:  u.GetUserId(),
				Role:    roleStr,
				Enabled: u.GetEnabled(),
			})
		}
		sort.Slice(snap.Users, func(i, j int) bool { return snap.Users[i].UserID < snap.Users[j].UserID })
	}
	if pResp, pErr := pb.NewEnrollmentServiceClient(cc).ListPending(ctx, &pb.ListPendingEnrollmentsRequest{}); pErr == nil {
		snap.Role = "owner"
		for _, pe := range pResp.GetEnrollments() {
			snap.PendingEnrollments = append(snap.PendingEnrollments, PendingEnrollmentDTO{
				EnrollmentID:         pe.GetEnrollmentId(),
				Kind:                 pe.GetInviteKind(),
				TargetUserID:         pe.GetTargetUserId(),
				ApplicantID:          pe.GetApplicantId(),
				PublicKeyFingerprint: pe.GetPublicKeyFingerprint(),
				Status:               pe.GetStatus(),
			})
		}
	}
	if snap.Role == "owner" && len(snap.Users) > 0 {
		seenDev := make(map[string]bool)
		devCli := pb.NewDevicesServiceClient(cc)
		for _, u := range snap.Users {
			if dResp, dErr := devCli.ListByUser(ctx, &pb.ListDevicesRequest{UserId: u.UserID}); dErr == nil {
				for _, d := range dResp.GetDevices() {
					if seenDev[d.GetDeviceId()] {
						continue
					}
					seenDev[d.GetDeviceId()] = true
					snap.Devices = append(snap.Devices, DeviceDTO{
						DeviceID:       d.GetDeviceId(),
						UserID:         d.GetUserId(),
						State:          strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")),
						PublicIdentity: d.GetPublicIdentity(),
						ExpiresAt:      time.Unix(0, d.GetExpiresAtUnixNs()).UTC().Format(time.RFC3339),
					})
				}
			}
		}
		sort.Slice(snap.Devices, func(i, j int) bool {
			if snap.Devices[i].UserID != snap.Devices[j].UserID {
				return snap.Devices[i].UserID < snap.Devices[j].UserID
			}
			return snap.Devices[i].DeviceID < snap.Devices[j].DeviceID
		})
	} else if dResp, dErr := pb.NewDevicesServiceClient(cc).ListOwn(ctx, &pb.ListDevicesRequest{}); dErr == nil {
		for _, d := range dResp.GetDevices() {
			snap.Devices = append(snap.Devices, DeviceDTO{
				DeviceID:       d.GetDeviceId(),
				UserID:         d.GetUserId(),
				State:          strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")),
				PublicIdentity: d.GetPublicIdentity(),
				ExpiresAt:      time.Unix(0, d.GetExpiresAtUnixNs()).UTC().Format(time.RFC3339),
			})
		}
	}

	if snap.Role == "owner" {
		snap.Grants = e.fetchOrLoadGrants(ctx, cc, configDir, snap.HasQuorum, now)
	}

	_ = saveUIStateCache(configDir, snap)
	return snap, nil
}

func (e *Engine) fetchOrLoadGrants(ctx context.Context, cc *grpc.ClientConn, configDir string, hasQuorum bool, now time.Time) []GrantDTO {
	if hasQuorum {
		gCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		expResp, err := pb.NewClusterInternalServiceClient(cc).ExportSnapshot(gCtx, &pb.ExportSnapshotRequest{})
		cancel()
		if err == nil && len(expResp.GetStateSnapshotJson()) > 0 {
			var stSnap state.Snapshot
			if json.Unmarshal(expResp.GetStateSnapshotJson(), &stSnap) == nil {
				out := make([]GrantDTO, 0, len(stSnap.State.Grants))
				for _, g := range stSnap.State.Grants {
					if len(g.Permissions) == 0 {
						continue
					}
					if !g.ExpiresAt.IsZero() && !g.ExpiresAt.After(now) {
						continue
					}
					perms := make([]string, 0, len(g.Permissions))
					for _, p := range g.Permissions {
						perms = append(perms, string(p))
					}
					expStr := ""
					if !g.ExpiresAt.IsZero() {
						expStr = g.ExpiresAt.UTC().Format(time.RFC3339)
					}
					out = append(out, GrantDTO{
						PrincipalID: g.PrincipalID,
						RouteID:     g.RouteID,
						Permissions: perms,
						ExpiresAt:   expStr,
					})
				}
				sort.Slice(out, func(i, j int) bool {
					if out[i].PrincipalID != out[j].PrincipalID {
						return out[i].PrincipalID < out[j].PrincipalID
					}
					return out[i].RouteID < out[j].RouteID
				})
				_ = saveGrantsCache(configDir, out)
				return out
			}
		}
	}
	return loadGrantsCache(configDir)
}

func (e *Engine) recordControlErr(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ctrlObserved = time.Now().UTC()
	e.ctrlLastErr = err.Error()
	msg := err.Error()
	switch {
	case status.Code(err) == codes.Unauthenticated && strings.Contains(msg, string(model.ReasonDeviceRevoked)):
		e.ctrlState = "revoked"
	case strings.Contains(msg, string(model.ReasonQuorumUnavailable)) || strings.Contains(msg, "NOT_LEADER"):
		// Entry node is reachable and authenticated, only Raft quorum/leader write is unavailable.
		e.ctrlState = "degraded"
	default:
		e.ctrlState = "unreachable"
		// Drop cached gRPC channel so the next control poll immediately runs Happy-Eyeballs failover
		// across all remaining cluster controller nodes.
		if e.cc != nil {
			_ = e.cc.Close()
			e.cc = nil
			e.ccEp = ""
		}
	}
}

func (e *Engine) tunnelDTOLocked() TunnelDTO {
	dto := TunnelDTO{
		State:          e.tunState,
		RouteID:        e.tunRouteID,
		RouteName:      e.tunRouteName,
		PinnedRevision: e.tunRevision,
		EntryEndpoint:  e.tunEntryEP,
		TunnelAddress:  e.tunAddr,
		DNSServer:      e.tunDNS,
		ExitID:         e.tunExitID,
		LastError:      e.tunLastErr,
		LastErrorCode:  e.tunErrReason,
	}
	if !e.tunValidTo.IsZero() {
		dto.ValidUntil = e.tunValidTo.UTC().Format(time.RFC3339)
	}
	if !e.tunObserved.IsZero() {
		dto.ObservedAt = e.tunObserved.UTC().Format(time.RFC3339)
	}
	return dto
}

// --- Tunnel Lifecycle (Android VpnService integration) ---

// GetCachedState reads local profile.json + last persisted non-secret UI snapshot from disk in <1ms
// with zero network I/O so Android cold launch renders the enrolled Routes screen immediately
// without flashing the initial Enrollment screen.
func (e *Engine) GetCachedState(configDir string) (*StateSnapshot, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	snap := &StateSnapshot{
		ControlState:       "unknown",
		Nodes:              []NodeDTO{},
		Routes:             []RouteDTO{},
		Observations:       []ObservationDTO{},
		Devices:            []DeviceDTO{},
		Users:              []UserDTO{},
		Grants:             []GrantDTO{},
		PendingEnrollments: []PendingEnrollmentDTO{},
		RecentLogs:         e.loadRecentLogs(configDir),
	}
	if _, err := os.Stat(filepath.Join(configDir, "ca.key")); err == nil {
		snap.HasLocalCA = true
	}

	e.mu.Lock()
	snap.Tunnel = e.tunnelDTOLocked()
	e.mu.Unlock()

	prof, err := control.LoadClientProfile(configDir)
	if err != nil {
		if raw, rerr := os.ReadFile(filepath.Join(configDir, "pending_enrollment.json")); rerr == nil {
			var pj control.PendingEnrollmentState
			if json.Unmarshal(raw, &pj) == nil && pj.EnrollmentID != "" {
				snap.PendingEnrollment = &JoinSubmitResult{
					EnrollmentID:         pj.EnrollmentID,
					NetworkID:            pj.NetworkID,
					DeviceID:             pj.DeviceID,
					Endpoint:             pj.Endpoint,
					PublicKeyFingerprint: pj.PublicKeyFingerprint,
					Status:               "pending_approval",
				}
			}
		}
		return snap, nil
	}

	if cached := loadUIStateCache(configDir); cached != nil && cached.NetworkID == prof.NetworkID && cached.DeviceID == prof.DeviceID {
		cached.Enrolled = true
		cached.HasLocalCA = snap.HasLocalCA
		cached.Endpoint = prof.Endpoint
		cached.AllowedEntries = e.getAllowedEntries(configDir, prof)
		cached.Tunnel = snap.Tunnel
		cached.RecentLogs = snap.RecentLogs
		return cached, nil
	}

	snap.Enrolled = true
	snap.NetworkID = prof.NetworkID
	snap.UserID = prof.UserID
	snap.DeviceID = prof.DeviceID
	snap.Endpoint = prof.Endpoint
	snap.AllowedEntries = e.getAllowedEntries(configDir, prof)
	if snap.HasLocalCA || prof.HasCA {
		snap.Role = "owner"
	}
	return snap, nil
}

// PrepareTunnel authorizes and fetches the prepared AWG profile via the protected control channel
// so Android can configure VpnService.Builder (TUN IP, DNS, MTU, per-app allow/disallow) before establish().
// If the control plane or Raft quorum is temporarily unreachable (NOT revoked or permission-denied),
// falls back to a previously authorized local cached profile strictly within its original ValidUntil lease.
func (e *Engine) PrepareTunnel(configDir, routeID string, revision uint64) (*PreparedTunnelDTO, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if routeID == "" {
		return nil, errors.New("route_id is required")
	}
	privKey, err := loadOrCreateAndroidAWGKey(configDir, routeID)
	if err != nil {
		return nil, err
	}

	tryFallback := func(liveErr error) (*PreparedTunnelDTO, error) {
		if isAuthOrRevokeRejection(liveErr) {
			deleteCachedPreparedProfile(configDir, routeID)
			return nil, liveErr
		}
		cached, ok := loadCachedPreparedProfile(configDir, routeID, revision, privKey.PublicKey().Base64(), time.Now().UTC())
		if !ok {
			return nil, liveErr
		}
		resp := cached.toProtoResponse()
		e.mu.Lock()
		e.preparedProf = resp
		e.preparedKey = privKey
		e.tunRouteName = cached.RouteName
		e.tunExitID = cached.ExitID
		e.mu.Unlock()
		return &PreparedTunnelDTO{
			RouteID:          resp.GetRouteId(),
			RouteName:        cached.RouteName,
			Revision:         resp.GetRevision(),
			EntryEndpoint:    resp.GetEntryEndpoint(),
			ExitID:           cached.ExitID,
			ExitPublicKey:    resp.GetExitPublicAwgKey(),
			TunnelAddress:    resp.GetTunnelAddress(),
			DNSServer:        resp.GetDnsServer(),
			MTU:              awg.DefaultMTU,
			ValidUntilUnixNs: resp.GetValidUntilUnixNs(),
			ValidUntil:       time.Unix(0, resp.GetValidUntilUnixNs()).UTC().Format(time.RFC3339),
		}, nil
	}

	cc, _, err := e.dialControl(configDir)
	if err != nil {
		e.recordControlErr(err)
		return tryFallback(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// Resolve route metadata (name, entryNodeID, exit_id) and cache node endpoints for multi-IP fallback
	var routeName, entryNodeID, exitID string
	if lr, lerr := pb.NewRoutesServiceClient(cc).ListRoutes(ctx, &pb.ListRoutesRequest{}); lerr == nil {
		for _, r := range lr.GetRoutes() {
			if r.GetRouteId() == routeID {
				routeName = r.GetName()
				targetRev := revision
				if targetRev == 0 {
					targetRev = r.GetActiveRevision()
				}
				for _, rv := range r.GetRevisions() {
					if rv.GetRevision() == targetRev {
						exitID = rv.GetExitId()
						if len(rv.GetRelays()) > 0 {
							entryNodeID = rv.GetRelays()[0]
						} else {
							entryNodeID = rv.GetExitId()
						}
						break
					}
				}
				break
			}
		}
	}
	if entryNodeID != "" {
		if gr, gerr := pb.NewTopologyServiceClient(cc).GetGraph(ctx, &pb.GetGraphRequest{}); gerr == nil {
			e.mu.Lock()
			if e.knownNodeEndpoints == nil {
				e.knownNodeEndpoints = make(map[string][]string, len(gr.GetNodes()))
			}
			for _, n := range gr.GetNodes() {
				e.knownNodeEndpoints[n.GetNodeId()] = append([]string(nil), n.GetEndpoints()...)
			}
			e.mu.Unlock()
		}
	}

	resp, err := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            routeID,
		Revision:           revision,
		SessionSlot:        "android:" + routeID,
		ClientPublicAwgKey: privKey.PublicKey().Base64(),
	})
	if err != nil {
		e.recordControlErr(err)
		return tryFallback(err)
	}

	if strings.TrimSpace(resp.GetEntryEndpoint()) == "" {
		return nil, errors.New("prepared profile returned empty entry_endpoint")
	}

	candidates := e.orderedEntryCandidates(entryNodeID, resp.GetEntryEndpoint())
	if len(candidates) > 0 {
		resp.EntryEndpoint = candidates[0]
	}

	_ = saveCachedPreparedProfile(configDir, privKey.PublicKey().Base64(), routeName, exitID, resp)

	e.mu.Lock()
	e.preparedProf = resp
	e.preparedKey = privKey
	e.preparedEntryNodeID = entryNodeID
	e.tunRouteName = routeName
	e.tunExitID = exitID
	e.mu.Unlock()

	return &PreparedTunnelDTO{
		RouteID:          resp.GetRouteId(),
		RouteName:        routeName,
		Revision:         resp.GetRevision(),
		EntryEndpoint:    resp.GetEntryEndpoint(),
		ExitID:           exitID,
		ExitPublicKey:    resp.GetExitPublicAwgKey(),
		TunnelAddress:    resp.GetTunnelAddress(),
		DNSServer:        resp.GetDnsServer(),
		MTU:              awg.DefaultMTU,
		ValidUntilUnixNs: resp.GetValidUntilUnixNs(),
		ValidUntil:       time.Unix(0, resp.GetValidUntilUnixNs()).UTC().Format(time.RFC3339),
	}, nil
}

// TunnelTrafficDTO reports live cumulative AmneziaWG tunnel payload byte counters (RX = download, TX = upload)
// together with autonomous supervisor state flags for WireTireVpnService.
type TunnelTrafficDTO struct {
	Active           bool   `json:"active"`
	State            string `json:"state,omitempty"`
	RxBytes          uint64 `json:"rx_bytes"`
	TxBytes          uint64 `json:"tx_bytes"`
	NeedsReestablish bool   `json:"needs_reestablish,omitempty"`
	TerminalError    bool   `json:"terminal_error,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	LastErrorCode    string `json:"last_error_code,omitempty"`
}

func (e *Engine) TunnelStats() TunnelTrafficDTO {
	e.mu.Lock()
	curTun := e.tun
	st := e.tunState
	needsReest := e.tunNeedsReestablish
	termErr := e.tunTerminal
	lastErr := e.tunLastErr
	lastCode := e.tunErrReason
	e.mu.Unlock()

	dto := TunnelTrafficDTO{
		State:            st,
		NeedsReestablish: needsReest,
		TerminalError:    termErr,
		LastError:        lastErr,
		LastErrorCode:    lastCode,
	}
	if curTun == nil || st != "connected" {
		dto.Active = st == "retrying" && !termErr && !needsReest
		return dto
	}
	_, txBytes, rxBytes, err := curTun.HandshakeStatus()
	dto.Active = true
	if err == nil {
		dto.RxBytes = rxBytes
		dto.TxBytes = txBytes
	}
	return dto
}

func (e *Engine) now() time.Time {
	e.mu.Lock()
	fn := e.nowFn
	e.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (e *Engine) createUDPBind(pfn ProtectFunc) androidUDPBind {
	e.mu.Lock()
	factory := e.udpBindFactory
	e.mu.Unlock()
	if factory != nil {
		return factory(pfn)
	}
	if b := newProtectedUDPBind(pfn); b != nil {
		return b
	}
	return nil
}

func (e *Engine) startAWGTunnel(cfg awg.DeviceConfig, fd int) (androidTunnelHandle, error) {
	e.mu.Lock()
	starter := e.tunnelStarter
	e.mu.Unlock()
	if starter != nil {
		return starter(cfg, fd)
	}
	t, err := startAndroidAWGTunnel(cfg, fd)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (e *Engine) closeHeldTunFDLocked() {
	if e.hasTunHoldFD {
		fd := e.tunHoldFD
		e.tunHoldFD = -1
		e.hasTunHoldFD = false
		closeAndroidTunFD(fd)
	}
}

const (
	maxRecentTunnelLogs = 80
	maxTunnelLogBytes   = 128 * 1024
)

func (e *Engine) logEvent(level, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	ts := e.now().UTC().Format("2006-01-02T15:04:05Z")
	line := fmt.Sprintf("%s [%s] %s", ts, level, msg)
	platformLog(level, msg)

	cfgDir := e.getConfigDir()
	e.logMu.Lock()
	defer e.logMu.Unlock()
	e.recentLogs = append(e.recentLogs, line)
	if len(e.recentLogs) > maxRecentTunnelLogs {
		e.recentLogs = append([]string(nil), e.recentLogs[len(e.recentLogs)-maxRecentTunnelLogs:]...)
	}
	if cfgDir != "" {
		logPath := filepath.Join(cfgDir, "tunnel.log")
		if fi, err := os.Stat(logPath); err == nil && fi.Size() > maxTunnelLogBytes {
			_ = os.Rename(logPath, logPath+".1")
		}
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = f.WriteString(line + "\n")
			_ = f.Close()
		}
	}
}

func (e *Engine) loadRecentLogs(configDir string) []string {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	e.logMu.Lock()
	defer e.logMu.Unlock()
	if !e.logsLoaded && configDir != "" {
		e.logsLoaded = true
		if raw, err := os.ReadFile(filepath.Join(configDir, "tunnel.log")); err == nil && len(raw) > 0 {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			var diskLines []string
			for _, l := range lines {
				if l = strings.TrimSpace(l); l != "" {
					diskLines = append(diskLines, l)
				}
			}
			merged := append(diskLines, e.recentLogs...)
			if len(merged) > maxRecentTunnelLogs {
				merged = merged[len(merged)-maxRecentTunnelLogs:]
			}
			e.recentLogs = merged
		}
	}
	return append([]string(nil), e.recentLogs...)
}

// StartTunnel attaches real AmneziaWG to a duplicated copy of Android's VpnService TUN fd
// using a VpnService.protect()-backed UDP socket, verifies end-to-end AWG handshake,
// and starts the autonomous lease & liveness watchdog.
func (e *Engine) StartTunnel(configDir, routeID string, revision uint64, tunFD int) (*TunnelDTO, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	e.mu.Lock()
	if e.configDir == "" && configDir != "" {
		e.configDir = configDir
	}
	e.mu.Unlock()

	e.StopTunnel("reconnecting")

	e.mu.Lock()
	profResp := e.preparedProf
	privKey := e.preparedKey
	entryNodeID := e.preparedEntryNodeID
	routeName := e.tunRouteName
	exitID := e.tunExitID
	pfn := e.protectFn
	hsWaitOverride := e.handshakeTimeout
	e.mu.Unlock()

	if profResp == nil || profResp.GetRouteId() != routeID || (revision != 0 && profResp.GetRevision() != revision) {
		if _, err := e.PrepareTunnel(configDir, routeID, revision); err != nil {
			e.logEvent("ERROR", "route=%s prepare before start failed: %v", routeID, err)
			return nil, err
		}
		e.mu.Lock()
		profResp = e.preparedProf
		privKey = e.preparedKey
		entryNodeID = e.preparedEntryNodeID
		routeName = e.tunRouteName
		exitID = e.tunExitID
		e.mu.Unlock()
	}

	candidates := e.orderedEntryCandidates(entryNodeID, profResp.GetEntryEndpoint())
	if len(candidates) > 0 {
		profResp.EntryEndpoint = candidates[0]
	}

	tunCfg, err := buildAWGConfig(routeID, privKey, profResp)
	if err != nil {
		return nil, err
	}
	exitPubKey := tunCfg.Peers[0].PublicKey
	udpBind := e.createUDPBind(pfn)
	tunCfg.CustomBind = udpBind

	holdFD, err := dupAndroidTunFD(tunFD)
	if err != nil {
		return nil, fmt.Errorf("retain Android TUN fd: %w", err)
	}

	awgTun, err := e.startAWGTunnel(tunCfg, holdFD)
	if err != nil {
		closeAndroidTunFD(holdFD)
		e.logEvent("ERROR", "route=%s start AWG tunnel failed: %v", routeID, err)
		return nil, fmt.Errorf("start Android AWG tunnel: %w", err)
	}

	// Verify genuine end-to-end AmneziaWG cryptographic handshake with the Exit through the
	// entire relay chain (PersistentKeepalive=25 initiates handshake immediately on Up()),
	// rotating across alternative registered IPs of the SAME entry node if UDP is blocked on one IP.
	var hsOK bool
	activeEntryEP := profResp.GetEntryEndpoint()
	for candIdx, candEP := range candidates {
		activeEntryEP = candEP
		if candIdx > 0 {
			_ = awgTun.UpdatePeer(awg.PeerConfig{
				PublicKey:           exitPubKey,
				Endpoint:            candEP,
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				PersistentKeepalive: 25,
			})
		}
		waitDur := 6 * time.Second
		if len(candidates) > 1 && candIdx+1 < len(candidates) {
			waitDur = 2800 * time.Millisecond
		}
		if hsWaitOverride > 0 {
			waitDur = hsWaitOverride
		}
		hsDeadline := time.Now().Add(waitDur)
		for time.Now().Before(hsDeadline) {
			hsSec, _, _, herr := awgTun.HandshakeStatus()
			if herr == nil && hsSec > 0 {
				hsOK = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if hsOK {
			e.recordAndroidEntryCandidateResult(entryNodeID, candEP, true)
			profResp.EntryEndpoint = candEP
			break
		}
		e.recordAndroidEntryCandidateResult(entryNodeID, candEP, false)
		e.logEvent("WARN", "route=%s handshake attempt timed out on candidate %s", routeID, candEP)
	}
	if !hsOK {
		e.recordAndroidEntryNodeAllFailed(entryNodeID)
		_ = awgTun.Close()
		closeAndroidTunFD(holdFD)
		now := e.now().UTC()
		e.mu.Lock()
		e.tunState = "error"
		e.tunTerminal = true
		e.tunNeedsReestablish = false
		e.tunRouteID = routeID
		e.tunRouteName = routeName
		e.tunRevision = profResp.GetRevision()
		e.tunEntryEP = activeEntryEP
		e.tunExitID = exitID
		e.tunLastErr = fmt.Sprintf("AmneziaWG handshake with exit %s via %s timed out", exitID, activeEntryEP)
		e.tunErrReason = string(model.ReasonExitUnreachable)
		e.tunObserved = now
		dto := e.tunnelDTOLocked()
		e.mu.Unlock()
		e.logEvent("ERROR", "route=%s rev=%d connect failed: %s", routeID, profResp.GetRevision(), dto.LastError)
		return &dto, errors.New(dto.LastError)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	wakeCh := make(chan struct{}, 1)
	validUntil := time.Unix(0, profResp.GetValidUntilUnixNs()).UTC()
	now := e.now().UTC()

	e.mu.Lock()
	e.tun = awgTun
	e.udpBind = udpBind
	e.tunHoldFD = holdFD
	e.hasTunHoldFD = true
	e.tunWakeCh = wakeCh
	e.tunNeedsReestablish = false
	e.tunTerminal = false
	e.tunEntryNodeID = entryNodeID
	e.tunCancel = cancel
	e.tunDone = done
	e.tunState = "connected"
	e.tunRouteID = profResp.GetRouteId()
	e.tunRouteName = routeName
	e.tunRevision = profResp.GetRevision()
	e.tunEntryEP = profResp.GetEntryEndpoint()
	e.tunAddr = profResp.GetTunnelAddress()
	e.tunDNS = profResp.GetDnsServer()
	e.tunExitID = exitID
	e.tunValidTo = validUntil
	e.tunLastErr = ""
	e.tunErrReason = ""
	e.tunObserved = now
	dto := e.tunnelDTOLocked()
	e.mu.Unlock()

	e.logEvent("INFO", "route=%s rev=%d connected via %s (tun=%s dns=%s valid_until=%s)",
		profResp.GetRouteId(), profResp.GetRevision(), profResp.GetEntryEndpoint(),
		profResp.GetTunnelAddress(), profResp.GetDnsServer(), validUntil.Format(time.RFC3339))

	go e.watchdogLoop(ctx, done, wakeCh, configDir, profResp.GetRouteId(), profResp.GetRevision(), privKey, exitPubKey, validUntil)
	return &dto, nil
}

func (e *Engine) fetchRenewalProfile(ctx context.Context, configDir, routeID string, rev uint64, privKey awg.Key) (*pb.GetPreparedProfileResponse, error) {
	cc, _, wasCached, err := e.dialControlWithInfo(configDir)
	if err != nil {
		return nil, err
	}
	req := &pb.GetPreparedProfileRequest{
		RouteId:            routeID,
		Revision:           rev,
		SessionSlot:        "android:" + routeID,
		ClientPublicAwgKey: privKey.PublicKey().Base64(),
	}
	rCtx, rCancel := context.WithTimeout(ctx, 4*time.Second)
	resp, rerr := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(rCtx, req)
	rCancel()
	if rerr != nil && wasCached && !isAuthOrRevokeRejection(rerr) && ctx.Err() == nil {
		e.resetConn()
		if cc2, _, _, derr2 := e.dialControlWithInfo(configDir); derr2 == nil {
			rCtx2, rCancel2 := context.WithTimeout(ctx, 5*time.Second)
			resp, rerr = pb.NewConnectionsServiceClient(cc2).GetPreparedProfile(rCtx2, req)
			rCancel2()
		}
	}
	if rerr == nil {
		e.touchConnUsed()
	}
	return resp, rerr
}

func (e *Engine) watchdogLoop(
	ctx context.Context,
	done chan struct{},
	wakeCh <-chan struct{},
	configDir, routeID string,
	rev uint64,
	privKey awg.Key,
	exitPubKey awg.Key,
	validUntil time.Time,
) {
	defer close(done)

	e.mu.Lock()
	interval := e.watchdogInterval
	cooldown := e.rebindCooldown
	grace := e.retryingGrace
	e.mu.Unlock()
	if interval <= 0 {
		interval = 4 * time.Second
	}
	if cooldown <= 0 {
		cooldown = 16 * time.Second
	}
	if grace <= 0 {
		if cooldown < 2*time.Second {
			grace = 2 * cooldown
		} else {
			grace = 12 * time.Second
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	prevWall := e.now().UTC()
	leaseDur := validUntil.Sub(prevWall)
	if leaseDur <= 0 {
		leaseDur = time.Hour
	}

	var (
		lastRxBytes        uint64
		lastTxAtRxProgress uint64
		lastRxProgressAt   = prevWall
		lastRebindAt       time.Time
		lastRenewWarnAt    time.Time
		recoveryStartedAt  time.Time
		hsAtRecoveryStart  int64
		recoveryAttempts   int
		candCursor         int
	)

	for {
		var poked bool
		select {
		case <-ctx.Done():
			return
		case <-wakeCh:
			poked = true
		case <-ticker.C:
		}

		now := e.now().UTC()
		wallJump := now.Sub(prevWall)
		prevWall = now
		wokeFromSleep := wallJump > max(20*time.Second, 5*interval)
		if wokeFromSleep {
			e.logEvent("INFO", "route=%s device wake from sleep detected (jump=%s); refreshing control channel", routeID, wallJump.Round(time.Second))
			e.resetConn()
		}

		// 1. Strict local lease deadline enforcement + autonomous recovery after Doze / offline periods.
		// Never forward packets past validUntil without fresh Control Plane authorization, AND never
		// leave Android's VpnService TUN open as a permanently dead blackhole after waking up.
		if !validUntil.IsZero() && !validUntil.After(now) {
			e.mu.Lock()
			expiredTun := e.tun
			e.tun = nil
			e.udpBind = nil
			e.tunState = "retrying"
			e.tunErrReason = string(model.ReasonGrantExpired)
			e.tunLastErr = "Продление сессии VPN…"
			e.tunObserved = now
			curAddr := e.tunAddr
			curDNS := e.tunDNS
			rName := e.tunRouteName
			exID := e.tunExitID
			entryNodeID := e.tunEntryNodeID
			pfn := e.protectFn
			holdFD := e.tunHoldFD
			hasHoldFD := e.hasTunHoldFD
			e.mu.Unlock()

			if expiredTun != nil {
				_ = expiredTun.Close()
				e.logEvent("WARN", "route=%s rev=%d lease expired while sleeping/offline; paused AWG and requesting renewal", routeID, rev)
			}

			renewed, rerr := e.fetchRenewalProfile(ctx, configDir, routeID, rev, privKey)
			if rerr != nil {
				e.recordControlErr(rerr)
				if isAuthOrRevokeRejection(rerr) {
					deleteCachedPreparedProfile(configDir, routeID)
					code := string(model.ReasonGrantExpired)
					st := "error"
					if strings.Contains(rerr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(rerr) == codes.Unauthenticated {
						code = string(model.ReasonDeviceRevoked)
						st = "auth_required"
					}
					e.logEvent("ERROR", "route=%s rev=%d lease renewal rejected permanently (%s): %v", routeID, rev, code, rerr)
					e.stopTunnelTerminal(st, code, rerr.Error())
					return
				}
				if lastRenewWarnAt.IsZero() || now.Sub(lastRenewWarnAt) >= 30*time.Second {
					lastRenewWarnAt = now
					e.logEvent("WARN", "route=%s waiting for network to renew expired lease: %v", routeID, rerr)
				}
				continue
			}

			if renewed.GetValidUntilUnixNs() <= 0 {
				continue
			}
			newVU := time.Unix(0, renewed.GetValidUntilUnixNs()).UTC()
			if !newVU.After(now) {
				continue
			}

			candidates := e.orderedEntryCandidates(entryNodeID, renewed.GetEntryEndpoint())
			if len(candidates) > 0 {
				renewed.EntryEndpoint = candidates[0]
			}
			_ = saveCachedPreparedProfile(configDir, privKey.PublicKey().Base64(), rName, exID, renewed)

			// If TUN IP or DNS changed while offline (or held FD missing), delegate full Builder.establish() to Kotlin VpnService.
			if !hasHoldFD || renewed.GetTunnelAddress() != curAddr || renewed.GetDnsServer() != curDNS {
				e.logEvent("INFO", "route=%s lease renewed with new TUN parameters (%s -> %s); requesting VpnService re-establish",
					routeID, curAddr, renewed.GetTunnelAddress())
				e.mu.Lock()
				e.preparedProf = renewed
				e.preparedKey = privKey
				e.tunNeedsReestablish = true
				e.tunObserved = now
				e.mu.Unlock()
				return
			}

			tunCfg, berr := buildAWGConfig(routeID, privKey, renewed)
			if berr != nil {
				e.logEvent("ERROR", "route=%s build AWG config after lease renewal failed: %v", routeID, berr)
				continue
			}
			exitPubKey = tunCfg.Peers[0].PublicKey
			newBind := e.createUDPBind(pfn)
			tunCfg.CustomBind = newBind
			newTun, serr := e.startAWGTunnel(tunCfg, holdFD)
			if serr != nil {
				e.logEvent("ERROR", "route=%s restart AWG tunnel after lease renewal failed: %v", routeID, serr)
				continue
			}

			validUntil = newVU
			if d := validUntil.Sub(now); d > 0 {
				leaseDur = d
			}
			lastRxBytes = 0
			lastTxAtRxProgress = 0
			lastRxProgressAt = now
			lastRebindAt = now
			recoveryStartedAt = time.Time{}
			hsAtRecoveryStart = 0
			recoveryAttempts = 0

			e.mu.Lock()
			if ctx.Err() != nil {
				e.mu.Unlock()
				_ = newTun.Close()
				return
			}
			e.tun = newTun
			e.udpBind = newBind
			e.tunState = "connected"
			e.tunEntryEP = renewed.GetEntryEndpoint()
			e.tunValidTo = validUntil
			e.tunLastErr = ""
			e.tunErrReason = ""
			e.tunObserved = now
			e.mu.Unlock()

			e.logEvent("INFO", "route=%s rev=%d tunnel automatically restored after lease renewal (ep=%s valid_until=%s)",
				routeID, rev, renewed.GetEntryEndpoint(), validUntil.Format(time.RFC3339))
			continue
		}

		// 2. Proactive renewal when < 50% lease remaining (capped at 5m matching server renewThreshold).
		renewWin := leaseDur / 2
		if renewWin > 5*time.Minute {
			renewWin = 5 * time.Minute
		}
		if renewWin < 2*time.Second {
			renewWin = 2 * time.Second
		}
		if !validUntil.IsZero() && validUntil.Sub(now) < renewWin {
			renewed, rerr := e.fetchRenewalProfile(ctx, configDir, routeID, rev, privKey)
			if rerr == nil && renewed.GetValidUntilUnixNs() > 0 {
				newVU := time.Unix(0, renewed.GetValidUntilUnixNs()).UTC()
				if newVU.After(validUntil) {
					validUntil = newVU
					e.mu.Lock()
					rName := e.tunRouteName
					exID := e.tunExitID
					e.tunValidTo = validUntil
					e.tunObserved = now
					e.mu.Unlock()
					_ = saveCachedPreparedProfile(configDir, privKey.PublicKey().Base64(), rName, exID, renewed)
					e.logEvent("INFO", "route=%s rev=%d lease renewed proactively until %s", routeID, rev, validUntil.Format(time.RFC3339))
				}
			} else if rerr != nil {
				e.recordControlErr(rerr)
				if isAuthOrRevokeRejection(rerr) {
					deleteCachedPreparedProfile(configDir, routeID)
					code := string(model.ReasonGrantExpired)
					st := "error"
					if strings.Contains(rerr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(rerr) == codes.Unauthenticated {
						code = string(model.ReasonDeviceRevoked)
						st = "auth_required"
					}
					e.logEvent("ERROR", "route=%s rev=%d access revoked during renewal (%s): %v", routeID, rev, code, rerr)
					e.stopTunnelTerminal(st, code, rerr.Error())
					return
				}
				if lastRenewWarnAt.IsZero() || now.Sub(lastRenewWarnAt) >= 30*time.Second {
					lastRenewWarnAt = now
					e.logEvent("WARN", "route=%s proactive lease renewal failed (remaining=%s): %v",
						routeID, validUntil.Sub(now).Round(time.Second), rerr)
				}
			}
		}

		// 3. Real AmneziaWG handshake & traffic stall recovery (UDP socket Rebind + ForceHandshake).
		e.mu.Lock()
		curTun := e.tun
		curBind := e.udpBind
		entryNodeID := e.tunEntryNodeID
		curEntryEP := e.tunEntryEP
		prevState := e.tunState
		netChanged := e.tunNetChanged
		e.tunNetChanged = false
		e.mu.Unlock()

		if curTun != nil {
			hsSec, txBytes, rxBytes, herr := curTun.HandshakeStatus()
			rxAdvanced := rxBytes > lastRxBytes
			if rxAdvanced {
				lastRxBytes = rxBytes
				lastTxAtRxProgress = txBytes
				lastRxProgressAt = now
				recoveryStartedAt = time.Time{}
				recoveryAttempts = 0
			} else if lastRxProgressAt.IsZero() {
				lastRxBytes = rxBytes
				lastTxAtRxProgress = txBytes
				lastRxProgressAt = now
			}

			hsAge := 999 * time.Hour
			if hsSec > 0 {
				hsAge = now.Sub(time.Unix(hsSec, 0))
				if hsAge < 0 {
					hsAge = 0
				}
			}

			if !recoveryStartedAt.IsZero() && herr == nil && hsSec > hsAtRecoveryStart && hsAge <= 180*time.Second {
				recoveryStartedAt = time.Time{}
				recoveryAttempts = 0
			}

			txStalled := txBytes > lastTxAtRxProgress &&
				!rxAdvanced &&
				now.Sub(lastRxProgressAt) >= cooldown &&
				hsAge > 35*time.Second
			hsStale := herr != nil || hsSec == 0 || hsAge > 180*time.Second
			wakeStale := (wokeFromSleep || poked) && hsAge > 90*time.Second
			needsRecovery := netChanged || (!rxAdvanced && (txStalled || hsStale || wakeStale))

			if needsRecovery {
				if recoveryStartedAt.IsZero() {
					recoveryStartedAt = now
					hsAtRecoveryStart = hsSec
				}
				if netChanged || lastRebindAt.IsZero() || now.Sub(lastRebindAt) >= cooldown {
					lastRebindAt = now
					lastTxAtRxProgress = txBytes

					candidates := e.orderedEntryCandidates(entryNodeID, curEntryEP)
					nextEP := curEntryEP
					if recoveryAttempts >= 1 && len(candidates) > 1 {
						candCursor = (candCursor + 1) % len(candidates)
						nextEP = candidates[candCursor]
						if nextEP == curEntryEP {
							candCursor = (candCursor + 1) % len(candidates)
							nextEP = candidates[candCursor]
						}
					}
					recoveryAttempts++

					if !netChanged && curBind != nil {
						if rerr := curBind.Rebind(); rerr != nil {
							e.logEvent("WARN", "route=%s UDP socket rebind failed: %v", routeID, rerr)
						}
					}
					_ = curTun.ForceHandshake(awg.PeerConfig{
						PublicKey:           exitPubKey,
						Endpoint:            nextEP,
						AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
						PersistentKeepalive: 25,
					})
					curEntryEP = nextEP
					e.mu.Lock()
					e.tunEntryEP = nextEP
					e.mu.Unlock()
					e.logEvent("INFO", "route=%s refreshing AmneziaWG session -> %s (hs_age=%s tx_stalled=%v wake=%v net_switch=%v)",
						routeID, nextEP, hsAge.Round(time.Second), txStalled, wokeFromSleep || poked, netChanged)

					// Poll briefly so fast post-wake handshakes (~150-300ms) resolve within the same tick
					// without ever entering a visible "retrying" state.
					pollStep := min(150*time.Millisecond, max(5*time.Millisecond, interval/4))
					for i := 0; i < 6; i++ {
						select {
						case <-ctx.Done():
							return
						case <-time.After(pollStep):
						}
						nhs, ntx, nrx, nerr := curTun.HandshakeStatus()
						if nerr == nil && (nhs > hsAtRecoveryStart || nrx > lastRxBytes) {
							hsSec, txBytes, rxBytes, herr = nhs, ntx, nrx, nil
							if nrx > lastRxBytes {
								lastRxBytes = nrx
								lastTxAtRxProgress = ntx
								lastRxProgressAt = e.now().UTC()
							}
							now = e.now().UTC()
							hsAge = now.Sub(time.Unix(hsSec, 0))
							if hsAge < 0 {
								hsAge = 0
							}
							recoveryStartedAt = time.Time{}
							recoveryAttempts = 0
							break
						}
					}
				}
			} else if !hsStale && !txStalled {
				recoveryStartedAt = time.Time{}
				recoveryAttempts = 0
			}

			now = e.now().UTC()
			showRetrying := !recoveryStartedAt.IsZero() && now.Sub(recoveryStartedAt) >= grace

			e.mu.Lock()
			if showRetrying {
				e.tunState = "retrying"
				e.tunLastErr = "Нет ответа от узла выхода, переподключение…"
				e.tunErrReason = string(model.ReasonExitUnreachable)
			} else {
				e.tunState = "connected"
				e.tunLastErr = ""
				e.tunErrReason = ""
			}
			newState := e.tunState
			e.tunObserved = now
			e.mu.Unlock()

			if prevState == "retrying" && newState == "connected" {
				e.recordAndroidEntryCandidateResult(entryNodeID, curEntryEP, true)
				e.logEvent("INFO", "route=%s AmneziaWG handshake restored via %s", routeID, curEntryEP)
			}
		}
	}
}

func (e *Engine) stopTunnelTerminal(finalState, errCode, errMsg string) {
	now := e.now().UTC()
	e.mu.Lock()
	tun := e.tun
	e.tun = nil
	e.udpBind = nil
	e.tunCancel = nil
	e.tunWakeCh = nil
	e.closeHeldTunFDLocked()
	e.tunState = finalState
	e.tunTerminal = true
	e.tunNeedsReestablish = false
	e.tunErrReason = errCode
	e.tunLastErr = errMsg
	e.tunObserved = now
	e.mu.Unlock()
	if tun != nil {
		_ = tun.Close()
	}
}

// StopTunnel cleanly stops the active AmneziaWG tunnel and watchdog.
func (e *Engine) StopTunnel(reason string) {
	now := e.now().UTC()
	e.mu.Lock()
	cancel := e.tunCancel
	done := e.tunDone
	tun := e.tun
	wasActive := tun != nil || e.tunState == "connected" || e.tunState == "retrying"
	routeID := e.tunRouteID
	e.tun = nil
	e.udpBind = nil
	e.tunCancel = nil
	e.tunDone = nil
	e.tunWakeCh = nil
	e.tunNeedsReestablish = false
	e.tunTerminal = false
	e.closeHeldTunFDLocked()
	e.tunState = "off"
	if reason != "" && reason != "manual" && reason != "reconnecting" {
		e.tunLastErr = reason
	} else {
		e.tunLastErr = ""
		e.tunErrReason = ""
	}
	e.tunObserved = now
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tun != nil {
		_ = tun.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
	if wasActive && reason != "reconnecting" {
		e.logEvent("INFO", "route=%s tunnel stopped (reason=%s)", routeID, reason)
	}
}

// PokeWatchdog wakes the tunnel watchdog immediately (e.g. when the device exits Android Doze
// or turns the screen on) so an expiring/expired lease or stale handshake recovers at once
// without rebinding an already healthy active UDP socket.
func (e *Engine) PokeWatchdog() {
	e.mu.Lock()
	wakeCh := e.tunWakeCh
	e.mu.Unlock()
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
}

// NotifyNetworkChanged rebinds the protected AWG UDP socket, resets the protected gRPC control
// connection, and wakes the tunnel supervisor when Android switches physical networks.
func (e *Engine) NotifyNetworkChanged() error {
	e.resetConn()
	e.mu.Lock()
	clear(e.entryIPStatus)
	clear(e.entryNodeUnreachable)
	bind := e.udpBind
	wakeCh := e.tunWakeCh
	routeID := e.tunRouteID
	if e.tun != nil {
		e.tunNetChanged = true
	}
	e.mu.Unlock()
	var err error
	if bind != nil {
		err = bind.Rebind()
		if err != nil {
			e.logEvent("WARN", "route=%s network switch UDP rebind failed: %v", routeID, err)
		} else {
			e.logEvent("INFO", "route=%s physical network changed: rebound protected UDP socket", routeID)
		}
	}
	if wakeCh != nil {
		select {
		case wakeCh <- struct{}{}:
		default:
		}
	}
	return err
}

func (e *Engine) orderedEntryCandidates(entryNodeID, primaryEntryEP string) []string {
	primaryEntryEP = strings.TrimSpace(primaryEntryEP)
	primaryHost, portStr, err := net.SplitHostPort(primaryEntryEP)
	if err != nil || portStr == "" {
		return []string{primaryEntryEP}
	}
	now := time.Now().UTC()
	e.mu.Lock()
	var nodeEPs []string
	if entryNodeID != "" && e.knownNodeEndpoints != nil {
		nodeEPs = append([]string(nil), e.knownNodeEndpoints[entryNodeID]...)
	}
	allowed := append([]string(nil), e.allowedEntries...)
	ipMap := make(map[string]androidEntryIPRecord, len(e.entryIPStatus))
	for k, v := range e.entryIPStatus {
		ipMap[k] = v
	}
	e.mu.Unlock()

	extractIP := func(raw string) string {
		h := strings.TrimSpace(raw)
		if sh, _, serr := net.SplitHostPort(h); serr == nil {
			h = sh
		}
		h = strings.Trim(h, "[]")
		if addr, perr := netip.ParseAddr(h); perr == nil && addr.IsValid() && !addr.IsUnspecified() {
			return addr.Unmap().String()
		}
		return ""
	}

	var hosts []string
	seen := make(map[string]bool)
	addHost := func(ipStr string) {
		if ipStr == "" || seen[ipStr] {
			return
		}
		if len(allowed) > 0 {
			ok := false
			for _, a := range allowed {
				ah := extractIP(a)
				if ah == ipStr || strings.EqualFold(strings.TrimSpace(a), ipStr) {
					ok = true
					break
				}
			}
			if !ok {
				return
			}
		}
		seen[ipStr] = true
		hosts = append(hosts, ipStr)
	}

	addHost(extractIP(primaryHost))
	for _, ep := range nodeEPs {
		addHost(extractIP(ep))
	}
	if len(hosts) == 0 {
		return []string{primaryEntryEP}
	}

	var pref, untried, blocked []string
	for _, h := range hosts {
		rec, ok := ipMap[entryNodeID+"|"+h]
		if !ok || now.Sub(rec.checkedAt) > androidLocalEntryHealthTTL {
			untried = append(untried, net.JoinHostPort(h, portStr))
		} else if rec.usable {
			pref = append(pref, net.JoinHostPort(h, portStr))
		} else {
			blocked = append(blocked, net.JoinHostPort(h, portStr))
		}
	}
	out := make([]string, 0, len(hosts))
	out = append(out, pref...)
	out = append(out, untried...)
	out = append(out, blocked...)
	return out
}

func (e *Engine) recordAndroidEntryCandidateResult(entryNodeID, endpoint string, usable bool) {
	if entryNodeID == "" {
		return
	}
	h := strings.TrimSpace(endpoint)
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	h = strings.Trim(h, "[]")
	if h == "" {
		return
	}
	now := time.Now().UTC()
	e.mu.Lock()
	if e.entryIPStatus == nil {
		e.entryIPStatus = make(map[string]androidEntryIPRecord)
	}
	e.entryIPStatus[entryNodeID+"|"+h] = androidEntryIPRecord{usable: usable, checkedAt: now}
	if usable && e.entryNodeUnreachable != nil {
		delete(e.entryNodeUnreachable, entryNodeID)
	}
	e.mu.Unlock()
}

func (e *Engine) recordAndroidEntryNodeAllFailed(entryNodeID string) {
	if entryNodeID == "" {
		return
	}
	e.mu.Lock()
	if e.entryNodeUnreachable == nil {
		e.entryNodeUnreachable = make(map[string]time.Time)
	}
	e.entryNodeUnreachable[entryNodeID] = time.Now().UTC()
	e.mu.Unlock()
}

func (e *Engine) localNodeEntryHealth(nodeID string, now time.Time) (bool, string, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var unreach bool
	if ts, ok := e.entryNodeUnreachable[nodeID]; ok && now.Sub(ts) <= androidLocalEntryHealthTTL {
		unreach = true
	}
	var pref string
	var blocked []string
	prefix := nodeID + "|"
	for k, rec := range e.entryIPStatus {
		if !strings.HasPrefix(k, prefix) || now.Sub(rec.checkedAt) > androidLocalEntryHealthTTL {
			continue
		}
		ip := strings.TrimPrefix(k, prefix)
		if rec.usable {
			if pref == "" {
				pref = ip
			}
		} else {
			blocked = append(blocked, ip)
		}
	}
	sort.Strings(blocked)
	return unreach, pref, blocked
}

// --- Route Diagnostics, Editing & Owner Operations ---

func (e *Engine) RouteCheck(configDir, routeID string, revision uint64) (*RouteCheckDTO, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cc, _, err := e.dialControl(configDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	lr, err := pb.NewRoutesServiceClient(cc).ListRoutes(ctx, &pb.ListRoutesRequest{})
	if err != nil {
		return nil, err
	}
	var target *pb.Route
	for _, r := range lr.GetRoutes() {
		if r.GetRouteId() == routeID {
			target = r
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("route %q not found", routeID)
	}
	if revision == 0 {
		revision = target.GetActiveRevision()
		if revision == 0 {
			revision = target.GetLatestRevision()
		}
	}
	var rev *pb.RouteRevision
	for _, rv := range target.GetRevisions() {
		if rv.GetRevision() == revision {
			rev = rv
			break
		}
	}
	if rev == nil {
		return nil, fmt.Errorf("route %q revision %d not found", routeID, revision)
	}

	topoCli := pb.NewTopologyServiceClient(cc)
	chain := append(append([]string(nil), rev.GetRelays()...), rev.GetExitId())
	out := &RouteCheckDTO{
		RouteID:   target.GetRouteId(),
		RouteName: target.GetName(),
		Revision:  rev.GetRevision(),
		Relays:    append([]string(nil), rev.GetRelays()...),
		ExitID:    rev.GetExitId(),
		Hops:      []HopCheckDTO{},
		AllOK:     true,
	}

	for i := 0; i+1 < len(chain); i++ {
		from, to := chain[i], chain[i+1]
		hc := HopCheckDTO{From: from, To: to, ControlResult: "unknown", UDPResult: "unknown"}
		if cResp, cerr := topoCli.CheckEdge(ctx, &pb.CheckEdgeRequest{
			SourceNodeId:      from,
			DestinationNodeId: to,
			Channel:           pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL,
			RouteId:           routeID,
			Revision:          revision,
		}); cerr == nil && cResp.GetObservation() != nil {
			o := cResp.GetObservation()
			hc.ControlResult = strings.ToLower(strings.TrimPrefix(o.GetResult().String(), "OBSERVATION_RESULT_"))
			hc.ControlRTTMs = o.GetRttMs()
			hc.ControlDetail = o.GetDetail()
		}
		if uResp, uerr := topoCli.CheckEdge(ctx, &pb.CheckEdgeRequest{
			SourceNodeId:      from,
			DestinationNodeId: to,
			Channel:           pb.ObservationChannel_OBSERVATION_CHANNEL_UDP,
			RouteId:           routeID,
			Revision:          revision,
		}); uerr == nil && uResp.GetObservation() != nil {
			o := uResp.GetObservation()
			hc.UDPResult = strings.ToLower(strings.TrimPrefix(o.GetResult().String(), "OBSERVATION_RESULT_"))
			hc.UDPEndpoint = o.GetTargetEndpoint()
			hc.UDPRTTMs = o.GetRttMs()
			hc.UDPUniConfirmed = o.GetUnidirectionalConfirmed()
			hc.UDPReason = strings.TrimPrefix(o.GetReason().String(), "UI_REASON_")
			hc.UDPDetail = o.GetDetail()
		}
		if hc.UDPResult != "available" {
			out.AllOK = false
			if out.FailedHop == "" {
				out.FailedHop = from + " -> " + to
			}
		}
		out.Hops = append(out.Hops, hc)
	}
	return out, nil
}

func (e *Engine) RouteSave(configDir, routeID, name, relaysCSV, exitID string, allowDirect bool) (uint64, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("asave")
	resp, err := pb.NewRoutesServiceClient(cc).Save(ctx, &pb.SaveRouteRequest{
		Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		RouteId:     routeID,
		Name:        name,
		AllowDirect: allowDirect,
		Revision: &pb.RouteRevision{
			Relays:   parseCSV(relaysCSV),
			ExitId:   exitID,
			Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
		},
	})
	if err != nil {
		return 0, err
	}
	return resp.GetSavedRevision(), nil
}

func (e *Engine) RoutePreparePublish(configDir, routeID string, revision uint64) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cli := pb.NewRoutesServiceClient(cc)
	pID, _ := pki.GenerateRandomID("aprep")
	pResp, err := cli.Prepare(ctx, &pb.PrepareRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: pID},
		RouteId:  routeID,
		Revision: revision,
	})
	if err != nil {
		return err
	}
	if pResp.GetAck().GetApplyState() != pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED {
		return fmt.Errorf("prepare failed: %s", pResp.GetAck().GetDetail())
	}
	pubID, _ := pki.GenerateRandomID("apub")
	_, err = cli.Publish(ctx, &pb.PublishRouteRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: pubID},
		RouteId:  routeID,
		Revision: revision,
	})
	if err != nil {
		return err
	}
	// Automatically grant newly created routes (revision 1) to all existing non-owner users
	// so users receive new routes automatically without manual checkbox toggling!
	if revision == 1 {
		if uResp, uerr := pb.NewUsersServiceClient(cc).ListUsers(ctx, &pb.ListUsersRequest{}); uerr == nil {
			for _, u := range uResp.GetUsers() {
				if u.GetRole() == pb.UserRole_USER_ROLE_OWNER || u.GetUserId() == "" {
					continue
				}
				gid, _ := pki.GenerateRandomID("agrt")
				_, _ = cli.Grant(ctx, &pb.GrantRouteRequest{
					Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: gid},
					Grant: &pb.Grant{
						PrincipalId: u.GetUserId(),
						RouteId:     routeID,
						Permissions: []string{"use"},
					},
				})
				updateLocalGrantsCache(configDir, u.GetUserId(), routeID, true)
			}
		}
	}
	return nil
}

func (e *Engine) RouteDelete(configDir, routeID string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if strings.TrimSpace(routeID) == "" {
		return errors.New("route_id is required")
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("adel")
	_, err = pb.NewRoutesServiceClient(cc).Delete(ctx, &pb.DeleteRouteRequest{
		Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		RouteId: routeID,
	})
	return err
}

func (e *Engine) InviteCreate(configDir, userID, kind string, ttlSec int64) (string, error) {
	return e.InviteCreateWithEndpoint(configDir, userID, kind, ttlSec, "")
}

func (e *Engine) InviteCreateWithEndpoint(configDir, userID, kind string, ttlSec int64, endpointOverride string) (string, error) {
	return e.InviteCreateForDevice(configDir, userID, kind, ttlSec, endpointOverride, "")
}

func (e *Engine) InviteCreateForDevice(configDir, userID, kind string, ttlSec int64, endpointOverride, targetDeviceID string) (string, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if kind == "" {
		kind = "device"
	}
	if ttlSec <= 0 {
		ttlSec = 900
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return "", err
	}
	caPEM, err := os.ReadFile(filepath.Join(configDir, "ca.crt"))
	if err != nil {
		return "", err
	}
	caPubB64, _ := pki.ExtractCAPubKeyBase64(caPEM)
	targetEP := strings.TrimSpace(endpointOverride)
	if targetEP == "" {
		targetEP = prof.Endpoint
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	targetUser := strings.TrimSpace(userID)
	if targetUser == "" {
		targetUser = prof.UserID
	}
	var probeCandidates []string
	if strings.TrimSpace(endpointOverride) != "" {
		probeCandidates = []string{targetEP}
	} else {
		probeCandidates = control.CollectClusterControlEndpoints(ctx, cc, targetEP, prof.Endpoints...)
	}
	e.mu.Lock()
	pfn := e.protectFn
	e.mu.Unlock()
	chosenEP, serverFP, err := control.ProbeAnyServerCertFP(ctx, prof.NetworkID, probeCandidates, caPEM, newProtectedDialer(pfn))
	if err != nil {
		return "", fmt.Errorf("не удалось проверить отпечаток точки входа %s: %w", targetEP, err)
	}
	allEPs := probeCandidates
	if strings.TrimSpace(endpointOverride) == "" {
		allEPs = control.CollectInviteNodeEndpoints(ctx, cc, chosenEP, prof.Endpoints...)
	}
	reqID, _ := pki.GenerateRandomID("ainv")
	resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		TargetUserId: targetUser,
		InviteKind:   kind,
		TtlNs:        ttlSec * int64(time.Second),
	})
	if err != nil {
		return "", err
	}
	b := pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          resp.GetInviteId(),
		InviteToken:       resp.GetInviteToken(),
		Kind:              kind,
		TargetUserID:      targetUser,
		TargetDeviceID:    strings.TrimSpace(targetDeviceID),
		Endpoint:          chosenEP,
		Endpoints:         allEPs,
		ServerFingerprint: serverFP,
		CAPubKey:          caPubB64,
		ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
	}
	return b.EncodeManual()
}

func (e *Engine) ApproveEnrollment(configDir, enrollmentID, fingerprint string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	ca, err := control.LoadLocalCA(configDir)
	if err != nil {
		return errors.New("SIGNER_REQUIRED: ключ подписи CA не загружен на это устройство; импортируйте резервную копию ключа CA или одобрите с устройства подписанта")
	}
	cc, _, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	enrollCli := pb.NewEnrollmentServiceClient(cc)
	listResp, err := enrollCli.ListPending(ctx, &pb.ListPendingEnrollmentsRequest{})
	if err != nil {
		return fmt.Errorf("ListPending: %w", err)
	}
	var target *pb.PendingEnrollment
	for _, pe := range listResp.GetEnrollments() {
		if pe.GetEnrollmentId() == enrollmentID {
			target = pe
			break
		}
	}
	if target == nil {
		return fmt.Errorf("pending enrollment %q not found", enrollmentID)
	}
	if target.GetPublicKeyFingerprint() != fingerprint {
		return fmt.Errorf("fingerprint mismatch: server has %s, expected %s", target.GetPublicKeyFingerprint(), fingerprint)
	}

	now := time.Now().UTC()
	var signedPEM []byte
	switch target.GetInviteKind() {
	case "device":
		signedPEM, _, err = ca.SignDeviceCSR(target.GetCsrPem(), target.GetTargetUserId(), target.GetApplicantId(), now, pki.DefaultDeviceLifetime)
	case "node":
		dnsNames, ips := pki.ParseEndpoints(target.GetEndpoints())
		signedPEM, _, err = ca.SignNodeCSR(target.GetCsrPem(), target.GetApplicantId(), dnsNames, ips, now, pki.DefaultNodeLifetime)
	default:
		return fmt.Errorf("unsupported invite kind %q", target.GetInviteKind())
	}
	if err != nil {
		return fmt.Errorf("sign CSR: %w", err)
	}

	reqID, _ := pki.GenerateRandomID("aapprove")
	_, err = enrollCli.Approve(ctx, &pb.ApproveEnrollmentRequest{
		Header: &pb.WriteHeader{
			NetworkId: target.GetNetworkId(),
			RequestId: reqID,
		},
		EnrollmentId:        enrollmentID,
		ExpectedFingerprint: fingerprint,
		SignedCertPem:       signedPEM,
	})
	return err
}

func (e *Engine) UserUpsert(configDir, userID, role string, enabled bool) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cleanID := strings.TrimSpace(userID)
	if cleanID == "" {
		return errors.New("user_id is required")
	}
	pbRole := pb.UserRole_USER_ROLE_USER
	if strings.EqualFold(strings.TrimSpace(role), "owner") {
		pbRole = pb.UserRole_USER_ROLE_OWNER
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	uCli := pb.NewUsersServiceClient(cc)
	alreadyExists := false
	if uResp, lerr := uCli.ListUsers(ctx, &pb.ListUsersRequest{}); lerr == nil {
		for _, u := range uResp.GetUsers() {
			if u.GetUserId() == cleanID {
				alreadyExists = true
				break
			}
		}
	}
	reqID, _ := pki.GenerateRandomID("auser")
	_, err = uCli.UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		User: &pb.User{
			UserId:  cleanID,
			Role:    pbRole,
			Enabled: enabled,
		},
	})
	if err != nil {
		return err
	}
	// Auto-grant all existing routes when a new regular user is created!
	if !alreadyExists && pbRole == pb.UserRole_USER_ROLE_USER && enabled {
		rCli := pb.NewRoutesServiceClient(cc)
		if rResp, rerr := rCli.ListRoutes(ctx, &pb.ListRoutesRequest{}); rerr == nil {
			for _, r := range rResp.GetRoutes() {
				if r.GetRouteId() == "" {
					continue
				}
				gid, _ := pki.GenerateRandomID("agrt")
				_, _ = rCli.Grant(ctx, &pb.GrantRouteRequest{
					Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: gid},
					Grant: &pb.Grant{
						PrincipalId: cleanID,
						RouteId:     r.GetRouteId(),
						Permissions: []string{"use"},
					},
				})
				updateLocalGrantsCache(configDir, cleanID, r.GetRouteId(), true)
			}
		}
	}
	return nil
}

func (e *Engine) RouteSetGrant(configDir, userID, routeID string, granted bool) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cleanUser := strings.TrimSpace(userID)
	cleanRoute := strings.TrimSpace(routeID)
	if cleanUser == "" || cleanRoute == "" {
		return errors.New("user_id and route_id are required")
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("agrant")
	var perms []string
	var expNs int64
	if granted {
		perms = []string{"use"}
		expNs = 0
	} else {
		// Empty permissions deletes grant on updated servers; ExpiresAtUnixNs=1 expires it immediately on older servers.
		perms = nil
		expNs = 1
	}
	_, err = pb.NewRoutesServiceClient(cc).Grant(ctx, &pb.GrantRouteRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		Grant: &pb.Grant{
			PrincipalId:     cleanUser,
			RouteId:         cleanRoute,
			Permissions:     perms,
			ExpiresAtUnixNs: expNs,
		},
	})
	if err != nil {
		return err
	}
	updateLocalGrantsCache(configDir, cleanUser, cleanRoute, granted)
	return nil
}

// ImportCA imports the owner's administrative CA signing key into configDir (to be sealed by Android KeystoreVault).
// Supports either an Argon2id+AES-256-GCM encrypted backup JSON (from `wiretire ca backup export`) with passphrase
// or a raw Ed25519 PKCS#8 PEM private key matching the enrolled network's trust root ca.crt.
func (e *Engine) ImportCA(configDir, rawContent, passphrase string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	prof, err := control.LoadClientProfile(configDir)
	if err != nil {
		return fmt.Errorf("load client profile: %w", err)
	}
	caCertPEM, err := os.ReadFile(filepath.Join(configDir, "ca.crt"))
	if err != nil {
		return fmt.Errorf("read network trust root ca.crt: %w", err)
	}
	trimmed := strings.TrimSpace(rawContent)
	if trimmed == "" {
		return errors.New("пустое содержимое ключа или резервной копии CA")
	}

	var importedCA *pki.CA
	if strings.HasPrefix(trimmed, "{") {
		importedCA, err = pki.ImportEncryptedCA([]byte(trimmed), passphrase)
		if err != nil {
			return err
		}
	} else {
		importedCA, err = pki.LoadCA(caCertPEM, []byte(trimmed))
		if err != nil {
			return fmt.Errorf("ключ не подходит к корневому сертификату сети: %w", err)
		}
	}

	if importedCA.NetworkID != prof.NetworkID {
		return fmt.Errorf("ключ CA принадлежит другой сети (%q вместо %q)", importedCA.NetworkID, prof.NetworkID)
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(importedCA.Key)
	if err != nil {
		return err
	}
	// Verify private key strictly matches this network's local ca.crt public key.
	if _, err := pki.LoadCA(caCertPEM, keyPEM); err != nil {
		return fmt.Errorf("импортированный ключ CA не соответствует корневому сертификату текущей сети: %w", err)
	}
	if err := writeAtomic0600(filepath.Join(configDir, "ca.key"), keyPEM); err != nil {
		return err
	}
	prof.HasCA = true
	if rawProf, merr := json.Marshal(prof); merr == nil {
		_ = writeAtomic0600(filepath.Join(configDir, "profile.json"), rawProf)
	}
	return nil
}

func (e *Engine) RemoveLocalCA(configDir string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	_ = os.Remove(filepath.Join(configDir, "ca.key"))
	if prof, err := control.LoadClientProfile(configDir); err == nil {
		prof.HasCA = false
		if rawProf, merr := json.Marshal(prof); merr == nil {
			_ = writeAtomic0600(filepath.Join(configDir, "profile.json"), rawProf)
		}
	}
	return nil
}

// SetControlEndpoint updates the device's control-plane entry endpoint (host:port) and allowed entry host
// so an owner or user can switch away from a node that is unreachable without VPN without wiping their device keys.
func (e *Engine) SetControlEndpoint(configDir, newEndpoint string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cleanEP := strings.TrimSpace(newEndpoint)
	host, port, err := net.SplitHostPort(cleanEP)
	if err != nil || strings.TrimSpace(host) == "" || strings.TrimSpace(port) == "" {
		return errors.New("укажите адрес точки входа в формате host:port (например, 198.51.100.10:7443)")
	}
	prof, err := control.LoadClientProfile(configDir)
	if err != nil {
		return err
	}
	prof.Endpoint = cleanEP
	rawProf, err := json.Marshal(prof)
	if err != nil {
		return err
	}
	if err := writeAtomic0600(filepath.Join(configDir, "profile.json"), rawProf); err != nil {
		return err
	}
	_ = saveAllowedEntries(configDir, []string{host})
	e.mu.Lock()
	e.allowedEntries = []string{host}
	e.mu.Unlock()
	e.resetConn()
	return nil
}

func (e *Engine) RevokeDevice(configDir, deviceID, reason string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if reason == "" {
		reason = "revoked from Android owner client"
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("arev")
	_, err = pb.NewDevicesServiceClient(cc).RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		DeviceId: deviceID,
		Reason:   reason,
	})
	return err
}

func (e *Engine) DeleteDevice(configDir, deviceID string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	cleanID := strings.TrimSpace(deviceID)
	if cleanID == "" {
		return errors.New("device_id is required")
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("adel")
	_, err = pb.NewDevicesServiceClient(cc).DeleteDevice(ctx, &pb.DeleteDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		DeviceId: cleanID,
	})
	return err
}

func (e *Engine) probeServerFP(ctx context.Context, endpoint string, caPEM []byte) (string, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", errors.New("invalid CA cert")
	}
	e.mu.Lock()
	pfn := e.protectFn
	e.mu.Unlock()
	rawConn, err := newProtectedDialer(pfn)(ctx, endpoint)
	if err != nil {
		return "", err
	}
	host := hostOf(endpoint)
	tc := tls.Client(rawConn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: host,
	})
	defer tc.Close()
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("no server certificate")
	}
	return pki.FingerprintCert(certs[0]), nil
}

// --- Internal helpers ---

func buildAWGConfig(routeID string, priv awg.Key, prof *pb.GetPreparedProfileResponse) (awg.DeviceConfig, error) {
	exitPub, err := awg.ParseKeyBase64(prof.GetExitPublicAwgKey())
	if err != nil {
		return awg.DeviceConfig{}, fmt.Errorf("parse exit AWG public key: %w", err)
	}
	ap := awg.DefaultProfile()
	if p := prof.GetAwgProfile(); p != nil && p.GetH1() != 0 {
		ap = awg.Profile{
			Name: p.GetProfileId(),
			Jc:   int(p.GetJc()),
			Jmin: int(p.GetJmin()),
			Jmax: int(p.GetJmax()),
			S1:   int(p.GetS1()),
			S2:   int(p.GetS2()),
			S3:   int(p.GetS3()),
			S4:   int(p.GetS4()),
			H1:   p.GetH1(),
			H2:   p.GetH2(),
			H3:   p.GetH3(),
			H4:   p.GetH4(),
		}
	}
	return awg.DeviceConfig{
		InterfaceName: "wt-android",
		MTU:           awg.DefaultMTU,
		PrivateKey:    priv,
		Profile:       ap,
		LogLevel:      device.LogLevelError,
		RejectIPv6:    true,
		Peers: []awg.PeerConfig{
			{
				PublicKey:           exitPub,
				Endpoint:            prof.GetEntryEndpoint(),
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				PersistentKeepalive: 25,
			},
		},
	}, nil
}

func loadOrCreateAndroidAWGKey(configDir, routeID string) (awg.Key, error) {
	dir := filepath.Join(configDir, "awg_keys")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return awg.Key{}, err
	}
	p := filepath.Join(dir, routeID+".key")
	if raw, err := os.ReadFile(p); err == nil {
		return awg.ParseKeyBase64(strings.TrimSpace(string(raw)))
	}
	k, err := awg.GeneratePrivateKey()
	if err != nil {
		return awg.Key{}, err
	}
	if err := os.WriteFile(p, []byte(k.Base64()+"\n"), 0o600); err != nil {
		return awg.Key{}, err
	}
	return k, nil
}

func hostOf(ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(ep); err == nil {
		return h
	}
	return ep
}

func endpointAllowed(ep string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	h := hostOf(ep)
	for _, a := range allowed {
		if hostOf(a) == h {
			return true
		}
	}
	return false
}

func saveAllowedEntries(configDir string, entries []string) error {
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(configDir, "allowed_entries.json"), raw, 0o600)
}

func loadAllowedEntries(configDir string) []string {
	raw, err := os.ReadFile(filepath.Join(configDir, "allowed_entries.json"))
	if err != nil {
		return nil
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func parseCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func writeAtomic0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func saveUIStateCache(configDir string, snap *StateSnapshot) error {
	if configDir == "" || snap == nil || !snap.Enrolled {
		return nil
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	return writeAtomic0600(filepath.Join(configDir, "ui_state_cache.json"), raw)
}

func loadUIStateCache(configDir string) *StateSnapshot {
	if configDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(configDir, "ui_state_cache.json"))
	if err != nil {
		return nil
	}
	var snap StateSnapshot
	if json.Unmarshal(raw, &snap) != nil {
		return nil
	}
	if snap.Nodes == nil {
		snap.Nodes = []NodeDTO{}
	}
	if snap.Routes == nil {
		snap.Routes = []RouteDTO{}
	}
	if snap.Observations == nil {
		snap.Observations = []ObservationDTO{}
	}
	if snap.Devices == nil {
		snap.Devices = []DeviceDTO{}
	}
	if snap.Users == nil {
		snap.Users = []UserDTO{}
	}
	if snap.Grants == nil {
		snap.Grants = []GrantDTO{}
	}
	if snap.PendingEnrollments == nil {
		snap.PendingEnrollments = []PendingEnrollmentDTO{}
	}
	return &snap
}

func saveGrantsCache(configDir string, grants []GrantDTO) error {
	if configDir == "" {
		return nil
	}
	raw, err := json.Marshal(grants)
	if err != nil {
		return err
	}
	return writeAtomic0600(filepath.Join(configDir, "ui_grants_cache.json"), raw)
}

func loadGrantsCache(configDir string) []GrantDTO {
	if configDir == "" {
		return []GrantDTO{}
	}
	raw, err := os.ReadFile(filepath.Join(configDir, "ui_grants_cache.json"))
	if err != nil {
		return []GrantDTO{}
	}
	var out []GrantDTO
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return []GrantDTO{}
	}
	return out
}

func updateLocalGrantsCache(configDir, userID, routeID string, granted bool) {
	cur := loadGrantsCache(configDir)
	filtered := make([]GrantDTO, 0, len(cur)+1)
	for _, g := range cur {
		if g.PrincipalID == userID && g.RouteID == routeID {
			continue
		}
		filtered = append(filtered, g)
	}
	if granted {
		filtered = append(filtered, GrantDTO{
			PrincipalID: userID,
			RouteID:     routeID,
			Permissions: []string{"use"},
		})
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].PrincipalID != filtered[j].PrincipalID {
			return filtered[i].PrincipalID < filtered[j].PrincipalID
		}
		return filtered[i].RouteID < filtered[j].RouteID
	})
	_ = saveGrantsCache(configDir, filtered)
}

type cachedAWGProfile struct {
	ProfileID string `json:"profile_id"`
	Jc        uint32 `json:"jc"`
	Jmin      uint32 `json:"jmin"`
	Jmax      uint32 `json:"jmax"`
	S1        uint32 `json:"s1"`
	S2        uint32 `json:"s2"`
	S3        uint32 `json:"s3"`
	S4        uint32 `json:"s4"`
	H1        uint32 `json:"h1"`
	H2        uint32 `json:"h2"`
	H3        uint32 `json:"h3"`
	H4        uint32 `json:"h4"`
}

type cachedPreparedProfile struct {
	RouteID          string            `json:"route_id"`
	RouteName        string            `json:"route_name"`
	Revision         uint64            `json:"revision"`
	ClientPublicKey  string            `json:"client_public_key"`
	EntryEndpoint    string            `json:"entry_endpoint"`
	ExitID           string            `json:"exit_id"`
	ExitPublicKey    string            `json:"exit_public_key"`
	TunnelAddress    string            `json:"tunnel_address"`
	DNSServer        string            `json:"dns_server"`
	ValidUntilUnixNs int64             `json:"valid_until_unix_ns"`
	AWGProfile       *cachedAWGProfile `json:"awg_profile,omitempty"`
}

func (c cachedPreparedProfile) toProtoResponse() *pb.GetPreparedProfileResponse {
	resp := &pb.GetPreparedProfileResponse{
		RouteId:          c.RouteID,
		Revision:         c.Revision,
		EntryEndpoint:    c.EntryEndpoint,
		ExitPublicAwgKey: c.ExitPublicKey,
		TunnelAddress:    c.TunnelAddress,
		DnsServer:        c.DNSServer,
		ValidUntilUnixNs: c.ValidUntilUnixNs,
	}
	if c.AWGProfile != nil {
		resp.AwgProfile = &pb.AWGProfile{
			ProfileId: c.AWGProfile.ProfileID,
			Jc:        c.AWGProfile.Jc,
			Jmin:      c.AWGProfile.Jmin,
			Jmax:      c.AWGProfile.Jmax,
			S1:        c.AWGProfile.S1,
			S2:        c.AWGProfile.S2,
			S3:        c.AWGProfile.S3,
			S4:        c.AWGProfile.S4,
			H1:        c.AWGProfile.H1,
			H2:        c.AWGProfile.H2,
			H3:        c.AWGProfile.H3,
			H4:        c.AWGProfile.H4,
		}
	}
	return resp
}

func saveCachedPreparedProfile(configDir, clientPubKey, routeName, exitID string, resp *pb.GetPreparedProfileResponse) error {
	if configDir == "" || resp == nil || resp.GetRouteId() == "" || resp.GetValidUntilUnixNs() <= 0 {
		return nil
	}
	all := loadAllCachedPreparedProfiles(configDir)
	entry := cachedPreparedProfile{
		RouteID:          resp.GetRouteId(),
		RouteName:        routeName,
		Revision:         resp.GetRevision(),
		ClientPublicKey:  clientPubKey,
		EntryEndpoint:    resp.GetEntryEndpoint(),
		ExitID:           exitID,
		ExitPublicKey:    resp.GetExitPublicAwgKey(),
		TunnelAddress:    resp.GetTunnelAddress(),
		DNSServer:        resp.GetDnsServer(),
		ValidUntilUnixNs: resp.GetValidUntilUnixNs(),
	}
	if p := resp.GetAwgProfile(); p != nil {
		entry.AWGProfile = &cachedAWGProfile{
			ProfileID: p.GetProfileId(),
			Jc:        p.GetJc(),
			Jmin:      p.GetJmin(),
			Jmax:      p.GetJmax(),
			S1:        p.GetS1(),
			S2:        p.GetS2(),
			S3:        p.GetS3(),
			S4:        p.GetS4(),
			H1:        p.GetH1(),
			H2:        p.GetH2(),
			H3:        p.GetH3(),
			H4:        p.GetH4(),
		}
	}
	// Preserve previously cached routeName/exitID if ListRoutes metadata wasn't refreshed during watchdog renewal.
	if prev, ok := all[resp.GetRouteId()]; ok {
		if entry.RouteName == "" {
			entry.RouteName = prev.RouteName
		}
		if entry.ExitID == "" {
			entry.ExitID = prev.ExitID
		}
	}
	all[resp.GetRouteId()] = entry
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return writeAtomic0600(filepath.Join(configDir, "prepared_profiles.json"), raw)
}

func loadAllCachedPreparedProfiles(configDir string) map[string]cachedPreparedProfile {
	out := make(map[string]cachedPreparedProfile)
	if configDir == "" {
		return out
	}
	raw, err := os.ReadFile(filepath.Join(configDir, "prepared_profiles.json"))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = make(map[string]cachedPreparedProfile)
	}
	return out
}

func loadCachedPreparedProfile(configDir, routeID string, revision uint64, clientPubKey string, now time.Time) (cachedPreparedProfile, bool) {
	all := loadAllCachedPreparedProfiles(configDir)
	entry, ok := all[routeID]
	if !ok {
		return cachedPreparedProfile{}, false
	}
	if entry.EntryEndpoint == "" || entry.ExitPublicKey == "" || entry.TunnelAddress == "" {
		return cachedPreparedProfile{}, false
	}
	if entry.ClientPublicKey != "" && clientPubKey != "" && entry.ClientPublicKey != clientPubKey {
		return cachedPreparedProfile{}, false
	}
	if revision != 0 && entry.Revision != revision {
		return cachedPreparedProfile{}, false
	}
	if entry.ValidUntilUnixNs <= 0 || !time.Unix(0, entry.ValidUntilUnixNs).UTC().After(now) {
		return cachedPreparedProfile{}, false
	}
	return entry, true
}

func deleteCachedPreparedProfile(configDir, routeID string) {
	if configDir == "" || routeID == "" {
		return
	}
	all := loadAllCachedPreparedProfiles(configDir)
	if _, ok := all[routeID]; !ok {
		return
	}
	delete(all, routeID)
	if raw, err := json.Marshal(all); err == nil {
		_ = writeAtomic0600(filepath.Join(configDir, "prepared_profiles.json"), raw)
	}
}

func isAuthOrRevokeRejection(err error) bool {
	if err == nil {
		return false
	}
	code := status.Code(err)
	if code == codes.Unauthenticated || code == codes.PermissionDenied {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, string(model.ReasonDeviceRevoked)) ||
		strings.Contains(msg, string(model.ReasonGrantExpired)) ||
		strings.Contains(msg, "RECOVERY_LOCKDOWN")
}
