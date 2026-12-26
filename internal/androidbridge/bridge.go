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

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/control"
	"wiretire/internal/model"
	"wiretire/internal/pki"
)

// ProtectFunc calls Android VpnService.protect(fd) BEFORE socket connect/bind.
type ProtectFunc func(fd int) bool

// Engine is the single stateful Go core instance embedded inside the Android app process.
// It owns enrollment, control-plane RPCs (strictly via entry node + protected sockets),
// route editing/checking, and the single active AmneziaWG tunnel over the Android TUN fd.
// It NEVER touches Android's local per-app package list (which stays strictly local on device).
type Engine struct {
	mu             sync.Mutex
	protectFn      ProtectFunc
	configDir      string
	allowedEntries []string

	cc   *grpc.ClientConn
	ccEp string

	// Active tunnel state (at most one active route on Android)
	tun          *awg.Tunnel
	udpBind      *awg.MarkedUDPBind
	tunCancel    context.CancelFunc
	tunDone      chan struct{}
	tunState     string // off | connecting | connected | retrying | auth_required | error
	tunRouteID   string
	tunRouteName string
	tunRevision  uint64
	tunEntryEP   string
	tunAddr      string
	tunDNS       string
	tunExitID    string
	tunValidTo   time.Time
	tunLastErr   string
	tunErrReason string
	tunObserved  time.Time

	ctrlState    string // unknown | connected | degraded | unreachable | revoked
	ctrlLastErr  string
	ctrlObserved time.Time

	// Cached last prepared profile between PrepareTunnel and StartTunnel
	preparedProf *pb.GetPreparedProfileResponse
	preparedKey  awg.Key
}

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
	NetworkID         string `json:"network_id"`
	InviteID          string `json:"invite_id"`
	Kind              string `json:"kind"`
	TargetUserID      string `json:"target_user_id"`
	Endpoint          string `json:"endpoint"`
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
	NodeID         string   `json:"node_id"`
	Label          string   `json:"label"`
	Endpoints      []string `json:"endpoints"`
	Enabled        bool     `json:"enabled"`
	RaftVoter      bool     `json:"raft_voter"`
	CanRelay       bool     `json:"can_relay"`
	CanExit        bool     `json:"can_exit"`
	CanController  bool     `json:"can_controller"`
	ExitTunnelCIDR string   `json:"exit_tunnel_cidr,omitempty"`
	ExitDNS        string   `json:"exit_dns,omitempty"`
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
	PendingEnrollments []PendingEnrollmentDTO `json:"pending_enrollments"`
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
		Endpoint:          b.Endpoint,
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
	// Pin entry host from the invite so this Android client NEVER dials a foreign leader/Exit directly (M12.4)!
	entryHost := hostOf(bundle.Endpoint)
	if entryHost != "" {
		_ = saveAllowedEntries(configDir, []string{entryHost})
		e.mu.Lock()
		e.allowedEntries = []string{entryHost}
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
		if h := hostOf(prof.Endpoint); h != "" {
			_ = saveAllowedEntries(configDir, []string{h})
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
	e.mu.Unlock()
	if cc != nil {
		_ = cc.Close()
	}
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
	prof, err := control.LoadClientProfile(configDir)
	if err != nil {
		return nil, control.ClientProfile{}, err
	}
	allowed := e.getAllowedEntries(configDir, prof)
	if !endpointAllowed(prof.Endpoint, allowed) {
		return nil, control.ClientProfile{}, fmt.Errorf("control endpoint %q blocked by allowed_entries %v", prof.Endpoint, allowed)
	}

	e.mu.Lock()
	if e.cc != nil && e.ccEp == prof.Endpoint {
		cc := e.cc
		e.mu.Unlock()
		return cc, prof, nil
	}
	pfn := e.protectFn
	e.mu.Unlock()

	dialFn := newProtectedDialer(pfn)
	cc, _, err := control.DialClientDirEndpointWithDialer(configDir, prof.Endpoint, nil, dialFn)
	if err != nil {
		return nil, control.ClientProfile{}, err
	}
	e.mu.Lock()
	if e.cc != nil {
		_ = e.cc.Close()
	}
	e.cc = cc
	e.ccEp = prof.Endpoint
	e.mu.Unlock()
	return cc, prof, nil
}

// --- State Snapshot ---

func (e *Engine) GetState(configDir string) (*StateSnapshot, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	snap := &StateSnapshot{
		Nodes:              []NodeDTO{},
		Routes:             []RouteDTO{},
		Observations:       []ObservationDTO{},
		Devices:            []DeviceDTO{},
		PendingEnrollments: []PendingEnrollmentDTO{},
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

	cc, _, derr := e.dialControl(configDir)
	if derr != nil {
		e.recordControlErr(derr)
		snap.ControlState = "unreachable"
		snap.ControlLastError = derr.Error()
		snap.ControlObservedAt = time.Now().UTC().Format(time.RFC3339)
		return snap, nil
	}

	rResp, rErr := pb.NewRoutesServiceClient(cc).ListRoutes(ctx, &pb.ListRoutesRequest{})
	if rErr != nil {
		e.recordControlErr(rErr)
		e.mu.Lock()
		snap.ControlState = e.ctrlState
		snap.ControlLastError = e.ctrlLastErr
		snap.ControlObservedAt = e.ctrlObserved.UTC().Format(time.RFC3339)
		e.mu.Unlock()
		return snap, nil
	}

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
		for _, n := range gResp.GetNodes() {
			snap.Nodes = append(snap.Nodes, NodeDTO{
				NodeID:         n.GetNodeId(),
				Label:          n.GetLabel(),
				Endpoints:      append([]string(nil), n.GetEndpoints()...),
				Enabled:        n.GetEnabled(),
				RaftVoter:      n.GetRaftVoter(),
				CanRelay:       n.GetCapabilities().GetRelay(),
				CanExit:        n.GetCapabilities().GetExit() && n.GetAwgPublicKey() != "",
				CanController:  n.GetCapabilities().GetController(),
				ExitTunnelCIDR: n.GetExitTunnelCidr(),
				ExitDNS:        n.GetExitDnsServer(),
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

	// Detect owner role & fetch cluster/devices/pending (regular users gracefully get own devices + role=user).
	snap.Role = "user"
	if csResp, csErr := pb.NewClusterInternalServiceClient(cc).ClusterStatus(ctx, &pb.ClusterStatusRequest{}); csErr == nil {
		snap.Role = "owner"
		snap.HasQuorum = csResp.GetHasQuorum()
		snap.LeaderID = csResp.GetLeaderId()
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
	if dResp, dErr := pb.NewDevicesServiceClient(cc).ListOwn(ctx, &pb.ListDevicesRequest{}); dErr == nil {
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
	return snap, nil
}

func (e *Engine) recordControlErr(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ctrlObserved = time.Now().UTC()
	e.ctrlLastErr = err.Error()
	if status.Code(err) == codes.Unauthenticated && strings.Contains(err.Error(), string(model.ReasonDeviceRevoked)) {
		e.ctrlState = "revoked"
	} else {
		e.ctrlState = "unreachable"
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

// PrepareTunnel authorizes and fetches the prepared AWG profile via the protected control channel
// so Android can configure VpnService.Builder (TUN IP, DNS, MTU, per-app allow/disallow) before establish().
func (e *Engine) PrepareTunnel(configDir, routeID string, revision uint64) (*PreparedTunnelDTO, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if routeID == "" {
		return nil, errors.New("route_id is required")
	}
	cc, _, err := e.dialControl(configDir)
	if err != nil {
		return nil, err
	}
	privKey, err := loadOrCreateAndroidAWGKey(configDir, routeID)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Resolve route metadata (name, exit_id)
	var routeName, exitID string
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
						break
					}
				}
				break
			}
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
		return nil, err
	}

	if strings.TrimSpace(resp.GetEntryEndpoint()) == "" {
		return nil, errors.New("prepared profile returned empty entry_endpoint")
	}

	e.mu.Lock()
	e.preparedProf = resp
	e.preparedKey = privKey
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

// StartTunnel attaches real AmneziaWG to a duplicated copy of Android's VpnService TUN fd
// using a VpnService.protect()-backed UDP socket, verifies real DNS over the tunnel,
// and starts the autonomous lease & liveness watchdog.
func (e *Engine) StartTunnel(configDir, routeID string, revision uint64, tunFD int) (*TunnelDTO, error) {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	e.StopTunnel("reconnecting")

	e.mu.Lock()
	profResp := e.preparedProf
	privKey := e.preparedKey
	routeName := e.tunRouteName
	exitID := e.tunExitID
	pfn := e.protectFn
	e.mu.Unlock()

	if profResp == nil || profResp.GetRouteId() != routeID || (revision != 0 && profResp.GetRevision() != revision) {
		if _, err := e.PrepareTunnel(configDir, routeID, revision); err != nil {
			return nil, err
		}
		e.mu.Lock()
		profResp = e.preparedProf
		privKey = e.preparedKey
		routeName = e.tunRouteName
		exitID = e.tunExitID
		e.mu.Unlock()
	}

	tunCfg, err := buildAWGConfig(routeID, privKey, profResp)
	if err != nil {
		return nil, err
	}
	udpBind := newProtectedUDPBind(pfn)
	tunCfg.CustomBind = udpBind

	awgTun, err := startAndroidAWGTunnel(tunCfg, tunFD)
	if err != nil {
		return nil, fmt.Errorf("start Android AWG tunnel: %w", err)
	}

	// Verify genuine end-to-end AmneziaWG cryptographic handshake with the Exit through the
	// entire relay chain (PersistentKeepalive=25 initiates handshake immediately on Up()).
	// This works uniformly across Android ALL, INCLUDE, and EXCLUDE per-app VPN policies
	// without depending on Android netd routing the VPN app's own UID back into tun0.
	hsDeadline := time.Now().Add(6 * time.Second)
	var hsOK bool
	for time.Now().Before(hsDeadline) {
		hsSec, _, _, herr := awgTun.HandshakeStatus()
		if herr == nil && hsSec > 0 {
			hsOK = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !hsOK {
		_ = awgTun.Close()
		e.mu.Lock()
		e.tunState = "error"
		e.tunRouteID = routeID
		e.tunRouteName = routeName
		e.tunRevision = profResp.GetRevision()
		e.tunEntryEP = profResp.GetEntryEndpoint()
		e.tunExitID = exitID
		e.tunLastErr = fmt.Sprintf("AmneziaWG handshake with exit %s via %s timed out", exitID, profResp.GetEntryEndpoint())
		e.tunErrReason = string(model.ReasonExitUnreachable)
		e.tunObserved = time.Now().UTC()
		dto := e.tunnelDTOLocked()
		e.mu.Unlock()
		return &dto, errors.New(dto.LastError)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	validUntil := time.Unix(0, profResp.GetValidUntilUnixNs()).UTC()

	e.mu.Lock()
	e.tun = awgTun
	e.udpBind = udpBind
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
	e.tunObserved = time.Now().UTC()
	dto := e.tunnelDTOLocked()
	e.mu.Unlock()

	go e.watchdogLoop(ctx, done, configDir, profResp.GetRouteId(), profResp.GetRevision(), privKey, profResp.GetDnsServer(), validUntil)
	return &dto, nil
}

func (e *Engine) watchdogLoop(ctx context.Context, done chan struct{}, configDir, routeID string, rev uint64, privKey awg.Key, dnsServer string, validUntil time.Time) {
	defer close(done)
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()

	leaseDur := time.Until(validUntil)
	if leaseDur <= 0 {
		leaseDur = time.Hour
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now().UTC()
			if !validUntil.IsZero() && !validUntil.After(now) {
				e.stopTunnelInternal("error", string(model.ReasonGrantExpired), "access lease expired; tunnel closed")
				return
			}
			// Proactive renewal when < 50% lease remaining (or periodic revocation check)
			renewWin := leaseDur / 2
			if renewWin > 5*time.Minute {
				renewWin = 5 * time.Minute
			}
			if !validUntil.IsZero() && validUntil.Sub(now) < renewWin {
				if cc, _, err := e.dialControl(configDir); err == nil {
					rCtx, rCancel := context.WithTimeout(ctx, 4*time.Second)
					renewed, rerr := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(rCtx, &pb.GetPreparedProfileRequest{
						RouteId:            routeID,
						Revision:           rev,
						SessionSlot:        "android:" + routeID,
						ClientPublicAwgKey: privKey.PublicKey().Base64(),
					})
					rCancel()
					if rerr == nil && renewed.GetValidUntilUnixNs() > 0 {
						newVU := time.Unix(0, renewed.GetValidUntilUnixNs()).UTC()
						if newVU.After(validUntil) {
							validUntil = newVU
							e.mu.Lock()
							e.tunValidTo = validUntil
							e.tunObserved = now
							e.mu.Unlock()
						}
					} else if rerr != nil {
						e.recordControlErr(rerr)
						if status.Code(rerr) == codes.Unauthenticated || status.Code(rerr) == codes.PermissionDenied {
							code := string(model.ReasonGrantExpired)
							st := "error"
							if strings.Contains(rerr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(rerr) == codes.Unauthenticated {
								code = string(model.ReasonDeviceRevoked)
								st = "auth_required"
							}
							e.stopTunnelInternal(st, code, rerr.Error())
							return
						}
					}
				}
			}

			// Check real AmneziaWG handshake liveness (standard 180s WireGuard/AWG rekey + keepalive window)
			e.mu.Lock()
			curTun := e.tun
			e.mu.Unlock()
			if curTun != nil {
				hsSec, _, _, herr := curTun.HandshakeStatus()
				e.mu.Lock()
				if herr != nil || hsSec == 0 || time.Since(time.Unix(hsSec, 0)) > 180*time.Second {
					e.tunState = "retrying"
					e.tunLastErr = "no fresh AmneziaWG handshake from exit"
					e.tunErrReason = string(model.ReasonExitUnreachable)
				} else {
					e.tunState = "connected"
					e.tunLastErr = ""
					e.tunErrReason = ""
				}
				e.tunObserved = time.Now().UTC()
				e.mu.Unlock()
			}
		}
	}
}

func (e *Engine) stopTunnelInternal(finalState, errCode, errMsg string) {
	e.mu.Lock()
	tun := e.tun
	e.tun = nil
	e.udpBind = nil
	e.tunCancel = nil
	e.tunState = finalState
	e.tunErrReason = errCode
	e.tunLastErr = errMsg
	e.tunObserved = time.Now().UTC()
	e.mu.Unlock()
	if tun != nil {
		_ = tun.Close()
	}
}

// StopTunnel cleanly stops the active AmneziaWG tunnel and watchdog.
func (e *Engine) StopTunnel(reason string) {
	e.mu.Lock()
	cancel := e.tunCancel
	done := e.tunDone
	tun := e.tun
	e.tun = nil
	e.udpBind = nil
	e.tunCancel = nil
	e.tunDone = nil
	e.tunState = "off"
	if reason != "" && reason != "manual" && reason != "reconnecting" {
		e.tunLastErr = reason
	} else {
		e.tunLastErr = ""
		e.tunErrReason = ""
	}
	e.tunObserved = time.Now().UTC()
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
}

// NotifyNetworkChanged rebinds the protected AWG UDP socket and resets the protected gRPC control
// connection when Android switches between Wi-Fi and cellular networks without changing route or revision.
func (e *Engine) NotifyNetworkChanged() error {
	e.resetConn()
	e.mu.Lock()
	bind := e.udpBind
	e.mu.Unlock()
	if bind != nil {
		return bind.Rebind()
	}
	return nil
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
	return err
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
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if kind == "" {
		kind = "device"
	}
	if ttlSec <= 0 {
		ttlSec = 300
	}
	cc, prof, err := e.dialControl(configDir)
	if err != nil {
		return "", err
	}
	caPEM, err := os.ReadFile(filepath.Join(configDir, "ca.crt"))
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serverFP, err := e.probeServerFP(ctx, prof.Endpoint, caPEM)
	if err != nil {
		return "", err
	}
	reqID, _ := pki.GenerateRandomID("ainv")
	resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		TargetUserId: userID,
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
		TargetUserID:      userID,
		Endpoint:          prof.Endpoint,
		ServerFingerprint: serverFP,
		ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
	}
	return b.EncodeManual()
}

func (e *Engine) ApproveEnrollment(configDir, enrollmentID, fingerprint string) error {
	if configDir == "" {
		configDir = e.getConfigDir()
	}
	if _, err := os.Stat(filepath.Join(configDir, "ca.key")); err != nil {
		return errors.New("SIGNER_REQUIRED: administrative CA signing key is not on this device; approve from the owner's signing workstation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return control.ApproveEnrollmentFlow(ctx, configDir, enrollmentID, fingerprint, pki.DefaultDeviceLifetime, nil)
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
