package state

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"wiretire/internal/model"
)

const (
	// SystemActorBootstrap is the restricted actor used exclusively for the one-time initial network bootstrap.
	SystemActorBootstrap = "system:bootstrap"
	// SystemActorEnrollment is the restricted actor used exclusively for unauthenticated CSR submission against a valid invite token.
	SystemActorEnrollment = "system:enrollment"
	// SystemActorRecovery is the restricted actor used exclusively for CA-signed owner access recovery.
	SystemActorRecovery = "system:owner-recovery"
	// SystemActorDisasterRestore is the restricted actor used exclusively as the first log entry
	// when bootstrapping a brand-new cluster generation from a verified backup snapshot S (M10 T19).
	SystemActorDisasterRestore = "system:disaster-restore"
)

// CommandType identifies a deterministic state transition in the replicated log.
type CommandType string

const (
	CmdBootstrapNetwork  CommandType = "bootstrap_network"
	CmdRecoverOwner      CommandType = "recover_owner"
	CmdCreateInvite      CommandType = "create_invite"
	CmdSubmitEnrollment  CommandType = "submit_enrollment"
	CmdApproveEnrollment CommandType = "approve_enrollment"
	CmdRejectEnrollment  CommandType = "reject_enrollment"
	CmdUpsertNode        CommandType = "upsert_node"
	CmdSetNodeEnable     CommandType = "set_node_enabled"
	CmdSetNodeRaftVoter  CommandType = "set_node_raft_voter"
	CmdSyncNodeConfig    CommandType = "sync_node_config"
	CmdRemoveNode        CommandType = "remove_node"
	CmdUpsertUser        CommandType = "upsert_user"
	CmdUpsertDevice      CommandType = "upsert_device"
	CmdRevokeDevice      CommandType = "revoke_device"
	CmdDeleteDevice      CommandType = "delete_device"
	CmdSaveRoute         CommandType = "save_route"
	CmdRenameRoute       CommandType = "rename_route"
	CmdDeleteRoute       CommandType = "delete_route"
	CmdSetRouteState     CommandType = "set_route_state"
	CmdPublishRoute      CommandType = "publish_route"
	CmdRetireRoute       CommandType = "retire_route"
	CmdGrantRoute        CommandType = "grant_route"
	CmdRecordApply         CommandType = "record_apply_status"
	CmdUpsertPeer          CommandType = "upsert_peer"
	CmdRemovePeer          CommandType = "remove_peer"
	CmdSetRecoveryLockdown CommandType = "set_recovery_lockdown"
	CmdReauthorizeDevice   CommandType = "reauthorize_device"
	CmdRenewDeviceIdentity CommandType = "renew_device_identity"
	CmdRotateNodeIdentity  CommandType = "rotate_node_identity"
	CmdRestoreSnapshot     CommandType = "restore_snapshot"
)

// Command is a deterministic replicated operation.
// Timestamp, ActorID, and RequestID are fixed BEFORE Apply so all replicas produce identical state.
type Command struct {
	NetworkID        string      `json:"network_id"`
	RequestID        string      `json:"request_id"`
	ActorID          string      `json:"actor_id"`
	ExpectedRevision uint64      `json:"expected_revision"`
	CheckRevision    bool        `json:"check_revision"`
	Timestamp        time.Time   `json:"timestamp"`
	Type             CommandType `json:"type"`
	Payload          json.RawMessage `json:"payload"`
}

// ApplyResult is the deterministic response returned by Machine.Apply (and cached for deduplication).
type ApplyResult struct {
	RequestID         string `json:"request_id"`
	CommittedRevision uint64 `json:"committed_revision"`
	RouteRevision     uint64 `json:"route_revision,omitempty"`
	EnrollmentID      string `json:"enrollment_id,omitempty"`
	EnrollmentStatus  string `json:"enrollment_status,omitempty"`
	Deduplicated      bool   `json:"deduplicated"`
}

// DedupKey uniquely identifies a mutating request by author and request ID.
type DedupKey struct {
	ActorID   string `json:"actor_id"`
	RequestID string `json:"request_id"`
}

// DedupRecord stores the canonical digest and previous result of an applied command.
type DedupRecord struct {
	Key         DedupKey    `json:"key"`
	PayloadHash string      `json:"payload_hash"`
	Result      ApplyResult `json:"result"`
	AppliedAt   time.Time   `json:"applied_at"`
}

// Command payloads.
type BootstrapNetworkPayload struct {
	TrustRootPEM string       `json:"trust_root_pem"`
	Owner        model.User   `json:"owner"`
	OwnerDevice  model.Device `json:"owner_device"`
	InitialNode  model.Node   `json:"initial_node"`
}
type RecoverOwnerPayload struct {
	OwnerUserID     string       `json:"owner_user_id"`
	NewDevice       model.Device `json:"new_device"`
	RevokeDeviceIDs []string     `json:"revoke_device_ids,omitempty"`
}
type CreateInvitePayload struct {
	Invite model.Invite `json:"invite"`
}
type SubmitEnrollmentPayload struct {
	EnrollmentID         string           `json:"enrollment_id"`
	InviteID             string           `json:"invite_id"`
	TokenHashSHA256      string           `json:"token_hash_sha256"`
	Kind                 model.InviteKind `json:"kind"`
	ApplicantID          string           `json:"applicant_id"`
	CSRPEM               string           `json:"csr_pem"`
	PublicKeyFingerprint string           `json:"public_key_fingerprint"`
	RaftAddr             string           `json:"raft_addr,omitempty"`
	Endpoints            []string         `json:"endpoints,omitempty"`
	Label                string           `json:"label,omitempty"`
}
type ApproveEnrollmentPayload struct {
	EnrollmentID        string    `json:"enrollment_id"`
	ExpectedFingerprint string    `json:"expected_fingerprint"`
	SignedCertPEM       string    `json:"signed_cert_pem"`
	CertExpiresAt       time.Time `json:"cert_expires_at"`
	NodeLabel           string    `json:"node_label,omitempty"`
	NodeEndpoints       []string  `json:"node_endpoints,omitempty"`
}
type RejectEnrollmentPayload struct {
	EnrollmentID string `json:"enrollment_id"`
}
type UpsertNodePayload struct {
	Node model.Node `json:"node"`
}
type SetNodeEnabledPayload struct {
	NodeID  string `json:"node_id"`
	Enabled bool   `json:"enabled"`
}
type SetNodeRaftVoterPayload struct {
	NodeID         string   `json:"node_id"`
	RaftVoter      bool     `json:"raft_voter"`
	RaftAddr       string   `json:"raft_addr,omitempty"`
	Endpoints      []string `json:"endpoints,omitempty"`
	Label          string   `json:"label,omitempty"`
	AWGPublicKey   string   `json:"awg_public_key,omitempty"`
	AWGListenPort  uint16   `json:"awg_listen_port,omitempty"`
	ExitTunnelCIDR string   `json:"exit_tunnel_cidr,omitempty"`
	ExitDNSServer  string   `json:"exit_dns_server,omitempty"`
	ProbeUDPPort   uint16   `json:"probe_udp_port,omitempty"`
}
type SyncNodeConfigPayload struct {
	NodeID         string `json:"node_id"`
	AWGPublicKey   string `json:"awg_public_key,omitempty"`
	AWGListenPort  uint16 `json:"awg_listen_port,omitempty"`
	ExitTunnelCIDR string `json:"exit_tunnel_cidr,omitempty"`
	ExitDNSServer  string `json:"exit_dns_server,omitempty"`
	ProbeUDPPort   uint16 `json:"probe_udp_port,omitempty"`
}
type RemoveNodePayload struct {
	NodeID string `json:"node_id"`
}
type UpsertUserPayload struct {
	User model.User `json:"user"`
}
type UpsertDevicePayload struct {
	Device model.Device `json:"device"`
}
type RevokeDevicePayload struct {
	DeviceID string `json:"device_id"`
}
type SaveRoutePayload struct {
	RouteID     string              `json:"route_id"`
	Name        string              `json:"name"`
	Revision    model.RouteRevision `json:"revision"`
	AllowDirect bool                `json:"allow_direct"`
}
type RenameRoutePayload struct {
	RouteID string `json:"route_id"`
	NewName string `json:"new_name"`
}
type DeleteRoutePayload struct {
	RouteID string `json:"route_id"`
}
type SetRouteStatePayload struct {
	RouteID  string                   `json:"route_id"`
	Revision uint64                   `json:"revision"`
	State    model.RouteRevisionState `json:"state"`
	Links    []model.Binding          `json:"links,omitempty"`
}
type PublishRoutePayload struct {
	RouteID  string `json:"route_id"`
	Revision uint64 `json:"revision"`
}
type RetireRoutePayload struct {
	RouteID  string `json:"route_id"`
	Revision uint64 `json:"revision"`
}
type GrantRoutePayload struct {
	Grant model.Grant `json:"grant"`
}
type RecordApplyPayload struct {
	Status model.ApplyStatus `json:"status"`
}
type UpsertPeerPayload struct {
	Peer model.Peer `json:"peer"`
}
type RemovePeerPayload struct {
	ExitID      string `json:"exit_id"`
	DeviceID    string `json:"device_id"`
	SessionSlot string `json:"session_slot"`
}
type SetRecoveryLockdownPayload struct {
	Lockdown bool `json:"lockdown"`
}
type ReauthorizeDevicePayload struct {
	DeviceID       string    `json:"device_id"`
	PublicIdentity string    `json:"public_identity"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type RenewDeviceIdentityPayload struct {
	DeviceID       string    `json:"device_id"`
	PublicIdentity string    `json:"public_identity"`
	ExpiresAt      time.Time `json:"expires_at"`
}
type RotateNodeIdentityPayload struct {
	NodeID      string `json:"node_id"`
	IdentityRef string `json:"identity_ref"`
}

// State is the replicated cluster configuration (never holds private keys, local device ports, or Android app lists).
type State struct {
	Network       model.Network                `json:"network"`
	Nodes         map[string]model.Node        `json:"nodes"`
	Users         map[string]model.User        `json:"users"`
	Devices       map[string]model.Device      `json:"devices"`
	Routes        map[string]model.Route       `json:"routes"`
	Grants        map[string]model.Grant       `json:"grants"`         // key: principal_id + ":" + route_id
	ApplyStatuses map[string]model.ApplyStatus `json:"apply_statuses"` // key: route_id + ":" + rev + ":" + node_id
	Peers         map[string]model.Peer        `json:"peers,omitempty"` // key: exit_id + ":" + device_id + ":" + session_slot
	Invites       map[string]model.Invite      `json:"invites,omitempty"`
	Enrollments   map[string]model.Enrollment  `json:"enrollments,omitempty"`
}

// Machine is the pure deterministic WireTire control-plane state machine.
type Machine struct {
	state    State
	dedup    map[DedupKey]DedupRecord
	dedupTTL time.Duration
}

// NewMachine initializes a fresh deterministic state machine for networkID with an initial bootstrap owner.
func NewMachine(networkID, bootstrapOwnerID string) *Machine {
	m := &Machine{
		state: State{
			Network: model.Network{
				NetworkID:      networkID,
				GenerationID:   "gen-1",
				SchemaVersion:  model.CurrentSchemaVersion,
				ConfigRevision: 0,
			},
			Nodes:         make(map[string]model.Node),
			Users:         make(map[string]model.User),
			Devices:       make(map[string]model.Device),
			Routes:        make(map[string]model.Route),
			Grants:        make(map[string]model.Grant),
			ApplyStatuses: make(map[string]model.ApplyStatus),
			Peers:         make(map[string]model.Peer),
			Invites:       make(map[string]model.Invite),
			Enrollments:   make(map[string]model.Enrollment),
		},
		dedup:    make(map[DedupKey]DedupRecord),
		dedupTTL: 24 * time.Hour,
	}
	if bootstrapOwnerID != "" {
		m.state.Users[bootstrapOwnerID] = model.User{
			UserID:  bootstrapOwnerID,
			Role:    model.RoleOwner,
			Enabled: true,
		}
	}
	return m
}

// State returns a deep-cloned read-only copy of current replicated state.
func (m *Machine) State() State {
	b, _ := json.Marshal(m.state)
	var cp State
	_ = json.Unmarshal(b, &cp)
	return cp
}

// ConfigRevision returns the current monotonic cluster configuration revision.
func (m *Machine) ConfigRevision() uint64 {
	return m.state.Network.ConfigRevision
}

// MakeCommand marshals payload into a deterministic Command envelope.
func MakeCommand(networkID, actorID, requestID string, expectedRev uint64, checkRev bool, ts time.Time, typ CommandType, payload any) (Command, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return Command{}, fmt.Errorf("marshal command payload: %w", err)
	}
	return Command{
		NetworkID:        networkID,
		RequestID:        requestID,
		ActorID:          actorID,
		ExpectedRevision: expectedRev,
		CheckRevision:    checkRev,
		Timestamp:        ts.UTC(),
		Type:             typ,
		Payload:          raw,
	}, nil
}

func commandDigest(cmd Command) string {
	h := sha256.New()
	_, _ = h.Write([]byte(cmd.NetworkID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(cmd.Type))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(cmd.Payload)
	return hex.EncodeToString(h.Sum(nil))
}

// Apply deterministically validates and applies cmd.
// It performs NO wall-clock reads, NO randomness, and NO I/O.
func (m *Machine) Apply(cmd Command) (ApplyResult, error) {
	if cmd.NetworkID != m.state.Network.NetworkID {
		return ApplyResult{}, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("network_id mismatch: got %q want %q", cmd.NetworkID, m.state.Network.NetworkID))
	}
	if cmd.ActorID == "" || cmd.RequestID == "" {
		return ApplyResult{}, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"actor_id and request_id are required")
	}

	// Deterministic dedup check BEFORE expected_revision check so retries after a leader failover
	// or network timeout succeed with the original result even though ConfigRevision already advanced.
	dk := DedupKey{ActorID: cmd.ActorID, RequestID: cmd.RequestID}
	digest := commandDigest(cmd)
	if prev, exists := m.dedup[dk]; exists {
		if prev.PayloadHash != digest {
			return ApplyResult{}, model.NewDomainError(codes.Aborted, model.ReasonRevisionConflict, model.ErrRequestIDConflict,
				fmt.Sprintf("request_id %q already used by %q with a different payload", cmd.RequestID, cmd.ActorID))
		}
		res := prev.Result
		res.Deduplicated = true
		return res, nil
	}

	// Prune expired dedup entries deterministically using command timestamp.
	if !cmd.Timestamp.IsZero() && m.dedupTTL > 0 {
		cutoff := cmd.Timestamp.Add(-m.dedupTTL)
		for k, rec := range m.dedup {
			if !rec.AppliedAt.IsZero() && rec.AppliedAt.Before(cutoff) {
				delete(m.dedup, k)
			}
		}
	}

	// Optimistic concurrency control.
	if cmd.CheckRevision && cmd.ExpectedRevision != m.state.Network.ConfigRevision {
		return ApplyResult{}, model.NewDomainError(codes.Aborted, model.ReasonRevisionConflict, model.ErrRevisionConflict,
			fmt.Sprintf("expected_revision %d != current config_revision %d", cmd.ExpectedRevision, m.state.Network.ConfigRevision))
	}

	// Authorization check.
	if err := m.authorize(cmd.ActorID, cmd.Type); err != nil {
		return ApplyResult{}, err
	}

	var routeRev uint64
	var enrollmentID string
	var enrollmentStatus string
	var noOpDedup bool
	var err error
	switch cmd.Type {
	case CmdBootstrapNetwork:
		err = m.applyBootstrapNetwork(cmd.Payload)
	case CmdRecoverOwner:
		err = m.applyRecoverOwner(cmd.Payload)
	case CmdCreateInvite:
		err = m.applyCreateInvite(cmd.ActorID, cmd.Timestamp, cmd.Payload)
	case CmdSubmitEnrollment:
		enrollmentID, enrollmentStatus, noOpDedup, err = m.applySubmitEnrollment(cmd.Timestamp, cmd.Payload)
	case CmdApproveEnrollment:
		err = m.applyApproveEnrollment(cmd.ActorID, cmd.Timestamp, cmd.Payload)
	case CmdRejectEnrollment:
		err = m.applyRejectEnrollment(cmd.Payload)
	case CmdUpsertNode:
		err = m.applyUpsertNode(cmd.Payload)
	case CmdSetNodeEnable:
		err = m.applySetNodeEnabled(cmd.Payload)
	case CmdSetNodeRaftVoter:
		err = m.applySetNodeRaftVoter(cmd.Payload)
	case CmdSyncNodeConfig:
		err = m.applySyncNodeConfig(cmd.ActorID, cmd.Payload)
	case CmdRemoveNode:
		err = m.applyRemoveNode(cmd.Payload)
	case CmdUpsertUser:
		err = m.applyUpsertUser(cmd.Payload)
	case CmdUpsertDevice:
		err = m.applyUpsertDevice(cmd.Payload)
	case CmdRevokeDevice:
		err = m.applyRevokeDevice(cmd.Payload)
	case CmdDeleteDevice:
		err = m.applyDeleteDevice(cmd.ActorID, cmd.Payload)
	case CmdSaveRoute:
		routeRev, err = m.applySaveRoute(cmd.ActorID, cmd.Payload)
	case CmdRenameRoute:
		err = m.applyRenameRoute(cmd.Payload)
	case CmdDeleteRoute:
		err = m.applyDeleteRoute(cmd.Payload)
	case CmdSetRouteState:
		err = m.applySetRouteState(cmd.Payload)
	case CmdPublishRoute:
		err = m.applyPublishRoute(cmd.Payload)
	case CmdRetireRoute:
		err = m.applyRetireRoute(cmd.Payload)
	case CmdGrantRoute:
		err = m.applyGrantRoute(cmd.Payload)
	case CmdRecordApply:
		err = m.applyRecordApply(cmd.Payload)
	case CmdUpsertPeer:
		err = m.applyUpsertPeer(cmd.Payload)
	case CmdRemovePeer:
		err = m.applyRemovePeer(cmd.Payload)
	case CmdSetRecoveryLockdown:
		err = m.applySetRecoveryLockdown(cmd.Payload)
	case CmdReauthorizeDevice:
		err = m.applyReauthorizeDevice(cmd.Payload)
	case CmdRenewDeviceIdentity:
		err = m.applyRenewDeviceIdentity(cmd.Payload)
	case CmdRotateNodeIdentity:
		err = m.applyRotateNodeIdentity(cmd.Payload)
	case CmdRestoreSnapshot:
		err = m.RestoreSnapshot(cmd.Payload)
	default:
		err = model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("unknown command type %q", cmd.Type))
	}
	if err != nil {
		return ApplyResult{}, err
	}

	if noOpDedup {
		return ApplyResult{
			RequestID:         cmd.RequestID,
			CommittedRevision: m.state.Network.ConfigRevision,
			EnrollmentID:      enrollmentID,
			EnrollmentStatus:  enrollmentStatus,
			Deduplicated:      true,
		}, nil
	}

	m.state.Network.ConfigRevision++
	res := ApplyResult{
		RequestID:         cmd.RequestID,
		CommittedRevision: m.state.Network.ConfigRevision,
		RouteRevision:     routeRev,
		EnrollmentID:      enrollmentID,
		EnrollmentStatus:  enrollmentStatus,
		Deduplicated:      false,
	}
	m.dedup[dk] = DedupRecord{
		Key:         dk,
		PayloadHash: digest,
		Result:      res,
		AppliedAt:   cmd.Timestamp.UTC(),
	}
	return res, nil
}

func (m *Machine) authorize(actorID string, typ CommandType) error {
	if actorID == SystemActorBootstrap {
		if typ == CmdBootstrapNetwork && !m.state.Network.BootstrapCompleted {
			return nil
		}
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrBootstrapAlreadyDone,
			"network bootstrap is already completed")
	}
	if actorID == SystemActorEnrollment {
		if typ == CmdSubmitEnrollment {
			return nil
		}
		return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
			fmt.Sprintf("enrollment actor is not permitted to run %q", typ))
	}
	if actorID == SystemActorRecovery {
		if typ == CmdRecoverOwner && m.state.Network.BootstrapCompleted {
			return nil
		}
		return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
			fmt.Sprintf("recovery actor is not permitted to run %q", typ))
	}
	if actorID == SystemActorDisasterRestore {
		if typ == CmdRestoreSnapshot && m.state.Network.ConfigRevision == 0 && !m.state.Network.BootstrapCompleted {
			return nil
		}
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrBootstrapAlreadyDone,
			"disaster restore snapshot may only be applied once on a brand-new empty cluster")
	}

	// Node actors may submit ApplyStatus reports, Raft voter metadata updates, self config syncs, and peer syncs.
	if node, isNode := m.state.Nodes[actorID]; isNode {
		if typ == CmdRecordApply || typ == CmdSetNodeRaftVoter || typ == CmdSyncNodeConfig || typ == CmdUpsertPeer || typ == CmdRemovePeer {
			if !node.Enabled && typ == CmdRecordApply {
				return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
					fmt.Sprintf("disabled node %q is not permitted to run %q", actorID, typ))
			}
			return nil
		}
		return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
			fmt.Sprintf("node %q is not permitted to run %q", actorID, typ))
	}

	u, ok := m.state.Users[actorID]
	if !ok || !u.Enabled {
		return model.NewDomainError(codes.Unauthenticated, model.ReasonNone, model.ErrUnauthenticated,
			fmt.Sprintf("unknown or disabled actor %q", actorID))
	}
	// Regular users may register their own granted peers via GetPreparedProfile,
	// issue device invites strictly for their own user_id (enforced in applyCreateInvite),
	// and delete their own already-revoked devices (enforced in applyDeleteDevice).
	if u.Role == model.RoleUser && (typ == CmdUpsertPeer || typ == CmdCreateInvite || typ == CmdDeleteDevice) {
		return nil
	}
	if u.Role != model.RoleOwner {
		return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
			fmt.Sprintf("user %q (role=%s) is not permitted to run %q", actorID, u.Role, typ))
	}
	return nil
}

func (m *Machine) applyBootstrapNetwork(raw json.RawMessage) error {
	if m.state.Network.BootstrapCompleted {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrBootstrapAlreadyDone,
			"network bootstrap is already completed")
	}
	var p BootstrapNetworkPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.TrustRootPEM == "" || p.Owner.UserID == "" || p.OwnerDevice.DeviceID == "" || p.InitialNode.NodeID == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"trust_root_pem, owner, owner_device, and initial_node are required")
	}
	if p.Owner.Role != model.RoleOwner || !p.Owner.Enabled {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"bootstrap owner must have role=owner and enabled=true")
	}
	if p.OwnerDevice.UserID != p.Owner.UserID || p.OwnerDevice.PublicIdentity == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"bootstrap owner device must belong to owner and carry public_identity")
	}
	if p.InitialNode.IdentityRef == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"bootstrap initial node must carry identity_ref")
	}
	m.state.Network.TrustRoots = []string{p.TrustRootPEM}
	m.state.Network.BootstrapCompleted = true
	m.state.Users[p.Owner.UserID] = p.Owner
	p.OwnerDevice.State = model.DeviceActive
	m.state.Devices[p.OwnerDevice.DeviceID] = p.OwnerDevice
	m.state.Nodes[p.InitialNode.NodeID] = p.InitialNode
	return nil
}

func (m *Machine) applyRecoverOwner(raw json.RawMessage) error {
	var p RecoverOwnerPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.OwnerUserID == "" || p.NewDevice.DeviceID == "" || p.NewDevice.PublicIdentity == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"owner_user_id, new_device.device_id, and new_device.public_identity are required")
	}
	u, ok := m.state.Users[p.OwnerUserID]
	if !ok || !u.Enabled || u.Role != model.RoleOwner {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrPermissionDenied,
			fmt.Sprintf("user %q is not an enabled owner", p.OwnerUserID))
	}
	if p.NewDevice.UserID != p.OwnerUserID {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"new_device.user_id must match owner_user_id")
	}
	if existing, exists := m.state.Devices[p.NewDevice.DeviceID]; exists && existing.PublicIdentity != p.NewDevice.PublicIdentity {
		return model.NewDomainError(codes.AlreadyExists, model.ReasonNone, model.ErrInviteKeyMismatch,
			fmt.Sprintf("device_id %q already registered with another key", p.NewDevice.DeviceID))
	}

	p.NewDevice.State = model.DeviceActive
	m.state.Devices[p.NewDevice.DeviceID] = p.NewDevice

	for _, revID := range p.RevokeDeviceIDs {
		if revID == "" || revID == p.NewDevice.DeviceID {
			continue
		}
		if dev, exists := m.state.Devices[revID]; exists && dev.UserID == p.OwnerUserID {
			dev.State = model.DeviceRevoked
			m.state.Devices[revID] = dev
			m.deletePeersForDevice(revID)
		}
	}
	return nil
}

func (m *Machine) applyCreateInvite(actorID string, ts time.Time, raw json.RawMessage) error {
	var p CreateInvitePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	inv := p.Invite
	if inv.InviteID == "" || inv.TokenHashSHA256 == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"invite_id and token_hash_sha256 are required")
	}
	if inv.Kind != model.InviteDevice && inv.Kind != model.InviteNode {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("unsupported invite kind %q", inv.Kind))
	}
	if inv.Kind == model.InviteDevice {
		u, ok := m.state.Users[inv.TargetUserID]
		if !ok || !u.Enabled {
			return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrNotFound,
				fmt.Sprintf("target user %q not found or disabled", inv.TargetUserID))
		}
	}
	if actorUser, ok := m.state.Users[actorID]; ok && actorUser.Role != model.RoleOwner {
		if inv.Kind != model.InviteDevice || inv.TargetUserID != actorID {
			return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
				fmt.Sprintf("user %q (role=%s) may only create device invites for themselves", actorID, actorUser.Role))
		}
	}
	if !inv.ExpiresAt.After(ts) {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"invite expires_at must be in the future")
	}
	if _, exists := m.state.Invites[inv.InviteID]; exists {
		return model.NewDomainError(codes.AlreadyExists, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("invite %q already exists", inv.InviteID))
	}
	inv.NetworkID = m.state.Network.NetworkID
	inv.CreatedBy = actorID
	inv.CreatedAt = ts.UTC()
	inv.ExpiresAt = inv.ExpiresAt.UTC()
	inv.State = model.InvitePending
	if m.state.Invites == nil {
		m.state.Invites = make(map[string]model.Invite)
	}
	m.state.Invites[inv.InviteID] = inv
	return nil
}

func (m *Machine) applySubmitEnrollment(ts time.Time, raw json.RawMessage) (string, string, bool, error) {
	var p SubmitEnrollmentPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", "", false, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.EnrollmentID == "" || p.InviteID == "" || p.TokenHashSHA256 == "" || p.ApplicantID == "" || p.PublicKeyFingerprint == "" || p.CSRPEM == "" {
		return "", "", false, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"enrollment_id, invite_id, token_hash_sha256, applicant_id, csr_pem, and public_key_fingerprint are required")
	}
	inv, ok := m.state.Invites[p.InviteID]
	if !ok {
		return "", "", false, model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrInviteInvalid,
			"invalid invite_id or token")
	}
	if subtle.ConstantTimeCompare([]byte(inv.TokenHashSHA256), []byte(p.TokenHashSHA256)) != 1 {
		return "", "", false, model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrInviteInvalid,
			"invalid invite_id or token")
	}
	if inv.Kind != p.Kind || inv.NetworkID != m.state.Network.NetworkID {
		return "", "", false, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInviteInvalid,
			"invite kind or network mismatch")
	}
	if ts.After(inv.ExpiresAt) {
		return "", "", false, model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInviteExpired,
			"invite has expired")
	}

	switch inv.State {
	case model.InvitePending:
		// Ensure applicant_id does not collide with an active device or another user's device.
		// Re-enrolling onto a revoked device of the SAME target user is permitted (rotates key & reconnects).
		if inv.Kind == model.InviteDevice {
			if existing, exists := m.state.Devices[p.ApplicantID]; exists && existing.PublicIdentity != p.PublicKeyFingerprint {
				if existing.State != model.DeviceRevoked || existing.UserID != inv.TargetUserID {
					return "", "", false, model.NewDomainError(codes.AlreadyExists, model.ReasonNone, model.ErrInviteKeyMismatch,
						fmt.Sprintf("device_id %q already registered with another key", p.ApplicantID))
				}
			}
		}
		if inv.Kind == model.InviteNode {
			if existing, exists := m.state.Nodes[p.ApplicantID]; exists && existing.IdentityRef != "" && existing.IdentityRef != p.PublicKeyFingerprint {
				return "", "", false, model.NewDomainError(codes.AlreadyExists, model.ReasonNone, model.ErrInviteKeyMismatch,
					fmt.Sprintf("node_id %q already registered with another key", p.ApplicantID))
			}
		}

		inv.State = model.InviteClaimed
		inv.ClaimedByApplicantID = p.ApplicantID
		inv.ClaimedPublicKeyFP = p.PublicKeyFingerprint
		inv.EnrollmentID = p.EnrollmentID
		m.state.Invites[inv.InviteID] = inv

		if m.state.Enrollments == nil {
			m.state.Enrollments = make(map[string]model.Enrollment)
		}
		enr := model.Enrollment{
			EnrollmentID:         p.EnrollmentID,
			InviteID:             inv.InviteID,
			NetworkID:            m.state.Network.NetworkID,
			Kind:                 inv.Kind,
			TargetUserID:         inv.TargetUserID,
			ApplicantID:          p.ApplicantID,
			CSRPEM:               p.CSRPEM,
			PublicKeyFingerprint: p.PublicKeyFingerprint,
			State:                model.EnrollPendingApproval,
			SubmittedAt:          ts.UTC(),
			ExpiresAt:            inv.ExpiresAt,
			RaftAddr:             p.RaftAddr,
			Endpoints:            append([]string(nil), p.Endpoints...),
			Label:                p.Label,
		}
		m.state.Enrollments[enr.EnrollmentID] = enr
		return enr.EnrollmentID, string(enr.State), false, nil

	case model.InviteClaimed, model.InviteConsumed:
		if inv.ClaimedByApplicantID == p.ApplicantID && inv.ClaimedPublicKeyFP == p.PublicKeyFingerprint {
			existing := m.state.Enrollments[inv.EnrollmentID]
			return inv.EnrollmentID, string(existing.State), true, nil
		}
		return "", "", false, model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInviteKeyMismatch,
			"invite already claimed by another key or applicant")

	default:
		return "", "", false, model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInviteInvalid,
			fmt.Sprintf("invite is in state %q", inv.State))
	}
}

func (m *Machine) applyApproveEnrollment(actorID string, ts time.Time, raw json.RawMessage) error {
	var p ApproveEnrollmentPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	enr, ok := m.state.Enrollments[p.EnrollmentID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("enrollment %q not found", p.EnrollmentID))
	}
	if enr.State != model.EnrollPendingApproval {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("enrollment %q is in state %q, cannot approve", p.EnrollmentID, enr.State))
	}
	if ts.After(enr.ExpiresAt) {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInviteExpired,
			"enrollment invite has expired")
	}
	if subtle.ConstantTimeCompare([]byte(enr.PublicKeyFingerprint), []byte(p.ExpectedFingerprint)) != 1 {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInviteKeyMismatch,
			"expected_fingerprint does not match submitted CSR public key")
	}
	if p.SignedCertPEM == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"signed_cert_pem is required")
	}

	switch enr.Kind {
	case model.InviteDevice:
		u, ok := m.state.Users[enr.TargetUserID]
		if !ok || !u.Enabled {
			return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrNotFound,
				fmt.Sprintf("target user %q not found or disabled", enr.TargetUserID))
		}
		if existing, exists := m.state.Devices[enr.ApplicantID]; exists && existing.PublicIdentity != enr.PublicKeyFingerprint {
			if existing.State != model.DeviceRevoked || existing.UserID != enr.TargetUserID {
				return model.NewDomainError(codes.AlreadyExists, model.ReasonNone, model.ErrInviteKeyMismatch,
					fmt.Sprintf("device_id %q already registered with another key", enr.ApplicantID))
			}
		}
		m.state.Devices[enr.ApplicantID] = model.Device{
			DeviceID:       enr.ApplicantID,
			UserID:         enr.TargetUserID,
			PublicIdentity: enr.PublicKeyFingerprint,
			ExpiresAt:      p.CertExpiresAt.UTC(),
			State:          model.DeviceActive,
		}
	case model.InviteNode:
		if existing, exists := m.state.Nodes[enr.ApplicantID]; exists && existing.IdentityRef != "" && existing.IdentityRef != enr.PublicKeyFingerprint {
			return model.NewDomainError(codes.AlreadyExists, model.ReasonNone, model.ErrInviteKeyMismatch,
				fmt.Sprintf("node_id %q already registered with another key", enr.ApplicantID))
		}
		label := p.NodeLabel
		if label == "" {
			label = enr.Label
		}
		if label == "" {
			label = enr.ApplicantID
		}
		endpoints := p.NodeEndpoints
		if len(endpoints) == 0 {
			endpoints = append([]string(nil), enr.Endpoints...)
		}
		m.state.Nodes[enr.ApplicantID] = model.Node{
			NodeID:       enr.ApplicantID,
			Label:        label,
			Endpoints:    endpoints,
			Enabled:      true,
			Capabilities: model.NodeCapabilities{Relay: true, Exit: true, Controller: true},
			IdentityRef:  enr.PublicKeyFingerprint,
			RaftVoter:    false,
			RaftAddr:     enr.RaftAddr,
		}
	default:
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("unsupported enrollment kind %q", enr.Kind))
	}

	enr.State = model.EnrollApproved
	enr.ApprovedBy = actorID
	enr.ApprovedAt = ts.UTC()
	enr.SignedCertPEM = p.SignedCertPEM
	m.state.Enrollments[enr.EnrollmentID] = enr

	if inv, exists := m.state.Invites[enr.InviteID]; exists {
		inv.State = model.InviteConsumed
		m.state.Invites[inv.InviteID] = inv
	}
	return nil
}

func (m *Machine) applyRejectEnrollment(raw json.RawMessage) error {
	var p RejectEnrollmentPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	enr, ok := m.state.Enrollments[p.EnrollmentID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("enrollment %q not found", p.EnrollmentID))
	}
	enr.State = model.EnrollRejected
	m.state.Enrollments[enr.EnrollmentID] = enr
	if inv, exists := m.state.Invites[enr.InviteID]; exists {
		inv.State = model.InviteRevoked
		m.state.Invites[inv.InviteID] = inv
	}
	return nil
}

func (m *Machine) applyUpsertNode(raw json.RawMessage) error {
	var p UpsertNodePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.Node.NodeID == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "node_id is required")
	}
	m.state.Nodes[p.Node.NodeID] = p.Node
	return nil
}

func (m *Machine) applySetNodeEnabled(raw json.RawMessage) error {
	var p SetNodeEnabledPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	n, ok := m.state.Nodes[p.NodeID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNodeNotFound,
			fmt.Sprintf("node %q not found", p.NodeID))
	}
	n.Enabled = p.Enabled
	m.state.Nodes[p.NodeID] = n
	return nil
}

func (m *Machine) applySetNodeRaftVoter(raw json.RawMessage) error {
	var p SetNodeRaftVoterPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	n, ok := m.state.Nodes[p.NodeID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNodeNotFound,
			fmt.Sprintf("node %q not found", p.NodeID))
	}
	n.RaftVoter = p.RaftVoter
	if p.RaftAddr != "" {
		n.RaftAddr = p.RaftAddr
	}
	if len(p.Endpoints) > 0 {
		n.Endpoints = append([]string(nil), p.Endpoints...)
	}
	if p.Label != "" {
		n.Label = p.Label
	}
	if p.AWGPublicKey != "" {
		n.AWGPublicKey = p.AWGPublicKey
	}
	if p.AWGListenPort > 0 {
		n.AWGListenPort = p.AWGListenPort
	}
	if p.ExitTunnelCIDR != "" {
		n.ExitTunnelCIDR = p.ExitTunnelCIDR
	}
	if p.ExitDNSServer != "" {
		n.ExitDNSServer = p.ExitDNSServer
	}
	if p.ProbeUDPPort > 0 {
		n.ProbeUDPPort = p.ProbeUDPPort
	}
	m.state.Nodes[p.NodeID] = n
	return nil
}

func (m *Machine) applySyncNodeConfig(actorID string, raw json.RawMessage) error {
	var p SyncNodeConfigPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	n, ok := m.state.Nodes[p.NodeID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNodeNotFound,
			fmt.Sprintf("node %q not found", p.NodeID))
	}
	if _, isNode := m.state.Nodes[actorID]; isNode && actorID != p.NodeID {
		return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
			fmt.Sprintf("node %q may only sync its own config, not %q", actorID, p.NodeID))
	}
	if p.ExitTunnelCIDR != "" || p.ExitDNSServer != "" {
		cidrToCheck := p.ExitTunnelCIDR
		if cidrToCheck == "" {
			cidrToCheck = n.ExitTunnelCIDR
		}
		dnsToCheck := p.ExitDNSServer
		if dnsToCheck == "" {
			dnsToCheck = n.ExitDNSServer
		}
		if _, _, err := model.ValidateExitConfig(cidrToCheck, dnsToCheck); err != nil {
			return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
		}
	}
	if p.AWGPublicKey != "" {
		n.AWGPublicKey = p.AWGPublicKey
	}
	if p.AWGListenPort > 0 {
		n.AWGListenPort = p.AWGListenPort
	}
	if p.ExitTunnelCIDR != "" {
		n.ExitTunnelCIDR = p.ExitTunnelCIDR
	}
	if p.ExitDNSServer != "" {
		n.ExitDNSServer = p.ExitDNSServer
	}
	if p.ProbeUDPPort > 0 {
		n.ProbeUDPPort = p.ProbeUDPPort
	}
	m.state.Nodes[p.NodeID] = n
	return nil
}

func (m *Machine) applyRemoveNode(raw json.RawMessage) error {
	var p RemoveNodePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if _, ok := m.state.Nodes[p.NodeID]; !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNodeNotFound,
			fmt.Sprintf("node %q not found", p.NodeID))
	}
	delete(m.state.Nodes, p.NodeID)
	return nil
}

func (m *Machine) applyUpsertUser(raw json.RawMessage) error {
	var p UpsertUserPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.User.UserID == "" || (p.User.Role != model.RoleOwner && p.User.Role != model.RoleUser) {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "invalid user_id or role")
	}
	m.state.Users[p.User.UserID] = p.User
	return nil
}

func (m *Machine) applyUpsertDevice(raw json.RawMessage) error {
	var p UpsertDevicePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.Device.DeviceID == "" || p.Device.UserID == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "device_id and user_id are required")
	}
	if _, ok := m.state.Users[p.Device.UserID]; !ok {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("user %q not found", p.Device.UserID))
	}
	m.state.Devices[p.Device.DeviceID] = p.Device
	return nil
}

func (m *Machine) applyRevokeDevice(raw json.RawMessage) error {
	var p RevokeDevicePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	dev, ok := m.state.Devices[p.DeviceID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("device %q not found", p.DeviceID))
	}
	dev.State = model.DeviceRevoked
	m.state.Devices[p.DeviceID] = dev
	m.deletePeersForDevice(p.DeviceID)
	return nil
}

type DeleteDevicePayload struct {
	DeviceID string `json:"device_id"`
}

func (m *Machine) applyDeleteDevice(actorID string, raw json.RawMessage) error {
	var p DeleteDevicePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.DeviceID == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "device_id is required")
	}
	dev, ok := m.state.Devices[p.DeviceID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("device %q not found", p.DeviceID))
	}
	if u, uok := m.state.Users[actorID]; uok && u.Role == model.RoleUser && dev.UserID != actorID {
		return model.NewDomainError(codes.PermissionDenied, model.ReasonNone, model.ErrPermissionDenied,
			"regular user may only delete their own revoked devices")
	}
	if dev.State != model.DeviceRevoked {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("device %q must be revoked before it can be deleted (current state=%s)", p.DeviceID, dev.State))
	}
	m.deletePeersForDevice(p.DeviceID)
	delete(m.state.Devices, p.DeviceID)
	return nil
}

func (m *Machine) deletePeersForDevice(deviceID string) {
	for k, peer := range m.state.Peers {
		if peer.DeviceID == deviceID {
			delete(m.state.Peers, k)
		}
	}
}

func (m *Machine) applySaveRoute(actorID string, raw json.RawMessage) (uint64, error) {
	var p SaveRoutePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return 0, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.RouteID == "" {
		return 0, model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "route_id is required")
	}
	if err := model.ValidateRouteRevision(p.Revision, m.state.Nodes, p.AllowDirect); err != nil {
		return 0, err
	}

	route, exists := m.state.Routes[p.RouteID]
	if !exists {
		name := p.Name
		if name == "" {
			name = p.RouteID
		}
		route = model.Route{
			RouteID:   p.RouteID,
			Name:      name,
			OwnerID:   actorID,
			Revisions: make(map[uint64]model.RouteRevision),
		}
	} else if p.Name != "" {
		route.Name = p.Name
	}

	nextRev := route.LatestRevision + 1
	rev := p.Revision
	rev.RouteID = p.RouteID
	rev.Revision = nextRev
	if rev.State == "" || rev.State == model.RevDraft {
		rev.State = model.RevSaved
	}
	route.Revisions[nextRev] = rev
	route.LatestRevision = nextRev
	m.state.Routes[p.RouteID] = route
	return nextRev, nil
}

func (m *Machine) applyRenameRoute(raw json.RawMessage) error {
	var p RenameRoutePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	route, ok := m.state.Routes[p.RouteID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", p.RouteID))
	}
	if p.NewName == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "new_name is required")
	}
	route.Name = p.NewName
	m.state.Routes[p.RouteID] = route
	return nil
}

func (m *Machine) applyDeleteRoute(raw json.RawMessage) error {
	var p DeleteRoutePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if _, ok := m.state.Routes[p.RouteID]; !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", p.RouteID))
	}
	delete(m.state.Routes, p.RouteID)
	for k, g := range m.state.Grants {
		if g.RouteID == p.RouteID {
			delete(m.state.Grants, k)
		}
	}
	for k, as := range m.state.ApplyStatuses {
		if as.RouteID == p.RouteID {
			delete(m.state.ApplyStatuses, k)
		}
	}
	return nil
}

func (m *Machine) applySetRouteState(raw json.RawMessage) error {
	var p SetRouteStatePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	route, ok := m.state.Routes[p.RouteID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", p.RouteID))
	}
	rev, ok := route.Revisions[p.Revision]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q revision %d not found", p.RouteID, p.Revision))
	}
	rev.State = p.State
	if len(p.Links) > 0 {
		rev.Links = append([]model.Binding(nil), p.Links...)
	}
	route.Revisions[p.Revision] = rev
	m.state.Routes[p.RouteID] = route
	return nil
}

func (m *Machine) applyPublishRoute(raw json.RawMessage) error {
	var p PublishRoutePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	route, ok := m.state.Routes[p.RouteID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", p.RouteID))
	}
	rev, ok := route.Revisions[p.Revision]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q revision %d not found", p.RouteID, p.Revision))
	}
	if rev.State != model.RevReady && rev.State != model.RevPublished {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonRouteNotReady, model.ErrRouteNotReady,
			fmt.Sprintf("route %q revision %d is in state %q, must be ready before publish", p.RouteID, p.Revision, rev.State))
	}
	rev.State = model.RevPublished
	route.Revisions[p.Revision] = rev
	route.ActiveRevision = p.Revision
	m.state.Routes[p.RouteID] = route
	return nil
}

func (m *Machine) applyRetireRoute(raw json.RawMessage) error {
	var p RetireRoutePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	route, ok := m.state.Routes[p.RouteID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", p.RouteID))
	}
	rev, ok := route.Revisions[p.Revision]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q revision %d not found", p.RouteID, p.Revision))
	}
	rev.State = model.RevRetired
	route.Revisions[p.Revision] = rev
	if route.ActiveRevision == p.Revision {
		route.ActiveRevision = 0
	}
	m.state.Routes[p.RouteID] = route
	return nil
}

func (m *Machine) applyGrantRoute(raw json.RawMessage) error {
	var p GrantRoutePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.Grant.PrincipalID == "" || p.Grant.RouteID == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "principal_id and route_id are required")
	}
	key := p.Grant.PrincipalID + ":" + p.Grant.RouteID
	if len(p.Grant.Permissions) == 0 {
		delete(m.state.Grants, key)
		return nil
	}
	if _, ok := m.state.Routes[p.Grant.RouteID]; !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", p.Grant.RouteID))
	}
	m.state.Grants[key] = p.Grant
	return nil
}

func (m *Machine) applyRecordApply(raw json.RawMessage) error {
	var p RecordApplyPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	st := p.Status
	route, ok := m.state.Routes[st.RouteID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q not found", st.RouteID))
	}
	rev, ok := route.Revisions[st.Revision]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound,
			fmt.Sprintf("route %q revision %d not found", st.RouteID, st.Revision))
	}
	if rev.State == model.RevRetired {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonRevisionConflict, model.ErrRevisionConflict,
			fmt.Sprintf("cannot apply status for retired route %q revision %d", st.RouteID, st.Revision))
	}
	key := fmt.Sprintf("%s:%d:%s", st.RouteID, st.Revision, st.NodeID)
	m.state.ApplyStatuses[key] = st
	return nil
}

func (m *Machine) applyUpsertPeer(raw json.RawMessage) error {
	var p UpsertPeerPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	peer := p.Peer
	if peer.ExitID == "" || peer.DeviceID == "" || peer.SessionSlot == "" || peer.PublicAWGKey == "" || !peer.TunnelAddress.IsValid() {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			"exit_id, device_id, session_slot, public_awg_key, and tunnel_address are required")
	}
	if _, ok := m.state.Nodes[peer.ExitID]; !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNodeNotFound,
			fmt.Sprintf("exit node %q not found", peer.ExitID))
	}
	dev, ok := m.state.Devices[peer.DeviceID]
	if !ok || dev.State != model.DeviceActive {
		return model.NewDomainError(codes.PermissionDenied, model.ReasonDeviceRevoked, model.ErrDeviceRevoked,
			fmt.Sprintf("device %q is not active", peer.DeviceID))
	}
	if m.state.Peers == nil {
		m.state.Peers = make(map[string]model.Peer)
	}
	key := peer.ExitID + ":" + peer.DeviceID + ":" + peer.SessionSlot
	for k, existing := range m.state.Peers {
		if k == key || existing.ExitID != peer.ExitID {
			continue
		}
		if existing.PublicAWGKey == peer.PublicAWGKey {
			return model.NewDomainError(codes.AlreadyExists, model.ReasonInvalidRouteGraph, model.ErrInvalidArgument,
				fmt.Sprintf("AWG public key already in use on exit %q by another session", peer.ExitID))
		}
		if existing.TunnelAddress == peer.TunnelAddress {
			return model.NewDomainError(codes.AlreadyExists, model.ReasonInvalidRouteGraph, model.ErrInvalidArgument,
				fmt.Sprintf("tunnel address %s already in use on exit %q", peer.TunnelAddress, peer.ExitID))
		}
	}
	m.state.Peers[key] = peer
	return nil
}

func (m *Machine) applyRemovePeer(raw json.RawMessage) error {
	var p RemovePeerPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	key := p.ExitID + ":" + p.DeviceID + ":" + p.SessionSlot
	delete(m.state.Peers, key)
	return nil
}

func (m *Machine) applySetRecoveryLockdown(raw json.RawMessage) error {
	var p SetRecoveryLockdownPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	m.state.Network.RecoveryLockdown = p.Lockdown
	return nil
}

func (m *Machine) applyReauthorizeDevice(raw json.RawMessage) error {
	var p ReauthorizeDevicePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.DeviceID == "" || p.PublicIdentity == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "device_id and public_identity are required")
	}
	dev, ok := m.state.Devices[p.DeviceID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound, fmt.Sprintf("device %q not found", p.DeviceID))
	}
	if dev.State == model.DeviceRevoked {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonDeviceRevoked, model.ErrDeviceRevoked,
			fmt.Sprintf("device %q is permanently revoked and cannot be reauthorized", p.DeviceID))
	}
	dev.PublicIdentity = p.PublicIdentity
	dev.ExpiresAt = p.ExpiresAt.UTC()
	dev.State = model.DeviceActive
	m.state.Devices[p.DeviceID] = dev
	return nil
}

func (m *Machine) applyRenewDeviceIdentity(raw json.RawMessage) error {
	var p RenewDeviceIdentityPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.DeviceID == "" || p.PublicIdentity == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "device_id and public_identity are required")
	}
	dev, ok := m.state.Devices[p.DeviceID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNotFound, fmt.Sprintf("device %q not found", p.DeviceID))
	}
	if dev.State != model.DeviceActive {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonDeviceRevoked, model.ErrDeviceRevoked,
			fmt.Sprintf("device %q is not active (state=%s)", p.DeviceID, dev.State))
	}
	dev.PublicIdentity = p.PublicIdentity
	dev.ExpiresAt = p.ExpiresAt.UTC()
	m.state.Devices[p.DeviceID] = dev
	return nil
}

func (m *Machine) applyRotateNodeIdentity(raw json.RawMessage) error {
	var p RotateNodeIdentityPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, err.Error())
	}
	if p.NodeID == "" || p.IdentityRef == "" {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument, "node_id and identity_ref are required")
	}
	n, ok := m.state.Nodes[p.NodeID]
	if !ok {
		return model.NewDomainError(codes.NotFound, model.ReasonNone, model.ErrNodeNotFound, fmt.Sprintf("node %q not found", p.NodeID))
	}
	n.IdentityRef = p.IdentityRef
	m.state.Nodes[p.NodeID] = n
	return nil
}
