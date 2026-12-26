package recovery

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/state"
)

const (
	BackupBundleFormat         = "wiretire-cluster-backup-v1"
	RevocationReceiptDomainSep = "wiretire-revocation-receipt-v1"
)

// BackupBundle is a confirmed, checksummed, secret-free cluster snapshot bundle S (M10 T19).
// It NEVER contains CA private keys, device private keys, node private keys, or AWG private keys.
type BackupBundle struct {
	Format          string          `json:"format"`
	NetworkID       string          `json:"network_id"`
	GenerationID    string          `json:"generation_id"`
	ConfigRevision  uint64          `json:"config_revision"`
	SchemaVersion   uint32          `json:"schema_version"`
	SoftwareVersion string          `json:"software_version"`
	ExportedAt      time.Time       `json:"exported_at"`
	SourceNodeID    string          `json:"source_node_id"`
	StateSnapshot   json.RawMessage `json:"state_snapshot"`
	BundleSHA256    string          `json:"bundle_sha256"`
}

type backupBundleBody struct {
	Format          string          `json:"format"`
	NetworkID       string          `json:"network_id"`
	GenerationID    string          `json:"generation_id"`
	ConfigRevision  uint64          `json:"config_revision"`
	SchemaVersion   uint32          `json:"schema_version"`
	SoftwareVersion string          `json:"software_version"`
	ExportedAt      time.Time       `json:"exported_at"`
	SourceNodeID    string          `json:"source_node_id"`
	StateSnapshot   json.RawMessage `json:"state_snapshot"`
}

// RevocationReceipt is a CA-signed off-cluster confirmation of a device revocation executed AFTER snapshot S.
// It is stored outside the cluster and fed into disaster recovery so post-snapshot revocations are never lost.
type RevocationReceipt struct {
	Domain            string    `json:"domain"`
	NetworkID         string    `json:"network_id"`
	GenerationID      string    `json:"generation_id"`
	DeviceID          string    `json:"device_id"`
	CommittedRevision uint64    `json:"committed_revision"`
	Reason            string    `json:"reason,omitempty"`
	RevokedAt         time.Time `json:"revoked_at"`
	SignatureB64      string    `json:"signature_b64"`
}

func computeBundleSHA256(body backupBundleBody) (string, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// BuildBackupBundle wraps a canonical state.Snapshot JSON into a verified, checksummed BackupBundle.
func BuildBackupBundle(
	networkID, generationID, sourceNodeID, softwareVersion string,
	schemaVersion uint32,
	configRevision uint64,
	exportedAt time.Time,
	stateSnapshotJSON []byte,
) (*BackupBundle, []byte, error) {
	if containsPrivateMaterial(stateSnapshotJSON) {
		return nil, nil, errors.New("refusing to export backup bundle: private key material detected in state snapshot")
	}
	if generationID == "" {
		generationID = "gen-1"
	}
	// Validate snapshot decodes cleanly before exporting.
	probe := state.NewMachine(networkID, "")
	if err := probe.RestoreSnapshot(stateSnapshotJSON); err != nil {
		return nil, nil, fmt.Errorf("validate state snapshot before export: %w", err)
	}

	body := backupBundleBody{
		Format:          BackupBundleFormat,
		NetworkID:       networkID,
		GenerationID:    generationID,
		ConfigRevision:  configRevision,
		SchemaVersion:   schemaVersion,
		SoftwareVersion: softwareVersion,
		ExportedAt:      exportedAt.UTC(),
		SourceNodeID:    sourceNodeID,
		StateSnapshot:   json.RawMessage(append([]byte(nil), stateSnapshotJSON...)),
	}
	sum, err := computeBundleSHA256(body)
	if err != nil {
		return nil, nil, err
	}
	bundle := &BackupBundle{
		Format:          body.Format,
		NetworkID:       body.NetworkID,
		GenerationID:    body.GenerationID,
		ConfigRevision:  body.ConfigRevision,
		SchemaVersion:   body.SchemaVersion,
		SoftwareVersion: body.SoftwareVersion,
		ExportedAt:      body.ExportedAt,
		SourceNodeID:    body.SourceNodeID,
		StateSnapshot:   body.StateSnapshot,
		BundleSHA256:    sum,
	}
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return bundle, append(raw, '\n'), nil
}

// VerifyBackupBundle parses and strictly validates a BackupBundle's format, SHA-256 integrity,
// inner state machine checksum, schema version, and absence of private key material.
func VerifyBackupBundle(raw []byte) (*BackupBundle, state.State, error) {
	if containsPrivateMaterial(raw) {
		return nil, state.State{}, errors.New("backup bundle rejected: unexpected private key material detected")
	}
	var b BackupBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, state.State{}, fmt.Errorf("decode backup bundle: %w", err)
	}
	if b.Format != BackupBundleFormat {
		return nil, state.State{}, fmt.Errorf("unsupported backup bundle format %q", b.Format)
	}
	if b.SchemaVersion != model.CurrentSchemaVersion {
		return nil, state.State{}, fmt.Errorf("unsupported schema_version=%d (want %d)", b.SchemaVersion, model.CurrentSchemaVersion)
	}
	if b.NetworkID == "" || b.GenerationID == "" {
		return nil, state.State{}, errors.New("backup bundle missing network_id or generation_id")
	}
	body := backupBundleBody{
		Format:          b.Format,
		NetworkID:       b.NetworkID,
		GenerationID:    b.GenerationID,
		ConfigRevision:  b.ConfigRevision,
		SchemaVersion:   b.SchemaVersion,
		SoftwareVersion: b.SoftwareVersion,
		ExportedAt:      b.ExportedAt,
		SourceNodeID:    b.SourceNodeID,
		StateSnapshot:   b.StateSnapshot,
	}
	expected, err := computeBundleSHA256(body)
	if err != nil {
		return nil, state.State{}, err
	}
	if b.BundleSHA256 != expected {
		return nil, state.State{}, fmt.Errorf("backup bundle SHA-256 mismatch: got %s want %s", b.BundleSHA256, expected)
	}

	m := state.NewMachine(b.NetworkID, "")
	if err := m.RestoreSnapshot(b.StateSnapshot); err != nil {
		return nil, state.State{}, fmt.Errorf("inner state snapshot verification failed: %w", err)
	}
	st := m.State()
	if st.Network.NetworkID != b.NetworkID || st.Network.ConfigRevision != b.ConfigRevision {
		return nil, state.State{}, fmt.Errorf("backup bundle metadata mismatch with inner state (net=%s/%s rev=%d/%d)",
			b.NetworkID, st.Network.NetworkID, b.ConfigRevision, st.Network.ConfigRevision)
	}
	return &b, st, nil
}

func (r RevocationReceipt) canonicalBytes() ([]byte, error) {
	cp := r
	cp.Domain = RevocationReceiptDomainSep
	cp.SignatureB64 = ""
	return json.Marshal(cp)
}

// SignRevocationReceipt signs an off-cluster revocation receipt with the administrative CA key.
func SignRevocationReceipt(ca *pki.CA, r RevocationReceipt) ([]byte, error) {
	if ca == nil || len(ca.Key) == 0 {
		return nil, errors.New("administrative CA private key is required to sign revocation receipt")
	}
	r.Domain = RevocationReceiptDomainSep
	r.RevokedAt = r.RevokedAt.UTC()
	raw, err := r.canonicalBytes()
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(ca.Key, raw)
	r.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// VerifyRevocationReceipt verifies an off-cluster revocation receipt against trustRootsPEM.
func VerifyRevocationReceipt(raw []byte, trustRootsPEM []string, expectedNetworkID string, now time.Time) (*RevocationReceipt, error) {
	var r RevocationReceipt
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode revocation receipt: %w", err)
	}
	if r.Domain != RevocationReceiptDomainSep {
		return nil, fmt.Errorf("invalid revocation receipt domain %q", r.Domain)
	}
	if expectedNetworkID != "" && r.NetworkID != expectedNetworkID {
		return nil, fmt.Errorf("revocation receipt network_id %q != expected %q", r.NetworkID, expectedNetworkID)
	}
	if r.DeviceID == "" {
		return nil, errors.New("revocation receipt missing device_id")
	}
	sig, err := base64.StdEncoding.DecodeString(r.SignatureB64)
	if err != nil {
		return nil, fmt.Errorf("decode signature: %w", err)
	}
	canon, err := r.canonicalBytes()
	if err != nil {
		return nil, err
	}
	for _, rootPEM := range trustRootsPEM {
		caCert, err := pki.VerifyTrustRoot([]byte(rootPEM), r.NetworkID, now)
		if err != nil {
			continue
		}
		if edPub, ok := caCert.PublicKey.(ed25519.PublicKey); ok && ed25519.Verify(edPub, canon, sig) {
			return &r, nil
		}
	}
	return nil, errors.New("revocation receipt CA signature verification failed")
}

// RestoreOptions configures disaster-recovery transformation of snapshot S into an isolated new generation.
type RestoreOptions struct {
	NewGenerationID      string
	NewTrustRootPEM      string
	NewInitialNode       model.Node
	NewOwnerDevice       model.Device
	RevocationReceipts   []*RevocationReceipt
	RequireReauthDevices bool // moves remaining non-revoked pre-snapshot devices to DevicePending until owner re-authorizes!
	StartInLockdown      bool // blocks all user GetPreparedProfile calls until owner explicitly unlocks
}

// RestoreSummary describes what was restored, revoked, pending re-authorization, and discarded.
type RestoreSummary struct {
	NetworkID              string   `json:"network_id"`
	OldGenerationID        string   `json:"old_generation_id"`
	NewGenerationID        string   `json:"new_generation_id"`
	RestoredFromRevision   uint64   `json:"restored_from_revision"`
	RecoveryLockdown       bool     `json:"recovery_lockdown"`
	RevokedByReceipts      []string `json:"revoked_by_receipts,omitempty"`
	PendingReauthDevices   []string `json:"pending_reauth_devices,omitempty"`
	ClearedOldPeersCount   int      `json:"cleared_old_peers_count"`
	ClearedOldNodesCount   int      `json:"cleared_old_nodes_count"`
	RestoredRoutesCount    int      `json:"restored_routes_count"`
}

// TransformSnapshotForNewGeneration converts a verified snapshot S into a brand-new isolated generation:
// - Rotates TrustRoots to ONLY NewTrustRootPEM (old generation nodes and old generation clients are rejected at mTLS!)
// - Clears all old AWG peer leases (old AWG bindings and dataplane_cache.json are invalid!)
// - Clears old cluster node memberships and registers ONLY NewInitialNode (old cluster nodes cannot join!)
// - Applies all verified post-snapshot RevocationReceipts (permanently marking revoked devices DeviceRevoked!)
// - When RequireReauthDevices is true, transitions all other pre-snapshot active devices to DevicePending
//   so NO device from an outdated snapshot gets data-plane access until owner explicitly re-authorizes it!
// - Sets RecoveryLockdown=true so user access remains closed until owner verifies state and unlocks!
func TransformSnapshotForNewGeneration(bundle *BackupBundle, oldState state.State, opts RestoreOptions) ([]byte, RestoreSummary, error) {
	if opts.NewGenerationID == "" || opts.NewGenerationID == bundle.GenerationID {
		return nil, RestoreSummary{}, fmt.Errorf("new generation_id must be non-empty and distinct from %q", bundle.GenerationID)
	}
	if strings.TrimSpace(opts.NewTrustRootPEM) == "" {
		return nil, RestoreSummary{}, errors.New("new generation trust root PEM is required")
	}

	st := oldState
	oldPeersCount := len(st.Peers)
	oldNodesCount := len(st.Nodes)

	st.Network.GenerationID = opts.NewGenerationID
	st.Network.TrustRoots = []string{opts.NewTrustRootPEM}
	st.Network.BootstrapCompleted = true
	st.Network.RecoveryLockdown = opts.StartInLockdown
	st.Network.RestoredFromRevision = bundle.ConfigRevision
	st.Network.RestoredFromGeneration = bundle.GenerationID
	st.Network.ConfigRevision = bundle.ConfigRevision + 1

	// Clear all ephemeral/old-generation peers, invites, enrollments, apply statuses, and old node memberships.
	st.Peers = make(map[string]model.Peer)
	st.Invites = make(map[string]model.Invite)
	st.Enrollments = make(map[string]model.Enrollment)
	st.ApplyStatuses = make(map[string]model.ApplyStatus)
	st.Nodes = map[string]model.Node{
		opts.NewInitialNode.NodeID: opts.NewInitialNode,
	}

	// Reset route revisions that were prepared on old nodes back to RevSaved so routes must be
	// freshly prepared on the new generation nodes (old relay bindings are never reused).
	for rid, r := range st.Routes {
		r.ActiveRevision = 0
		for revNum, rv := range r.Revisions {
			if rv.State == model.RevPreparing || rv.State == model.RevReady || rv.State == model.RevPublished {
				rv.State = model.RevSaved
				rv.Links = nil
				r.Revisions[revNum] = rv
			}
		}
		st.Routes[rid] = r
	}

	summary := RestoreSummary{
		NetworkID:            bundle.NetworkID,
		OldGenerationID:      bundle.GenerationID,
		NewGenerationID:      opts.NewGenerationID,
		RestoredFromRevision: bundle.ConfigRevision,
		RecoveryLockdown:     opts.StartInLockdown,
		ClearedOldPeersCount: oldPeersCount,
		ClearedOldNodesCount: oldNodesCount,
		RestoredRoutesCount:  len(st.Routes),
	}

	// Apply verified off-cluster revocation receipts first!
	revokedSet := make(map[string]bool)
	for _, rc := range opts.RevocationReceipts {
		if rc == nil || rc.DeviceID == "" {
			continue
		}
		revokedSet[rc.DeviceID] = true
		if d, ok := st.Devices[rc.DeviceID]; ok {
			d.State = model.DeviceRevoked
			st.Devices[rc.DeviceID] = d
		} else {
			st.Devices[rc.DeviceID] = model.Device{
				DeviceID: rc.DeviceID,
				State:    model.DeviceRevoked,
			}
		}
		summary.RevokedByReceipts = append(summary.RevokedByReceipts, rc.DeviceID)
	}

	// If RequireReauthDevices is true, mark all remaining non-revoked pre-snapshot devices as DevicePending
	// until the owner explicitly re-authorizes them with new-generation certificates!
	if opts.RequireReauthDevices {
		for id, d := range st.Devices {
			if revokedSet[id] || d.State == model.DeviceRevoked {
				continue
			}
			d.State = model.DevicePending
			st.Devices[id] = d
			summary.PendingReauthDevices = append(summary.PendingReauthDevices, id)
		}
	}

	// Register the new-generation recovery owner device as Active!
	if opts.NewOwnerDevice.DeviceID != "" {
		st.Devices[opts.NewOwnerDevice.DeviceID] = opts.NewOwnerDevice
	}

	// Marshal into a canonical checksummed state.Snapshot!
	m := state.NewMachine(st.Network.NetworkID, "")
	snapBytes, err := marshalStateAsSnapshot(st)
	if err != nil {
		return nil, RestoreSummary{}, err
	}
	if err := m.RestoreSnapshot(snapBytes); err != nil {
		return nil, RestoreSummary{}, fmt.Errorf("verify generated restored snapshot: %w", err)
	}
	return snapBytes, summary, nil
}

func marshalStateAsSnapshot(st state.State) ([]byte, error) {
	type snapBody struct {
		SchemaVersion uint32              `json:"schema_version"`
		State         state.State         `json:"state"`
		Dedup         []state.DedupRecord `json:"dedup"`
	}
	body := snapBody{
		SchemaVersion: model.CurrentSchemaVersion,
		State:         st,
		Dedup:         []state.DedupRecord{},
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(bodyBytes)
	snap := state.Snapshot{
		SchemaVersion:  body.SchemaVersion,
		State:          body.State,
		Dedup:          body.Dedup,
		ChecksumSHA256: hex.EncodeToString(sum[:]),
	}
	return json.Marshal(snap)
}

func containsPrivateMaterial(raw []byte) bool {
	return bytes.Contains(raw, []byte("PRIVATE KEY")) ||
		bytes.Contains(raw, []byte("private_key=")) ||
		bytes.Contains(raw, []byte("preshared_key="))
}
