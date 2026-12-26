package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"google.golang.org/grpc/codes"
	"wiretire/internal/model"
)

// Snapshot is a canonical, checksummed, schema-versioned state machine snapshot.
type Snapshot struct {
	SchemaVersion uint32        `json:"schema_version"`
	State         State         `json:"state"`
	Dedup         []DedupRecord `json:"dedup"`
	ChecksumSHA256 string       `json:"checksum_sha256"`
}

type snapshotBody struct {
	SchemaVersion uint32        `json:"schema_version"`
	State         State         `json:"state"`
	Dedup         []DedupRecord `json:"dedup"`
}

// MarshalSnapshot serializes the full deterministic state and dedup table into canonical JSON.
// Two machines that applied the same command sequence produce byte-identical output.
func (m *Machine) MarshalSnapshot() ([]byte, error) {
	dedupList := make([]DedupRecord, 0, len(m.dedup))
	for _, rec := range m.dedup {
		dedupList = append(dedupList, rec)
	}
	sort.Slice(dedupList, func(i, j int) bool {
		if dedupList[i].Key.ActorID != dedupList[j].Key.ActorID {
			return dedupList[i].Key.ActorID < dedupList[j].Key.ActorID
		}
		return dedupList[i].Key.RequestID < dedupList[j].Key.RequestID
	})

	body := snapshotBody{
		SchemaVersion: m.state.Network.SchemaVersion,
		State:         m.state,
		Dedup:         dedupList,
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal snapshot body: %w", err)
	}
	sum := sha256.Sum256(bodyBytes)

	snap := Snapshot{
		SchemaVersion:  body.SchemaVersion,
		State:          body.State,
		Dedup:          body.Dedup,
		ChecksumSHA256: hex.EncodeToString(sum[:]),
	}
	return json.Marshal(snap)
}

// RestoreSnapshot loads a serialized snapshot into the state machine.
// Implicit upgrades from older or unknown schema versions are explicitly rejected.
func (m *Machine) RestoreSnapshot(raw []byte) error {
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return model.NewDomainError(codes.InvalidArgument, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("decode snapshot: %v", err))
	}
	if snap.SchemaVersion != model.CurrentSchemaVersion {
		return model.NewDomainError(codes.FailedPrecondition, model.ReasonNone, model.ErrUnsupportedSchemaVersion,
			fmt.Sprintf("snapshot schema_version=%d is unsupported (want %d); run explicit migration first",
				snap.SchemaVersion, model.CurrentSchemaVersion))
	}

	body := snapshotBody{
		SchemaVersion: snap.SchemaVersion,
		State:         snap.State,
		Dedup:         snap.Dedup,
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("re-marshal snapshot body: %w", err)
	}
	sum := sha256.Sum256(bodyBytes)
	expected := hex.EncodeToString(sum[:])
	if snap.ChecksumSHA256 != expected {
		return model.NewDomainError(codes.DataLoss, model.ReasonNone, model.ErrInvalidArgument,
			fmt.Sprintf("snapshot checksum mismatch: got %s want %s", snap.ChecksumSHA256, expected))
	}

	// Ensure non-nil maps after JSON restore.
	if snap.State.Nodes == nil {
		snap.State.Nodes = make(map[string]model.Node)
	}
	if snap.State.Users == nil {
		snap.State.Users = make(map[string]model.User)
	}
	if snap.State.Devices == nil {
		snap.State.Devices = make(map[string]model.Device)
	}
	if snap.State.Routes == nil {
		snap.State.Routes = make(map[string]model.Route)
	}
	if snap.State.Grants == nil {
		snap.State.Grants = make(map[string]model.Grant)
	}
	if snap.State.ApplyStatuses == nil {
		snap.State.ApplyStatuses = make(map[string]model.ApplyStatus)
	}
	if snap.State.Invites == nil {
		snap.State.Invites = make(map[string]model.Invite)
	}
	if snap.State.Enrollments == nil {
		snap.State.Enrollments = make(map[string]model.Enrollment)
	}
	for id, r := range snap.State.Routes {
		if r.Revisions == nil {
			r.Revisions = make(map[uint64]model.RouteRevision)
			snap.State.Routes[id] = r
		}
	}

	m.state = snap.State
	m.dedup = make(map[DedupKey]DedupRecord, len(snap.Dedup))
	for _, rec := range snap.Dedup {
		m.dedup[rec.Key] = rec
	}
	return nil
}

// LegacyV0Snapshot represents an early pre-v1 snapshot format (schema_version=0) where
// nodes used a single "host" field instead of "endpoints[]" and protocol could be omitted.
type LegacyV0Snapshot struct {
	SchemaVersion uint32 `json:"schema_version"`
	NetworkID     string `json:"network_id"`
	Revision      uint64 `json:"revision"`
	Nodes         []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Host       string `json:"host"`
		Controller bool   `json:"controller"`
		Enabled    bool   `json:"enabled"`
	} `json:"nodes"`
	Users []model.User `json:"users"`
}

// MigrateV0ToV1 explicitly converts a legacy schema_version=0 snapshot into a checksummed v1 Snapshot.
// Never called implicitly by RestoreSnapshot.
func MigrateV0ToV1(rawV0 []byte) ([]byte, error) {
	var old LegacyV0Snapshot
	if err := json.Unmarshal(rawV0, &old); err != nil {
		return nil, fmt.Errorf("decode v0 snapshot: %w", err)
	}
	if old.SchemaVersion != 0 {
		return nil, fmt.Errorf("expected schema_version=0 for v0 migration, got %d", old.SchemaVersion)
	}
	if old.NetworkID == "" {
		return nil, fmt.Errorf("v0 snapshot missing network_id")
	}

	m := NewMachine(old.NetworkID, "")
	m.state.Network.ConfigRevision = old.Revision
	for _, n := range old.Nodes {
		var eps []string
		if n.Host != "" {
			eps = []string{n.Host}
		}
		m.state.Nodes[n.ID] = model.Node{
			NodeID:    n.ID,
			Label:     n.Name,
			Endpoints: eps,
			Enabled:   n.Enabled,
			Capabilities: model.NodeCapabilities{
				Relay:      true,
				Exit:       true,
				Controller: n.Controller,
			},
			RaftVoter: n.Controller,
		}
	}
	for _, u := range old.Users {
		m.state.Users[u.UserID] = u
	}
	return m.MarshalSnapshot()
}
