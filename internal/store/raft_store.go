package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	raftboltdb "github.com/hashicorp/raft-boltdb/v2"

	"wiretire/internal/state"
)

var (
	ErrNotLeader         = errors.New("node is not Raft leader")
	ErrQuorumUnavailable = errors.New("raft quorum unavailable")
)

// RaftMember describes a single Raft server in the current configuration.
type RaftMember struct {
	NodeID   string
	RaftAddr string
	Voter    bool
}

// ClusterInfo summarizes live Raft consensus state.
type ClusterInfo struct {
	NodeID         string
	RaftState      string
	LeaderID       string
	LeaderRaftAddr string
	HasQuorum      bool
	CommitIndex    uint64
	AppliedIndex   uint64
	LastContact    time.Time
	Voters         []RaftMember
	NonVoters      []RaftMember
}

// ClusterStore extends Store with consensus-aware cluster operations.
type ClusterStore interface {
	Store
	IsLeader() bool
	ClusterInfo() ClusterInfo
	VerifyLeader(ctx context.Context) error
	WaitForLeader(ctx context.Context) (string, error)
	AddNonvoter(ctx context.Context, nodeID, raftAddr string) error
	PromoteVoter(ctx context.Context, nodeID, raftAddr string) error
	RemoveServer(ctx context.Context, nodeID string) error
	LeadershipTransfer() error
	LeadershipTransferToServer(ctx context.Context, nodeID, raftAddr string) error
}

// RaftOptions configures a durable HashiCorp Raft-backed Store.
type RaftOptions struct {
	DataDir          string
	NetworkID        string
	NodeID           string
	ListenAddr       string
	AdvertiseAddr    string
	BootstrapCluster bool
	InitialSnapshot  []byte // optional verified snapshot restored into brand-new cluster (M10 T19)
	TLSProvider      RaftTLSProvider
	DialFunc         func(addr string, timeout time.Duration) (net.Conn, error)

	HeartbeatTimeout   time.Duration
	ElectionTimeout    time.Duration
	LeaderLeaseTimeout time.Duration
	CommitTimeout      time.Duration
	SnapshotInterval   time.Duration
	SnapshotThreshold  uint64
	LogOutput          io.Writer
}

type fsmApplyResponse struct {
	res state.ApplyResult
	err error
}

// RaftStore implements ClusterStore using HashiCorp Raft, BoltDB log/stable store,
// FileSnapshotStore, and mTLS StreamLayer around deterministic state.Machine.
type RaftStore struct {
	nodeID    string
	networkID string
	dir       string

	raft      *raft.Raft
	boltStore *raftboltdb.BoltStore
	transport *raft.NetworkTransport
	layer     *MTLSStreamLayer

	mu      sync.RWMutex
	machine *state.Machine
	closed  bool

	subMu  sync.Mutex
	nextID uint64
	subs   map[uint64]chan StateEvent
}

// OpenRaftStore starts a durable HashiCorp Raft node backed by BoltDB and mTLS transport.
// Only sets up a single-node cluster when opts.BootstrapCluster is true AND no Raft state exists yet.
func OpenRaftStore(opts RaftOptions) (*RaftStore, error) {
	if opts.DataDir == "" || opts.NodeID == "" || opts.ListenAddr == "" {
		return nil, errors.New("DataDir, NodeID, and ListenAddr are required for RaftStore")
	}
	if opts.TLSProvider == nil {
		return nil, errors.New("TLSProvider is required for RaftStore")
	}
	raftDir := filepath.Join(opts.DataDir, "raft")
	if err := os.MkdirAll(raftDir, 0o700); err != nil {
		return nil, fmt.Errorf("create raft dir: %w", err)
	}

	rs := &RaftStore{
		nodeID:    opts.NodeID,
		networkID: opts.NetworkID,
		dir:       raftDir,
		machine:   state.NewMachine(opts.NetworkID, ""),
		subs:      make(map[uint64]chan StateEvent),
	}

	cfg := raft.DefaultConfig()
	cfg.LocalID = raft.ServerID(opts.NodeID)
	cfg.HeartbeatTimeout = defaultDur(opts.HeartbeatTimeout, 800*time.Millisecond)
	cfg.ElectionTimeout = defaultDur(opts.ElectionTimeout, 800*time.Millisecond)
	cfg.LeaderLeaseTimeout = defaultDur(opts.LeaderLeaseTimeout, 450*time.Millisecond)
	cfg.CommitTimeout = defaultDur(opts.CommitTimeout, 50*time.Millisecond)
	cfg.SnapshotInterval = defaultDur(opts.SnapshotInterval, 30*time.Second)
	if opts.SnapshotThreshold > 0 {
		cfg.SnapshotThreshold = opts.SnapshotThreshold
	} else {
		cfg.SnapshotThreshold = 128
	}
	logOut := opts.LogOutput
	if logOut == nil {
		logOut = io.Discard
	}
	cfg.Logger = hclog.New(&hclog.LoggerOptions{
		Name:   "raft-" + opts.NodeID,
		Output: logOut,
		Level:  hclog.Warn,
	})

	boltPath := filepath.Join(raftDir, "raft.db")
	boltStore, err := raftboltdb.NewBoltStore(boltPath)
	if err != nil {
		return nil, fmt.Errorf("open raft boltdb: %w", err)
	}
	snapStore, err := raft.NewFileSnapshotStoreWithLogger(raftDir, 3, cfg.Logger)
	if err != nil {
		_ = boltStore.Close()
		return nil, fmt.Errorf("open raft snapshot store: %w", err)
	}

	advAddr := opts.AdvertiseAddr
	if advAddr == "" {
		advAddr = opts.ListenAddr
	}
	layer, err := NewMTLSStreamLayerWithDialer(opts.ListenAddr, advAddr, opts.TLSProvider, opts.DialFunc)
	if err != nil {
		_ = boltStore.Close()
		return nil, err
	}
	transport := raft.NewNetworkTransportWithLogger(layer, 5, 5*time.Second, cfg.Logger)

	hasState, err := raft.HasExistingState(boltStore, boltStore, snapStore)
	if err != nil {
		_ = transport.Close()
		_ = boltStore.Close()
		return nil, fmt.Errorf("check raft state: %w", err)
	}

	r, err := raft.NewRaft(cfg, (*raftFSM)(rs), boltStore, boltStore, snapStore, transport)
	if err != nil {
		_ = transport.Close()
		_ = boltStore.Close()
		return nil, fmt.Errorf("start raft: %w", err)
	}

	if !hasState && opts.BootstrapCluster {
		bootCfg := raft.Configuration{
			Servers: []raft.Server{
				{
					Suffrage: raft.Voter,
					ID:       raft.ServerID(opts.NodeID),
					Address:  raft.ServerAddress(layer.Addr().String()),
				},
			},
		}
		if err := r.BootstrapCluster(bootCfg).Error(); err != nil {
			_ = r.Shutdown().Error()
			_ = transport.Close()
			_ = boltStore.Close()
			return nil, fmt.Errorf("bootstrap raft cluster: %w", err)
		}
		if len(opts.InitialSnapshot) > 0 {
			// Wait briefly for single-node leader election, then commit the verified restored snapshot
			// as a standard Raft log entry (CmdRestoreSnapshot) so restarts and joining nodes replay
			// it identically alongside all subsequent commands!
			deadline := time.Now().Add(5 * time.Second)
			for r.State() != raft.Leader && time.Now().Before(deadline) {
				time.Sleep(25 * time.Millisecond)
			}
			cmd := state.Command{
				NetworkID: opts.NetworkID,
				RequestID: "disaster-restore-init",
				ActorID:   state.SystemActorDisasterRestore,
				Timestamp: time.Now().UTC(),
				Type:      state.CmdRestoreSnapshot,
				Payload:   json.RawMessage(opts.InitialSnapshot),
			}
			rawCmd, merr := json.Marshal(cmd)
			if merr != nil {
				_ = r.Shutdown().Error()
				_ = transport.Close()
				_ = boltStore.Close()
				return nil, fmt.Errorf("marshal restore command: %w", merr)
			}
			f := r.Apply(rawCmd, 5*time.Second)
			if err := f.Error(); err != nil {
				_ = r.Shutdown().Error()
				_ = transport.Close()
				_ = boltStore.Close()
				return nil, fmt.Errorf("commit restored raft snapshot: %w", err)
			}
			if resp, ok := f.Response().(fsmApplyResponse); ok && resp.err != nil {
				_ = r.Shutdown().Error()
				_ = transport.Close()
				_ = boltStore.Close()
				return nil, fmt.Errorf("apply restored raft snapshot: %w", resp.err)
			}
		}
	}

	rs.raft = r
	rs.boltStore = boltStore
	rs.transport = transport
	rs.layer = layer
	return rs, nil
}

func defaultDur(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

// RaftAddr returns the actual advertised Raft transport address.
func (s *RaftStore) RaftAddr() string {
	if s.layer == nil {
		return ""
	}
	return s.layer.Addr().String()
}

func (s *RaftStore) Apply(ctx context.Context, cmd state.Command) (state.ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return state.ApplyResult{}, err
	}
	if s.raft.State() != raft.Leader {
		_, leaderID := s.raft.LeaderWithID()
		if leaderID == "" {
			return state.ApplyResult{}, ErrQuorumUnavailable
		}
		return state.ApplyResult{}, fmt.Errorf("%w: leader=%s", ErrNotLeader, leaderID)
	}

	raw, err := json.Marshal(cmd)
	if err != nil {
		return state.ApplyResult{}, fmt.Errorf("marshal raft command: %w", err)
	}
	timeout := 5 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return state.ApplyResult{}, context.DeadlineExceeded
		}
		if rem < timeout {
			timeout = rem
		}
	}

	f := s.raft.Apply(raw, timeout)
	if err := f.Error(); err != nil {
		if errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrLeadershipLost) {
			_, leaderID := s.raft.LeaderWithID()
			if leaderID == "" {
				return state.ApplyResult{}, ErrQuorumUnavailable
			}
			return state.ApplyResult{}, fmt.Errorf("%w: %v", ErrNotLeader, err)
		}
		return state.ApplyResult{}, err
	}
	resp, ok := f.Response().(fsmApplyResponse)
	if !ok {
		return state.ApplyResult{}, fmt.Errorf("unexpected FSM response type %T", f.Response())
	}
	return resp.res, resp.err
}

func (s *RaftStore) State() state.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.machine.State()
}

func (s *RaftStore) ConfigRevision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.machine.ConfigRevision()
}

func (s *RaftStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.machine.MarshalSnapshot()
}

func (s *RaftStore) Subscribe(ctx context.Context) (<-chan StateEvent, func()) {
	ch := make(chan StateEvent, 64)
	s.subMu.Lock()
	s.nextID++
	id := s.nextID
	s.subs[id] = ch
	s.subMu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.subMu.Lock()
			delete(s.subs, id)
			close(ch)
			s.subMu.Unlock()
		})
	}
	go func() {
		<-ctx.Done()
		cancel()
	}()
	return ch, cancel
}

func (s *RaftStore) broadcast(ev StateEvent) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for _, ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (s *RaftStore) IsLeader() bool {
	return s.raft != nil && s.raft.State() == raft.Leader
}

func (s *RaftStore) VerifyLeader(ctx context.Context) error {
	if s.raft == nil {
		return ErrQuorumUnavailable
	}
	f := s.raft.VerifyLeader()
	done := make(chan error, 1)
	go func() { done <- f.Error() }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%w: %v", ErrQuorumUnavailable, err)
		}
		return nil
	}
}

func (s *RaftStore) WaitForLeader(ctx context.Context) (string, error) {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		_, id := s.raft.LeaderWithID()
		if id != "" {
			return string(id), nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-t.C:
		}
	}
}

func (s *RaftStore) ClusterInfo() ClusterInfo {
	if s.raft == nil {
		return ClusterInfo{NodeID: s.nodeID, RaftState: "Shutdown"}
	}
	leaderAddr, leaderID := s.raft.LeaderWithID()
	st := s.raft.State()
	lastContact := s.raft.LastContact()

	info := ClusterInfo{
		NodeID:         s.nodeID,
		RaftState:      st.String(),
		LeaderID:       string(leaderID),
		LeaderRaftAddr: string(leaderAddr),
		CommitIndex:    s.raft.CommitIndex(),
		AppliedIndex:   s.raft.AppliedIndex(),
		LastContact:    lastContact,
	}

	if st == raft.Leader {
		info.HasQuorum = true
	} else if leaderID != "" && !lastContact.IsZero() && time.Since(lastContact) < 3*time.Second {
		info.HasQuorum = true
	}

	cfgFuture := s.raft.GetConfiguration()
	if err := cfgFuture.Error(); err == nil {
		for _, srv := range cfgFuture.Configuration().Servers {
			m := RaftMember{
				NodeID:   string(srv.ID),
				RaftAddr: string(srv.Address),
				Voter:    srv.Suffrage == raft.Voter,
			}
			if srv.Suffrage == raft.Voter {
				info.Voters = append(info.Voters, m)
			} else {
				info.NonVoters = append(info.NonVoters, m)
			}
		}
	}
	return info
}

func (s *RaftStore) AddNonvoter(ctx context.Context, nodeID, raftAddr string) error {
	if !s.IsLeader() {
		return ErrNotLeader
	}
	f := s.raft.AddNonvoter(raft.ServerID(nodeID), raft.ServerAddress(raftAddr), 0, 5*time.Second)
	return waitFuture(ctx, f)
}

func (s *RaftStore) PromoteVoter(ctx context.Context, nodeID, raftAddr string) error {
	if !s.IsLeader() {
		return ErrNotLeader
	}
	f := s.raft.AddVoter(raft.ServerID(nodeID), raft.ServerAddress(raftAddr), 0, 5*time.Second)
	return waitFuture(ctx, f)
}

func (s *RaftStore) RemoveServer(ctx context.Context, nodeID string) error {
	if !s.IsLeader() {
		return ErrNotLeader
	}
	f := s.raft.RemoveServer(raft.ServerID(nodeID), 0, 5*time.Second)
	return waitFuture(ctx, f)
}

func (s *RaftStore) LeadershipTransfer() error {
	if !s.IsLeader() {
		return ErrNotLeader
	}
	return s.raft.LeadershipTransfer().Error()
}

func (s *RaftStore) LeadershipTransferToServer(ctx context.Context, nodeID, raftAddr string) error {
	if !s.IsLeader() {
		return ErrNotLeader
	}
	f := s.raft.LeadershipTransferToServer(raft.ServerID(nodeID), raft.ServerAddress(raftAddr))
	return waitFuture(ctx, f)
}

func waitFuture(ctx context.Context, f raft.Future) error {
	done := make(chan error, 1)
	go func() { done <- f.Error() }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func (s *RaftStore) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	var firstErr error
	if s.raft != nil {
		if err := s.raft.Shutdown().Error(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.transport != nil {
		_ = s.transport.Close()
	}
	if s.boltStore != nil {
		if err := s.boltStore.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// --- raft.FSM adapter around deterministic state.Machine ---

type raftFSM RaftStore

func (f *raftFSM) Apply(logEntry *raft.Log) any {
	var cmd state.Command
	if err := json.Unmarshal(logEntry.Data, &cmd); err != nil {
		return fsmApplyResponse{err: fmt.Errorf("unmarshal raft log command: %w", err)}
	}
	s := (*RaftStore)(f)
	s.mu.Lock()
	res, err := s.machine.Apply(cmd)
	s.mu.Unlock()

	if err == nil && !res.Deduplicated {
		s.broadcast(StateEvent{
			ConfigRevision: res.CommittedRevision,
			CommandType:    cmd.Type,
			RequestID:      cmd.RequestID,
		})
	}
	return fsmApplyResponse{res: res, err: err}
}

func (f *raftFSM) Snapshot() (raft.FSMSnapshot, error) {
	s := (*RaftStore)(f)
	s.mu.RLock()
	data, err := s.machine.MarshalSnapshot()
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	return &raftSnapshot{data: data}, nil
}

func (f *raftFSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return err
	}
	s := (*RaftStore)(f)
	s.mu.Lock()
	err = s.machine.RestoreSnapshot(data)
	rev := s.machine.ConfigRevision()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.broadcast(StateEvent{
		ConfigRevision: rev,
		CommandType:    "snapshot_restore",
	})
	return nil
}

type raftSnapshot struct {
	data []byte
}

func (s *raftSnapshot) Persist(sink raft.SnapshotSink) error {
	if _, err := sink.Write(s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

func (s *raftSnapshot) Release() {}
