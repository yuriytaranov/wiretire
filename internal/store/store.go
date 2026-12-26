package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"wiretire/internal/state"
)

// StateEvent notifies subscribers whenever a committed command advances replicated state.
type StateEvent struct {
	ConfigRevision uint64
	CommandType    state.CommandType
	RequestID      string
}

// Store is the replicated state store boundary shared by M03 (single-node WAL store)
// and M04 (HashiCorp Raft store) so control-plane handlers remain unchanged across the upgrade.
type Store interface {
	Apply(ctx context.Context, cmd state.Command) (state.ApplyResult, error)
	State() state.State
	ConfigRevision() uint64
	Snapshot() ([]byte, error)
	Subscribe(ctx context.Context) (<-chan StateEvent, func())
	Close() error
}

// SingleNodeStore persists deterministic state.Machine commands to a local fsynced WAL
// and atomic checksummed snapshots. M04 replaces this implementation with RaftStore.
type SingleNodeStore struct {
	mu      sync.RWMutex
	dir     string
	machine *state.Machine
	walFile *os.File
	walOps  int
	closed  bool

	compactEvery int

	subMu  sync.Mutex
	nextID uint64
	subs   map[uint64]chan StateEvent
}

// OpenSingleNodeStore opens or initializes a durable single-node store in dir for networkID.
func OpenSingleNodeStore(dir, networkID string) (*SingleNodeStore, error) {
	if dir == "" {
		return nil, errors.New("store directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create store dir: %w", err)
	}

	m := state.NewMachine(networkID, "")

	snapPath := filepath.Join(dir, "snapshot.json")
	if rawSnap, err := os.ReadFile(snapPath); err == nil {
		if err := m.RestoreSnapshot(rawSnap); err != nil {
			return nil, fmt.Errorf("restore snapshot %s: %w", snapPath, err)
		}
		if networkID != "" && m.State().Network.NetworkID != networkID {
			return nil, fmt.Errorf("store network_id %q does not match expected %q",
				m.State().Network.NetworkID, networkID)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read snapshot %s: %w", snapPath, err)
	}

	walPath := filepath.Join(dir, "wal.jsonl")
	walOps := 0
	if rawWAL, err := os.ReadFile(walPath); err == nil && len(rawWAL) > 0 {
		sc := bufio.NewScanner(bytes.NewReader(rawWAL))
		// Allow large CSR/cert payloads in WAL entries (up to 4 MiB per command).
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var cmd state.Command
			if err := json.Unmarshal(line, &cmd); err != nil {
				return nil, fmt.Errorf("corrupt WAL entry at line %d: %w", lineNo, err)
			}
			if _, err := m.Apply(cmd); err != nil {
				return nil, fmt.Errorf("replay WAL entry at line %d (%s): %w", lineNo, cmd.Type, err)
			}
			walOps++
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("scan WAL: %w", err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read WAL %s: %w", walPath, err)
	}

	walFile, err := os.OpenFile(walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open WAL: %w", err)
	}

	return &SingleNodeStore{
		dir:          dir,
		machine:      m,
		walFile:      walFile,
		walOps:       walOps,
		compactEvery: 256,
		subs:         make(map[uint64]chan StateEvent),
	}, nil
}

func (s *SingleNodeStore) Apply(ctx context.Context, cmd state.Command) (state.ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return state.ApplyResult{}, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return state.ApplyResult{}, errors.New("store is closed")
	}

	res, err := s.machine.Apply(cmd)
	if err != nil {
		s.mu.Unlock()
		return state.ApplyResult{}, err
	}

	if !res.Deduplicated {
		line, err := json.Marshal(cmd)
		if err != nil {
			s.mu.Unlock()
			return state.ApplyResult{}, fmt.Errorf("marshal WAL command: %w", err)
		}
		line = append(line, '\n')
		if _, err := s.walFile.Write(line); err != nil {
			s.mu.Unlock()
			return state.ApplyResult{}, fmt.Errorf("append WAL: %w", err)
		}
		if err := s.walFile.Sync(); err != nil {
			s.mu.Unlock()
			return state.ApplyResult{}, fmt.Errorf("sync WAL: %w", err)
		}
		s.walOps++
		if s.compactEvery > 0 && s.walOps >= s.compactEvery {
			_ = s.compactLocked()
		}
	}
	s.mu.Unlock()

	if !res.Deduplicated {
		s.broadcast(StateEvent{
			ConfigRevision: res.CommittedRevision,
			CommandType:    cmd.Type,
			RequestID:      cmd.RequestID,
		})
	}
	return res, nil
}

// Compact writes an atomic checksummed snapshot and resets the WAL.
func (s *SingleNodeStore) Compact() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("store is closed")
	}
	return s.compactLocked()
}

func (s *SingleNodeStore) compactLocked() error {
	snap, err := s.machine.MarshalSnapshot()
	if err != nil {
		return err
	}
	snapPath := filepath.Join(s.dir, "snapshot.json")
	tmpPath := snapPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(snap); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, snapPath); err != nil {
		return err
	}

	// Safely truncate and reopen WAL.
	if s.walFile != nil {
		_ = s.walFile.Close()
	}
	walPath := filepath.Join(s.dir, "wal.jsonl")
	wf, err := os.OpenFile(walPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := wf.Sync(); err != nil {
		_ = wf.Close()
		return err
	}
	_ = wf.Close()

	s.walFile, err = os.OpenFile(walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	s.walOps = 0
	return nil
}

func (s *SingleNodeStore) State() state.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.machine.State()
}

func (s *SingleNodeStore) ConfigRevision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.machine.ConfigRevision()
}

func (s *SingleNodeStore) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.machine.MarshalSnapshot()
}

func (s *SingleNodeStore) Subscribe(ctx context.Context) (<-chan StateEvent, func()) {
	ch := make(chan StateEvent, 32)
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

func (s *SingleNodeStore) broadcast(ev StateEvent) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for _, ch := range s.subs {
		select {
		case ch <- ev:
		default:
			// Drop if slow subscriber; WatchChanges will send full snapshot on catch-up.
		}
	}
}

func (s *SingleNodeStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.walFile != nil {
		_ = s.walFile.Sync()
		return s.walFile.Close()
	}
	return nil
}
