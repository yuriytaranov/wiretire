package control

import (
	"context"
	"sync"
)

// PeerRevoker defines the control-to-dataplane boundary for removing all AmneziaWG peers
// of a revoked device on Exit nodes. M05 wires the concrete Exit AWG implementation into this hook.
type PeerRevoker interface {
	RevokeDevicePeers(ctx context.Context, deviceID string) error
}

// NoopPeerRevoker is the default M03 implementation when no local Exit dataplane is attached.
type NoopPeerRevoker struct{}

func (NoopPeerRevoker) RevokeDevicePeers(context.Context, string) error { return nil }

// RecordingPeerRevoker records revoked device IDs for verification in tests and single-node audits.
type RecordingPeerRevoker struct {
	mu      sync.Mutex
	revoked []string
}

func (r *RecordingPeerRevoker) RevokeDevicePeers(_ context.Context, deviceID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked = append(r.revoked, deviceID)
	return nil
}

func (r *RecordingPeerRevoker) Revoked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.revoked))
	copy(out, r.revoked)
	return out
}

// StreamRegistry tracks active long-lived streaming RPCs per device so revocation
// immediately terminates only the revoked device's active subscriptions.
type StreamRegistry struct {
	mu      sync.Mutex
	nextID  uint64
	streams map[string]map[uint64]func(error)
}

func NewStreamRegistry() *StreamRegistry {
	return &StreamRegistry{
		streams: make(map[string]map[uint64]func(error)),
	}
}

func (r *StreamRegistry) Register(deviceID string, abort func(error)) (unregister func()) {
	r.mu.Lock()
	r.nextID++
	id := r.nextID
	if r.streams[deviceID] == nil {
		r.streams[deviceID] = make(map[uint64]func(error))
	}
	r.streams[deviceID][id] = abort
	r.mu.Unlock()

	return func() {
		r.mu.Lock()
		if m, ok := r.streams[deviceID]; ok {
			delete(m, id)
			if len(m) == 0 {
				delete(r.streams, deviceID)
			}
		}
		r.mu.Unlock()
	}
}

func (r *StreamRegistry) TerminateDevice(deviceID string, reason error) int {
	r.mu.Lock()
	m := r.streams[deviceID]
	delete(r.streams, deviceID)
	aborts := make([]func(error), 0, len(m))
	for _, fn := range m {
		aborts = append(aborts, fn)
	}
	r.mu.Unlock()

	for _, fn := range aborts {
		fn(reason)
	}
	return len(aborts)
}

func (r *StreamRegistry) ActiveCount(deviceID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.streams[deviceID])
}
