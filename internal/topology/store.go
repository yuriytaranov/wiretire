package topology

import (
	"context"
	"sort"
	"sync"
	"time"

	"wiretire/internal/model"
)

const defaultRingCapacity = 1024

// Event represents an accepted directed observation update with a monotonic stream cursor.
type Event struct {
	Cursor      uint64
	Observation model.LinkObservation
}

// Store maintains strictly directed ephemeral link observations outside Raft.
// Guarantees:
// - Never mirrors A -> B onto B -> A.
// - Rejects stale/reordered observations using (Epoch, Sequence) monotonicity.
// - Transitions expired observations to ObsUnknown (STALE_OBSERVATION) on read.
// - Supports cursor-based incremental watch streams with automatic full-snapshot fallback on lag.
type Store struct {
	nowFn   func() time.Time
	ringCap int

	mu          sync.RWMutex
	obs         map[model.ObservationKey]model.LinkObservation
	ring        []Event
	nextCursor  uint64
	minCursor   uint64
	activeEdges map[model.ObservationKey]time.Time // last confirmed bidirectional traffic on exact edge

	subMu     sync.Mutex
	nextSubID uint64
	subs      map[uint64]chan Event
}

func NewStore(nowFn func() time.Time) *Store {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Store{
		nowFn:       nowFn,
		ringCap:     defaultRingCapacity,
		obs:         make(map[model.ObservationKey]model.LinkObservation),
		activeEdges: make(map[model.ObservationKey]time.Time),
		subs:        make(map[uint64]chan Event),
	}
}

// Upsert applies an incoming directed observation if and only if it is strictly newer
// than any previously stored observation for the same directed key (Source, Destination, Channel, TargetEndpoint).
// Returns (accepted, cursor).
func (s *Store) Upsert(o model.LinkObservation) (bool, uint64) {
	if o.Source == "" || o.Destination == "" || o.Channel == "" {
		return false, 0
	}
	key := o.Key()

	s.mu.Lock()
	if prev, ok := s.obs[key]; ok {
		// Reject older epoch, or same epoch with older/equal sequence.
		if o.Epoch < prev.Epoch {
			s.mu.Unlock()
			return false, s.nextCursor
		}
		if o.Epoch == prev.Epoch && o.Sequence <= prev.Sequence {
			s.mu.Unlock()
			return false, s.nextCursor
		}
		// Even if epoch increased (source restarted), reject an event whose ObservedAt is older
		// than an already recorded observation from a newer wall timestamp when the incoming event
		// claims to be an old delayed message from before the existing observation.
		if o.Epoch == prev.Epoch && !prev.ObservedAt.IsZero() && !o.ObservedAt.IsZero() && o.ObservedAt.Before(prev.ObservedAt) {
			s.mu.Unlock()
			return false, s.nextCursor
		}
	}
	s.obs[key] = o
	s.nextCursor++
	ev := Event{Cursor: s.nextCursor, Observation: o}
	s.ring = append(s.ring, ev)
	if len(s.ring) > s.ringCap {
		s.ring = s.ring[len(s.ring)-s.ringCap:]
	}
	if len(s.ring) > 0 {
		s.minCursor = s.ring[0].Cursor
	}
	cur := s.nextCursor
	s.mu.Unlock()

	s.broadcast(ev)
	return true, cur
}

// RecordActiveTraffic records observed bidirectional data-plane traffic on ONE exact directed edge
// (source -> destination, ChannelUDP, targetEndpoint). It NEVER refreshes any other direction or edge.
func (s *Store) RecordActiveTraffic(source, destination, targetEndpoint string, ttl time.Duration, epoch, seq uint64) (bool, uint64) {
	now := s.nowFn().UTC()
	key := model.ObservationKey{
		Source:         source,
		Destination:    destination,
		Channel:        model.ChannelUDP,
		TargetEndpoint: targetEndpoint,
	}
	s.mu.Lock()
	s.activeEdges[key] = now
	s.mu.Unlock()

	return s.Upsert(model.LinkObservation{
		Source:                  source,
		Destination:             destination,
		Channel:                 model.ChannelUDP,
		TargetEndpoint:          targetEndpoint,
		Result:                  model.ObsAvailable,
		ObservedAt:              now,
		TTL:                     ttl,
		Sequence:                seq,
		ReporterNodeID:          source,
		UnidirectionalConfirmed: true,
		Detail:                  "refreshed by active bidirectional relay traffic",
		Epoch:                   epoch,
	})
}

// LastActiveTraffic returns the last time active bidirectional traffic was confirmed on exact edge key.
func (s *Store) LastActiveTraffic(key model.ObservationKey) time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeEdges[key]
}

// Snapshot returns a deterministic sorted copy of all stored directed observations,
// converting expired observations to ObsUnknown (STALE_OBSERVATION) and marking
// data-plane edges (UDP/AWG) touching administratively disabled nodes as ObsDisabled.
func (s *Store) Snapshot(fromNodeID string, nodes map[string]model.Node) ([]model.LinkObservation, uint64) {
	now := s.nowFn().UTC()
	s.mu.RLock()
	cur := s.nextCursor
	out := make([]model.LinkObservation, 0, len(s.obs))
	for _, o := range s.obs {
		if fromNodeID != "" && o.Source != fromNodeID {
			continue
		}
		out = append(out, materializeObservation(o, nodes, now))
	}
	s.mu.RUnlock()

	sortObservations(out)
	return out, cur
}

// Since returns either incremental events after cursor (if cursor is still within ring buffer)
// or needsSnapshot=true when the caller missed events and must resynchronize with a full snapshot.
func (s *Store) Since(cursor uint64) (events []Event, latestCursor uint64, needsSnapshot bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	latestCursor = s.nextCursor
	if cursor == 0 {
		return nil, latestCursor, true
	}
	if cursor >= latestCursor {
		return nil, latestCursor, false
	}
	if len(s.ring) == 0 || cursor+1 < s.minCursor {
		return nil, latestCursor, true
	}
	out := make([]Event, 0, latestCursor-cursor)
	for _, ev := range s.ring {
		if ev.Cursor > cursor {
			out = append(out, ev)
		}
	}
	return out, latestCursor, false
}

// Subscribe streams accepted observation events until ctx is cancelled.
func (s *Store) Subscribe(ctx context.Context) (<-chan Event, func()) {
	ch := make(chan Event, 128)
	s.subMu.Lock()
	s.nextSubID++
	id := s.nextSubID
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

func (s *Store) broadcast(ev Event) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for _, ch := range s.subs {
		select {
		case ch <- ev:
		default:
			// Slow subscriber will detect cursor gap and request full snapshot.
		}
	}
}

func materializeObservation(o model.LinkObservation, nodes map[string]model.Node, now time.Time) model.LinkObservation {
	cp := o
	if cp.Channel == model.ChannelUDP || cp.Channel == model.ChannelAWG {
		if srcNode, ok := nodes[cp.Source]; ok && !srcNode.Enabled {
			cp.Result = model.ObsDisabled
			cp.Detail = "source node transfer role is administratively disabled"
			return cp
		}
		if dstNode, ok := nodes[cp.Destination]; ok && !dstNode.Enabled {
			cp.Result = model.ObsDisabled
			cp.Detail = "destination node transfer role is administratively disabled"
			return cp
		}
	}
	eff := cp.EffectiveResult(now)
	if eff == model.ObsUnknown && cp.Result != model.ObsUnknown {
		cp.Result = model.ObsUnknown
		cp.Reason = model.ReasonStaleObservation
		if cp.Detail == "" {
			cp.Detail = "observation TTL expired"
		}
	}
	return cp
}

func sortObservations(obs []model.LinkObservation) {
	sort.Slice(obs, func(i, j int) bool {
		if obs[i].Source != obs[j].Source {
			return obs[i].Source < obs[j].Source
		}
		if obs[i].Destination != obs[j].Destination {
			return obs[i].Destination < obs[j].Destination
		}
		if obs[i].Channel != obs[j].Channel {
			return obs[i].Channel < obs[j].Channel
		}
		return obs[i].TargetEndpoint < obs[j].TargetEndpoint
	})
}
