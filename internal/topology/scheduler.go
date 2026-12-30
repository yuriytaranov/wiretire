package topology

import (
	"context"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"wiretire/internal/model"
)

// ProbeTarget describes one directed edge to probe from the local node.
type ProbeTarget struct {
	Destination    string
	Channel        model.ObservationChannel
	TargetEndpoint string
	TargetPort     uint16
}

// ProbeOutcome is returned by a Prober implementation after executing a single directed probe.
type ProbeOutcome struct {
	Observation model.LinkObservation
	WireBytes   uint64
}

// Prober executes a single directed reachability check and optionally publishes it.
type Prober interface {
	ProbeEdge(ctx context.Context, target ProbeTarget, epoch, seq uint64) ProbeOutcome
	ListTargets() []ProbeTarget
	PublishObservation(ctx context.Context, obs model.LinkObservation) (wireBytes uint64)
}

// SchedulerConfig controls probe cadence, concurrency, jitter, rate limiting, and active-traffic suppression.
type SchedulerConfig struct {
	LocalNodeID     string
	Epoch           uint64
	Enabled         bool
	Interval        time.Duration // full sweep interval (default 10s)
	TTL             time.Duration // observation freshness TTL (default 25s)
	MaxConcurrency  int           // max simultaneous outbound probes (default 4)
	MinProbeGap     time.Duration // per-edge minimum cooldown to prevent flapping storms (default 2s)
	ActiveFreshness time.Duration // skip idle probe if active traffic seen within this window (default 75% of Interval)
	JitterFraction  float64       // +/- jitter fraction on sweep sleep (default 0.2)
	Now             func() time.Time
}

// Metrics exposes exact M06.4 measurement counters.
type Metrics struct {
	ControlProbesSent         uint64 `json:"control_probes_sent"`
	UDPProbesSent             uint64 `json:"udp_probes_sent"`
	ControlProbeBytes         uint64 `json:"control_probe_bytes"`
	UDPProbeBytes             uint64 `json:"udp_probe_bytes"`
	PublishBytes              uint64 `json:"publish_bytes"`
	ObservationsPublished     uint64 `json:"observations_published"`
	SuppressedByActiveTraffic uint64 `json:"suppressed_by_active_traffic"`
	CoalescedRequests         uint64 `json:"coalesced_requests"`
	RateLimitedSkips          uint64 `json:"rate_limited_skips"`
}

type inflightCall struct {
	done chan struct{}
	obs  model.LinkObservation
}

// Scheduler coordinates bounded periodic directed probes and coalesced on-demand CheckEdge probes.
type Scheduler struct {
	cfg    SchedulerConfig
	store  *Store
	prober Prober
	nowFn  func() time.Time

	enabled atomic.Bool
	seq     atomic.Uint64
	sem     chan struct{}

	mu         sync.Mutex
	inflight   map[model.ObservationKey]*inflightCall
	lastProbed map[model.ObservationKey]time.Time

	// M06.4 counters
	ctrlProbes  atomic.Uint64
	udpProbes   atomic.Uint64
	ctrlBytes   atomic.Uint64
	udpBytes    atomic.Uint64
	pubBytes    atomic.Uint64
	obsPub      atomic.Uint64
	suppressed  atomic.Uint64
	coalesced   atomic.Uint64
	rateSkipped atomic.Uint64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewScheduler(cfg SchedulerConfig, st *Store, prober Prober) *Scheduler {
	if cfg.Interval <= 0 {
		cfg.Interval = 10 * time.Second
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 25 * time.Second
	}
	if cfg.MaxConcurrency <= 0 {
		cfg.MaxConcurrency = 4
	}
	if cfg.MinProbeGap <= 0 {
		cfg.MinProbeGap = 2 * time.Second
	}
	if cfg.ActiveFreshness <= 0 {
		cfg.ActiveFreshness = cfg.Interval * 3 / 4
	}
	if cfg.JitterFraction < 0 || cfg.JitterFraction > 0.5 {
		cfg.JitterFraction = 0.2
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Epoch == 0 {
		cfg.Epoch = uint64(cfg.Now().UTC().UnixNano())
	}

	sc := &Scheduler{
		cfg:        cfg,
		store:      st,
		prober:     prober,
		nowFn:      cfg.Now,
		sem:        make(chan struct{}, cfg.MaxConcurrency),
		inflight:   make(map[model.ObservationKey]*inflightCall),
		lastProbed: make(map[model.ObservationKey]time.Time),
		stopCh:     make(chan struct{}),
	}
	sc.enabled.Store(cfg.Enabled)
	return sc
}

func (s *Scheduler) Epoch() uint64           { return s.cfg.Epoch }
func (s *Scheduler) NextSeq() uint64         { return s.seq.Add(1) }
func (s *Scheduler) Enabled() bool           { return s.enabled.Load() }
func (s *Scheduler) SetEnabled(v bool)       { s.enabled.Store(v) }
func (s *Scheduler) Interval() time.Duration { return s.cfg.Interval }
func (s *Scheduler) TTL() time.Duration      { return s.cfg.TTL }

func (s *Scheduler) Metrics() Metrics {
	return Metrics{
		ControlProbesSent:         s.ctrlProbes.Load(),
		UDPProbesSent:             s.udpProbes.Load(),
		ControlProbeBytes:         s.ctrlBytes.Load(),
		UDPProbeBytes:             s.udpBytes.Load(),
		PublishBytes:              s.pubBytes.Load(),
		ObservationsPublished:     s.obsPub.Load(),
		SuppressedByActiveTraffic: s.suppressed.Load(),
		CoalescedRequests:         s.coalesced.Load(),
		RateLimitedSkips:          s.rateSkipped.Load(),
	}
}

// Start begins periodic background probing until Stop() is called.
func (s *Scheduler) Start() {
	s.wg.Add(1)
	go s.loop()
}

func (s *Scheduler) Stop() {
	select {
	case <-s.stopCh:
		return
	default:
		close(s.stopCh)
	}
	s.wg.Wait()
}

func (s *Scheduler) loop() {
	defer s.wg.Done()
	// Run an initial sweep quickly after startup when enabled.
	if s.enabled.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Interval)
		s.RunSweep(ctx)
		cancel()
	}

	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	for {
		wait := s.cfg.Interval
		if s.cfg.JitterFraction > 0 {
			delta := (rng.Float64()*2 - 1) * s.cfg.JitterFraction
			wait = time.Duration(float64(wait) * (1.0 + delta))
			if wait < 100*time.Millisecond {
				wait = 100 * time.Millisecond
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-s.stopCh:
			timer.Stop()
			return
		case <-timer.C:
			if s.enabled.Load() {
				ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Interval)
				s.RunSweep(ctx)
				cancel()
			}
		}
	}
}

// RunSweep executes one bounded-concurrency pass over all currently registered directed targets.
// Safe to call directly in deterministic virtual-clock tests (e.g. M06.4 20-node scale test).
func (s *Scheduler) RunSweep(ctx context.Context) {
	if !s.enabled.Load() || s.prober == nil {
		return
	}
	targets := s.prober.ListTargets()
	var wg sync.WaitGroup
	for _, tgt := range targets {
		if ctx.Err() != nil {
			break
		}
		key := model.ObservationKey{
			Source:         s.cfg.LocalNodeID,
			Destination:    tgt.Destination,
			Channel:        tgt.Channel,
			TargetEndpoint: tgt.TargetEndpoint,
		}
		// Active-traffic suppression: skip idle UDP probe ONLY for the exact edge with recent traffic!
		if tgt.Channel == model.ChannelUDP && s.store != nil {
			lastActive := s.store.LastActiveTraffic(key)
			if !lastActive.IsZero() && s.nowFn().UTC().Sub(lastActive) < s.cfg.ActiveFreshness {
				s.suppressed.Add(1)
				continue
			}
		}
		wg.Add(1)
		go func(t ProbeTarget) {
			defer wg.Done()
			_, _ = s.probeTarget(ctx, t, false)
		}(tgt)
	}
	wg.Wait()
}

// CheckNow executes an on-demand probe (e.g. from editor/CLI CheckEdge) with single-flight coalescing
// and per-edge cooldown protection against flapping/retry storms.
func (s *Scheduler) CheckNow(ctx context.Context, tgt ProbeTarget) model.LinkObservation {
	obs, _ := s.probeTarget(ctx, tgt, true)
	return obs
}

func (s *Scheduler) probeTarget(ctx context.Context, tgt ProbeTarget, onDemand bool) (model.LinkObservation, bool) {
	key := model.ObservationKey{
		Source:         s.cfg.LocalNodeID,
		Destination:    tgt.Destination,
		Channel:        tgt.Channel,
		TargetEndpoint: tgt.TargetEndpoint,
	}

	now := s.nowFn().UTC()
	s.mu.Lock()
	if call, running := s.inflight[key]; running {
		s.mu.Unlock()
		s.coalesced.Add(1)
		select {
		case <-call.done:
			return call.obs, true
		case <-ctx.Done():
			return model.LinkObservation{
				Source:         s.cfg.LocalNodeID,
				Destination:    tgt.Destination,
				Channel:        tgt.Channel,
				TargetEndpoint: tgt.TargetEndpoint,
				Result:         model.ObsUnknown,
				ObservedAt:     now,
				TTL:            s.cfg.TTL,
			}, false
		}
	}

	// Rate-limit per edge (prevents flapping links or rapid repeated requests from causing probe storms).
	if last, ok := s.lastProbed[key]; ok && now.Sub(last) < s.cfg.MinProbeGap {
		s.mu.Unlock()
		s.rateSkipped.Add(1)
		if s.store != nil {
			snap, _ := s.store.Snapshot(s.cfg.LocalNodeID, nil)
			for _, o := range snap {
				if o.Key() == key {
					return o, false
				}
			}
		}
		return model.LinkObservation{
			Source:         s.cfg.LocalNodeID,
			Destination:    tgt.Destination,
			Channel:        tgt.Channel,
			TargetEndpoint: tgt.TargetEndpoint,
			Result:         model.ObsUnknown,
			ObservedAt:     now,
			TTL:            s.cfg.TTL,
		}, false
	}

	call := &inflightCall{done: make(chan struct{})}
	s.inflight[key] = call
	s.lastProbed[key] = now
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.inflight, key)
		s.mu.Unlock()
		close(call.done)
	}()

	// Acquire bounded worker slot.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return model.LinkObservation{}, false
	}

	seq := s.seq.Add(1)
	outcome := s.prober.ProbeEdge(ctx, tgt, s.cfg.Epoch, seq)
	obs := outcome.Observation
	if obs.Source == "" {
		obs.Source = s.cfg.LocalNodeID
	}
	if obs.Destination == "" {
		obs.Destination = tgt.Destination
	}
	if obs.Channel == "" {
		obs.Channel = tgt.Channel
	}
	if obs.TargetEndpoint == "" {
		obs.TargetEndpoint = tgt.TargetEndpoint
	}
	if obs.TTL <= 0 {
		obs.TTL = s.cfg.TTL
	}
	if obs.ObservedAt.IsZero() {
		obs.ObservedAt = s.nowFn().UTC()
	}
	obs.Epoch = s.cfg.Epoch
	obs.Sequence = seq
	if obs.ReporterNodeID == "" {
		obs.ReporterNodeID = s.cfg.LocalNodeID
	}

	switch obs.Channel {
	case model.ChannelControl:
		s.ctrlProbes.Add(1)
		s.ctrlBytes.Add(outcome.WireBytes)
	case model.ChannelUDP:
		s.udpProbes.Add(1)
		s.udpBytes.Add(outcome.WireBytes)
	}

	if s.store != nil {
		s.store.Upsert(obs)
	}
	if s.prober != nil {
		select {
		case <-s.stopCh:
		default:
			pubTimeout := 2 * time.Second
			if s.cfg.Interval > 0 && s.cfg.Interval < pubTimeout {
				pubTimeout = s.cfg.Interval
			}
			pubCtx, pubCancel := context.WithTimeout(context.Background(), pubTimeout)
			donePub := make(chan struct{})
			go func() {
				select {
				case <-s.stopCh:
					pubCancel()
				case <-donePub:
				}
			}()
			pb := s.prober.PublishObservation(pubCtx, obs)
			close(donePub)
			pubCancel()
			s.pubBytes.Add(pb)
			s.obsPub.Add(1)
		}
	}
	call.obs = obs
	_ = onDemand
	return obs, true
}
