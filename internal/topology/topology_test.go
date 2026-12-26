package topology

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wiretire/internal/model"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t.UTC()} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestStore_DirectedNonMirroringMonotonicityTTLAndDisabled(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC))
	st := NewStore(clk.Now)

	nodes := map[string]model.Node{
		"relay-a":    {NodeID: "relay-a", Enabled: true},
		"exit-a": {NodeID: "exit-a", Enabled: true},
		"relay-b":   {NodeID: "relay-b", Enabled: true},
	}

	// 1. A -> B observation MUST NOT mirror onto B -> A.
	ok, _ := st.Upsert(model.LinkObservation{
		Source:                  "relay-a",
		Destination:             "exit-a",
		Channel:                 model.ChannelUDP,
		TargetEndpoint:          "198.51.100.21:51820",
		Result:                  model.ObsUnreachable,
		Reason:                  model.ReasonEdgeTimeout,
		ObservedAt:              clk.Now(),
		TTL:                     20 * time.Second,
		Sequence:                5,
		Epoch:                   100,
		UnidirectionalConfirmed: true,
	})
	if !ok {
		t.Fatal("expected initial observation accepted")
	}
	snap, _ := st.Snapshot("", nodes)
	if len(snap) != 1 || snap[0].Source != "relay-a" || snap[0].Destination != "exit-a" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	// Reverse direction B -> A must not exist.
	revSnap, _ := st.Snapshot("exit-a", nodes)
	if len(revSnap) != 0 {
		t.Fatalf("A->B mirrored onto B->A: %+v", revSnap)
	}

	// 2. Stale sequence or older epoch MUST NOT overwrite fresh failure with false green!
	if accepted, _ := st.Upsert(model.LinkObservation{
		Source:         "relay-a",
		Destination:    "exit-a",
		Channel:        model.ChannelUDP,
		TargetEndpoint: "198.51.100.21:51820",
		Result:         model.ObsAvailable,
		ObservedAt:     clk.Now(),
		TTL:            20 * time.Second,
		Sequence:       4, // stale seq
		Epoch:          100,
	}); accepted {
		t.Fatal("stale sequence unexpectedly overwrote newer failure with green")
	}
	if accepted, _ := st.Upsert(model.LinkObservation{
		Source:         "relay-a",
		Destination:    "exit-a",
		Channel:        model.ChannelUDP,
		TargetEndpoint: "198.51.100.21:51820",
		Result:         model.ObsAvailable,
		ObservedAt:     clk.Now(),
		TTL:            20 * time.Second,
		Sequence:       999,
		Epoch:          99, // older process epoch
	}); accepted {
		t.Fatal("older epoch unexpectedly overwrote newer failure with green")
	}

	// 3. Control layer is strictly independent from UDP layer.
	st.Upsert(model.LinkObservation{
		Source:         "relay-a",
		Destination:    "exit-a",
		Channel:        model.ChannelControl,
		TargetEndpoint: "198.51.100.21:7443",
		Result:         model.ObsAvailable,
		ObservedAt:     clk.Now(),
		TTL:            20 * time.Second,
		Sequence:       1,
		Epoch:          100,
	})
	snap, _ = st.Snapshot("relay-a", nodes)
	if len(snap) != 2 {
		t.Fatalf("expected 2 distinct channel observations (control+udp), got %d", len(snap))
	}

	// 4. Disabling node transfer role marks UDP as Disabled while Control remains Available.
	nodesDisabled := map[string]model.Node{
		"relay-a":    {NodeID: "relay-a", Enabled: true},
		"exit-a": {NodeID: "exit-a", Enabled: false},
	}
	snapDis, _ := st.Snapshot("relay-a", nodesDisabled)
	for _, o := range snapDis {
		if o.Channel == model.ChannelUDP && o.Result != model.ObsDisabled {
			t.Fatalf("expected UDP Disabled when dst disabled, got %s", o.Result)
		}
		if o.Channel == model.ChannelControl && o.Result != model.ObsAvailable {
			t.Fatalf("expected Control Available even when transfer role disabled, got %s", o.Result)
		}
	}

	// 5. Advancing virtual clock past TTL transitions observations to ObsUnknown (STALE_OBSERVATION).
	clk.Advance(25 * time.Second)
	snapExp, _ := st.Snapshot("relay-a", nodes)
	for _, o := range snapExp {
		if o.Result != model.ObsUnknown || o.Reason != model.ReasonStaleObservation {
			t.Fatalf("expected expired observation to become Unknown (STALE_OBSERVATION), got %+v", o)
		}
	}

	// 6. Active traffic on relay-a->relay-b refreshes ONLY relay-a->relay-b, never relay-a->exit-a or relay-b->relay-a.
	st.RecordActiveTraffic("relay-a", "relay-b", "192.0.2.12:20000", 20*time.Second, 100, 10)
	snapAct, _ := st.Snapshot("", nodes)
	for _, o := range snapAct {
		if o.Source == "relay-a" && o.Destination == "relay-b" {
			if o.Result != model.ObsAvailable {
				t.Fatalf("expected relay-a->relay-b Available, got %s", o.Result)
			}
		} else if o.Source == "relay-a" && o.Destination == "exit-a" {
			if o.Result != model.ObsUnknown {
				t.Fatalf("active traffic on relay-a->relay-b illegally refreshed relay-a->exit-a: %+v", o)
			}
		}
	}
}

type mockProber struct {
	nodeID  string
	targets []ProbeTarget
	clk     *fakeClock
	delay   time.Duration
	calls   atomic.Int64
	flappy  bool
}

func (m *mockProber) ListTargets() []ProbeTarget { return m.targets }
func (m *mockProber) ProbeEdge(_ context.Context, target ProbeTarget, epoch, seq uint64) ProbeOutcome {
	c := m.calls.Add(1)
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	res := model.ObsAvailable
	if m.flappy && c%2 == 0 {
		res = model.ObsUnreachable
	}
	wireBytes := uint64(180) // typical mTLS control check overhead
	if target.Channel == model.ChannelUDP {
		wireBytes = 36 + 220 // 36B UDP probe + Register/Check control RPC overhead
	}
	return ProbeOutcome{
		Observation: model.LinkObservation{
			Source:                  m.nodeID,
			Destination:             target.Destination,
			Channel:                 target.Channel,
			TargetEndpoint:          target.TargetEndpoint,
			Result:                  res,
			ObservedAt:              m.clk.Now(),
			TTL:                     25 * time.Second,
			RTTMs:                   1.2,
			Sequence:                seq,
			Epoch:                   epoch,
			ReporterNodeID:          m.nodeID,
			UnidirectionalConfirmed: target.Channel == model.ChannelUDP,
		},
		WireBytes: wireBytes,
	}
}
func (m *mockProber) PublishObservation(_ context.Context, _ model.LinkObservation) uint64 {
	return 160 // serialized PublishObservation RPC bytes
}

// TestM06_4_TwentyNode380DirectionsIdleVsActiveScale tests 20 nodes -> 380 directed edges per channel
// with virtual clock, measuring exact probes & bytes at idle vs active, plus coalescing and flap protection.
func TestM06_4_TwentyNode380DirectionsIdleVsActiveScale(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC))
	const N = 20
	nodeIDs := make([]string, N)
	for i := 0; i < N; i++ {
		nodeIDs[i] = fmt.Sprintf("node-%02d", i+1)
	}

	stores := make([]*Store, N)
	scheds := make([]*Scheduler, N)
	for i := 0; i < N; i++ {
		src := nodeIDs[i]
		var targets []ProbeTarget
		for j := 0; j < N; j++ {
			if i == j {
				continue
			}
			dst := nodeIDs[j]
			targets = append(targets,
				ProbeTarget{Destination: dst, Channel: model.ChannelControl, TargetEndpoint: fmt.Sprintf("10.0.0.%d:7443", j+1)},
				ProbeTarget{Destination: dst, Channel: model.ChannelUDP, TargetEndpoint: fmt.Sprintf("10.0.0.%d:51820", j+1), TargetPort: 51820},
			)
		}
		stores[i] = NewStore(clk.Now)
		mp := &mockProber{nodeID: src, targets: targets, clk: clk}
		scheds[i] = NewScheduler(SchedulerConfig{
			LocalNodeID:     src,
			Epoch:           1,
			Enabled:         true,
			Interval:        10 * time.Second,
			TTL:             25 * time.Second,
			MaxConcurrency:  4,
			MinProbeGap:     2 * time.Second,
			ActiveFreshness: 8 * time.Second,
			Now:             clk.Now,
		}, stores[i], mp)
	}

	ctx := context.Background()

	// 1. IDLE FULL SWEEP across all 20 nodes -> must produce exactly 380 Control + 380 UDP = 760 directed probes!
	for i := 0; i < N; i++ {
		scheds[i].RunSweep(ctx)
	}
	var idleCtrl, idleUDP, idleCtrlBytes, idleUDPBytes, idlePubBytes uint64
	for i := 0; i < N; i++ {
		m := scheds[i].Metrics()
		idleCtrl += m.ControlProbesSent
		idleUDP += m.UDPProbesSent
		idleCtrlBytes += m.ControlProbeBytes
		idleUDPBytes += m.UDPProbeBytes
		idlePubBytes += m.PublishBytes
	}
	if idleCtrl != 380 || idleUDP != 380 {
		t.Fatalf("expected 380 control + 380 UDP directed probes for 20 nodes, got ctrl=%d udp=%d", idleCtrl, idleUDP)
	}

	// 2. ACTIVE TRANSFER SWEEP: advance 10s, mark 40 active directed UDP edges (e.g. 20 bidirectional active routes),
	// run another full sweep -> active edges MUST be suppressed while other 340 UDP + 380 Control edges ARE probed!
	clk.Advance(10 * time.Second)
	activePairs := 0
	for i := 0; i < N; i++ {
		next := (i + 1) % N
		prev := (i + N - 1) % N
		stores[i].RecordActiveTraffic(nodeIDs[i], nodeIDs[next], fmt.Sprintf("10.0.0.%d:51820", next+1), 25*time.Second, 1, scheds[i].NextSeq())
		stores[i].RecordActiveTraffic(nodeIDs[i], nodeIDs[prev], fmt.Sprintf("10.0.0.%d:51820", prev+1), 25*time.Second, 1, scheds[i].NextSeq())
		activePairs += 2
	}
	for i := 0; i < N; i++ {
		scheds[i].RunSweep(ctx)
	}

	var totCtrl, totUDP, totSuppressed uint64
	for i := 0; i < N; i++ {
		m := scheds[i].Metrics()
		totCtrl += m.ControlProbesSent
		totUDP += m.UDPProbesSent
		totSuppressed += m.SuppressedByActiveTraffic
	}
	sweep2Ctrl := totCtrl - idleCtrl
	sweep2UDP := totUDP - idleUDP
	if sweep2Ctrl != 380 {
		t.Fatalf("expected 380 control probes in sweep 2, got %d", sweep2Ctrl)
	}
	if int(totSuppressed) != activePairs || int(sweep2UDP) != 380-activePairs {
		t.Fatalf("expected %d suppressed active UDP edges and %d probed UDP edges, got suppressed=%d probed=%d",
			activePairs, 380-activePairs, totSuppressed, sweep2UDP)
	}

	t.Logf("20-node scale (virtual clock): idle_sweep={ctrl=%d (%dB), udp=%d (%dB), pub=%dB} active_sweep={ctrl=%d, udp=%d, suppressed=%d}",
		idleCtrl, idleCtrlBytes, idleUDP, idleUDPBytes, idlePubBytes, sweep2Ctrl, sweep2UDP, totSuppressed)

	// 3. Flapping link & coalescing test (M06.2): 20 rapid back-to-back CheckNow calls within MinProbeGap -> rate limited!
	flapStore := NewStore(clk.Now)
	flapProber := &mockProber{nodeID: "relay-a", clk: clk, delay: 20 * time.Millisecond, flappy: true}
	flapSched := NewScheduler(SchedulerConfig{
		LocalNodeID: "relay-a",
		Enabled:     true,
		MinProbeGap: 2 * time.Second,
		Now:         clk.Now,
	}, flapStore, flapProber)

	tgt := ProbeTarget{Destination: "exit-a", Channel: model.ChannelUDP, TargetEndpoint: "198.51.100.21:51820", TargetPort: 51820}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			flapSched.CheckNow(ctx, tgt)
		}()
	}
	wg.Wait()
	// Immediate rapid retries after completion must also be rate-limited within MinProbeGap!
	for i := 0; i < 10; i++ {
		flapSched.CheckNow(ctx, tgt)
	}
	if flapProber.calls.Load() != 1 {
		t.Fatalf("expected exactly 1 outbound probe across 20 concurrent+rapid calls within MinProbeGap, got %d", flapProber.calls.Load())
	}
	fm := flapSched.Metrics()
	if fm.CoalescedRequests == 0 || fm.RateLimitedSkips == 0 {
		t.Fatalf("expected both coalesced requests and rate-limited skips, got %+v", fm)
	}
}
