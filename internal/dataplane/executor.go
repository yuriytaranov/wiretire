package dataplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"wiretire/internal/awg"
	"wiretire/internal/model"
	"wiretire/internal/probe"
	"wiretire/internal/relay"
	"wiretire/internal/state"
)

// Options configures the integrated node data-plane executor (UDP relays + AmneziaWG Exit TUN).
type Options struct {
	DataDir          string
	NetworkID        string
	GenerationID     string
	NodeID           string
	RelayBindIP      string // IP to bind managed UDP relay listeners on (e.g. "192.0.2.11")
	EnableExit       bool
	ExitInterface    string   // e.g. "awg0"
	ExitListenPort   uint16   // e.g. 24782
	ExitTunnelCIDR   string   // e.g. "10.99.0.1/16" (defaults to 10.99.0.1/16 when EnableExit is true)
	ExitDNSServer    string   // IPv4 DNS advertised to clients ("auto" or Exit TUN IP runs built-in Exit DNS forwarder)
	ExitDNSUpstreams []string // optional upstream resolvers for built-in Exit DNS forwarder
	RelayIdleTimeout time.Duration
	ProbeTracker     *probe.Tracker // optional shared authenticated non-echoing UDP probe tracker (M06)
	ProbeBindPort    uint16         // optional dedicated non-echoing UDP probe port (0 = auto ephemeral)
	Logger           *slog.Logger
	Now              func() time.Time
	// FailPrepare simulates a node unable to prepare hops (for M05.1 / T10 fault injection).
	FailPrepare bool
}

// RelayTrafficInfo reports per-binding bidirectional packet counts for M06 active-traffic edge freshness.
type RelayTrafficInfo struct {
	RouteID      string
	Revision     uint64
	NextNodeID   string
	NextEndpoint string
	PacketsC2N   uint64
	PacketsN2C   uint64
}

type managedRelay struct {
	key        string
	binding    model.Binding
	relay      *relay.Relay
	listenAddr string
}

type activePeer struct {
	peer          model.Peer
	pubKey        awg.Key
	monotonicExp  time.Time // monotonic clock deadline guarding against wall-clock rollback
}

// Executor manages real UDP relay listeners and a real AmneziaWG Exit TUN device on a server node.
// It operates completely independently from the control plane once rules/peers are applied:
// stopping gRPC/Raft or losing quorum does NOT tear down active relays or valid AWG peers,
// while expired peers are removed autonomously by the local watchdog.
type Executor struct {
	opts   Options
	logger *slog.Logger
	nowFn  func() time.Time

	failPrepare atomic.Bool

	mu           sync.Mutex
	relays       map[string]*managedRelay // key: routeID:rev:listenUDP
	exitTun      *awg.Tunnel
	exitDNSFwd   *exitDNSForwarder
	exitPubKey   awg.Key
	peers        map[string]activePeer // key: deviceID:sessionSlot
	probeTracker *probe.Tracker
	probeLis     *probe.Listener
	closed       bool

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// Start creates and starts a Data Plane Executor for this node.
func Start(opts Options) (*Executor, error) {
	if opts.NodeID == "" {
		return nil, errors.New("dataplane NodeID is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.RelayIdleTimeout <= 0 {
		opts.RelayIdleTimeout = 60 * time.Second
	}
	if opts.ExitInterface == "" {
		opts.ExitInterface = "awg0"
	}
	if opts.ExitListenPort == 0 {
		opts.ExitListenPort = 24782
	}
	if opts.EnableExit {
		if opts.ExitTunnelCIDR == "" {
			opts.ExitTunnelCIDR = model.DefaultExitTunnelCIDR
		}
		pfx, dnsIP, err := model.ValidateExitConfig(opts.ExitTunnelCIDR, opts.ExitDNSServer)
		if err != nil {
			return nil, fmt.Errorf("invalid exit configuration: %w", err)
		}
		opts.ExitTunnelCIDR = pfx.String()
		opts.ExitDNSServer = dnsIP.String()
	}

	tracker := opts.ProbeTracker
	if tracker == nil {
		tracker = probe.NewTracker(opts.Now)
	}
	ex := &Executor{
		opts:         opts,
		logger:       opts.Logger,
		nowFn:        opts.Now,
		relays:       make(map[string]*managedRelay),
		peers:        make(map[string]activePeer),
		probeTracker: tracker,
		stopCh:       make(chan struct{}),
	}
	ex.failPrepare.Store(opts.FailPrepare)

	// Start strictly non-echoing authenticated UDP probe sink on RelayBindIP for un-prepared node checks.
	probeIP := opts.RelayBindIP
	if probeIP == "" {
		probeIP = "127.0.0.1"
	}
	if pl, err := probe.StartListener(net.JoinHostPort(probeIP, fmt.Sprintf("%d", opts.ProbeBindPort)), tracker); err == nil {
		ex.probeLis = pl
	} else {
		opts.Logger.Warn("dataplane probe UDP listener failed to bind", "addr", probeIP, "port", opts.ProbeBindPort, "err", err)
	}

	if opts.EnableExit {
		if err := ex.startExitAWG(); err != nil {
			if ex.probeLis != nil {
				_ = ex.probeLis.Close()
			}
			return nil, err
		}
	}

	// Restore last persisted non-expired public dataplane state (relays + peer leases with their
	// original valid_until timestamps) so node restart during control-plane outage preserves active
	// tunnels strictly up to the original lease deadline without ever extending it.
	ex.restoreLocalCache()

	ex.wg.Add(1)
	go ex.expiryLoop()
	return ex, nil
}

type localDataplaneCache struct {
	NetworkID    string          `json:"network_id,omitempty"`
	GenerationID string          `json:"generation_id,omitempty"`
	Relays       []model.Binding `json:"relays,omitempty"`
	Peers        []model.Peer    `json:"peers,omitempty"`
}

func (e *Executor) cachePath() string {
	if e.opts.DataDir == "" {
		return ""
	}
	return filepath.Join(e.opts.DataDir, "dataplane_cache.json")
}

func (e *Executor) saveLocalCacheLocked() {
	p := e.cachePath()
	if p == "" {
		return
	}
	c := localDataplaneCache{
		NetworkID:    e.opts.NetworkID,
		GenerationID: e.opts.GenerationID,
		Relays:       make([]model.Binding, 0, len(e.relays)),
		Peers:        make([]model.Peer, 0, len(e.peers)),
	}
	for _, mr := range e.relays {
		c.Relays = append(c.Relays, mr.binding)
	}
	for _, ap := range e.peers {
		c.Peers = append(c.Peers, ap.peer)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return
	}
	_ = os.MkdirAll(e.opts.DataDir, 0o700)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

func (e *Executor) restoreLocalCache() {
	p := e.cachePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var c localDataplaneCache
	if err := json.Unmarshal(raw, &c); err != nil {
		return
	}
	// Reject stale cache from an older network or generation (M10 T19)!
	if e.opts.NetworkID != "" && c.NetworkID != "" && c.NetworkID != e.opts.NetworkID {
		e.logger.Warn("discarding dataplane_cache.json due to network_id mismatch", "cached", c.NetworkID, "current", e.opts.NetworkID)
		_ = os.Remove(p)
		return
	}
	if e.opts.GenerationID != "" && c.GenerationID != "" && c.GenerationID != e.opts.GenerationID {
		e.logger.Warn("discarding dataplane_cache.json due to generation_id mismatch", "cached", c.GenerationID, "current", e.opts.GenerationID)
		_ = os.Remove(p)
		return
	}
	now := e.nowFn().UTC()
	for _, b := range c.Relays {
		_ = e.EnsureRelayBinding(b)
	}
	for _, peer := range c.Peers {
		if !peer.ValidUntil.IsZero() && !peer.ValidUntil.After(now) {
			continue
		}
		_ = e.UpsertPeer(peer)
	}
}

func (e *Executor) startExitAWG() error {
	priv, err := loadOrCreateAWGExitKey(e.opts.DataDir)
	if err != nil {
		return fmt.Errorf("load/create exit AWG key: %w", err)
	}
	e.exitPubKey = priv.PublicKey()

	tun, err := awg.StartTUN(awg.DeviceConfig{
		InterfaceName:    e.opts.ExitInterface,
		MTU:              awg.DefaultMTU,
		PrivateKey:       priv,
		ListenPort:       e.opts.ExitListenPort,
		Profile:          awg.DefaultProfile(),
		LogLevel:         device.LogLevelError,
		ProbeInterceptor: e.probeTracker.Inspect,
	})
	priv.Zero()
	if err != nil {
		return fmt.Errorf("start exit AWG TUN %s: %w", e.opts.ExitInterface, err)
	}
	e.exitTun = tun

	if e.opts.ExitTunnelCIDR != "" {
		if out, err := exec.Command("ip", "addr", "replace", e.opts.ExitTunnelCIDR, "dev", tun.InterfaceName()).CombinedOutput(); err != nil {
			_ = tun.Close()
			return fmt.Errorf("configure exit TUN IP %s on %s: %v (%s)", e.opts.ExitTunnelCIDR, tun.InterfaceName(), err, strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("ip", "link", "set", tun.InterfaceName(), "up").CombinedOutput(); err != nil {
			_ = tun.Close()
			return fmt.Errorf("bring up exit TUN %s: %v (%s)", tun.InterfaceName(), err, strings.TrimSpace(string(out)))
		}

		// When --exit-dns points to the Exit's own TUN IP (or "auto"), run the built-in Exit DNS forwarder
		// directly on <exitTunIP>:53 so standard DNS works out of the box without any temporary scripts!
		if pfx, dnsIP, verr := model.ValidateExitConfig(e.opts.ExitTunnelCIDR, e.opts.ExitDNSServer); verr == nil && dnsIP == pfx.Addr() {
			fwd, ferr := startExitDNSForwarder(pfx.Addr(), pfx, e.opts.ExitDNSUpstreams, e.logger)
			if ferr != nil {
				_ = tun.Close()
				return fmt.Errorf("start built-in exit DNS forwarder: %w", ferr)
			}
			e.exitDNSFwd = fwd
		}
	}

	e.logger.Info("dataplane exit AWG started",
		"node_id", e.opts.NodeID,
		"interface", tun.InterfaceName(),
		"listen_port", e.opts.ExitListenPort,
		"cidr", e.opts.ExitTunnelCIDR,
		"exit_dns", e.opts.ExitDNSServer,
		"builtin_dns_forwarder", e.exitDNSFwd != nil,
	)
	return nil
}

func loadOrCreateAWGExitKey(dataDir string) (awg.Key, error) {
	if dataDir == "" {
		return awg.GeneratePrivateKey()
	}
	keyPath := filepath.Join(dataDir, "awg_exit.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		return awg.ParseKeyBase64(strings.TrimSpace(string(raw)))
	}
	priv, err := awg.GeneratePrivateKey()
	if err != nil {
		return awg.Key{}, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return awg.Key{}, err
	}
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(priv.Base64()+"\n"), 0o600); err != nil {
		return awg.Key{}, err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		_ = os.Remove(tmp)
		return awg.Key{}, err
	}
	return priv, nil
}

// ExitInfo returns public Exit metadata safe to advertise in Raft (NEVER private keys).
func (e *Executor) ExitInfo() (pubKey string, listenPort uint16, dnsServer string) {
	if e.exitPubKey.IsZero() {
		return "", 0, ""
	}
	return e.exitPubKey.Base64(), e.opts.ExitListenPort, e.opts.ExitDNSServer
}

// ExitTunnelCIDR returns the configured Exit TUN IPv4 CIDR (e.g. "10.199.0.1/16") when Exit is active.
func (e *Executor) ExitTunnelCIDR() string {
	if e.exitPubKey.IsZero() {
		return ""
	}
	return e.opts.ExitTunnelCIDR
}

// ProbeTracker returns the node's authenticated non-echoing UDP probe tracker.
func (e *Executor) ProbeTracker() *probe.Tracker {
	return e.probeTracker
}

// ProbeUDPPort returns the bound UDP port of the node's non-echoing probe listener (0 if unavailable).
func (e *Executor) ProbeUDPPort() uint16 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.probeLis == nil {
		return 0
	}
	return e.probeLis.Port()
}

// RelayBindIP returns the configured bind IP for outbound UDP probes and relay listeners.
func (e *Executor) RelayBindIP() string {
	return e.opts.RelayBindIP
}

// RelayTrafficSnapshot returns current packet counts on every active managed relay binding.
func (e *Executor) RelayTrafficSnapshot() []RelayTrafficInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]RelayTrafficInfo, 0, len(e.relays))
	for _, mr := range e.relays {
		st := mr.relay.Stats()
		out = append(out, RelayTrafficInfo{
			RouteID:      mr.binding.RouteID,
			Revision:     mr.binding.Revision,
			NextNodeID:   mr.binding.NextNodeID,
			NextEndpoint: mr.binding.NextEndpoint,
			PacketsC2N:   st.PacketsClientToNext,
			PacketsN2C:   st.PacketsNextToClient,
		})
	}
	return out
}

func (e *Executor) SetFailPrepare(fail bool) {
	e.failPrepare.Store(fail)
}

func bindingKey(b model.Binding) string {
	return fmt.Sprintf("%s:%d:%d", b.RouteID, b.Revision, b.ListenUDP)
}

// PrepareHop prepares either an "exit" or "relay" hop on this node.
func (e *Executor) PrepareHop(role string, b model.Binding) error {
	if e.failPrepare.Load() {
		return errors.New("node prepare intentionally failed (fault injection)")
	}
	switch role {
	case "exit":
		e.mu.Lock()
		hasExit := e.exitTun != nil
		e.mu.Unlock()
		if !hasExit {
			return fmt.Errorf("node %q does not have an active Exit AWG interface", e.opts.NodeID)
		}
		return nil
	case "relay":
		return e.EnsureRelayBinding(b)
	default:
		return fmt.Errorf("unknown prepare role %q", role)
	}
}

// EnsureRelayBinding idempotently starts a fixed UDP relay for b without duplicating listeners.
func (e *Executor) EnsureRelayBinding(b model.Binding) error {
	if b.ListenUDP == 0 || b.NextEndpoint == "" {
		return errors.New("binding listen_udp and next_endpoint are required")
	}
	key := bindingKey(b)

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("dataplane executor is closed")
	}
	if existing, ok := e.relays[key]; ok {
		if existing.binding.NextEndpoint == b.NextEndpoint {
			return nil
		}
		_ = existing.relay.Close()
		delete(e.relays, key)
	}

	bindIP := e.opts.RelayBindIP
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	listenAddr := net.JoinHostPort(bindIP, fmt.Sprintf("%d", b.ListenUDP))
	r, err := relay.Start(relay.Config{
		ListenAddr:       listenAddr,
		NextAddr:         b.NextEndpoint,
		IdleTimeout:      e.opts.RelayIdleTimeout,
		ProbeInterceptor: e.probeTracker.Inspect,
	})
	if err != nil {
		return fmt.Errorf("start relay %s -> %s: %w", listenAddr, b.NextEndpoint, err)
	}
	e.relays[key] = &managedRelay{
		key:        key,
		binding:    b,
		relay:      r,
		listenAddr: listenAddr,
	}
	e.saveLocalCacheLocked()
	e.logger.Info("dataplane relay binding active",
		"node_id", e.opts.NodeID,
		"route_id", b.RouteID,
		"revision", b.Revision,
		"listen", listenAddr,
		"next", b.NextEndpoint,
	)
	return nil
}

// ActiveRelayCount returns the number of currently active managed relay listeners.
func (e *Executor) ActiveRelayCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.relays)
}

// ActiveMappingsCount returns the sum of active client UDP mappings across all managed relays.
func (e *Executor) ActiveMappingsCount() int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	var total int64
	for _, mr := range e.relays {
		total += mr.relay.Stats().ActiveMappings
	}
	return total
}

// ActivePeerCount returns the number of currently installed AWG peers on this Exit node.
func (e *Executor) ActivePeerCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.peers)
}

// UpsertPeer installs or updates an authorized AWG peer on the local Exit TUN.
func (e *Executor) UpsertPeer(peer model.Peer) error {
	if !peer.TunnelAddress.IsValid() || peer.PublicAWGKey == "" {
		return errors.New("peer tunnel_address and public_awg_key are required")
	}
	now := e.nowFn().UTC()
	if !peer.ValidUntil.IsZero() && !peer.ValidUntil.After(now) {
		return errors.New("peer valid_until is already expired")
	}
	pub, err := awg.ParseKeyBase64(peer.PublicAWGKey)
	if err != nil {
		return fmt.Errorf("parse peer AWG public key: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.exitTun == nil {
		return fmt.Errorf("node %q is not running an Exit AWG interface", e.opts.NodeID)
	}

	pKey := peer.DeviceID + ":" + peer.SessionSlot
	if existing, exists := e.peers[pKey]; exists &&
		existing.pubKey == pub &&
		existing.peer.TunnelAddress == peer.TunnelAddress &&
		existing.peer.ValidUntil.Equal(peer.ValidUntil) {
		return nil
	}
	// If slot previously held a different public key, remove the old key first.
	if old, exists := e.peers[pKey]; exists && old.pubKey != pub {
		_ = e.exitTun.UpdatePeer(awg.PeerConfig{PublicKey: old.pubKey, Remove: true})
	}

	pfx := netip.PrefixFrom(peer.TunnelAddress.Unmap(), 32)
	if err := e.exitTun.UpdatePeer(awg.PeerConfig{
		PublicKey:  pub,
		AllowedIPs: []netip.Prefix{pfx},
	}); err != nil {
		return fmt.Errorf("install AWG peer %s/%s: %w", peer.DeviceID, peer.SessionSlot, err)
	}

	var monoExp time.Time
	if !peer.ValidUntil.IsZero() {
		rem := peer.ValidUntil.Sub(now)
		monoExp = time.Now().Add(rem)
	}
	e.peers[pKey] = activePeer{
		peer:         peer,
		pubKey:       pub,
		monotonicExp: monoExp,
	}
	e.saveLocalCacheLocked()
	return nil
}

// RemovePeer removes a specific (device_id, session_slot) AWG peer from the local Exit TUN.
func (e *Executor) RemovePeer(deviceID, sessionSlot string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	pKey := deviceID + ":" + sessionSlot
	ap, exists := e.peers[pKey]
	if !exists {
		return nil
	}
	delete(e.peers, pKey)
	e.saveLocalCacheLocked()
	if e.exitTun != nil {
		return e.exitTun.UpdatePeer(awg.PeerConfig{PublicKey: ap.pubKey, Remove: true})
	}
	return nil
}

// RevokeDevicePeers implements control.PeerRevoker, immediately removing ALL AWG peers
// belonging to deviceID across all session slots on this Exit node.
func (e *Executor) RevokeDevicePeers(_ context.Context, deviceID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var toRemove []string
	for k, ap := range e.peers {
		if ap.peer.DeviceID == deviceID {
			toRemove = append(toRemove, k)
			if e.exitTun != nil {
				_ = e.exitTun.UpdatePeer(awg.PeerConfig{PublicKey: ap.pubKey, Remove: true})
			}
		}
	}
	for _, k := range toRemove {
		delete(e.peers, k)
	}
	if len(toRemove) > 0 {
		e.saveLocalCacheLocked()
		e.logger.Info("dataplane revoked device AWG peers", "node_id", e.opts.NodeID, "device_id", deviceID, "count", len(toRemove))
	}
	return nil
}

// ReconcileState converges local UDP relay listeners and Exit AWG peers to match committed Raft state.
// Called on startup/restart and on every replicated state change.
func (e *Executor) ReconcileState(st state.State) {
	// If Raft has not yet replayed/synced committed state after a node restart without quorum,
	// do not wipe locally cached valid bindings/peers; expiryLoop still enforces valid_until.
	if st.Network.ConfigRevision == 0 && len(st.Nodes) == 0 && len(st.Routes) == 0 {
		return
	}
	e.mu.Lock()
	if st.Network.NetworkID != "" {
		e.opts.NetworkID = st.Network.NetworkID
	}
	if st.Network.GenerationID != "" {
		e.opts.GenerationID = st.Network.GenerationID
	}
	e.mu.Unlock()
	now := e.nowFn().UTC()

	// 1. Reconcile relay bindings for this node:
	// - Proactively ensure bindings for Ready and Published revisions (idempotent across restarts).
	// - Keep bindings alive for Preparing revisions (started strictly backwards by PrepareHop).
	// - Close bindings for rolled-back (Saved), Retired, or deleted routes.
	ensureRelays := make(map[string]model.Binding)
	keepRelays := make(map[string]bool)
	for _, route := range st.Routes {
		for _, rev := range route.Revisions {
			if rev.State != model.RevPreparing && rev.State != model.RevReady && rev.State != model.RevPublished {
				continue
			}
			for _, b := range rev.Links {
				if b.NodeID != e.opts.NodeID {
					continue
				}
				k := bindingKey(b)
				keepRelays[k] = true
				if rev.State == model.RevReady || rev.State == model.RevPublished {
					ensureRelays[k] = b
				}
			}
		}
	}

	// Ensure all Ready/Published relay listeners exist.
	for _, b := range ensureRelays {
		if err := e.EnsureRelayBinding(b); err != nil {
			e.logger.Warn("reconcile relay binding failed", "route_id", b.RouteID, "rev", b.Revision, "port", b.ListenUDP, "err", err)
		}
	}

	// Stop obsolete relay listeners (rolled-back Saved, Retired, or deleted routes).
	e.mu.Lock()
	var staleRelays []*managedRelay
	for k, mr := range e.relays {
		if !keepRelays[k] {
			staleRelays = append(staleRelays, mr)
			delete(e.relays, k)
		}
	}
	e.mu.Unlock()
	for _, mr := range staleRelays {
		_ = mr.relay.Close()
		e.logger.Info("dataplane closed obsolete relay binding", "node_id", e.opts.NodeID, "key", mr.key)
	}

	// 2. Reconcile Exit AWG peers for this node (only active devices with non-expired grants).
	e.mu.Lock()
	hasExit := e.exitTun != nil
	e.mu.Unlock()
	if !hasExit {
		return
	}

	desiredPeers := make(map[string]model.Peer)
	for _, peer := range st.Peers {
		if peer.ExitID != e.opts.NodeID {
			continue
		}
		dev, ok := st.Devices[peer.DeviceID]
		if !ok || dev.State != model.DeviceActive {
			continue
		}
		if !peer.ValidUntil.IsZero() && !peer.ValidUntil.After(now) {
			continue
		}
		desiredPeers[peer.DeviceID+":"+peer.SessionSlot] = peer
	}

	for _, peer := range desiredPeers {
		_ = e.UpsertPeer(peer)
	}

	// Remove peers no longer present, revoked, or expired.
	e.mu.Lock()
	var removeKeys []string
	for k, ap := range e.peers {
		if _, wanted := desiredPeers[k]; !wanted {
			removeKeys = append(removeKeys, k)
			if e.exitTun != nil {
				_ = e.exitTun.UpdatePeer(awg.PeerConfig{PublicKey: ap.pubKey, Remove: true})
			}
		}
	}
	for _, k := range removeKeys {
		delete(e.peers, k)
	}
	e.saveLocalCacheLocked()
	e.mu.Unlock()
}

// expiryLoop autonomously removes expired Exit AWG peers even when the control plane is offline
// and enforces monotonic deadline tracking so wall-clock rollbacks cannot extend expired access.
func (e *Executor) expiryLoop() {
	defer e.wg.Done()
	t := time.NewTicker(300 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-t.C:
			e.evictExpiredPeers()
		}
	}
}

func (e *Executor) evictExpiredPeers() {
	wallNow := e.nowFn().UTC()
	monoNow := time.Now()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.exitTun == nil {
		return
	}
	evicted := false
	for k, ap := range e.peers {
		wallExpired := !ap.peer.ValidUntil.IsZero() && !ap.peer.ValidUntil.After(wallNow)
		monoExpired := !ap.monotonicExp.IsZero() && !ap.monotonicExp.After(monoNow)
		if wallExpired || monoExpired {
			_ = e.exitTun.UpdatePeer(awg.PeerConfig{PublicKey: ap.pubKey, Remove: true})
			delete(e.peers, k)
			evicted = true
			e.logger.Info("dataplane evicted expired AWG peer autonomously",
				"node_id", e.opts.NodeID,
				"device_id", ap.peer.DeviceID,
				"session_slot", ap.peer.SessionSlot,
			)
		}
	}
	if evicted {
		e.saveLocalCacheLocked()
	}
}

// Close shuts down all managed relay listeners, the Exit AWG TUN device, and the expiry watchdog.
func (e *Executor) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	close(e.stopCh)
	relays := make([]*managedRelay, 0, len(e.relays))
	for k, mr := range e.relays {
		relays = append(relays, mr)
		delete(e.relays, k)
	}
	tun := e.exitTun
	e.exitTun = nil
	dnsFwd := e.exitDNSFwd
	e.exitDNSFwd = nil
	pl := e.probeLis
	e.probeLis = nil
	e.mu.Unlock()

	for _, mr := range relays {
		_ = mr.relay.Close()
	}
	if dnsFwd != nil {
		_ = dnsFwd.Close()
	}
	if tun != nil {
		_ = tun.Close()
	}
	if pl != nil {
		_ = pl.Close()
	}
	e.wg.Wait()
	return nil
}
