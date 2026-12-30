package clientcore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/control"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/socks5"
	"wiretire/internal/sysvpn"
)

// TunnelHandle abstracts a running userspace AmneziaWG tunnel (default: *awg.Tunnel via awg.StartNetstack).
type TunnelHandle interface {
	Dialer() socks5.TunnelDialer
	Verify(ctx context.Context, dnsServer, verifyURL string) (egressIP string, err error)
	Close() error
}

type realAWGTunnel struct {
	tun *awg.Tunnel
}

func (r *realAWGTunnel) Dialer() socks5.TunnelDialer { return r.tun.Net() }

func (r *realAWGTunnel) Verify(ctx context.Context, dnsServer, verifyURL string) (string, error) {
	tnet := r.tun.Net()
	if tnet == nil {
		return "", errors.New("netstack tunnel not initialized")
	}
	if verifyURL != "" {
		return verifyHTTPInTunnel(ctx, tnet, verifyURL)
	}
	if dnsServer != "" {
		if err := probeDNSInTunnel(ctx, tnet, dnsServer, "echo.lab.test"); err != nil {
			return "", err
		}
		return "", nil
	}
	return "", nil
}

func (r *realAWGTunnel) Close() error { return r.tun.Close() }

// TunnelFactory creates an isolated userspace AWG tunnel for one route session.
type TunnelFactory func(ctx context.Context, cfg awg.DeviceConfig) (TunnelHandle, error)

func defaultTunnelFactory(_ context.Context, cfg awg.DeviceConfig) (TunnelHandle, error) {
	t, err := awg.StartNetstack(cfg)
	if err != nil {
		return nil, err
	}
	return &realAWGTunnel{tun: t}, nil
}

// Options configures the shared WireTire Client Core.
type Options struct {
	ConfigDir            string
	EndpointOverride     string
	AllowedRemoteEntries []string
	SysHelperSocket      string            // optional Linux privileged helper Unix socket for System VPN + marked underlay sockets (M09)
	SysController        sysvpn.Controller // optional in-process privileged System VPN controller (macOS/Windows/Linux system service)
	CrashAfterStage      string            // test-only T18 fault injection: exit(98) after stage (killswitch|tun|routes|dns|replace)
	HealthCheckInterval  time.Duration
	BaseRetryDelay       time.Duration
	MaxRetryDelay        time.Duration
	DialTimeout          time.Duration
	TunnelFactory        TunnelFactory
	Now                  func() time.Time
	Logger               *slog.Logger
	SkipAutostart        bool
}

type routeSession struct {
	routeID          string
	generation       uint64
	manualDisconnect bool

	mode           RunMode
	desiredState   DesiredState
	pinnedRevision uint64
	socksPort      uint16
	verifyURL      string
	verifyDNSName  string

	vpnState              VPNState
	trafficBlocked        bool
	blockReason           string
	systemTUN             string
	entryEndpoint         string
	tunnelAddress         string
	dnsServer             string
	exitID                string
	exitPubKey            string
	leaseIssuedAt         time.Time
	leaseValidUntil       time.Time
	leaseRenewalCount     int
	leaseCompletedPeriods int
	verifiedExit          *VerifiedExit
	observedAt            time.Time
	lastErrReason         model.UIReason
	lastErr               string
	retryCount            int

	tun        TunnelHandle
	markedBind *awg.MarkedUDPBind
	socks      *socks5.Server
	cancelRun  context.CancelFunc
	runDone    chan struct{}
}

// Core is the single stateful owner of remote control-plane watches and local route sessions (M07/M08/M09).
type Core struct {
	opts      Options
	logger    *slog.Logger
	nowFn     func() time.Time
	tunFact   TunnelFactory
	prof      control.ClientProfile
	endpoint  string
	runID     string
	sysHelper sysvpn.Controller

	mu            sync.RWMutex
	localCfg      localConfigFile
	ctrlState     ControlState
	ctrlObsAt     time.Time
	ctrlLastErr   string
	configRev     uint64
	routes        map[string]*pb.Route
	nodes         map[string]*pb.Node
	observations  []*pb.LinkObservation
	sessions      map[string]*routeSession
	sysGen          uint64
	helperStatus    sysvpn.HelperStatus
	underlayIface   string
	underlayGateway string
	entryIPHealth   map[string]entryIPRecord
	entryNodeHealth map[string]entryNodeRecord
	lastWakeAt      time.Time
	retryWakeCh     chan struct{}
	closed          bool

	ccMu sync.Mutex
	cc   *grpc.ClientConn

	subMu     sync.Mutex
	nextSubID uint64
	subs      map[uint64]chan CoreSnapshot

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Open initializes the Client Core from ConfigDir, starts the control-plane watch loop,
// and launches any bindings configured with Autostart=true.
func Open(opts Options) (*Core, error) {
	if opts.ConfigDir == "" {
		return nil, errors.New("config-dir is required")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.HealthCheckInterval <= 0 {
		opts.HealthCheckInterval = 4 * time.Second
	}
	if opts.BaseRetryDelay <= 0 {
		opts.BaseRetryDelay = 1 * time.Second
	}
	if opts.MaxRetryDelay <= 0 {
		opts.MaxRetryDelay = 15 * time.Second
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 4 * time.Second
	}
	if opts.TunnelFactory == nil {
		opts.TunnelFactory = defaultTunnelFactory
	}

	prof, err := control.LoadClientProfile(opts.ConfigDir)
	if err != nil {
		return nil, fmt.Errorf("load client profile: %w", err)
	}
	ep := prof.Endpoint
	if opts.EndpointOverride != "" {
		ep = opts.EndpointOverride
	}

	localCfg, err := loadLocalConfig(opts.ConfigDir, prof.DeviceID)
	if err != nil {
		return nil, err
	}
	if len(opts.AllowedRemoteEntries) > 0 {
		localCfg.AllowedRemoteEntries = append([]string(nil), opts.AllowedRemoteEntries...)
		_ = saveLocalConfig(opts.ConfigDir, localCfg)
	}
	candidates := prof.CandidateEndpoints(opts.EndpointOverride)
	anyAllowed := false
	for _, cand := range candidates {
		if isAllowedRemoteEndpoint(cand, localCfg.AllowedRemoteEntries) {
			anyAllowed = true
			if !isAllowedRemoteEndpoint(ep, localCfg.AllowedRemoteEntries) {
				ep = cand
			}
			break
		}
	}
	if !anyAllowed {
		return nil, fmt.Errorf("control endpoint %q is not in allowed_remote_entries %v", ep, localCfg.AllowedRemoteEntries)
	}

	var runIDBytes [6]byte
	_, _ = rand.Read(runIDBytes[:])
	runID := "run-" + hex.EncodeToString(runIDBytes[:])

	var helperCli sysvpn.Controller
	if opts.SysController != nil {
		helperCli = opts.SysController
	} else if opts.SysHelperSocket != "" {
		helperCli = sysvpn.NewClient(opts.SysHelperSocket)
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Core{
		opts:         opts,
		logger:       opts.Logger,
		nowFn:        opts.Now,
		tunFact:      opts.TunnelFactory,
		prof:         prof,
		endpoint:     ep,
		runID:        runID,
		sysHelper:    helperCli,
		localCfg:     localCfg,
		ctrlState:    ControlConnecting,
		ctrlObsAt:    opts.Now().UTC(),
		routes:       make(map[string]*pb.Route),
		nodes:        make(map[string]*pb.Node),
		sessions:     make(map[string]*routeSession),
		subs:         make(map[uint64]chan CoreSnapshot),
		retryWakeCh:  make(chan struct{}),
		sysGen:       1,
		ctx:          ctx,
		cancel:       cancel,
	}

	if helperCli != nil {
		hCtx, hCancel := context.WithTimeout(ctx, 2*time.Second)
		if hst, herr := helperCli.Health(hCtx); herr == nil {
			c.helperStatus = hst
			c.underlayIface = hst.UnderlayInterface
			c.underlayGateway = hst.UnderlayGateway
			if hst.Generation >= c.sysGen {
				c.sysGen = hst.Generation + 1
			}
		}
		hCancel()
	}

	// Best-effort initial synchronous sync so routes & nodes are immediately available.
	syncCtx, syncCancel := context.WithTimeout(ctx, 5*time.Second)
	_ = c.refreshRemoteState(syncCtx)
	syncCancel()

	c.wg.Add(2)
	go c.controlWatchLoop()
	go c.sleepWakeWatchLoop()

	if helperCli != nil {
		c.wg.Add(1)
		go c.underlayWatchLoop()
	}

	if !opts.SkipAutostart {
		c.RunAutostarts()
	}

	return c, nil
}

// RunAutostarts launches all local bindings marked autostart=true (and any persisted desired system VPN after crash recovery) independently.
func (c *Core) RunAutostarts() {
	c.mu.RLock()
	bindings := sortedBindings(c.localCfg.Bindings)
	autoModes := make(map[string]RunMode, len(c.localCfg.AutostartModes))
	for k, v := range c.localCfg.AutostartModes {
		autoModes[k] = v
	}
	desiredSys := c.localCfg.DesiredSystemRouteID
	ctrlOnline := c.ctrlState == ControlConnected
	existingRoutes := make(map[string]bool, len(c.routes))
	for id := range c.routes {
		existingRoutes[id] = true
	}
	c.mu.RUnlock()

	for _, b := range bindings {
		if ctrlOnline && !existingRoutes[b.RouteID] {
			continue
		}
		shouldStart := b.Autostart || (desiredSys != "" && b.RouteID == desiredSys && b.Mode == model.ModeSystem)
		if !shouldStart {
			continue
		}
		mode := RunMode(b.Mode)
		if mode == "" || mode == ModeOff {
			if am := autoModes[b.RouteID]; am == ModeSystem || am == ModeSOCKS5 {
				mode = am
			} else if b.SocksPort > 0 {
				mode = ModeSOCKS5
			} else {
				mode = ModeVerify
			}
		}
		req := ConnectRequest{
			RouteRef:  b.RouteID,
			Revision:  b.PinnedRevision,
			Mode:      mode,
			SocksPort: b.SocksPort,
			Replace:   mode == ModeSystem, // allow crash-recovery takeover
		}
		// Run each autostart independently so a LOCAL_PORT_IN_USE error on one route NEVER blocks others!
		if _, err := c.Connect(c.ctx, req); err != nil {
			c.logger.Warn("autostart route failed (isolated to this route)", "route_id", b.RouteID, "err", err)
		}
	}
}

func (c *Core) getConn() (*grpc.ClientConn, error) {
	c.ccMu.Lock()
	defer c.ccMu.Unlock()
	if c.cc != nil {
		return c.cc, nil
	}
	var dialFn func(context.Context, string) (net.Conn, error)
	if c.sysHelper != nil {
		dialFn = c.dialControlUnderlay
	}
	c.mu.RLock()
	allowed := append([]string(nil), c.localCfg.AllowedRemoteEntries...)
	c.mu.RUnlock()
	cc, _, err := control.DialClientDirAllowedWithDialer(c.opts.ConfigDir, c.opts.EndpointOverride, allowed, c.nowFn, dialFn)
	if err != nil {
		return nil, err
	}
	c.cc = cc
	return cc, nil
}

func (c *Core) resetConn() {
	c.resetConnIf(nil)
}

func (c *Core) resetConnIf(target *grpc.ClientConn) {
	c.ccMu.Lock()
	if c.cc != nil && (target == nil || c.cc == target) {
		_ = c.cc.Close()
		c.cc = nil
	}
	c.ccMu.Unlock()
}

func (c *Core) reloadCachedProfile() {
	updated, err := control.LoadClientProfile(c.opts.ConfigDir)
	if err != nil {
		return
	}
	c.mu.Lock()
	c.prof = updated
	if c.opts.EndpointOverride == "" && updated.Endpoint != "" && isAllowedRemoteEndpoint(updated.Endpoint, c.localCfg.AllowedRemoteEntries) {
		c.endpoint = updated.Endpoint
	}
	c.mu.Unlock()
}

func (c *Core) refreshRemoteState(ctx context.Context) error {
	cc, err := c.getConn()
	if err != nil {
		c.setControlError(err)
		return err
	}

	rResp, err := pb.NewRoutesServiceClient(cc).ListRoutes(ctx, &pb.ListRoutesRequest{})
	if err != nil {
		c.setControlError(err)
		if ctx.Err() == nil && shouldResetControlConn(err) {
			c.resetConnIf(cc)
		}
		return err
	}
	gResp, err := pb.NewTopologyServiceClient(cc).GetGraph(ctx, &pb.GetGraphRequest{})
	if err != nil {
		c.setControlError(err)
		if ctx.Err() == nil && shouldResetControlConn(err) {
			c.resetConnIf(cc)
		}
		return err
	}

	c.mu.Lock()
	c.ctrlState = ControlConnected
	c.ctrlObsAt = c.nowFn().UTC()
	c.ctrlLastErr = ""
	if rResp.GetMeta() != nil {
		c.configRev = rResp.GetMeta().GetConfigRevision()
		if rResp.GetMeta().GetStale() {
			c.ctrlState = ControlDegraded
		}
	}
	c.routes = make(map[string]*pb.Route, len(rResp.GetRoutes()))
	for _, r := range rResp.GetRoutes() {
		c.routes[r.GetRouteId()] = r
	}
	// Prune non-connected local bindings/sessions for routes that were deleted from the control plane.
	cfgChanged := false
	var purgeCancels []context.CancelFunc
	for id := range c.localCfg.Bindings {
		if _, exists := c.routes[id]; exists {
			continue
		}
		if sess, ok := c.sessions[id]; ok && sess.vpnState == VPNConnected {
			continue
		}
		if sess, ok := c.sessions[id]; ok && sess.cancelRun != nil {
			purgeCancels = append(purgeCancels, sess.cancelRun)
		}
		delete(c.localCfg.Bindings, id)
		delete(c.localCfg.AutostartModes, id)
		delete(c.sessions, id)
		if c.localCfg.DesiredSystemRouteID == id {
			c.localCfg.DesiredSystemRouteID = ""
		}
		if c.localCfg.PrimarySystemRouteID == id {
			c.localCfg.PrimarySystemRouteID = ""
		}
		cfgChanged = true
	}
	for id, sess := range c.sessions {
		if _, exists := c.routes[id]; !exists && sess.vpnState != VPNConnected {
			if sess.cancelRun != nil {
				purgeCancels = append(purgeCancels, sess.cancelRun)
			}
			delete(c.sessions, id)
		}
	}
	if cfgChanged {
		_ = saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	}
	c.nodes = make(map[string]*pb.Node, len(gResp.GetNodes()))
	for _, n := range gResp.GetNodes() {
		c.nodes[n.GetNodeId()] = n
	}
	c.observations = append([]*pb.LinkObservation(nil), gResp.GetObservations()...)
	c.mu.Unlock()

	if control.SyncProfileEndpoints(c.opts.ConfigDir, gResp.GetNodes()) {
		c.reloadCachedProfile()
	}

	for _, cancelFn := range purgeCancels {
		cancelFn()
	}

	c.broadcastSnapshot()
	return nil
}

func (c *Core) setControlError(err error) {
	c.mu.Lock()
	c.ctrlObsAt = c.nowFn().UTC()
	c.ctrlLastErr = err.Error()
	if status.Code(err) == codes.Unauthenticated && strings.Contains(err.Error(), string(model.ReasonDeviceRevoked)) {
		c.ctrlState = ControlRevoked
	} else {
		c.ctrlState = ControlUnreachable
	}
	c.mu.Unlock()
	c.broadcastSnapshot()
}

// controlWatchLoop maintains TopologyService.WatchChanges with automatic reconnect and snapshot resync.
// Control-plane outages NEVER tear down live, lease-valid VPN sessions (M07.3)!
func (c *Core) controlWatchLoop() {
	defer c.wg.Done()
	var obsCursor uint64
	backoff := 500 * time.Millisecond

	for {
		if c.ctx.Err() != nil {
			return
		}
		cc, err := c.getConn()
		if err != nil {
			c.setControlError(err)
			if !sleepCtx(c.ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 5*time.Second)
			continue
		}

		stream, err := pb.NewTopologyServiceClient(cc).WatchChanges(c.ctx, &pb.WatchChangesRequest{
			ObservationCursor: obsCursor,
		})
		if err != nil {
			c.setControlError(err)
			c.resetConnIf(cc)
			if !c.sleepRetry(c.ctx, backoff, false) {
				return
			}
			backoff = min(backoff*2, 5*time.Second)
			continue
		}

		backoff = 500 * time.Millisecond
		for {
			ev, rerr := stream.Recv()
			if rerr != nil {
				if c.ctx.Err() != nil {
					return
				}
				c.setControlError(rerr)
				if status.Code(rerr) == codes.Unauthenticated && strings.Contains(rerr.Error(), string(model.ReasonDeviceRevoked)) {
					c.stopAllSessionsOnRevocation()
					return
				}
				c.resetConnIf(cc)
				break
			}

			c.applyWatchEvent(ev)
			if ev.GetNextObservationCursor() > 0 {
				obsCursor = ev.GetNextObservationCursor()
			}
		}

		if !c.sleepRetry(c.ctx, backoff, false) {
			return
		}
		backoff = min(backoff*2, 5*time.Second)
	}
}

func (c *Core) applyWatchEvent(ev *pb.WatchChangesEvent) {
	c.mu.Lock()
	c.ctrlState = ControlConnected
	c.ctrlObsAt = c.nowFn().UTC()
	c.ctrlLastErr = ""
	if ev.GetMeta() != nil {
		c.configRev = ev.GetMeta().GetConfigRevision()
		if ev.GetMeta().GetStale() {
			c.ctrlState = ControlDegraded
		}
	}
	if ev.GetFullSnapshot() {
		c.routes = make(map[string]*pb.Route, len(ev.GetRoutes()))
		for _, r := range ev.GetRoutes() {
			c.routes[r.GetRouteId()] = r
		}
		if len(ev.GetNodes()) > 0 {
			c.nodes = make(map[string]*pb.Node, len(ev.GetNodes()))
			for _, n := range ev.GetNodes() {
				c.nodes[n.GetNodeId()] = n
			}
			nodesCopy := append([]*pb.Node(nil), ev.GetNodes()...)
			go func() {
				if control.SyncProfileEndpoints(c.opts.ConfigDir, nodesCopy) {
					c.reloadCachedProfile()
				}
			}()
		}
		c.observations = append([]*pb.LinkObservation(nil), ev.GetObservations()...)
	} else {
		// Merge incremental observation deltas by directed key.
		byKey := make(map[string]*pb.LinkObservation, len(c.observations)+len(ev.GetObservations()))
		for _, o := range c.observations {
			byKey[pbObsKey(o)] = o
		}
		for _, o := range ev.GetObservations() {
			byKey[pbObsKey(o)] = o
		}
		merged := make([]*pb.LinkObservation, 0, len(byKey))
		for _, o := range byKey {
			merged = append(merged, o)
		}
		c.observations = merged
	}
	c.mu.Unlock()
	c.broadcastSnapshot()
}

func (c *Core) stopAllSessionsOnRevocation() {
	c.mu.Lock()
	ids := make([]string, 0, len(c.sessions))
	for id := range c.sessions {
		ids = append(ids, id)
	}
	c.mu.Unlock()

	for _, id := range ids {
		c.mu.Lock()
		sess := c.sessions[id]
		isSystem := sess != nil && sess.mode == ModeSystem
		if sess != nil {
			sess.generation++
			sess.manualDisconnect = true
			if sess.cancelRun != nil {
				sess.cancelRun()
			}
			c.closeSessionHandlesLocked(sess)
			sess.vpnState = VPNAuthRequired
			sess.lastErrReason = model.ReasonDeviceRevoked
			sess.lastErr = "device has been revoked"
			if isSystem {
				sess.trafficBlocked = true
				sess.blockReason = "device_revoked"
			}
			sess.observedAt = c.nowFn().UTC()
		}
		c.mu.Unlock()
		if isSystem && c.sysHelper != nil {
			bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
			if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
				RunID: c.runID, Generation: c.helperGen(), Takeover: true, BlockReason: "device_revoked",
			}); berr == nil {
				c.updateHelperStatus(bst)
			}
			bCancel()
		}
	}
	c.broadcastSnapshot()
}

// --- Public Client Core API (docs/contracts.md) ---

func (c *Core) SetAllowedRemoteEntries(entries []string) error {
	c.mu.Lock()
	c.localCfg.AllowedRemoteEntries = append([]string(nil), entries...)
	err := saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	c.mu.Unlock()
	c.broadcastSnapshot()
	return err
}

func (c *Core) SetDevicePolicy(policy model.AndroidPolicy) error {
	policy.DeviceID = c.prof.DeviceID
	switch policy.Mode {
	case model.AndroidAll, model.AndroidInclude, model.AndroidExclude:
	default:
		return fmt.Errorf("invalid android policy mode %q", policy.Mode)
	}
	c.mu.Lock()
	cp := policy
	cp.Packages = append([]string(nil), policy.Packages...)
	c.localCfg.AndroidPolicy = &cp
	err := saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	c.mu.Unlock()
	c.broadcastSnapshot()
	return err
}

func (c *Core) SetAutostart(ctx context.Context, routeRef string, enabled bool) (model.LocalBinding, error) {
	return c.ConfigureBinding(ctx, routeRef, nil, "", &enabled)
}

// SetPrimarySystemRoute designates at most ONE route as the device's Primary OS VPN
// (pinned at the top of desktop apps and tray menus). Passing an empty routeRef clears the designation
// and disconnects the route if it was currently connected in system mode.
func (c *Core) SetPrimarySystemRoute(ctx context.Context, routeRef string) (string, error) {
	clean := strings.TrimSpace(routeRef)
	if clean == "" {
		c.mu.Lock()
		oldID := c.localCfg.PrimarySystemRouteID
		c.localCfg.PrimarySystemRouteID = ""
		var needDisconnect bool
		if oldID != "" {
			if sess, ok := c.sessions[oldID]; ok && sess.mode == ModeSystem && sess.vpnState != VPNOff {
				needDisconnect = true
			}
			if c.localCfg.AutostartModes != nil && c.localCfg.AutostartModes[oldID] == ModeSystem {
				delete(c.localCfg.AutostartModes, oldID)
			}
		}
		err := saveLocalConfig(c.opts.ConfigDir, c.localCfg)
		c.mu.Unlock()
		if needDisconnect {
			_, _ = c.Disconnect(ctx, oldID)
		} else {
			c.broadcastSnapshot()
		}
		return "", err
	}

	routeID, err := c.resolveRouteID(ctx, clean)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.localCfg.PrimarySystemRouteID = routeID
	err = saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	c.mu.Unlock()
	c.broadcastSnapshot()
	return routeID, err
}

func (c *Core) controlEndpointPort() uint16 {
	c.mu.RLock()
	ep := c.endpoint
	c.mu.RUnlock()
	if _, portStr, err := net.SplitHostPort(strings.TrimSpace(ep)); err == nil {
		var p int
		if _, serr := fmt.Sscanf(portStr, "%d", &p); serr == nil && p > 0 && p <= 65535 {
			return uint16(p)
		}
	}
	return 27443
}

// ConfigureBinding updates local device-specific route settings (SOCKS5 port, preferred autostart mode, and autostart toggle).
func (c *Core) ConfigureBinding(ctx context.Context, routeRef string, socksPort *uint16, autostartMode RunMode, autostart *bool) (model.LocalBinding, error) {
	routeID, err := c.resolveRouteID(ctx, routeRef)
	if err != nil {
		return model.LocalBinding{}, err
	}
	c.mu.Lock()
	if c.localCfg.AutostartModes == nil {
		c.localCfg.AutostartModes = make(map[string]RunMode)
	}
	b := c.localCfg.Bindings[routeID]
	b.DeviceID = c.prof.DeviceID
	b.RouteID = routeID
	if b.Mode == "" {
		b.Mode = model.ModeOff
	}
	if socksPort != nil && *socksPort > 0 {
		b.SocksPort = *socksPort
	}
	if autostartMode == ModeSystem || autostartMode == ModeSOCKS5 {
		c.localCfg.AutostartModes[routeID] = autostartMode
		if autostartMode == ModeSOCKS5 && b.SocksPort == 0 {
			b.SocksPort = pickDefaultSocksPort(c.localCfg.Bindings, routeID)
		}
	}
	if autostart != nil {
		b.Autostart = *autostart
	}
	c.localCfg.Bindings[routeID] = b
	err = saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	c.mu.Unlock()
	c.broadcastSnapshot()
	return b, err
}

func (c *Core) CanSystemVPN() bool {
	return c.sysHelper != nil
}

func (c *Core) ListRoutes(ctx context.Context) ([]*pb.Route, error) {
	_ = c.refreshRemoteState(ctx)
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*pb.Route, 0, len(c.routes))
	for _, r := range c.routes {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetRouteId() < out[j].GetRouteId() })
	return out, nil
}

func (c *Core) ListNodes(ctx context.Context) ([]*pb.Node, error) {
	_ = c.refreshRemoteState(ctx)
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*pb.Node, 0, len(c.nodes))
	for _, n := range c.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetNodeId() < out[j].GetNodeId() })
	return out, nil
}

func (c *Core) GetTopology(ctx context.Context, fromNodeID string) (*pb.GetGraphResponse, error) {
	cc, err := c.getConn()
	if err != nil {
		return nil, err
	}
	resp, err := pb.NewTopologyServiceClient(cc).GetGraph(ctx, &pb.GetGraphRequest{FromNodeId: fromNodeID})
	if err != nil {
		c.setControlError(err)
		if ctx.Err() == nil && shouldResetControlConn(err) {
			c.resetConnIf(cc)
		}
		return nil, err
	}
	return resp, nil
}

func (c *Core) CheckEdge(ctx context.Context, src, dst string, ch pb.ObservationChannel, port uint16, routeID string, rev uint64) (*pb.LinkObservation, error) {
	cc, err := c.getConn()
	if err != nil {
		return nil, err
	}
	resp, err := pb.NewTopologyServiceClient(cc).CheckEdge(ctx, &pb.CheckEdgeRequest{
		SourceNodeId:      src,
		DestinationNodeId: dst,
		Channel:           ch,
		TargetPort:        uint32(port),
		RouteId:           routeID,
		Revision:          rev,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetObservation(), nil
}

// CheckRoute inspects every hop of a route separately across Control, directed UDP, and AWG layers (M06).
func (c *Core) CheckRoute(ctx context.Context, routeRef string, revNum uint64) (*RouteCheckResult, error) {
	if err := c.refreshRemoteState(ctx); err != nil {
		return nil, err
	}
	routeID, err := c.resolveRouteID(ctx, routeRef)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	r := c.routes[routeID]
	sess := c.sessions[routeID]
	var sessState VPNState
	var sessExit *VerifiedExit
	var sessErr string
	if sess != nil {
		sessState = sess.vpnState
		if sess.verifiedExit != nil {
			cp := *sess.verifiedExit
			sessExit = &cp
		}
		sessErr = sess.lastErr
	}
	c.mu.RUnlock()
	if r == nil {
		return nil, fmt.Errorf("route %q not found", routeRef)
	}
	if revNum == 0 {
		revNum = r.GetActiveRevision()
		if revNum == 0 {
			revNum = r.GetLatestRevision()
		}
	}
	var rev *pb.RouteRevision
	for _, rv := range r.GetRevisions() {
		if rv.GetRevision() == revNum {
			rev = rv
			break
		}
	}
	if rev == nil {
		return nil, fmt.Errorf("route %q revision %d not found", routeID, revNum)
	}

	chain := append(append([]string(nil), rev.GetRelays()...), rev.GetExitId())
	res := &RouteCheckResult{
		RouteID:      r.GetRouteId(),
		RouteName:    r.GetName(),
		Revision:     rev.GetRevision(),
		Relays:       append([]string(nil), rev.GetRelays()...),
		ExitID:       rev.GetExitId(),
		AWGResult:    model.ObsUnknown,
		VerifiedExit: sessExit,
		ObservedAt:   c.nowFn().UTC(),
	}

	for i := 0; i+1 < len(chain); i++ {
		from := chain[i]
		to := chain[i+1]
		ctrlObs, _ := c.CheckEdge(ctx, from, to, pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL, 0, routeID, revNum)
		udpObs, _ := c.CheckEdge(ctx, from, to, pb.ObservationChannel_OBSERVATION_CHANNEL_UDP, 0, routeID, revNum)
		hd := HopDiagnostic{
			From:          from,
			To:            to,
			ControlResult: model.ObsUnknown,
			UDPResult:     model.ObsUnknown,
		}
		if ctrlObs != nil {
			hd.ControlResult = protoObsResultToModel(ctrlObs.GetResult())
			hd.ControlRTTMs = ctrlObs.GetRttMs()
			hd.ControlDetail = ctrlObs.GetDetail()
			if ctrlObs.GetObservedAtUnixNs() > 0 {
				hd.ObservedAt = time.Unix(0, ctrlObs.GetObservedAtUnixNs()).UTC()
			}
		}
		if udpObs != nil {
			hd.UDPResult = protoObsResultToModel(udpObs.GetResult())
			hd.UDPEndpoint = udpObs.GetTargetEndpoint()
			hd.UDPRTTMs = udpObs.GetRttMs()
			hd.UDPUnidirectionalProof = udpObs.GetUnidirectionalConfirmed()
			hd.UDPReason = protoReasonToModel(udpObs.GetReason())
			hd.UDPDetail = udpObs.GetDetail()
			if udpObs.GetObservedAtUnixNs() > 0 {
				hd.ObservedAt = time.Unix(0, udpObs.GetObservedAtUnixNs()).UTC()
			}
		}
		res.Hops = append(res.Hops, hd)
	}

	switch sessState {
	case VPNConnected:
		res.AWGResult = model.ObsAvailable
		res.AWGDetail = "active AWG session verified end-to-end"
	case VPNRetrying, VPNError:
		res.AWGResult = model.ObsUnreachable
		res.AWGDetail = sessErr
	default:
		res.AWGResult = model.ObsUnknown
		res.AWGDetail = "route is not currently connected on this device"
	}
	return res, nil
}

// Connect starts or idempotently reuses a local connection for routeRef (by ID or name).
func (c *Core) Connect(ctx context.Context, req ConnectRequest) (RouteSessionSnapshot, error) {
	if req.RouteRef == "" {
		return RouteSessionSnapshot{}, errors.New("route_ref is required")
	}
	// Refresh routes if we don't have it cached yet (best-effort; succeeds offline if route already cached).
	routeID, err := c.resolveRouteID(ctx, req.RouteRef)
	if err != nil {
		return RouteSessionSnapshot{}, err
	}

	mode := req.Mode
	if mode == "" {
		// Auto-resume saved binding mode/port when invoked with just `wiretire connect <route>`.
		c.mu.RLock()
		saved := c.localCfg.Bindings[routeID]
		c.mu.RUnlock()
		switch {
		case saved.Mode == model.ModeSystem:
			mode = ModeSystem
		case saved.Mode == model.ModeSOCKS5 || saved.SocksPort > 0:
			mode = ModeSOCKS5
		default:
			mode = ModeVerify
		}
	}
	if mode != ModeVerify && mode != ModeSOCKS5 && mode != ModeSystem {
		return RouteSessionSnapshot{}, fmt.Errorf("mode %q is not supported (use verify, socks5, or system)", mode)
	}
	if mode == ModeSystem && c.sysHelper == nil {
		return RouteSessionSnapshot{}, model.NewDomainError(
			codes.FailedPrecondition,
			model.ReasonHelperUnavailable,
			model.ErrLocalBindingConflict,
			"system VPN mode requires wiretire-syshelper (--sys-helper-socket)",
		)
	}

	// System VPN conflict / explicit replace check (M09 §2.1 & M09.4):
	// - Repeat connect on SAME active system route -> idempotent!
	// - Attempt to start a SECOND system route without Replace=true -> REJECT while keeping active path intact!
	// - Replace=true -> pre-flight verify new route BEFORE disturbing active protected system path!
	var prefetchedProf *pb.GetPreparedProfileResponse
	var replacingOldRouteID string
	var replacingOldCancel context.CancelFunc
	var replacingOldDone chan struct{}

	if mode == ModeSystem {
		c.mu.RLock()
		var activeSysID string
		for oid, osess := range c.sessions {
			if osess.mode == ModeSystem && osess.desiredState == DesiredConnected && !osess.manualDisconnect && osess.vpnState != VPNOff {
				activeSysID = oid
				break
			}
		}
		rMeta := c.routes[routeID]
		bMeta := c.localCfg.Bindings[routeID]
		c.mu.RUnlock()

		if activeSysID != "" && activeSysID != routeID {
			if !req.Replace {
				c.mu.RLock()
				snap := c.buildRouteSnapshotLocked(routeID)
				c.mu.RUnlock()
				return snap, model.NewDomainError(
					codes.FailedPrecondition,
					model.ReasonSystemVPNAlreadyActive,
					model.ErrLocalBindingConflict,
					fmt.Sprintf("system VPN route %q is already active; pass --replace to switch explicitly to %q", activeSysID, routeID),
				)
			}
			// Pre-flight check new route BEFORE touching the active protected path!
			targetRev := req.Revision
			if targetRev == 0 {
				if bMeta.PinnedRevision > 0 {
					targetRev = bMeta.PinnedRevision
				} else if rMeta != nil && rMeta.GetActiveRevision() > 0 {
					targetRev = rMeta.GetActiveRevision()
				}
			}
			pfProf, _, pfErr := c.preflightSystemReplace(ctx, routeID, targetRev)
			if pfErr != nil {
				// Pre-flight failed -> previous protected system route stays 100% intact!
				c.mu.RLock()
				snap := c.buildRouteSnapshotLocked(activeSysID)
				c.mu.RUnlock()
				return snap, fmt.Errorf("replace system VPN to %q failed pre-flight (previous path %q preserved): %w", routeID, activeSysID, pfErr)
			}
			prefetchedProf = pfProf
			replacingOldRouteID = activeSysID
		}
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return RouteSessionSnapshot{}, errors.New("client core is shut down")
	}
	r := c.routes[routeID]
	binding := c.localCfg.Bindings[routeID]
	binding.DeviceID = c.prof.DeviceID
	binding.RouteID = routeID

	revNum := req.Revision
	if revNum == 0 {
		if binding.PinnedRevision > 0 {
			revNum = binding.PinnedRevision
		} else if r != nil && r.GetActiveRevision() > 0 {
			revNum = r.GetActiveRevision()
		}
	}
	if revNum == 0 && r != nil && r.GetLatestRevision() > 0 {
		revNum = r.GetLatestRevision()
	}

	var socksPort uint16
	if mode == ModeSOCKS5 {
		if req.SocksPort > 0 {
			socksPort = req.SocksPort
		} else if binding.SocksPort > 0 {
			socksPort = binding.SocksPort
		} else {
			socksPort = pickDefaultSocksPort(c.localCfg.Bindings, routeID)
		}
		// Check if another active route in this core already uses socksPort.
		for otherID, otherSess := range c.sessions {
			if otherID != routeID && otherSess.socks != nil && otherSess.socksPort == socksPort {
				sess := c.getOrCreateSessionLocked(routeID)
				sess.vpnState = VPNError
				sess.mode = mode
				sess.socksPort = socksPort
				sess.lastErrReason = model.ReasonLocalPortInUse
				sess.lastErr = fmt.Sprintf("local SOCKS5 port %d is already in use by route %q", socksPort, otherID)
				sess.observedAt = c.nowFn().UTC()
				snap := c.buildRouteSnapshotLocked(routeID)
				c.mu.Unlock()
				c.broadcastSnapshot()
				return snap, model.NewDomainError(codes.FailedPrecondition, model.ReasonLocalPortInUse, model.ErrLocalBindingConflict, sess.lastErr)
			}
		}
	}

	sess := c.getOrCreateSessionLocked(routeID)
	// Idempotent repeat Connect: if already active/connecting on exact same (revision, mode, port), return current state!
	if !sess.manualDisconnect &&
		(sess.vpnState == VPNConnected || sess.vpnState == VPNConnecting || sess.vpnState == VPNVerifying || sess.vpnState == VPNRetrying) &&
		sess.mode == mode &&
		(revNum == 0 || sess.pinnedRevision == revNum) &&
		(mode != ModeSOCKS5 || sess.socksPort == socksPort) {
		snap := c.buildRouteSnapshotLocked(routeID)
		c.mu.Unlock()
		return snap, nil
	}

	// If explicitly replacing another active system VPN route, stop the old route's supervisor & TUN
	// WITHOUT tearing down the kill-switch (zero unprotected gap during switch!).
	if mode == ModeSystem && replacingOldRouteID != "" {
		if oldSess := c.sessions[replacingOldRouteID]; oldSess != nil {
			oldSess.generation++
			oldSess.manualDisconnect = true
			oldSess.desiredState = DesiredOff
			replacingOldCancel = oldSess.cancelRun
			replacingOldDone = oldSess.runDone
			oldSess.cancelRun = nil
			oldSess.runDone = nil
			c.closeSessionHandlesLocked(oldSess)
			oldSess.vpnState = VPNOff
			oldSess.mode = ModeOff
			oldSess.trafficBlocked = false
			oldSess.blockReason = ""
			oldSess.systemTUN = ""
			oldSess.observedAt = c.nowFn().UTC()
		}
		if ob, ok := c.localCfg.Bindings[replacingOldRouteID]; ok {
			ob.Mode = model.ModeOff
			c.localCfg.Bindings[replacingOldRouteID] = ob
		}
	}

	// Cancel any prior generation cleanly before launching new generation.
	if sess.cancelRun != nil {
		sess.cancelRun()
	}
	prevDone := sess.runDone
	c.closeSessionHandlesLocked(sess)

	// Persist local binding (preserving SocksPort even if port bind later fails!).
	if req.Autostart != nil {
		binding.Autostart = *req.Autostart
	}
	binding.PinnedRevision = revNum
	if c.localCfg.AutostartModes == nil {
		c.localCfg.AutostartModes = make(map[string]RunMode)
	}
	switch mode {
	case ModeSOCKS5:
		binding.Mode = model.ModeSOCKS5
		binding.SocksPort = socksPort
		c.localCfg.AutostartModes[routeID] = ModeSOCKS5
	case ModeSystem:
		binding.Mode = model.ModeSystem
		c.localCfg.PrimarySystemRouteID = routeID
		c.localCfg.DesiredSystemRouteID = routeID
		// Only ONE route at a time can own ModeSystem autostart; clear stale ModeSystem markers
		// from previous routes so toggling secondary routes does not collide with the active Primary VPN.
		for otherID, otherMode := range c.localCfg.AutostartModes {
			if otherID != routeID && otherMode == ModeSystem {
				delete(c.localCfg.AutostartModes, otherID)
				if ob, ok := c.localCfg.Bindings[otherID]; ok && ob.SocksPort == 0 {
					ob.Autostart = false
					c.localCfg.Bindings[otherID] = ob
				}
			}
		}
		c.localCfg.AutostartModes[routeID] = ModeSystem
		c.sysGen++
	default:
		binding.Mode = model.ModeOff
	}
	c.localCfg.Bindings[routeID] = binding
	_ = saveLocalConfig(c.opts.ConfigDir, c.localCfg)

	sess.generation++
	gen := sess.generation
	sess.manualDisconnect = false
	sess.desiredState = DesiredConnected
	sess.mode = mode
	sess.pinnedRevision = revNum
	sess.socksPort = socksPort
	sess.verifyURL = req.VerifyURL
	sess.verifyDNSName = req.VerifyDNSName
	sess.vpnState = VPNConnecting
	if mode == ModeSystem {
		sess.trafficBlocked = true
		sess.blockReason = "connecting"
	} else {
		sess.trafficBlocked = false
		sess.blockReason = ""
	}
	sess.lastErrReason = model.ReasonNone
	sess.lastErr = ""
	sess.retryCount = 0
	sess.observedAt = c.nowFn().UTC()

	// If SOCKS5 mode: reserve loopback listener FIRST! If busy, localize error ONLY to this route!
	if mode == ModeSOCKS5 {
		listenAddr := fmt.Sprintf("127.0.0.1:%d", socksPort)
		s5, serr := socks5.Start(socks5.Config{
			ListenAddr:  listenAddr,
			DialTimeout: c.opts.DialTimeout,
			DNSTimeout:  3 * time.Second,
			GetUpstream: func() (socks5.TunnelDialer, string, bool) {
				c.mu.RLock()
				defer c.mu.RUnlock()
				cur := c.sessions[routeID]
				if cur == nil || cur.generation != gen || cur.tun == nil || cur.vpnState != VPNConnected {
					return nil, "", false
				}
				return cur.tun.Dialer(), cur.dnsServer, true
			},
			OnDialFailure: func(derr error) {
				c.logger.Debug("socks5 in-tunnel dial failed", "route_id", routeID, "err", derr)
			},
		})
		if serr != nil {
			sess.vpnState = VPNError
			sess.lastErrReason = model.ReasonLocalPortInUse
			sess.lastErr = fmt.Sprintf("cannot bind loopback SOCKS5 %s: %v", listenAddr, serr)
			sess.observedAt = c.nowFn().UTC()
			snap := c.buildRouteSnapshotLocked(routeID)
			c.mu.Unlock()
			c.broadcastSnapshot()
			return snap, model.NewDomainError(codes.FailedPrecondition, model.ReasonLocalPortInUse, model.ErrLocalBindingConflict, sess.lastErr)
		}
		sess.socks = s5
	}

	runCtx, cancelRun := context.WithCancel(c.ctx)
	runDone := make(chan struct{})
	sess.cancelRun = cancelRun
	sess.runDone = runDone
	firstAttemptDone := make(chan struct{})
	c.mu.Unlock()

	if replacingOldCancel != nil {
		replacingOldCancel()
	}
	if replacingOldDone != nil {
		<-replacingOldDone
	}
	if prevDone != nil {
		<-prevDone
	}
	if runtime.GOOS == "windows" && mode == ModeSystem && (replacingOldRouteID != "" || prevDone != nil) {
		// Allow Windows NDIS / Wintun session teardown to release the adapter cleanly before opening the replacement session.
		time.Sleep(250 * time.Millisecond)
	}

	c.broadcastSnapshot()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer close(runDone)
		if mode == ModeSystem {
			c.systemSessionSupervisor(runCtx, routeID, gen, req.Replace || replacingOldRouteID != "", prefetchedProf, firstAttemptDone)
		} else {
			c.sessionSupervisor(runCtx, routeID, gen, firstAttemptDone)
		}
	}()

	waitDur := req.WaitTimeout
	if waitDur <= 0 {
		waitDur = 6 * time.Second
	}
	select {
	case <-firstAttemptDone:
	case <-time.After(waitDur):
	case <-ctx.Done():
	}

	c.mu.RLock()
	snap := c.buildRouteSnapshotLocked(routeID)
	c.mu.RUnlock()
	return snap, nil
}

// Disconnect explicitly stops a route session, increments generation (fencing late completions),
// stops all retries, closes its AWG tunnel & SOCKS5 listener, and preserves its saved port.
func (c *Core) Disconnect(ctx context.Context, routeRef string) (RouteSessionSnapshot, error) {
	routeID, err := c.resolveRouteID(ctx, routeRef)
	if err != nil {
		// Also allow disconnecting by raw routeID even if route was deleted remotely.
		routeID = routeRef
	}

	c.mu.Lock()
	sess := c.getOrCreateSessionLocked(routeID)
	wasSystem := sess.mode == ModeSystem || c.localCfg.DesiredSystemRouteID == routeID || (c.sysHelper != nil && c.helperStatus.RouteID == routeID && c.helperStatus.Stage != sysvpn.StageOff)
	sess.generation++
	sess.manualDisconnect = true
	sess.desiredState = DesiredOff
	cancelFn := sess.cancelRun
	doneCh := sess.runDone
	sess.cancelRun = nil
	sess.runDone = nil
	c.closeSessionHandlesLocked(sess)
	sess.vpnState = VPNOff
	sess.mode = ModeOff
	sess.trafficBlocked = false
	sess.blockReason = ""
	sess.systemTUN = ""
	sess.lastErrReason = model.ReasonNone
	sess.lastErr = ""
	sess.retryCount = 0
	sess.observedAt = c.nowFn().UTC()

	// Update local binding mode to off while preserving SocksPort & PinnedRevision!
	if b, ok := c.localCfg.Bindings[routeID]; ok {
		b.Mode = model.ModeOff
		c.localCfg.Bindings[routeID] = b
	}
	if wasSystem && c.localCfg.DesiredSystemRouteID == routeID {
		c.localCfg.DesiredSystemRouteID = ""
	}
	_ = saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	if wasSystem {
		c.sysGen++
	}
	sysGen := c.sysGen
	c.mu.Unlock()

	if cancelFn != nil {
		cancelFn()
	}
	if doneCh != nil {
		<-doneCh
	}

	// Explicit System VPN Disconnect: tear down ONLY WireTire system VPN objects in helper!
	// Independent SOCKS5 routes remain completely untouched and running!
	if wasSystem && c.sysHelper != nil {
		tdCtx, tdCancel := context.WithTimeout(ctx, 5*time.Second)
		tdSt, tdErr := c.sysHelper.Teardown(tdCtx, sysvpn.HelperRequest{
			RunID:      c.runID,
			Generation: sysGen,
			Takeover:   true,
			RouteID:    routeID,
		})
		tdCancel()
		if tdErr != nil {
			c.logger.Warn("syshelper teardown returned error", "route_id", routeID, "err", tdErr)
		} else {
			c.updateHelperStatus(tdSt)
		}
	}

	c.broadcastSnapshot()
	c.mu.RLock()
	snap := c.buildRouteSnapshotLocked(routeID)
	c.mu.RUnlock()
	return snap, nil
}

// sessionSupervisor runs the serialized connect -> verify -> health/lease watchdog -> bounded retry loop
// strictly for ONE (routeID, gen) session. It NEVER switches paths, relays, exits, or revisions automatically!
func (c *Core) sessionSupervisor(ctx context.Context, routeID string, gen uint64, firstAttemptDone chan struct{}) {
	var firstOnce sync.Once
	signalFirst := func() { firstOnce.Do(func() { close(firstAttemptDone) }) }
	defer signalFirst()

	delay := c.opts.BaseRetryDelay
	for {
		if ctx.Err() != nil {
			return
		}

		c.mu.RLock()
		sess := c.sessions[routeID]
		if sess == nil || sess.generation != gen || sess.manualDisconnect {
			c.mu.RUnlock()
			return
		}
		pinnedRev := sess.pinnedRevision
		verifyURL := sess.verifyURL
		allowedEntries := append([]string(nil), c.localCfg.AllowedRemoteEntries...)
		c.mu.RUnlock()

		// Step 1: Fetch prepared profile from Control Plane (strictly for pinned revision).
		privKey, err := loadOrCreateRouteAWGKey(c.opts.ConfigDir, routeID)
		if err != nil {
			c.recordSessionFailure(routeID, gen, VPNError, model.ReasonNone, fmt.Sprintf("route AWG key: %v", err), true)
			signalFirst()
			return
		}

		profCtx, profCancel := context.WithTimeout(ctx, 5*time.Second)
		cc, dialErr := c.getConn()
		var profResp *pb.GetPreparedProfileResponse
		var profErr error
		if dialErr != nil {
			profErr = dialErr
		} else {
			profResp, profErr = pb.NewConnectionsServiceClient(cc).GetPreparedProfile(profCtx, &pb.GetPreparedProfileRequest{
				RouteId:            routeID,
				Revision:           pinnedRev,
				SessionSlot:        "route:" + routeID,
				ClientPublicAwgKey: privKey.PublicKey().Base64(),
			})
		}
		profCancel()

		if profErr != nil {
			// Stop retries permanently on revocation or expired grant!
			if isTerminalAuthError(profErr) {
				reason := model.ReasonGrantExpired
				state := VPNError
				if strings.Contains(profErr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(profErr) == codes.Unauthenticated {
					reason = model.ReasonDeviceRevoked
					state = VPNAuthRequired
				}
				c.recordSessionFailure(routeID, gen, state, reason, profErr.Error(), true)
				signalFirst()
				return
			}
			if ctx.Err() == nil && cc != nil && shouldResetControlConn(profErr) {
				c.resetConnIf(cc)
			}
			c.recordSessionFailure(routeID, gen, VPNRetrying, classifyErrorReason(profErr), profErr.Error(), false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}

		// Enforce M07.4 allowed_remote_entries BEFORE dialing AWG UDP entry!
		entryNodeID, entryCandidates := c.candidateEntryEndpoints(routeID, profResp.GetRevision(), profResp.GetEntryEndpoint(), allowedEntries)
		if !isAllowedRemoteEndpoint(profResp.GetEntryEndpoint(), allowedEntries) && (len(entryCandidates) == 0 || !isAllowedRemoteEndpoint(entryCandidates[0], allowedEntries)) {
			msg := fmt.Sprintf("entry endpoint %q is blocked by allowed_remote_entries %v", profResp.GetEntryEndpoint(), allowedEntries)
			c.recordSessionFailure(routeID, gen, VPNError, model.ReasonInvalidRouteGraph, msg, true)
			signalFirst()
			return
		}
		if len(entryCandidates) > 0 {
			profResp.EntryEndpoint = entryCandidates[0]
		}

		// Step 2: Start isolated userspace netstack AWG tunnel.
		// When wiretire-syshelper is present, attach MarkedUDPBind (SO_MARK=0x5754) so SOCKS5 AWG transport
		// routes directly out the physical underlay interface and NEVER nests inside the System VPN TUN!
		tunCfg, err := buildAWGConfigFromProfile(routeID, privKey, profResp)
		if err != nil {
			c.recordSessionFailure(routeID, gen, VPNError, model.ReasonInvalidRouteGraph, err.Error(), true)
			signalFirst()
			return
		}
		exitPubKey := tunCfg.Peers[0].PublicKey
		var mb *awg.MarkedUDPBind
		if c.sysHelper != nil {
			mb = c.newMarkedUDPBindForEntry(profResp.GetEntryEndpoint())
			tunCfg.CustomBind = mb
		}
		tun, err := c.tunFact(ctx, tunCfg)
		if err != nil {
			c.recordSessionFailure(routeID, gen, VPNRetrying, model.ReasonExitUnreachable, fmt.Sprintf("start netstack AWG: %v", err), false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}
		if mb != nil {
			c.mu.Lock()
			if cur := c.sessions[routeID]; cur != nil && cur.generation == gen {
				cur.markedBind = mb
			}
			c.mu.Unlock()
		}

		// Transition to verifying (generation-checked!).
		if !c.setSessionVerifying(routeID, gen, profResp, tun) {
			_ = tun.Close()
			return
		}

		// Step 3: Verify real end-to-end AWG path inside tunnel BEFORE marking connected,
		// cycling through alternative registered IPs of the SAME entry node if UDP is blocked on one IP.
		var egressIP string
		var verErr error
		for candIdx, candEP := range entryCandidates {
			if candIdx > 0 {
				if updater, ok := tun.(peerEndpointUpdater); ok {
					_ = updater.UpdateEntryEndpoint(exitPubKey, candEP)
				}
				profResp.EntryEndpoint = candEP
				c.mu.Lock()
				if cur := c.sessions[routeID]; cur != nil && cur.generation == gen {
					cur.entryEndpoint = candEP
				}
				c.mu.Unlock()
			}
			tryTimeout := 4 * time.Second
			if len(entryCandidates) > 1 && candIdx+1 < len(entryCandidates) {
				tryTimeout = 2800 * time.Millisecond
			}
			verCtx, verCancel := context.WithTimeout(ctx, tryTimeout)
			egressIP, verErr = tun.Verify(verCtx, profResp.GetDnsServer(), verifyURL)
			verCancel()
			if verErr == nil {
				c.recordEntryCandidateSuccess(entryNodeID, candEP)
				break
			}
			if !c.isLocalKillSwitchBlocking() {
				c.recordEntryCandidateFailure(entryNodeID, candEP)
			}
		}

		if verErr != nil {
			if !c.isLocalKillSwitchBlocking() {
				c.recordEntryNodeAllFailed(entryNodeID)
			}
			_ = tun.Close()
			c.clearSessionTunnel(routeID, gen, tun)
			c.reportAWGStatusBestEffort(routeID, profResp.GetRevision(), "unreachable", pb.UIReason_UI_REASON_EXIT_UNREACHABLE)
			c.recordSessionFailure(routeID, gen, VPNRetrying, model.ReasonExitUnreachable, fmt.Sprintf("AWG verification failed: %v", verErr), false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}

		// Generation-fenced transition to VPNConnected! (T13: late success after Disconnect is discarded!)
		if !c.promoteSessionConnected(routeID, gen, profResp, tun, egressIP) {
			_ = tun.Close()
			return
		}
		c.reportAWGStatusBestEffort(routeID, profResp.GetRevision(), "connected", pb.UIReason_UI_REASON_UNSPECIFIED)
		delay = c.opts.BaseRetryDelay
		signalFirst()

		// Step 4: Active health & lease watchdog loop.
		// Runs independently of Control Plane availability until lease expires, health fails, or Disconnect!
		stayAlive := c.watchActiveTunnel(ctx, routeID, gen, tun, privKey, profResp, verifyURL)
		if !stayAlive {
			return
		}
		// Upstream broke -> close broken tunnel (SOCKS5 listener stays bound!) and retry SAME pinned path.
		_ = tun.Close()
		c.clearSessionTunnel(routeID, gen, tun)
		if !c.sleepRetry(ctx, delay, true) {
			return
		}
		delay = c.nextRetryDelay(delay)
	}
}

// watchActiveTunnel monitors a connected tunnel's liveness and lease expiry.
// Returns true if the supervisor should retry the same pinned path, false if stopped permanently.
func (c *Core) watchActiveTunnel(
	ctx context.Context,
	routeID string,
	gen uint64,
	tun TunnelHandle,
	privKey awg.Key,
	profResp *pb.GetPreparedProfileResponse,
	verifyURL string,
) bool {
	validUntil := time.Unix(0, profResp.GetValidUntilUnixNs()).UTC()
	leaseDuration := validUntil.Sub(c.nowFn().UTC())
	if leaseDuration <= 0 {
		leaseDuration = time.Hour
	}

	ticker := time.NewTicker(c.opts.HealthCheckInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			now := c.nowFn().UTC()

			// Check local lease deadline strictly (NEVER extend locally when Control Plane is unreachable!).
			// Close the expired tunnel immediately so no packets flow past ValidUntil without authorization,
			// then return true so sessionSupervisor re-acquires a fresh lease when Control Plane is reachable
			// (or halts permanently if the device/grant was revoked).
			if !validUntil.IsZero() && !validUntil.After(now) {
				_ = tun.Close()
				c.clearSessionTunnel(routeID, gen, tun)
				c.recordSessionFailure(routeID, gen, VPNRetrying, model.ReasonGrantExpired, "access lease expired; renewing with control plane", false)
				return true
			}

			// Attempt proactive lease renewal when < 50% lease remains (best-effort if CP is up).
			renewWindow := min(leaseDuration/2, 5*time.Minute)
			if renewWindow < 2*time.Second {
				renewWindow = 2 * time.Second
			}
			if !validUntil.IsZero() && validUntil.Sub(now) < renewWindow {
				if cc, err := c.getConn(); err == nil {
					rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
					renewed, rerr := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(rCtx, &pb.GetPreparedProfileRequest{
						RouteId:            routeID,
						Revision:           profResp.GetRevision(),
						SessionSlot:        "route:" + routeID,
						ClientPublicAwgKey: privKey.PublicKey().Base64(),
					})
					rCancel()
					if rerr == nil && renewed.GetValidUntilUnixNs() > 0 {
						validUntil = time.Unix(0, renewed.GetValidUntilUnixNs()).UTC()
						c.updateSessionLease(routeID, gen, validUntil)
					} else if rerr != nil {
						if isTerminalAuthError(rerr) {
							reason := model.ReasonGrantExpired
							st := VPNError
							if strings.Contains(rerr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(rerr) == codes.Unauthenticated {
								reason = model.ReasonDeviceRevoked
								st = VPNAuthRequired
							}
							c.recordSessionFailure(routeID, gen, st, reason, rerr.Error(), true)
							return false
						}
						if ctx.Err() == nil && shouldResetControlConn(rerr) {
							c.resetConnIf(cc)
						}
					}
				}
			}

			// Verify end-to-end AWG tunnel liveness inside tunnel!
			vCtx, vCancel := context.WithTimeout(ctx, 3*time.Second)
			egressIP, verr := tun.Verify(vCtx, profResp.GetDnsServer(), verifyURL)
			vCancel()
			if verr != nil && c.inPostWakeWindow(postWakeVerifyGrace) && (validUntil.IsZero() || validUntil.After(c.nowFn().UTC().Add(2*time.Second))) {
				c.rebindSessionSocket(routeID, gen)
				if sleepCtx(ctx, time.Second) {
					vCtx2, vCancel2 := context.WithTimeout(ctx, 3*time.Second)
					egressIP, verr = tun.Verify(vCtx2, profResp.GetDnsServer(), verifyURL)
					vCancel2()
				}
			}
			if verr != nil {
				c.reportAWGStatusBestEffort(routeID, profResp.GetRevision(), "unreachable", pb.UIReason_UI_REASON_EXIT_UNREACHABLE)
				c.recordSessionFailure(routeID, gen, VPNRetrying, model.ReasonExitUnreachable, fmt.Sprintf("tunnel health check failed: %v", verr), false)
				return true // retry same pinned path
			}

			c.mu.Lock()
			if sess := c.sessions[routeID]; sess != nil && sess.generation == gen && sess.vpnState == VPNConnected {
				sess.observedAt = c.nowFn().UTC()
				if sess.verifiedExit != nil {
					sess.verifiedExit.VerifiedAt = sess.observedAt
					if egressIP != "" {
						sess.verifiedExit.EgressIP = egressIP
					}
				}
			}
			c.mu.Unlock()
		}
	}
}

func (c *Core) setSessionVerifying(routeID string, gen uint64, prof *pb.GetPreparedProfileResponse, tun TunnelHandle) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sess := c.sessions[routeID]
	if sess == nil || sess.generation != gen || sess.manualDisconnect || c.closed {
		return false
	}
	sess.tun = tun
	sess.vpnState = VPNVerifying
	sess.pinnedRevision = prof.GetRevision()
	sess.entryEndpoint = prof.GetEntryEndpoint()
	sess.tunnelAddress = prof.GetTunnelAddress()
	sess.dnsServer = prof.GetDnsServer()
	sess.exitPubKey = prof.GetExitPublicAwgKey()
	if prof.GetValidUntilUnixNs() > 0 {
		sess.leaseValidUntil = time.Unix(0, prof.GetValidUntilUnixNs()).UTC()
	}
	sess.observedAt = c.nowFn().UTC()
	go c.broadcastSnapshot()
	return true
}

func (c *Core) promoteSessionConnected(routeID string, gen uint64, prof *pb.GetPreparedProfileResponse, tun TunnelHandle, egressIP string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sess := c.sessions[routeID]
	// Generation fence: reject late success from an obsolete generation or after Disconnect!
	if sess == nil || sess.generation != gen || sess.manualDisconnect || c.closed {
		return false
	}
	now := c.nowFn().UTC()
	sess.tun = tun
	sess.vpnState = VPNConnected
	sess.pinnedRevision = prof.GetRevision()
	sess.entryEndpoint = prof.GetEntryEndpoint()
	sess.tunnelAddress = prof.GetTunnelAddress()
	sess.dnsServer = prof.GetDnsServer()
	sess.exitPubKey = prof.GetExitPublicAwgKey()
	sess.lastErr = ""
	sess.lastErrReason = model.ReasonNone
	sess.retryCount = 0
	sess.observedAt = now
	if prof.GetValidUntilUnixNs() > 0 {
		sess.leaseValidUntil = time.Unix(0, prof.GetValidUntilUnixNs()).UTC()
	}

	exitNodeID := ""
	if r := c.routes[routeID]; r != nil {
		for _, rv := range r.GetRevisions() {
			if rv.GetRevision() == prof.GetRevision() {
				exitNodeID = rv.GetExitId()
				break
			}
		}
	}
	sess.exitID = exitNodeID
	fp := shortKeyFP(prof.GetExitPublicAwgKey())
	sess.verifiedExit = &VerifiedExit{
		NodeID:      exitNodeID,
		PublicKeyFP: fp,
		EgressIP:    egressIP,
		VerifiedAt:  now,
	}

	// Persist confirmed pinned revision in local_bindings.json.
	b := c.localCfg.Bindings[routeID]
	b.DeviceID = c.prof.DeviceID
	b.RouteID = routeID
	b.PinnedRevision = prof.GetRevision()
	c.localCfg.Bindings[routeID] = b
	_ = saveLocalConfig(c.opts.ConfigDir, c.localCfg)

	go c.broadcastSnapshot()
	return true
}

func (c *Core) clearSessionTunnel(routeID string, gen uint64, tun TunnelHandle) {
	c.mu.Lock()
	if sess := c.sessions[routeID]; sess != nil && sess.generation == gen && sess.tun == tun {
		sess.tun = nil
	}
	c.mu.Unlock()
}

func (c *Core) updateSessionLease(routeID string, gen uint64, validUntil time.Time) {
	c.mu.Lock()
	if sess := c.sessions[routeID]; sess != nil && sess.generation == gen {
		sess.leaseValidUntil = validUntil
		sess.observedAt = c.nowFn().UTC()
	}
	c.mu.Unlock()
	c.broadcastSnapshot()
}

func (c *Core) recordSessionFailure(routeID string, gen uint64, st VPNState, reason model.UIReason, detail string, terminal bool) {
	c.mu.Lock()
	sess := c.sessions[routeID]
	if sess == nil || sess.generation != gen || sess.manualDisconnect {
		c.mu.Unlock()
		return
	}
	sess.vpnState = st
	sess.lastErrReason = reason
	sess.lastErr = detail
	sess.observedAt = c.nowFn().UTC()
	if !terminal {
		sess.retryCount++
	} else {
		// On terminal auth/grant failure, close tunnel too (keep SOCKS listener returning controlled error until Disconnect or close? Close tunnel!).
		if sess.tun != nil {
			_ = sess.tun.Close()
			sess.tun = nil
		}
	}
	c.mu.Unlock()
	c.broadcastSnapshot()
}

func (c *Core) reportAWGStatusBestEffort(routeID string, rev uint64, st string, reason pb.UIReason) {
	cc, err := c.getConn()
	if err != nil {
		return
	}
	rCtx, cancel := context.WithTimeout(c.ctx, 1500*time.Millisecond)
	defer cancel()
	_, _ = pb.NewConnectionsServiceClient(cc).ReportStatus(rCtx, &pb.ReportConnectionStatusRequest{
		RouteId:          routeID,
		Revision:         rev,
		State:            st,
		Reason:           reason,
		ObservedAtUnixNs: c.nowFn().UTC().UnixNano(),
	})
}

func (c *Core) closeSessionHandlesLocked(sess *routeSession) {
	if sess.tun != nil {
		_ = sess.tun.Close()
		sess.tun = nil
	}
	sess.markedBind = nil
	if sess.socks != nil {
		_ = sess.socks.Close()
		sess.socks = nil
	}
}

func (c *Core) getOrCreateSessionLocked(routeID string) *routeSession {
	sess, ok := c.sessions[routeID]
	if !ok {
		sess = &routeSession{
			routeID:    routeID,
			mode:       ModeOff,
			vpnState:   VPNOff,
			observedAt: c.nowFn().UTC(),
		}
		c.sessions[routeID] = sess
	}
	return sess
}

func (c *Core) resolveRouteID(ctx context.Context, ref string) (string, error) {
	findLocal := func() (string, bool) {
		c.mu.RLock()
		defer c.mu.RUnlock()
		if _, ok := c.routes[ref]; ok {
			return ref, true
		}
		for id, r := range c.routes {
			if strings.EqualFold(r.GetName(), ref) {
				return id, true
			}
		}
		if _, ok := c.localCfg.Bindings[ref]; ok {
			return ref, true
		}
		return "", false
	}
	if id, ok := findLocal(); ok {
		return id, nil
	}
	_ = c.refreshRemoteState(ctx)
	if id, ok := findLocal(); ok {
		return id, nil
	}
	return "", fmt.Errorf("route %q not found by ID or name", ref)
}

// Status returns a point-in-time secret-free snapshot of the entire Client Core.
func (c *Core) Status() CoreSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.buildSnapshotLocked()
}

// PurgeRoute disconnects a route if active and removes all local bindings/session state for it.
func (c *Core) PurgeRoute(ctx context.Context, routeRef string) {
	routeID := strings.TrimSpace(routeRef)
	if routeID == "" {
		return
	}
	_, _ = c.Disconnect(ctx, routeID)

	c.mu.Lock()
	delete(c.routes, routeID)
	delete(c.sessions, routeID)
	delete(c.localCfg.Bindings, routeID)
	delete(c.localCfg.AutostartModes, routeID)
	if c.localCfg.DesiredSystemRouteID == routeID {
		c.localCfg.DesiredSystemRouteID = ""
	}
	if c.localCfg.PrimarySystemRouteID == routeID {
		c.localCfg.PrimarySystemRouteID = ""
	}
	_ = saveLocalConfig(c.opts.ConfigDir, c.localCfg)
	c.mu.Unlock()

	c.broadcastSnapshot()
}

// WatchState subscribes to CoreSnapshot updates (emitting the current snapshot immediately).
func (c *Core) WatchState(ctx context.Context) (<-chan CoreSnapshot, func()) {
	ch := make(chan CoreSnapshot, 32)
	c.subMu.Lock()
	c.nextSubID++
	id := c.nextSubID
	c.subs[id] = ch
	c.subMu.Unlock()

	// Emit immediate full snapshot.
	ch <- c.Status()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			c.subMu.Lock()
			delete(c.subs, id)
			close(ch)
			c.subMu.Unlock()
		})
	}
	go func() {
		<-ctx.Done()
		cancel()
	}()
	return ch, cancel
}

func (c *Core) broadcastSnapshot() {
	snap := c.Status()
	c.subMu.Lock()
	defer c.subMu.Unlock()
	for _, ch := range c.subs {
		select {
		case ch <- snap:
		default:
			// Replace stale unread snapshot with latest full snapshot so slow UI never misses state!
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- snap:
			default:
			}
		}
	}
}

func (c *Core) buildSnapshotLocked() CoreSnapshot {
	idSet := make(map[string]struct{})
	for id := range c.routes {
		idSet[id] = struct{}{}
	}
	for id := range c.localCfg.Bindings {
		idSet[id] = struct{}{}
	}
	for id := range c.sessions {
		idSet[id] = struct{}{}
	}
	ids := make([]string, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	routes := make([]RouteSessionSnapshot, 0, len(ids))
	for _, id := range ids {
		routes = append(routes, c.buildRouteSnapshotLocked(id))
	}

	var ap *model.AndroidPolicy
	if c.localCfg.AndroidPolicy != nil {
		cp := *c.localCfg.AndroidPolicy
		cp.Packages = append([]string(nil), cp.Packages...)
		ap = &cp
	}

	var sysRouteID string
	var overallSummary string
	for _, rs := range routes {
		if rs.Mode == ModeSystem && (rs.DesiredState == DesiredConnected || rs.VPNState != VPNOff) {
			sysRouteID = rs.RouteID
			overallSummary = rs.HumanSummary
			break
		}
	}
	if overallSummary == "" {
		if c.helperStatus.KillSwitchActive && c.helperStatus.TrafficBlocked {
			overallSummary = "трафик заблокирован (защита активна)"
		} else {
			overallSummary = "VPN выключен"
		}
	}

	return CoreSnapshot{
		DeviceID:             c.prof.DeviceID,
		UserID:               c.prof.UserID,
		NetworkID:            c.prof.NetworkID,
		RunID:                c.runID,
		ControlEndpoint:      c.endpoint,
		AllowedRemoteEntries: append([]string(nil), c.localCfg.AllowedRemoteEntries...),
		ControlState:         c.ctrlState,
		ControlObservedAt:    c.ctrlObsAt,
		ControlLastError:     c.ctrlLastErr,
		ConfigRevision:       c.configRev,
		ObservedAt:           c.nowFn().UTC(),
		PrimarySystemRouteID: c.localCfg.PrimarySystemRouteID,
		SystemVPNRouteID:     sysRouteID,
		KillSwitchActive:     c.helperStatus.KillSwitchActive,
		TrafficBlocked:       c.helperStatus.TrafficBlocked,
		BlockReason:          c.helperStatus.BlockReason,
		ProtectionBoundary:   c.helperStatus.Stage,
		UnderlayInterface:    c.underlayIface,
		HelperPID:            c.helperStatus.HelperPID,
		ServiceExceptions:    append([]string(nil), c.helperStatus.ServiceExceptions...),
		ProtectionEvents:     append([]sysvpn.ProtectionEvent(nil), c.helperStatus.Events...),
		LocalEntryHealth:     c.buildLocalEntryHealthMapLocked(),
		HumanSummary:         overallSummary,
		Routes:               routes,
		AndroidPolicy:        ap,
	}
}

func (c *Core) buildRouteSnapshotLocked(routeID string) RouteSessionSnapshot {
	snap := RouteSessionSnapshot{
		RouteID:         routeID,
		Mode:            ModeOff,
		DesiredState:    DesiredOff,
		ActualState:     VPNOff,
		IsPrimarySystem: c.localCfg.PrimarySystemRouteID != "" && c.localCfg.PrimarySystemRouteID == routeID,
		VPNState:        VPNOff,
		ObservedAt:      c.nowFn().UTC(),
	}
	if b, ok := c.localCfg.Bindings[routeID]; ok {
		snap.SocksPort = b.SocksPort
		snap.Autostart = b.Autostart
		snap.PinnedRevision = b.PinnedRevision
		if b.Mode != "" {
			snap.Mode = RunMode(b.Mode)
		}
	}
	if am, ok := c.localCfg.AutostartModes[routeID]; ok {
		snap.AutostartMode = am
	} else if snap.Mode == ModeSystem || snap.Mode == ModeSOCKS5 {
		snap.AutostartMode = snap.Mode
	} else if snap.SocksPort > 0 {
		snap.AutostartMode = ModeSOCKS5
	}
	var activeRevObj *pb.RouteRevision
	if r, ok := c.routes[routeID]; ok {
		snap.RouteName = r.GetName()
		snap.ActiveRevision = r.GetActiveRevision()
		snap.LatestRevision = r.GetLatestRevision()
		targetRev := snap.PinnedRevision
		if targetRev == 0 {
			targetRev = r.GetActiveRevision()
			if targetRev == 0 {
				targetRev = r.GetLatestRevision()
			}
		}
		for _, rv := range r.GetRevisions() {
			if rv.GetRevision() == targetRev {
				activeRevObj = rv
				snap.Relays = append([]string(nil), rv.GetRelays()...)
				snap.ExitID = rv.GetExitId()
				break
			}
		}
	}
	if sess, ok := c.sessions[routeID]; ok {
		snap.Mode = sess.mode
		if sess.desiredState != "" {
			snap.DesiredState = sess.desiredState
		}
		if sess.pinnedRevision > 0 {
			snap.PinnedRevision = sess.pinnedRevision
		}
		if sess.socksPort > 0 {
			snap.SocksPort = sess.socksPort
		}
		if sess.socks != nil {
			snap.SocksAddr = sess.socks.Addr()
		}
		snap.VPNState = sess.vpnState
		snap.ActualState = sess.vpnState
		snap.TrafficBlocked = sess.trafficBlocked
		snap.BlockReason = sess.blockReason
		snap.SystemTUN = sess.systemTUN
		snap.UnderlayInterface = c.underlayIface
		if sess.markedBind != nil {
			snap.OuterLocalUDPPort = sess.markedBind.LocalPort()
		}
		if sess.mode == ModeSystem {
			snap.KillSwitchActive = c.helperStatus.KillSwitchActive
			snap.ProtectionBoundary = c.helperStatus.Stage
		}
		snap.Generation = sess.generation
		snap.EntryEndpoint = sess.entryEndpoint
		snap.TunnelAddress = sess.tunnelAddress
		snap.DNSServer = sess.dnsServer
		if sess.exitID != "" {
			snap.ExitID = sess.exitID
		}
		if sess.verifiedExit != nil {
			cp := *sess.verifiedExit
			snap.VerifiedExit = &cp
		}
		snap.ObservedAt = sess.observedAt
		snap.LeaseIssuedAt = sess.leaseIssuedAt
		snap.LeaseValidUntil = sess.leaseValidUntil
		snap.LeaseRenewalCount = sess.leaseRenewalCount
		snap.LeaseCompletedPeriods = sess.leaseCompletedPeriods
		snap.LastErrorReason = sess.lastErrReason
		snap.LastError = sess.lastErr
		snap.RetryCount = sess.retryCount
	}

	snap.HumanSummary = humanSummaryForSession(snap, c.ctrlState)

	// Correlate failing directed UDP hop along this route from latest M06 observations.
	if activeRevObj != nil {
		snap.ProblemEdge = findProblemEdge(activeRevObj, c.observations)
	}
	return snap
}

func findProblemEdge(rev *pb.RouteRevision, obs []*pb.LinkObservation) *ProblemEdge {
	chain := append(append([]string(nil), rev.GetRelays()...), rev.GetExitId())
	for i := 0; i+1 < len(chain); i++ {
		src, dst := chain[i], chain[i+1]
		for _, o := range obs {
			if o.GetSource() == src && o.GetDestination() == dst && o.GetChannel() == pb.ObservationChannel_OBSERVATION_CHANNEL_UDP {
				if o.GetResult() == pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE ||
					o.GetResult() == pb.ObservationResult_OBSERVATION_RESULT_DISABLED {
					var obsAt time.Time
					if o.GetObservedAtUnixNs() > 0 {
						obsAt = time.Unix(0, o.GetObservedAtUnixNs()).UTC()
					}
					return &ProblemEdge{
						Source:                  src,
						Destination:             dst,
						Channel:                 model.ChannelUDP,
						TargetEndpoint:          o.GetTargetEndpoint(),
						Result:                  protoObsResultToModel(o.GetResult()),
						Reason:                  protoReasonToModel(o.GetReason()),
						UnidirectionalConfirmed: o.GetUnidirectionalConfirmed(),
						Detail:                  o.GetDetail(),
						ObservedAt:              obsAt,
					}
				}
			}
		}
	}
	return nil
}

// Shutdown gracefully stops all active tunnels, SOCKS5 listeners, control watch, and gRPC connections.
func (c *Core) Shutdown(_ context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	for _, sess := range c.sessions {
		sess.generation++
		sess.manualDisconnect = true
		if sess.cancelRun != nil {
			sess.cancelRun()
		}
		c.closeSessionHandlesLocked(sess)
	}
	c.mu.Unlock()

	c.cancel()
	c.resetConn()
	c.wg.Wait()
	return nil
}

// --- Helpers ---

func buildAWGConfigFromProfile(routeID string, priv awg.Key, p *pb.GetPreparedProfileResponse) (awg.DeviceConfig, error) {
	exitPub, err := awg.ParseKeyBase64(p.GetExitPublicAwgKey())
	if err != nil {
		return awg.DeviceConfig{}, fmt.Errorf("parse exit AWG key: %w", err)
	}
	tunAddrStr := p.GetTunnelAddress()
	var localIP netip.Addr
	if pfx, err := netip.ParsePrefix(tunAddrStr); err == nil {
		localIP = pfx.Addr()
	} else if ip, err2 := netip.ParseAddr(tunAddrStr); err2 == nil {
		localIP = ip
	} else {
		return awg.DeviceConfig{}, fmt.Errorf("parse tunnel_address %q: %w", tunAddrStr, err)
	}
	var dnsAddrs []netip.Addr
	if p.GetDnsServer() != "" {
		if dip, err := netip.ParseAddr(p.GetDnsServer()); err == nil {
			dnsAddrs = []netip.Addr{dip}
		}
	}
	prof := awg.DefaultProfile()
	if ap := p.GetAwgProfile(); ap != nil && ap.GetH1() != 0 {
		prof = awg.Profile{
			Name: ap.GetProfileId(),
			Jc:   int(ap.GetJc()),
			Jmin: int(ap.GetJmin()),
			Jmax: int(ap.GetJmax()),
			S1:   int(ap.GetS1()),
			S2:   int(ap.GetS2()),
			S3:   int(ap.GetS3()),
			S4:   int(ap.GetS4()),
			H1:   ap.GetH1(),
			H2:   ap.GetH2(),
			H3:   ap.GetH3(),
			H4:   ap.GetH4(),
		}
	}
	return awg.DeviceConfig{
		InterfaceName:  "wt-" + routeID,
		MTU:            awg.DefaultMTU,
		PrivateKey:     priv,
		Profile:        prof,
		LogLevel:       device.LogLevelSilent,
		LocalAddresses: []netip.Addr{localIP},
		DNSServers:     dnsAddrs,
		Peers: []awg.PeerConfig{
			{
				PublicKey:           exitPub,
				Endpoint:            p.GetEntryEndpoint(),
				AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				PersistentKeepalive: 5,
			},
		},
	}, nil
}

func probeDNSInTunnel(ctx context.Context, dialer socks5.TunnelDialer, dnsServer, domain string) error {
	if !strings.Contains(dnsServer, ":") {
		dnsServer = net.JoinHostPort(dnsServer, "53")
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	q := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(q[0:2], txID)
	binary.BigEndian.PutUint16(q[2:4], 0x0100)
	binary.BigEndian.PutUint16(q[4:6], 1)
	for _, lbl := range labels {
		q = append(q, byte(len(lbl)))
		q = append(q, []byte(lbl)...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)

	conn, err := dialer.DialContext(ctx, "udp4", dnsServer)
	if err != nil {
		return err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	if _, err := conn.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != txID {
		return errors.New("invalid DNS probe reply")
	}
	return nil
}

func verifyHTTPInTunnel(ctx context.Context, dialer socks5.TunnelDialer, rawURL string) (string, error) {
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(dctx, "tcp4", addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("verify URL returned HTTP %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var payload struct {
		RemoteIP string `json:"remote_ip"`
	}
	if json.Unmarshal(body, &payload) == nil && payload.RemoteIP != "" {
		return payload.RemoteIP, nil
	}
	return "", nil
}

func isAllowedRemoteEndpoint(endpoint string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	for _, a := range allowed {
		ah, _, err := net.SplitHostPort(a)
		if err != nil {
			ah = a
		}
		if strings.EqualFold(strings.TrimSpace(ah), strings.TrimSpace(host)) {
			return true
		}
	}
	return false
}

func isTerminalAuthError(err error) bool {
	if err == nil {
		return false
	}
	code := status.Code(err)
	msg := err.Error()
	if code == codes.Unauthenticated || strings.Contains(msg, string(model.ReasonDeviceRevoked)) || strings.Contains(msg, string(model.ReasonGrantExpired)) {
		return true
	}
	return false
}

func shouldResetControlConn(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || isTerminalAuthError(err) {
		return false
	}
	msg := err.Error()
	if strings.Contains(msg, string(model.ReasonQuorumUnavailable)) || strings.Contains(msg, "NOT_LEADER") {
		return false
	}
	switch status.Code(err) {
	case codes.OK, codes.Canceled, codes.InvalidArgument, codes.NotFound,
		codes.AlreadyExists, codes.PermissionDenied, codes.FailedPrecondition,
		codes.Aborted, codes.OutOfRange, codes.Unimplemented, codes.Unauthenticated:
		return false
	default:
		return true
	}
}

const (
	sleepDetectTickInterval = 500 * time.Millisecond
	sleepJumpThreshold      = 5 * time.Second
	postWakeFastRetryWindow = 30 * time.Second
	postWakeMaxRetryDelay   = 2 * time.Second
	postWakeVerifyGrace     = 15 * time.Second
)

func (c *Core) sleepWakeWatchLoop() {
	defer c.wg.Done()
	t := time.NewTicker(sleepDetectTickInterval)
	defer t.Stop()
	lastWall := c.nowFn().UTC().Round(0)
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			nowWall := c.nowFn().UTC().Round(0)
			jump := nowWall.Sub(lastWall)
			lastWall = nowWall
			if jump >= sleepJumpThreshold {
				c.handleSystemWake(jump)
			}
		}
	}
}

func (c *Core) handleSystemWake(sleepDur time.Duration) {
	now := c.nowFn().UTC()
	c.logger.Info("detected system wake from sleep; refreshing control and transport sockets",
		"sleep_duration", sleepDur.Round(time.Millisecond))

	c.mu.Lock()
	c.lastWakeAt = now
	clear(c.entryIPHealth)
	clear(c.entryNodeHealth)
	var binds []*awg.MarkedUDPBind
	for _, sess := range c.sessions {
		if sess.markedBind != nil {
			binds = append(binds, sess.markedBind)
		}
	}
	c.signalRetryWakeLocked()
	c.mu.Unlock()

	c.resetConn()

	if c.sysHelper != nil {
		rCtx, rCancel := context.WithTimeout(c.ctx, 2*time.Second)
		if st, err := c.sysHelper.RefreshUnderlay(rCtx, c.runID, c.helperGen()); err == nil {
			c.updateHelperStatus(st)
		}
		rCancel()
	}

	for _, mb := range binds {
		if rerr := mb.Rebind(); rerr != nil {
			c.logger.Debug("post-wake marked UDP rebind deferred", "err", rerr)
		}
	}
}

func (c *Core) signalRetryWakeLocked() {
	if c.retryWakeCh != nil {
		close(c.retryWakeCh)
	}
	c.retryWakeCh = make(chan struct{})
}

func (c *Core) signalRetryWake() {
	c.mu.Lock()
	c.signalRetryWakeLocked()
	c.mu.Unlock()
}

func (c *Core) inPostWakeWindow(window time.Duration) bool {
	c.mu.RLock()
	wakeAt := c.lastWakeAt
	c.mu.RUnlock()
	if wakeAt.IsZero() {
		return false
	}
	elapsed := c.nowFn().UTC().Sub(wakeAt)
	return elapsed >= 0 && elapsed <= window
}

func (c *Core) nextRetryDelay(cur time.Duration) time.Duration {
	next := min(cur*2, c.opts.MaxRetryDelay)
	if c.inPostWakeWindow(postWakeFastRetryWindow) && next > postWakeMaxRetryDelay {
		next = max(c.opts.BaseRetryDelay, min(next, postWakeMaxRetryDelay))
	}
	return next
}

func (c *Core) sleepRetry(ctx context.Context, base time.Duration, withJitter bool) bool {
	if c.inPostWakeWindow(postWakeFastRetryWindow) && base > postWakeMaxRetryDelay {
		base = max(c.opts.BaseRetryDelay, min(base, postWakeMaxRetryDelay))
	}
	d := base
	if withJitter {
		factor := 0.8 + mathrand.Float64()*0.4 // [0.8, 1.2]
		d = time.Duration(float64(base) * factor)
	}
	c.mu.RLock()
	wakeCh := c.retryWakeCh
	c.mu.RUnlock()

	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wakeCh:
		return ctx.Err() == nil
	case <-t.C:
		return true
	}
}

func (c *Core) rebindSessionSocket(routeID string, gen uint64) {
	c.mu.RLock()
	var mb *awg.MarkedUDPBind
	if sess := c.sessions[routeID]; sess != nil && sess.generation == gen {
		mb = sess.markedBind
	}
	c.mu.RUnlock()
	if mb != nil {
		_ = mb.Rebind()
	}
}

func classifyErrorReason(err error) model.UIReason {
	msg := err.Error()
	switch {
	case strings.Contains(msg, string(model.ReasonDeviceRevoked)):
		return model.ReasonDeviceRevoked
	case strings.Contains(msg, string(model.ReasonGrantExpired)):
		return model.ReasonGrantExpired
	case strings.Contains(msg, string(model.ReasonRouteNotReady)):
		return model.ReasonRouteNotReady
	case strings.Contains(msg, string(model.ReasonExitUnreachable)):
		return model.ReasonExitUnreachable
	case strings.Contains(msg, string(model.ReasonQuorumUnavailable)):
		return model.ReasonQuorumUnavailable
	default:
		return model.ReasonEdgeTimeout
	}
}

func shortKeyFP(pubBase64 string) string {
	if pubBase64 == "" {
		return ""
	}
	h := sha256.Sum256([]byte(pubBase64))
	return hex.EncodeToString(h[:8])
}

func pbObsKey(o *pb.LinkObservation) string {
	return fmt.Sprintf("%s|%s|%d|%s", o.GetSource(), o.GetDestination(), o.GetChannel(), o.GetTargetEndpoint())
}

func protoObsResultToModel(r pb.ObservationResult) model.ObservationResult {
	switch r {
	case pb.ObservationResult_OBSERVATION_RESULT_AVAILABLE:
		return model.ObsAvailable
	case pb.ObservationResult_OBSERVATION_RESULT_DEGRADED:
		return model.ObsDegraded
	case pb.ObservationResult_OBSERVATION_RESULT_UNREACHABLE:
		return model.ObsUnreachable
	case pb.ObservationResult_OBSERVATION_RESULT_DISABLED:
		return model.ObsDisabled
	default:
		return model.ObsUnknown
	}
}

func protoReasonToModel(r pb.UIReason) model.UIReason {
	switch r {
	case pb.UIReason_UI_REASON_EDGE_TIMEOUT:
		return model.ReasonEdgeTimeout
	case pb.UIReason_UI_REASON_EXIT_UNREACHABLE:
		return model.ReasonExitUnreachable
	case pb.UIReason_UI_REASON_STALE_OBSERVATION:
		return model.ReasonStaleObservation
	case pb.UIReason_UI_REASON_LOCAL_PORT_IN_USE:
		return model.ReasonLocalPortInUse
	case pb.UIReason_UI_REASON_ROUTE_NOT_READY:
		return model.ReasonRouteNotReady
	case pb.UIReason_UI_REASON_GRANT_EXPIRED:
		return model.ReasonGrantExpired
	case pb.UIReason_UI_REASON_REVISION_CONFLICT:
		return model.ReasonRevisionConflict
	case pb.UIReason_UI_REASON_DEVICE_REVOKED:
		return model.ReasonDeviceRevoked
	default:
		return model.ReasonNone
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func sleepWithJitter(ctx context.Context, base time.Duration) bool {
	factor := 0.8 + mathrand.Float64()*0.4 // [0.8, 1.2]
	return sleepCtx(ctx, time.Duration(float64(base)*factor))
}

// Keep pki import available if needed for future helper extensions.
var _ = pki.KindDevice
