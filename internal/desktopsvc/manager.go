package desktopsvc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/androidbridge"
	"wiretire/internal/buildinfo"
	"wiretire/internal/clientcore"
	"wiretire/internal/clientipc"
	"wiretire/internal/control"
	"wiretire/internal/pki"
	"wiretire/internal/qrcode"
	"wiretire/internal/state"
	"wiretire/internal/sysvpn"
	"wiretire/internal/updater"
)

// DesktopRouteView merges control-plane catalog revisions with local session/SOCKS5/SystemVPN state.
type DesktopRouteView struct {
	RouteID        string                   `json:"route_id"`
	Name           string                   `json:"name"`
	OwnerID        string                   `json:"owner_id,omitempty"`
	ActiveRevision uint64                   `json:"active_revision"`
	LatestRevision uint64                   `json:"latest_revision"`
	PinnedRevision uint64                   `json:"pinned_revision,omitempty"`
	Relays         []string                 `json:"relays"`
	ExitID         string                   `json:"exit_id"`
	Revisions      []androidbridge.RouteRevDTO `json:"revisions,omitempty"`

	Mode           clientcore.RunMode       `json:"mode"`
	VPNState       clientcore.VPNState      `json:"vpn_state"`
	SocksPort      uint16                   `json:"socks_port,omitempty"`
	SocksAddr      string                   `json:"socks_addr,omitempty"`
	Autostart       bool                     `json:"autostart"`
	AutostartMode   clientcore.RunMode       `json:"autostart_mode,omitempty"`
	IsPrimarySystem bool                     `json:"is_primary_system,omitempty"`
	TrafficBlocked  bool                     `json:"traffic_blocked,omitempty"`
	SystemTUN      string                   `json:"system_tun,omitempty"`
	EntryEndpoint  string                   `json:"entry_endpoint,omitempty"`
	TunnelAddress  string                   `json:"tunnel_address,omitempty"`
	DNSServer      string                   `json:"dns_server,omitempty"`
	HumanSummary   string                   `json:"human_summary,omitempty"`
	LastError      string                   `json:"last_error,omitempty"`
	VerifiedExit   *clientcore.VerifiedExit `json:"verified_exit,omitempty"`
	ProblemEdge    *clientcore.ProblemEdge  `json:"problem_edge,omitempty"`
}

// OwnerManagementView is ONLY populated when Role == "owner" (IsOwner == true).
// For regular users, Owner is strictly nil so no network management controls or admin state are exposed.
type OwnerManagementView struct {
	HasQuorum          bool                                 `json:"has_quorum"`
	LeaderID           string                               `json:"leader_id,omitempty"`
	VoterCount         int                                  `json:"voter_count"`
	QuorumSize         int                                  `json:"quorum_size"`
	HasLocalCA         bool                                 `json:"has_local_ca"`
	PendingEnrollments []androidbridge.PendingEnrollmentDTO `json:"pending_enrollments"`
	Devices            []androidbridge.DeviceDTO            `json:"devices"`
	Users              []androidbridge.UserDTO              `json:"users"`
	Grants             []androidbridge.GrantDTO             `json:"grants"`
}

// DesktopState is the unified role-aware state returned over IPC to the desktop GUI, tray, KDE/GNOME widgets, and wiretirectl.
type DesktopState struct {
	OS                string                          `json:"os"`
	Version           string                          `json:"version"`
	Update            updater.StatusDTO               `json:"update"`
	ServiceMode       ServiceMode                     `json:"service_mode"`
	IPCEndpoint       string                          `json:"ipc_endpoint"`
	PID               int                             `json:"pid"`
	ConfigDir         string                          `json:"config_dir"`
	CanSystemVPN      bool                            `json:"can_system_vpn"`
	SystemVPNHInt     string                          `json:"system_vpn_hint,omitempty"`
	Enrolled          bool                            `json:"enrolled"`
	PendingEnrollment *androidbridge.JoinSubmitResult `json:"pending_enrollment,omitempty"`

	NetworkID        string                  `json:"network_id,omitempty"`
	UserID           string                  `json:"user_id,omitempty"`
	DeviceID         string                  `json:"device_id,omitempty"`
	Role             string                  `json:"role,omitempty"`     // "owner" | "user"
	IsOwner          bool                    `json:"is_owner"`           // true ONLY for network owner
	CanEditRoutes    bool                    `json:"can_edit_routes"`    // true for owner or user with route edit grant
	ControlEndpoint  string                  `json:"control_endpoint,omitempty"`
	ControlState     clientcore.ControlState `json:"control_state"`
	ControlLastError string                  `json:"control_last_error,omitempty"`
	ConfigRevision   uint64                  `json:"config_revision,omitempty"`

	PrimarySystemRouteID string             `json:"primary_system_route_id,omitempty"`
	SystemVPNRouteID     string             `json:"system_vpn_route_id,omitempty"`
	KillSwitchActive bool               `json:"kill_switch_active"`
	TrafficBlocked   bool               `json:"traffic_blocked"`
	HumanSummary     string             `json:"human_summary,omitempty"`
	Routes           []DesktopRouteView `json:"routes"`
	Nodes            []androidbridge.NodeDTO        `json:"nodes"`
	Observations     []androidbridge.ObservationDTO `json:"observations"`
	OwnDevices       []androidbridge.DeviceDTO      `json:"own_devices,omitempty"`

	// Owner is nil whenever !IsOwner.
	Owner *OwnerManagementView `json:"owner,omitempty"`
}

// Options configures the unified Desktop Service Manager.
type Options struct {
	Mode                 ServiceMode
	ConfigDir            string
	IPCEndpoint          string
	AllowedGroup         string
	EndpointOverride     string
	AllowedRemoteEntries []string
	SysHelperSocket      string
	SysController        sysvpn.Controller
	CrashAfterStage      string
	HealthCheckInterval  time.Duration
	TunnelFactory        clientcore.TunnelFactory
	Logger               *slog.Logger
	SkipAutostart        bool
}

// Manager supervises the long-lived desktop background daemon (user or system mode),
// owns the local IPC server (Unix socket / Windows Named Pipe), hot-starts clientcore.Core
// upon enrollment or OS boot, and enforces strict owner-vs-user role boundaries.
type Manager struct {
	opts    Options
	logger  *slog.Logger
	updater *updater.Checker

	mu            sync.RWMutex
	core          *clientcore.Core
	sysCtrl       sysvpn.Controller
	sysVPNHint    string
	ipcSrv        *clientipc.Server
	cachedRole    string // "owner" | "user"
	cachedAt      time.Time
	cachedCatalog *DesktopState
	stopCh        chan struct{}
	stopOnce      sync.Once
}

func Start(opts Options) (*Manager, error) {
	if opts.Mode == "" {
		opts.Mode = ServiceModeUser
	}
	if strings.TrimSpace(opts.ConfigDir) == "" {
		opts.ConfigDir = DefaultConfigDir(opts.Mode)
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	dirPerm := os.FileMode(0o700)
	if err := os.MkdirAll(opts.ConfigDir, dirPerm); err != nil {
		return nil, fmt.Errorf("mkdir config dir %s: %w", opts.ConfigDir, err)
	}

	m := &Manager{
		opts:    opts,
		logger:  opts.Logger,
		updater: updater.NewChecker(updater.Options{ConfigDir: opts.ConfigDir}),
		stopCh:  make(chan struct{}),
	}
	m.initSysController()

	// If already enrolled on disk, start clientcore.Core immediately (fail fast if profile is invalid or blocked by allowed_entries).
	if _, err := control.LoadClientProfile(opts.ConfigDir); err == nil {
		if err := m.openCore(true); err != nil {
			return nil, fmt.Errorf("open clientcore: %w", err)
		}
	}

	ipcEP := strings.TrimSpace(opts.IPCEndpoint)
	if ipcEP == "" {
		if opts.Mode == ServiceModeSystem {
			ipcEP = clientipc.SystemEndpoint()
		} else {
			ipcEP = clientipc.UserEndpoint(opts.ConfigDir)
		}
	}

	ipcSrv, err := clientipc.StartServerWithOptions(clientipc.ServerOptions{
		Endpoint:      ipcEP,
		SystemMode:    opts.Mode == ServiceModeSystem,
		AllowedGroup:  opts.AllowedGroup,
		CoreGetter:    m.Core,
		ExtraHandlers: m.registerDesktopHandlers,
		OnStop:        m.TriggerStop,
	})
	if err != nil {
		m.closeCore()
		return nil, err
	}
	m.ipcSrv = ipcSrv
	m.updater.StartBackground()
	return m, nil
}

func (m *Manager) initSysController() {
	if m.opts.SysController != nil {
		m.sysCtrl = m.opts.SysController
		return
	}
	if strings.TrimSpace(m.opts.SysHelperSocket) != "" {
		m.sysCtrl = sysvpn.NewClient(strings.TrimSpace(m.opts.SysHelperSocket))
		return
	}
	if m.opts.Mode == ServiceModeSystem {
		ctrl, err := sysvpn.DefaultPrivilegedController(m.opts.ConfigDir)
		if err == nil {
			m.sysCtrl = ctrl
			return
		}
		m.sysVPNHint = err.Error()
		return
	}
	// In user mode on Linux, check if packaged /run/wiretire/syshelper.sock is available.
	if runtime.GOOS == "linux" {
		const sock = "/run/wiretire/syshelper.sock"
		if _, err := os.Stat(sock); err == nil {
			m.sysCtrl = sysvpn.NewClient(sock)
			return
		}
		m.sysVPNHint = "Для подключения основного маршрута всей ОС запустите системную службу (sudo systemctl enable --now wiretire.service или wiretire-syshelper.service). Локальные SOCKS5-туннели работают без прав root."
		return
	}
	if runtime.GOOS == "darwin" {
		m.sysVPNHint = "Для основного маршрута всей ОС включите системную службу WireTire (LaunchDaemon). Режим SOCKS5-туннеля доступен без прав администратора."
		return
	}
	m.sysVPNHint = "Для основного маршрута всей ОС запустите службу WireTireService (services.msc). Режим SOCKS5-туннеля доступен от обычного пользователя."
}

func (m *Manager) openCore(runAutostarts bool) error {
	m.mu.Lock()
	if m.core != nil {
		m.mu.Unlock()
		return nil
	}
	sysCtrl := m.sysCtrl
	m.mu.Unlock()

	core, err := clientcore.Open(clientcore.Options{
		ConfigDir:            m.opts.ConfigDir,
		EndpointOverride:     m.opts.EndpointOverride,
		AllowedRemoteEntries: m.opts.AllowedRemoteEntries,
		SysController:        sysCtrl,
		CrashAfterStage:      m.opts.CrashAfterStage,
		HealthCheckInterval:  m.opts.HealthCheckInterval,
		TunnelFactory:        m.opts.TunnelFactory,
		Logger:               m.logger,
		SkipAutostart:        true,
	})
	if err != nil {
		return err
	}

	m.mu.Lock()
	if m.core != nil {
		m.mu.Unlock()
		_ = core.Shutdown(context.Background())
		return nil
	}
	m.core = core
	m.mu.Unlock()

	if runAutostarts && !m.opts.SkipAutostart {
		go core.RunAutostarts()
	}
	return nil
}

func (m *Manager) reloadCore() error {
	m.closeCore()
	return m.openCore(true)
}

func (m *Manager) closeCore() {
	m.mu.Lock()
	c := m.core
	m.core = nil
	m.mu.Unlock()
	if c != nil {
		_ = c.Shutdown(context.Background())
	}
}

func (m *Manager) Core() *clientcore.Core {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.core
}

func (m *Manager) IPCEndpoint() string {
	if m.ipcSrv == nil {
		return ""
	}
	return m.ipcSrv.Endpoint()
}

func (m *Manager) StopCh() <-chan struct{} { return m.stopCh }

func (m *Manager) TriggerStop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
}

func (m *Manager) Close() error {
	m.TriggerStop()
	if m.updater != nil {
		m.updater.Stop()
	}
	if m.ipcSrv != nil {
		_ = m.ipcSrv.Close()
	}
	m.closeCore()
	return nil
}

// --- Control-plane dial helper (uses marked underlay socket when System VPN is active) ---

func (m *Manager) dialControl(ctx context.Context) (*grpc.ClientConn, control.ClientProfile, error) {
	prof, err := control.LoadClientProfile(m.opts.ConfigDir)
	if err != nil {
		return nil, control.ClientProfile{}, err
	}
	var dialFn func(context.Context, string) (net.Conn, error)
	if m.sysCtrl != nil {
		dialFn = func(dctx context.Context, addr string) (net.Conn, error) {
			if conn, _, merr := m.sysCtrl.DialMarkedTCP(dctx, "desktop-rpc", 1, addr); merr == nil {
				return conn, nil
			}
			var d net.Dialer
			d.Timeout = 4 * time.Second
			return d.DialContext(dctx, "tcp", addr)
		}
	}
	cc, _, err := control.DialClientDirEndpointWithDialer(m.opts.ConfigDir, m.opts.EndpointOverride, nil, dialFn)
	if err != nil {
		return nil, control.ClientProfile{}, err
	}
	_ = ctx
	return cc, prof, nil
}

// Keep the state and error from the same observation. BuildState starts with a
// background snapshot, then may get a newer answer from ListRoutes.
func (st *DesktopState) setControlResult(meta *pb.ReadMeta, err error) {
	if err != nil {
		if st.ControlState == clientcore.ControlRevoked || isCertOrAuthRejectedError(err) {
			st.ControlState = clientcore.ControlRevoked
		} else {
			st.ControlState = clientcore.ControlUnreachable
		}
		st.ControlLastError = err.Error()
		return
	}
	st.ControlState = clientcore.ControlConnected
	st.ControlLastError = ""
	if meta != nil {
		st.ConfigRevision = meta.GetConfigRevision()
		if meta.GetStale() {
			st.ControlState = clientcore.ControlDegraded
		}
	}
}

// BuildState constructs the full role-aware DesktopState.
// Network management data (Owner field) is populated ONLY when the authenticated user has UserRole == OWNER.
func (m *Manager) BuildState(ctx context.Context, forceRefresh bool) DesktopState {
	var updSt updater.StatusDTO
	if m.updater != nil {
		updSt = m.updater.Status()
	}
	st := DesktopState{
		OS:            runtime.GOOS,
		Version:       buildinfo.Version,
		Update:        updSt,
		ServiceMode:   m.opts.Mode,
		IPCEndpoint:   m.IPCEndpoint(),
		PID:           os.Getpid(),
		ConfigDir:     m.opts.ConfigDir,
		CanSystemVPN:  m.sysCtrl != nil,
		SystemVPNHInt: m.sysVPNHint,
		ControlState:  clientcore.ControlUnreachable,
		Routes:        []DesktopRouteView{},
		Nodes:         []androidbridge.NodeDTO{},
		Observations:  []androidbridge.ObservationDTO{},
	}

	prof, err := control.LoadClientProfile(m.opts.ConfigDir)
	if err != nil {
		if raw, rerr := os.ReadFile(filepath.Join(m.opts.ConfigDir, "pending_enrollment.json")); rerr == nil {
			var pj control.PendingEnrollmentState
			if json.Unmarshal(raw, &pj) == nil && pj.EnrollmentID != "" {
				st.PendingEnrollment = &androidbridge.JoinSubmitResult{
					EnrollmentID:         pj.EnrollmentID,
					NetworkID:            pj.NetworkID,
					DeviceID:             pj.DeviceID,
					Endpoint:             pj.Endpoint,
					PublicKeyFingerprint: pj.PublicKeyFingerprint,
					Status:               "pending_approval",
				}
			}
		}
		st.HumanSummary = "Устройство не зарегистрировано в сети"
		return st
	}

	st.Enrolled = true
	st.NetworkID = prof.NetworkID
	st.UserID = prof.UserID
	st.DeviceID = prof.DeviceID
	st.ControlEndpoint = prof.Endpoint
	if m.opts.EndpointOverride != "" {
		st.ControlEndpoint = m.opts.EndpointOverride
	}

	hasLocalCA := false
	if _, serr := os.Stat(filepath.Join(m.opts.ConfigDir, "ca.key")); serr == nil {
		hasLocalCA = true
	}

	// Merge live CoreSnapshot sessions first so local VPN/SOCKS status is always real-time.
	sessionByRoute := make(map[string]clientcore.RouteSessionSnapshot)
	var localEntryHealth map[string]clientcore.LocalEntryNodeHealth
	if c := m.Core(); c != nil {
		cs := c.Status()
		st.ControlState = cs.ControlState
		st.ControlLastError = cs.ControlLastError
		st.ConfigRevision = cs.ConfigRevision
		st.PrimarySystemRouteID = cs.PrimarySystemRouteID
		st.SystemVPNRouteID = cs.SystemVPNRouteID
		st.KillSwitchActive = cs.KillSwitchActive
		st.TrafficBlocked = cs.TrafficBlocked
		st.HumanSummary = cs.HumanSummary
		localEntryHealth = cs.LocalEntryHealth
		for _, rs := range cs.Routes {
			sessionByRoute[rs.RouteID] = rs
		}
	}

	// Use short cache (2.5s) for remote cluster/users/nodes queries unless forceRefresh is set,
	// avoiding hammering control plane when tray/widgets poll status frequently.
	m.mu.RLock()
	cached := m.cachedCatalog
	cachedAge := time.Since(m.cachedAt)
	m.mu.RUnlock()

	if !forceRefresh && st.ControlState != clientcore.ControlRevoked && cached != nil && cachedAge < 2500*time.Millisecond && cached.DeviceID == prof.DeviceID {
		return mergeLiveSessionsIntoCached(*cached, st, sessionByRoute, localEntryHealth)
	}

	rpcCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	cc, _, refreshErr := m.dialControl(rpcCtx)
	var lr *pb.ListRoutesResponse
	if refreshErr == nil {
		defer cc.Close()
		lr, refreshErr = pb.NewRoutesServiceClient(cc).ListRoutes(rpcCtx, &pb.ListRoutesRequest{})
	}
	st.setControlResult(lr.GetMeta(), refreshErr)
	if refreshErr != nil {
		// Never restore owner views from the catalog on an explicit access denial.
		code := status.Code(refreshErr)
		if st.ControlState == clientcore.ControlRevoked || code == codes.PermissionDenied || code == codes.Unauthenticated {
			m.invalidateCache()
			st.Routes = buildOfflineRoutes(sessionByRoute)
			return st
		}
		if cached != nil && cached.DeviceID == prof.DeviceID {
			return mergeLiveSessionsIntoCached(*cached, st, sessionByRoute, localEntryHealth)
		}
		// Offline fallback from local sessions + local CA hint
		st.Role = "user"
		if hasLocalCA || prof.HasCA {
			st.Role = "owner"
			st.IsOwner = true
			st.CanEditRoutes = true
			st.Owner = &OwnerManagementView{
				HasLocalCA:         hasLocalCA,
				PendingEnrollments: []androidbridge.PendingEnrollmentDTO{},
				Devices:            []androidbridge.DeviceDTO{},
				Users:              []androidbridge.UserDTO{},
				Grants:             []androidbridge.GrantDTO{},
			}
		}
		st.Routes = buildOfflineRoutes(sessionByRoute)
		return st
	}

	// 1. Routes
	routeMap := make(map[string]DesktopRouteView)
	for _, r := range lr.GetRoutes() {
		rvView := DesktopRouteView{
			RouteID:        r.GetRouteId(),
			Name:           r.GetName(),
			OwnerID:        r.GetOwnerId(),
			ActiveRevision: r.GetActiveRevision(),
			LatestRevision: r.GetLatestRevision(),
			Mode:           clientcore.ModeOff,
			VPNState:       clientcore.VPNOff,
			Relays:         []string{},
		}
		targetRev := r.GetActiveRevision()
		if targetRev == 0 {
			targetRev = r.GetLatestRevision()
		}
		for _, rv := range r.GetRevisions() {
			rvView.Revisions = append(rvView.Revisions, androidbridge.RouteRevDTO{
				Revision: rv.GetRevision(),
				Relays:   append([]string(nil), rv.GetRelays()...),
				ExitID:   rv.GetExitId(),
				State:    strings.ToLower(strings.TrimPrefix(rv.GetState().String(), "ROUTE_REVISION_STATE_")),
			})
			if rv.GetRevision() == targetRev {
				rvView.Relays = append([]string(nil), rv.GetRelays()...)
				rvView.ExitID = rv.GetExitId()
			}
		}
		routeMap[rvView.RouteID] = rvView
	}

	// 2. Topology Graph
	now := time.Now().UTC()
	voterCount := 0
	if gr, gerr := pb.NewTopologyServiceClient(cc).GetGraph(rpcCtx, &pb.GetGraphRequest{}); gerr == nil {
		control.SyncProfileEndpoints(m.opts.ConfigDir, gr.GetNodes())
		for _, n := range gr.GetNodes() {
			if n.GetRaftVoter() {
				voterCount++
			}
			nd := androidbridge.NodeDTO{
				NodeID:         n.GetNodeId(),
				Label:          n.GetLabel(),
				Endpoints:      append([]string(nil), n.GetEndpoints()...),
				Enabled:        n.GetEnabled(),
				RaftVoter:      n.GetRaftVoter(),
				CanRelay:       n.GetCapabilities().GetRelay(),
				CanExit:        n.GetCapabilities().GetExit() && n.GetAwgPublicKey() != "",
				CanController:  n.GetCapabilities().GetController(),
				ExitTunnelCIDR: n.GetExitTunnelCidr(),
				ExitDNS:        n.GetExitDnsServer(),
			}
			if eh, ok := localEntryHealth[nd.NodeID]; ok {
				nd.EntryUnreachable = eh.EntryUnreachable
				nd.PreferredEntryIP = eh.PreferredEntryIP
				nd.BlockedEntryIPs = append([]string(nil), eh.BlockedEntryIPs...)
			}
			st.Nodes = append(st.Nodes, nd)
		}
		sort.Slice(st.Nodes, func(i, j int) bool { return st.Nodes[i].NodeID < st.Nodes[j].NodeID })

		for _, o := range gr.GetObservations() {
			obsSec := o.GetObservedAtUnixNs() / int64(time.Second)
			ageSec := int64(0)
			if obsSec > 0 && now.Unix() > obsSec {
				ageSec = now.Unix() - obsSec
			}
			st.Observations = append(st.Observations, androidbridge.ObservationDTO{
				Source:                  o.GetSource(),
				Destination:             o.GetDestination(),
				Channel:                 strings.ToLower(strings.TrimPrefix(o.GetChannel().String(), "OBSERVATION_CHANNEL_")),
				TargetEndpoint:          o.GetTargetEndpoint(),
				Result:                  strings.ToLower(strings.TrimPrefix(o.GetResult().String(), "OBSERVATION_RESULT_")),
				Reason:                  strings.TrimPrefix(o.GetReason().String(), "UI_REASON_"),
				RTTMs:                   o.GetRttMs(),
				ObservedAtUnixSec:       obsSec,
				AgeSec:                  ageSec,
				UnidirectionalConfirmed: o.GetUnidirectionalConfirmed(),
				Detail:                  o.GetDetail(),
			})
		}
	}

	// 3. Role detection: ONLY owners succeed on ClusterStatus / ListUsers / ListPending.
	st.Role = "user"
	st.IsOwner = false
	var ownerView *OwnerManagementView

	csResp, csErr := pb.NewClusterInternalServiceClient(cc).ClusterStatus(rpcCtx, &pb.ClusterStatusRequest{})
	uResp, uErr := pb.NewUsersServiceClient(cc).ListUsers(rpcCtx, &pb.ListUsersRequest{})
	if csErr == nil || uErr == nil {
		st.Role = "owner"
		st.IsOwner = true
		st.CanEditRoutes = true
		quorumSize := 1
		if voterCount > 0 {
			quorumSize = voterCount/2 + 1
		}
		ownerView = &OwnerManagementView{
			HasLocalCA:         hasLocalCA,
			VoterCount:         voterCount,
			QuorumSize:         quorumSize,
			PendingEnrollments: []androidbridge.PendingEnrollmentDTO{},
			Devices:            []androidbridge.DeviceDTO{},
			Users:              []androidbridge.UserDTO{},
			Grants:             []androidbridge.GrantDTO{},
		}
		if csErr == nil {
			ownerView.HasQuorum = csResp.GetHasQuorum()
			ownerView.LeaderID = csResp.GetLeaderId()
		}
		if uErr == nil {
			for _, u := range uResp.GetUsers() {
				rStr := "user"
				if u.GetRole() == pb.UserRole_USER_ROLE_OWNER {
					rStr = "owner"
				}
				ownerView.Users = append(ownerView.Users, androidbridge.UserDTO{
					UserID:  u.GetUserId(),
					Role:    rStr,
					Enabled: u.GetEnabled(),
				})
			}
			sort.Slice(ownerView.Users, func(i, j int) bool { return ownerView.Users[i].UserID < ownerView.Users[j].UserID })
		}
		if pResp, pErr := pb.NewEnrollmentServiceClient(cc).ListPending(rpcCtx, &pb.ListPendingEnrollmentsRequest{}); pErr == nil {
			for _, pe := range pResp.GetEnrollments() {
				ownerView.PendingEnrollments = append(ownerView.PendingEnrollments, androidbridge.PendingEnrollmentDTO{
					EnrollmentID:         pe.GetEnrollmentId(),
					Kind:                 pe.GetInviteKind(),
					TargetUserID:         pe.GetTargetUserId(),
					ApplicantID:          pe.GetApplicantId(),
					PublicKeyFingerprint: pe.GetPublicKeyFingerprint(),
					Status:               pe.GetStatus(),
				})
			}
		}
		devCli := pb.NewDevicesServiceClient(cc)
		seenDev := make(map[string]bool)
		for _, u := range ownerView.Users {
			if dResp, dErr := devCli.ListByUser(rpcCtx, &pb.ListDevicesRequest{UserId: u.UserID}); dErr == nil {
				for _, d := range dResp.GetDevices() {
					if seenDev[d.GetDeviceId()] {
						continue
					}
					seenDev[d.GetDeviceId()] = true
					ownerView.Devices = append(ownerView.Devices, androidbridge.DeviceDTO{
						DeviceID:       d.GetDeviceId(),
						UserID:         d.GetUserId(),
						State:          strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")),
						PublicIdentity: d.GetPublicIdentity(),
						ExpiresAt:      time.Unix(0, d.GetExpiresAtUnixNs()).UTC().Format(time.RFC3339),
					})
				}
			}
		}
		if ownerView.HasQuorum {
			if expResp, eerr := pb.NewClusterInternalServiceClient(cc).ExportSnapshot(rpcCtx, &pb.ExportSnapshotRequest{}); eerr == nil && len(expResp.GetStateSnapshotJson()) > 0 {
				var snap state.Snapshot
				if json.Unmarshal(expResp.GetStateSnapshotJson(), &snap) == nil {
					for _, g := range snap.State.Grants {
						if len(g.Permissions) == 0 || (!g.ExpiresAt.IsZero() && !g.ExpiresAt.After(now)) {
							continue
						}
						perms := make([]string, 0, len(g.Permissions))
						for _, p := range g.Permissions {
							perms = append(perms, string(p))
						}
						expStr := ""
						if !g.ExpiresAt.IsZero() {
							expStr = g.ExpiresAt.UTC().Format(time.RFC3339)
						}
						ownerView.Grants = append(ownerView.Grants, androidbridge.GrantDTO{
							PrincipalID: g.PrincipalID,
							RouteID:     g.RouteID,
							Permissions: perms,
							ExpiresAt:   expStr,
						})
					}
				}
			}
		}
		for _, d := range ownerView.Devices {
			if d.UserID == prof.UserID {
				st.OwnDevices = append(st.OwnDevices, d)
			}
		}
		if len(st.OwnDevices) == 0 {
			if dResp, dErr := devCli.ListOwn(rpcCtx, &pb.ListDevicesRequest{}); dErr == nil {
				for _, d := range dResp.GetDevices() {
					st.OwnDevices = append(st.OwnDevices, androidbridge.DeviceDTO{
						DeviceID:       d.GetDeviceId(),
						UserID:         d.GetUserId(),
						State:          strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")),
						PublicIdentity: d.GetPublicIdentity(),
						ExpiresAt:      time.Unix(0, d.GetExpiresAtUnixNs()).UTC().Format(time.RFC3339),
					})
				}
			}
		}
		st.Owner = ownerView
	} else {
		// Regular user: ONLY fetch their own devices; st.Owner remains strictly nil!
		if dResp, dErr := pb.NewDevicesServiceClient(cc).ListOwn(rpcCtx, &pb.ListDevicesRequest{}); dErr == nil {
			for _, d := range dResp.GetDevices() {
				st.OwnDevices = append(st.OwnDevices, androidbridge.DeviceDTO{
					DeviceID:       d.GetDeviceId(),
					UserID:         d.GetUserId(),
					State:          strings.ToLower(strings.TrimPrefix(d.GetState().String(), "DEVICE_STATE_")),
					PublicIdentity: d.GetPublicIdentity(),
					ExpiresAt:      time.Unix(0, d.GetExpiresAtUnixNs()).UTC().Format(time.RFC3339),
				})
			}
		}
		for _, rv := range routeMap {
			if rv.OwnerID == prof.UserID {
				st.CanEditRoutes = true
				break
			}
		}
	}

	st.Routes = mergeRoutes(routeMap, sessionByRoute, false)
	st.PrimarySystemRouteID = validatePrimaryRoute(st.PrimarySystemRouteID, st.Routes)

	m.mu.Lock()
	m.cachedRole = st.Role
	m.cachedAt = time.Now()
	cp := st
	m.cachedCatalog = &cp
	m.mu.Unlock()

	return st
}

func mergeLiveSessionsIntoCached(cached DesktopState, liveBase DesktopState, sessions map[string]clientcore.RouteSessionSnapshot, localEntryHealth map[string]clientcore.LocalEntryNodeHealth) DesktopState {
	out := cached
	out.Version = liveBase.Version
	out.Update = liveBase.Update
	out.ControlState = liveBase.ControlState
	out.ControlLastError = liveBase.ControlLastError
	out.PrimarySystemRouteID = liveBase.PrimarySystemRouteID
	out.SystemVPNRouteID = liveBase.SystemVPNRouteID
	out.KillSwitchActive = liveBase.KillSwitchActive
	out.TrafficBlocked = liveBase.TrafficBlocked
	if liveBase.HumanSummary != "" {
		out.HumanSummary = liveBase.HumanSummary
	}
	if len(cached.Nodes) > 0 {
		nodes := make([]androidbridge.NodeDTO, len(cached.Nodes))
		copy(nodes, cached.Nodes)
		for i := range nodes {
			eh := localEntryHealth[nodes[i].NodeID]
			nodes[i].EntryUnreachable = eh.EntryUnreachable
			nodes[i].PreferredEntryIP = eh.PreferredEntryIP
			nodes[i].BlockedEntryIPs = append([]string(nil), eh.BlockedEntryIPs...)
		}
		out.Nodes = nodes
	}
	rm := make(map[string]DesktopRouteView, len(cached.Routes))
	for _, r := range cached.Routes {
		rm[r.RouteID] = r
	}
	out.Routes = mergeRoutes(rm, sessions, false)
	out.PrimarySystemRouteID = validatePrimaryRoute(out.PrimarySystemRouteID, out.Routes)
	return out
}

func validatePrimaryRoute(primaryID string, routes []DesktopRouteView) string {
	if primaryID == "" {
		return ""
	}
	found := false
	for i := range routes {
		if routes[i].RouteID == primaryID {
			routes[i].IsPrimarySystem = true
			found = true
		} else {
			routes[i].IsPrimarySystem = false
		}
	}
	if !found {
		return ""
	}
	return primaryID
}

func buildOfflineRoutes(sessions map[string]clientcore.RouteSessionSnapshot) []DesktopRouteView {
	return mergeRoutes(map[string]DesktopRouteView{}, sessions, true)
}

func mergeRoutes(catalog map[string]DesktopRouteView, sessions map[string]clientcore.RouteSessionSnapshot, includeInactiveOrphans bool) []DesktopRouteView {
	ids := make(map[string]struct{}, len(catalog)+len(sessions))
	for id := range catalog {
		ids[id] = struct{}{}
	}
	for id, sess := range sessions {
		if _, inCatalog := catalog[id]; inCatalog {
			ids[id] = struct{}{}
			continue
		}
		if includeInactiveOrphans || sess.VPNState == clientcore.VPNConnected {
			ids[id] = struct{}{}
		}
	}
	sortedIDs := make([]string, 0, len(ids))
	for id := range ids {
		sortedIDs = append(sortedIDs, id)
	}
	sort.Strings(sortedIDs)

	out := make([]DesktopRouteView, 0, len(sortedIDs))
	for _, id := range sortedIDs {
		rv, ok := catalog[id]
		if !ok {
			rv = DesktopRouteView{
				RouteID:  id,
				Name:     id,
				Mode:     clientcore.ModeOff,
				VPNState: clientcore.VPNOff,
				Relays:   []string{},
			}
		}
		if sess, sok := sessions[id]; sok {
			if rv.Name == "" || rv.Name == id {
				if sess.RouteName != "" {
					rv.Name = sess.RouteName
				}
			}
			if len(rv.Relays) == 0 && len(sess.Relays) > 0 {
				rv.Relays = append([]string(nil), sess.Relays...)
			}
			if rv.ExitID == "" && sess.ExitID != "" {
				rv.ExitID = sess.ExitID
			}
			rv.PinnedRevision = sess.PinnedRevision
			rv.Mode = sess.Mode
			rv.VPNState = sess.VPNState
			rv.SocksPort = sess.SocksPort
			rv.SocksAddr = sess.SocksAddr
			rv.Autostart = sess.Autostart
			rv.AutostartMode = sess.AutostartMode
			rv.IsPrimarySystem = sess.IsPrimarySystem
			rv.TrafficBlocked = sess.TrafficBlocked
			rv.SystemTUN = sess.SystemTUN
			rv.EntryEndpoint = sess.EntryEndpoint
			rv.TunnelAddress = sess.TunnelAddress
			rv.DNSServer = sess.DNSServer
			rv.HumanSummary = sess.HumanSummary
			rv.LastError = sess.LastError
			rv.VerifiedExit = sess.VerifiedExit
			rv.ProblemEdge = sess.ProblemEdge
		}
		out = append(out, rv)
	}
	return out
}

func (m *Manager) invalidateCache() {
	m.mu.Lock()
	m.cachedCatalog = nil
	m.cachedAt = time.Time{}
	m.mu.Unlock()
}

// --- IPC HTTP Handlers (/v1/desktop/...) ---

func writeIPCJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeIPCErr(w http.ResponseWriter, code int, err error) {
	writeIPCJSON(w, code, map[string]string{"error": err.Error()})
}

func (m *Manager) requireOwner(ctx context.Context, w http.ResponseWriter) bool {
	st := m.BuildState(ctx, false)
	if !st.Enrolled || !st.IsOwner || st.Role != "owner" {
		writeIPCJSON(w, http.StatusForbidden, map[string]string{
			"error": "OWNER_REQUIRED: действие управления сетью доступно только владельцу сети",
		})
		return false
	}
	return true
}

func (m *Manager) registerDesktopHandlers(mux *http.ServeMux) {
	mux.HandleFunc("/v1/desktop/state", m.handleDesktopState)
	mux.HandleFunc("/v1/desktop/enroll/preview", m.handleEnrollPreview)
	mux.HandleFunc("/v1/desktop/enroll/submit", m.handleEnrollSubmit)
	mux.HandleFunc("/v1/desktop/enroll/complete", m.handleEnrollComplete)
	mux.HandleFunc("/v1/desktop/profile/reset", m.handleProfileReset)
	mux.HandleFunc("/v1/desktop/endpoint", m.handleSetEndpoint)
	mux.HandleFunc("/v1/desktop/edge/check", m.handleEdgeCheck)
	mux.HandleFunc("/v1/desktop/route/primary", m.handleRoutePrimary)
	mux.HandleFunc("/v1/desktop/route/save", m.handleRouteSave)
	mux.HandleFunc("/v1/desktop/route/delete", m.handleRouteDelete)
	mux.HandleFunc("/v1/desktop/device/invite", m.handleSelfDeviceInvite)
	mux.HandleFunc("/v1/desktop/device/delete", m.handleDeviceDelete)
	mux.HandleFunc("/v1/desktop/update/check", m.handleUpdateCheck)
	mux.HandleFunc("/v1/desktop/update/postpone", m.handleUpdatePostpone)
	mux.HandleFunc("/v1/desktop/update/config", m.handleUpdateConfig)

	// Owner-only network management routes:
	mux.HandleFunc("/v1/desktop/owner/node/enable", m.handleOwnerNodeEnable)
	mux.HandleFunc("/v1/desktop/owner/node/remove", m.handleOwnerNodeRemove)
	mux.HandleFunc("/v1/desktop/owner/invite/create", m.handleOwnerInviteCreate)
	mux.HandleFunc("/v1/desktop/owner/enrollment/approve", m.handleOwnerApproveEnrollment)
	mux.HandleFunc("/v1/desktop/owner/device/revoke", m.handleOwnerRevokeDevice)
	mux.HandleFunc("/v1/desktop/owner/user/upsert", m.handleOwnerUserUpsert)
	mux.HandleFunc("/v1/desktop/owner/grant/set", m.handleOwnerGrantSet)
	mux.HandleFunc("/v1/desktop/owner/ca/import", m.handleOwnerCAImport)
	mux.HandleFunc("/v1/desktop/owner/ca/remove", m.handleOwnerCARemove)
}

func (m *Manager) handleDesktopState(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("refresh") == "1"
	writeIPCJSON(w, http.StatusOK, m.BuildState(r.Context(), force))
}

func (m *Manager) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeIPCErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if m.updater == nil {
		writeIPCJSON(w, http.StatusOK, updater.StatusDTO{CurrentVersion: buildinfo.Version})
		return
	}
	st, err := m.updater.CheckNow(r.Context(), true)
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, st)
}

func (m *Manager) handleUpdatePostpone(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeIPCErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		Postponed bool `json:"postponed"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if m.updater == nil {
		writeIPCJSON(w, http.StatusOK, updater.StatusDTO{CurrentVersion: buildinfo.Version})
		return
	}
	writeIPCJSON(w, http.StatusOK, m.updater.SetPostponed(req.Postponed))
}

func (m *Manager) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeIPCErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		SourceURL string `json:"source_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if m.updater == nil {
		writeIPCJSON(w, http.StatusOK, updater.StatusDTO{CurrentVersion: buildinfo.Version})
		return
	}
	st, err := m.updater.SetSourceURL(req.SourceURL)
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if st.Supported {
		checkCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		if checked, cerr := m.updater.CheckNow(checkCtx, true); cerr == nil {
			st = checked
		}
		cancel()
	}
	writeIPCJSON(w, http.StatusOK, st)
}

func isCertOrAuthRejectedError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if status.Code(err) == codes.Unauthenticated && strings.Contains(msg, "device_revoked") {
		return true
	}
	for _, needle := range []string{
		"device_revoked",
		"certificate signed by unknown authority",
		"unknown certificate authority",
		"tls: bad certificate",
		"tls: unknown certificate",
		"certificate has expired or is not yet valid",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func (m *Manager) handleProfileReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeIPCErr(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	// Stop active clientcore first so any active System VPN or SOCKS5 tunnels tear down cleanly.
	m.closeCore()
	for _, name := range []string{
		"profile.json",
		"ca.crt",
		"ca.key",
		"device.crt",
		"device.key",
		"pending_enrollment.json",
		"bindings.json",
		"ui_state_cache.json",
		"allowed_entries.json",
	} {
		_ = os.Remove(filepath.Join(m.opts.ConfigDir, name))
	}
	_ = os.RemoveAll(filepath.Join(m.opts.ConfigDir, "awg_keys"))
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleEnrollPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InviteURI string `json:"invite_uri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	eng := &androidbridge.Engine{}
	prev, err := eng.ParseInvite(req.InviteURI)
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, prev)
}

func (m *Manager) handleEnrollSubmit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InviteURI string `json:"invite_uri"`
		DeviceID  string `json:"device_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	bundle, err := pki.DecodeInviteBundle(strings.TrimSpace(req.InviteURI))
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, fmt.Errorf("некорректное приглашение: %w", err))
		return
	}
	devID := strings.TrimSpace(req.DeviceID)
	if devID == "" {
		writeIPCErr(w, http.StatusBadRequest, errors.New("укажите идентификатор устройства (device_id)"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	pending, err := control.JoinDeviceFlow(ctx, m.opts.ConfigDir, bundle, devID, nil)
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, androidbridge.JoinSubmitResult{
		EnrollmentID:         pending.EnrollmentID,
		NetworkID:            pending.NetworkID,
		DeviceID:             pending.DeviceID,
		Endpoint:             pending.Endpoint,
		PublicKeyFingerprint: pending.PublicKeyFingerprint,
		Status:               "pending_approval",
	})
}

func (m *Manager) handleEnrollComplete(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	prof, st, err := control.CompleteDeviceJoin(ctx, m.opts.ConfigDir, nil)
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	res := androidbridge.JoinCompleteResult{Status: st}
	if prof != nil && st == "approved" {
		res.NetworkID = prof.NetworkID
		res.UserID = prof.UserID
		res.DeviceID = prof.DeviceID
		res.Endpoint = prof.Endpoint
		m.invalidateCache()
		if err := m.reloadCore(); err != nil {
			m.logger.Warn("open clientcore after enrollment failed", "err", err)
		}
	}
	writeIPCJSON(w, http.StatusOK, res)
}

func (m *Manager) handleSetEndpoint(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	eng := &androidbridge.Engine{}
	if err := eng.SetControlEndpoint(m.opts.ConfigDir, req.Endpoint); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	_ = m.reloadCore()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true, "endpoint": req.Endpoint})
}

func (m *Manager) handleEdgeCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From        string `json:"from"`
		To          string `json:"to"`
		Source      string `json:"source"`
		Destination string `json:"destination"`
		Channel     string `json:"channel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if req.From == "" {
		req.From = req.Source
	}
	if req.To == "" {
		req.To = req.Destination
	}
	cc, _, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()

	pbCh := pb.ObservationChannel_OBSERVATION_CHANNEL_UDP
	if strings.EqualFold(req.Channel, "control") {
		pbCh = pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	resp, err := pb.NewTopologyServiceClient(cc).CheckEdge(ctx, &pb.CheckEdgeRequest{
		SourceNodeId:      strings.TrimSpace(req.From),
		DestinationNodeId: strings.TrimSpace(req.To),
		Channel:           pbCh,
	})
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	o := resp.GetObservation()
	writeIPCJSON(w, http.StatusOK, androidbridge.ObservationDTO{
		Source:                  o.GetSource(),
		Destination:             o.GetDestination(),
		Channel:                 strings.ToLower(strings.TrimPrefix(o.GetChannel().String(), "OBSERVATION_CHANNEL_")),
		TargetEndpoint:          o.GetTargetEndpoint(),
		Result:                  strings.ToLower(strings.TrimPrefix(o.GetResult().String(), "OBSERVATION_RESULT_")),
		Reason:                  strings.TrimPrefix(o.GetReason().String(), "UI_REASON_"),
		RTTMs:                   o.GetRttMs(),
		UnidirectionalConfirmed: o.GetUnidirectionalConfirmed(),
		Detail:                  o.GetDetail(),
	})
}

func (m *Manager) handleRouteSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteID     string   `json:"route_id"`
		Name        string   `json:"name"`
		Relays      []string `json:"relays"`
		ExitID      string   `json:"exit_id"`
		AllowDirect bool     `json:"allow_direct"`
		Publish     bool     `json:"publish"`
		ApplyNow    bool     `json:"apply_now"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	name := strings.TrimSpace(req.Name)
	routeID := strings.TrimSpace(req.RouteID)
	if name == "" {
		writeIPCErr(w, http.StatusBadRequest, errors.New("укажите название маршрута"))
		return
	}
	if routeID == "" {
		routeID = slugifyRouteID(name)
	}
	if strings.TrimSpace(req.ExitID) == "" {
		writeIPCErr(w, http.StatusBadRequest, errors.New("выберите выходную ноду (Exit)"))
		return
	}
	allowDirect := req.AllowDirect || len(req.Relays) == 0

	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	cli := pb.NewRoutesServiceClient(cc)
	saveReqID, _ := pki.GenerateRandomID("dsave")
	saveResp, err := cli.Save(ctx, &pb.SaveRouteRequest{
		Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: saveReqID},
		RouteId:     routeID,
		Name:        name,
		AllowDirect: allowDirect,
		Revision: &pb.RouteRevision{
			Relays:   req.Relays,
			ExitId:   strings.TrimSpace(req.ExitID),
			Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
		},
	})
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	savedRev := saveResp.GetSavedRevision()

	if req.Publish {
		prepID, _ := pki.GenerateRandomID("dprep")
		prepResp, perr := cli.Prepare(ctx, &pb.PrepareRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: prepID},
			RouteId:  routeID,
			Revision: savedRev,
		})
		if perr != nil {
			writeIPCErr(w, http.StatusBadRequest, perr)
			return
		}
		if prepResp.GetAck().GetApplyState() != pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED {
			writeIPCErr(w, http.StatusConflict, fmt.Errorf("подготовка маршрута не завершена: %s", prepResp.GetAck().GetDetail()))
			return
		}
		pubID, _ := pki.GenerateRandomID("dpub")
		if _, pubErr := cli.Publish(ctx, &pb.PublishRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: pubID},
			RouteId:  routeID,
			Revision: savedRev,
		}); pubErr != nil {
			writeIPCErr(w, http.StatusBadRequest, pubErr)
			return
		}
		// Automatically grant newly created routes (revision 1) to all existing non-owner users
		// so the owner never has to manually tick checkboxes in Permissions!
		if savedRev == 1 {
			m.autoGrantRouteToAllUsers(ctx, cc, prof.NetworkID, routeID)
		}
	}

	m.invalidateCache()

	// If route is currently connected on this device AND caller explicitly confirmed ApplyNow,
	// reconnect it on the newly published revision in its current mode & port.
	var applied bool
	if req.Publish && req.ApplyNow {
		if c := m.Core(); c != nil {
			cs := c.Status()
			for _, rs := range cs.Routes {
				if rs.RouteID == routeID && rs.Mode != clientcore.ModeOff && rs.VPNState != clientcore.VPNOff {
					_, cerr := c.Connect(ctx, clientcore.ConnectRequest{
						RouteRef:  routeID,
						Revision:  savedRev,
						Mode:      rs.Mode,
						SocksPort: rs.SocksPort,
						Replace:   rs.Mode == clientcore.ModeSystem,
					})
					applied = cerr == nil
					break
				}
			}
		}
	}

	writeIPCJSON(w, http.StatusOK, map[string]any{
		"route_id":       routeID,
		"saved_revision": savedRev,
		"published":      req.Publish,
		"applied_now":    applied,
	})
}

func (m *Manager) handleRouteDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteID string `json:"route_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	routeID := strings.TrimSpace(req.RouteID)
	if routeID == "" {
		writeIPCErr(w, http.StatusBadRequest, errors.New("route_id is required"))
		return
	}
	if c := m.Core(); c != nil {
		_, _ = c.Disconnect(r.Context(), routeID)
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("ddel")
	if _, err := pb.NewRoutesServiceClient(cc).Delete(ctx, &pb.DeleteRouteRequest{
		Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		RouteId: routeID,
	}); err != nil && status.Code(err) != codes.NotFound {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if c := m.Core(); c != nil {
		c.PurgeRoute(r.Context(), routeID)
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleRoutePrimary(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RouteID string `json:"route_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	c := m.Core()
	if c == nil {
		writeIPCErr(w, http.StatusBadRequest, errors.New("устройство ещё не подключено к сети"))
		return
	}
	assigned, err := c.SetPrimarySystemRoute(r.Context(), req.RouteID)
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	writeIPCJSON(w, http.StatusOK, map[string]any{
		"ok":                      true,
		"primary_system_route_id": assigned,
	})
}

// --- Owner-only Network Management Handlers ---

func (m *Manager) handleOwnerNodeEnable(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		NodeID  string `json:"node_id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("dnode")
	resp, err := pb.NewNodesServiceClient(cc).SetEnabled(ctx, &pb.SetNodeEnabledRequest{
		Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		NodeId:  strings.TrimSpace(req.NodeID),
		Enabled: req.Enabled,
	})
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"impacted_route_ids": resp.GetImpactedRouteIds(),
	})
}

func (m *Manager) handleOwnerNodeRemove(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		NodeID              string `json:"node_id"`
		ConfirmQuorumImpact bool   `json:"confirm_quorum_impact"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("drmnode")
	resp, err := pb.NewNodesServiceClient(cc).Remove(ctx, &pb.RemoveNodeRequest{
		Header:              &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		NodeId:              strings.TrimSpace(req.NodeID),
		ConfirmQuorumImpact: req.ConfirmQuorumImpact,
	})
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"impacted_route_ids": resp.GetImpactedRouteIds(),
	})
}

func (m *Manager) handleOwnerInviteCreate(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		UserID   string `json:"user_id"`
		DeviceID string `json:"device_id"`
		Kind     string `json:"kind"`
		TTLSec   int64  `json:"ttl_sec"`
		Endpoint string `json:"endpoint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Kind == "" {
		req.Kind = "device"
	}
	if req.TTLSec <= 0 {
		req.TTLSec = 900
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	caPEM, err := os.ReadFile(filepath.Join(m.opts.ConfigDir, "ca.crt"))
	if err != nil {
		writeIPCErr(w, http.StatusInternalServerError, err)
		return
	}
	caPubB64, _ := pki.ExtractCAPubKeyBase64(caPEM)
	targetEP := strings.TrimSpace(req.Endpoint)
	if targetEP == "" {
		targetEP = prof.Endpoint
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var probeCandidates []string
	if strings.TrimSpace(req.Endpoint) != "" {
		probeCandidates = []string{targetEP}
	} else {
		probeCandidates = control.CollectClusterControlEndpoints(ctx, cc, targetEP, prof.Endpoints...)
	}
	var dialFn func(context.Context, string) (net.Conn, error)
	if m.sysCtrl != nil {
		dialFn = func(dctx context.Context, addr string) (net.Conn, error) {
			if conn, _, merr := m.sysCtrl.DialMarkedTCP(dctx, "desktop-probe", 1, addr); merr == nil {
				return conn, nil
			}
			var d net.Dialer
			d.Timeout = 4 * time.Second
			return d.DialContext(dctx, "tcp", addr)
		}
	}
	chosenEP, serverFP, err := control.ProbeAnyServerCertFP(ctx, prof.NetworkID, probeCandidates, caPEM, dialFn)
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, fmt.Errorf("не удалось проверить сертификат точки входа (%s): %w", targetEP, err))
		return
	}
	allEPs := control.CollectInviteNodeEndpoints(ctx, cc, chosenEP, prof.Endpoints...)

	// If inviting a device for a user_id that does not exist yet, auto-create the user and grant all existing routes!
	targetUID := strings.TrimSpace(req.UserID)
	if req.Kind == "device" && targetUID != "" && targetUID != prof.UserID {
		m.ensureUserWithAllRouteGrants(ctx, cc, prof.NetworkID, targetUID)
	}

	reqID, _ := pki.GenerateRandomID("dinv")
	resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		TargetUserId: strings.TrimSpace(req.UserID),
		InviteKind:   req.Kind,
		TtlNs:        req.TTLSec * int64(time.Second),
	})
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	bundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          resp.GetInviteId(),
		InviteToken:       resp.GetInviteToken(),
		Kind:              req.Kind,
		TargetUserID:      strings.TrimSpace(req.UserID),
		TargetDeviceID:    strings.TrimSpace(req.DeviceID),
		Endpoint:          chosenEP,
		Endpoints:         allEPs,
		ServerFingerprint: serverFP,
		CAPubKey:          caPubB64,
		ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
	}
	encoded, err := bundle.EncodeManual()
	if err != nil {
		writeIPCErr(w, http.StatusInternalServerError, err)
		return
	}
	qrSVG, _ := qrcode.EncodeSVG(encoded, 4)
	var qrRows []string
	if qm, qerr := qrcode.Encode(encoded); qerr == nil && qm != nil {
		qrRows = make([]string, len(qm.Modules))
		for i, row := range qm.Modules {
			buf := make([]byte, len(row))
			for j, dark := range row {
				if dark {
					buf[j] = '1'
				} else {
					buf[j] = '0'
				}
			}
			qrRows[i] = string(buf)
		}
	}
	writeIPCJSON(w, http.StatusOK, map[string]any{
		"invite_uri":       encoded,
		"qr_svg":           qrSVG,
		"qr_rows":          qrRows,
		"invite_id":        resp.GetInviteId(),
		"target_user_id":   strings.TrimSpace(req.UserID),
		"target_device_id": strings.TrimSpace(req.DeviceID),
		"expires_at":       bundle.ExpiresAt.Format(time.RFC3339),
	})
}

// handleSelfDeviceInvite allows ANY enrolled user (regular user or owner) to generate a
// device invite + QR code strictly for their own authenticated user_id (optionally pre-filling device_id to reconnect/rotate).
func (m *Manager) handleSelfDeviceInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TTLSec   int64  `json:"ttl_sec"`
		DeviceID string `json:"device_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.TTLSec <= 0 {
		req.TTLSec = 900
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	caPEM, err := os.ReadFile(filepath.Join(m.opts.ConfigDir, "ca.crt"))
	if err != nil {
		writeIPCErr(w, http.StatusInternalServerError, err)
		return
	}
	caPubB64, _ := pki.ExtractCAPubKeyBase64(caPEM)
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	probeCandidates := control.CollectClusterControlEndpoints(ctx, cc, prof.Endpoint, prof.Endpoints...)
	var dialFn func(context.Context, string) (net.Conn, error)
	if m.sysCtrl != nil {
		dialFn = func(dctx context.Context, addr string) (net.Conn, error) {
			if conn, _, merr := m.sysCtrl.DialMarkedTCP(dctx, "desktop-probe", 1, addr); merr == nil {
				return conn, nil
			}
			var d net.Dialer
			d.Timeout = 4 * time.Second
			return d.DialContext(dctx, "tcp", addr)
		}
	}
	chosenEP, serverFP, err := control.ProbeAnyServerCertFP(ctx, prof.NetworkID, probeCandidates, caPEM, dialFn)
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, fmt.Errorf("не удалось проверить сертификат точки входа: %w", err))
		return
	}
	allEPs := control.CollectInviteNodeEndpoints(ctx, cc, chosenEP, prof.Endpoints...)

	reqID, _ := pki.GenerateRandomID("selfinv")
	resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		TargetUserId: prof.UserID,
		InviteKind:   "device",
		TtlNs:        req.TTLSec * int64(time.Second),
	})
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	bundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          resp.GetInviteId(),
		InviteToken:       resp.GetInviteToken(),
		Kind:              "device",
		TargetUserID:      prof.UserID,
		TargetDeviceID:    strings.TrimSpace(req.DeviceID),
		Endpoint:          chosenEP,
		Endpoints:         allEPs,
		ServerFingerprint: serverFP,
		CAPubKey:          caPubB64,
		ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
	}
	encoded, err := bundle.EncodeManual()
	if err != nil {
		writeIPCErr(w, http.StatusInternalServerError, err)
		return
	}
	qrSVG, _ := qrcode.EncodeSVG(encoded, 4)
	var qrRows []string
	if qm, qerr := qrcode.Encode(encoded); qerr == nil && qm != nil {
		qrRows = make([]string, len(qm.Modules))
		for i, row := range qm.Modules {
			buf := make([]byte, len(row))
			for j, dark := range row {
				if dark {
					buf[j] = '1'
				} else {
					buf[j] = '0'
				}
			}
			qrRows[i] = string(buf)
		}
	}
	writeIPCJSON(w, http.StatusOK, map[string]any{
		"invite_uri":       encoded,
		"qr_svg":           qrSVG,
		"qr_rows":          qrRows,
		"invite_id":        resp.GetInviteId(),
		"target_user_id":   prof.UserID,
		"target_device_id": strings.TrimSpace(req.DeviceID),
		"expires_at":       bundle.ExpiresAt.Format(time.RFC3339),
	})
}

func (m *Manager) handleDeviceDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	devID := strings.TrimSpace(req.DeviceID)
	if devID == "" {
		writeIPCErr(w, http.StatusBadRequest, errors.New("device_id is required"))
		return
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("ddel")
	if _, err := pb.NewDevicesServiceClient(cc).DeleteDevice(ctx, &pb.DeleteDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		DeviceId: devID,
	}); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleOwnerApproveEnrollment(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		EnrollmentID string `json:"enrollment_id"`
		Fingerprint  string `json:"fingerprint"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	ca, err := control.LoadLocalCA(m.opts.ConfigDir)
	if err != nil {
		writeIPCErr(w, http.StatusPreconditionFailed, errors.New("SIGNER_REQUIRED: на этом устройстве нет ключа подписи CA; импортируйте ключ CA в разделе Управление сетью"))
		return
	}
	cc, _, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	enrollCli := pb.NewEnrollmentServiceClient(cc)
	listResp, err := enrollCli.ListPending(ctx, &pb.ListPendingEnrollmentsRequest{})
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	var target *pb.PendingEnrollment
	for _, pe := range listResp.GetEnrollments() {
		if pe.GetEnrollmentId() == req.EnrollmentID {
			target = pe
			break
		}
	}
	if target == nil {
		writeIPCErr(w, http.StatusNotFound, fmt.Errorf("запрос на регистрацию %q не найден", req.EnrollmentID))
		return
	}
	if target.GetPublicKeyFingerprint() != req.Fingerprint {
		writeIPCErr(w, http.StatusConflict, fmt.Errorf("несовпадение отпечатка ключа: ожидался %s, получен %s", req.Fingerprint, target.GetPublicKeyFingerprint()))
		return
	}
	now := time.Now().UTC()
	var signedPEM []byte
	switch target.GetInviteKind() {
	case "device":
		signedPEM, _, err = ca.SignDeviceCSR(target.GetCsrPem(), target.GetTargetUserId(), target.GetApplicantId(), now, pki.DefaultDeviceLifetime)
	case "node":
		dnsNames, ips := pki.ParseEndpoints(target.GetEndpoints())
		signedPEM, _, err = ca.SignNodeCSR(target.GetCsrPem(), target.GetApplicantId(), dnsNames, ips, now, pki.DefaultNodeLifetime)
	default:
		err = fmt.Errorf("неподдерживаемый тип приглашения %q", target.GetInviteKind())
	}
	if err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	reqID, _ := pki.GenerateRandomID("dappr")
	if _, err := enrollCli.Approve(ctx, &pb.ApproveEnrollmentRequest{
		Header:              &pb.WriteHeader{NetworkId: target.GetNetworkId(), RequestId: reqID},
		EnrollmentId:        req.EnrollmentID,
		ExpectedFingerprint: req.Fingerprint,
		SignedCertPem:       signedPEM,
	}); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleOwnerRevokeDevice(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		DeviceID string `json:"device_id"`
		Reason   string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Reason == "" {
		req.Reason = "revoked from desktop owner client"
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("drev")
	if _, err := pb.NewDevicesServiceClient(cc).RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		DeviceId: strings.TrimSpace(req.DeviceID),
		Reason:   req.Reason,
	}); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleOwnerUserUpsert(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		UserID     string `json:"user_id"`
		Role       string `json:"role"`
		Enabled    bool   `json:"enabled"`
		CreateOnly bool   `json:"create_only"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	cleanUID := strings.TrimSpace(req.UserID)
	if cleanUID == "" {
		writeIPCErr(w, http.StatusBadRequest, errors.New("укажите имя пользователя"))
		return
	}
	pbRole := pb.UserRole_USER_ROLE_USER
	if strings.EqualFold(req.Role, "owner") {
		pbRole = pb.UserRole_USER_ROLE_OWNER
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()

	uCli := pb.NewUsersServiceClient(cc)
	alreadyExists := false
	if uList, lerr := uCli.ListUsers(ctx, &pb.ListUsersRequest{}); lerr == nil {
		for _, existing := range uList.GetUsers() {
			if strings.EqualFold(existing.GetUserId(), cleanUID) {
				alreadyExists = true
				break
			}
		}
	}
	if req.CreateOnly && alreadyExists {
		if strings.EqualFold(cleanUID, prof.UserID) {
			writeIPCErr(w, http.StatusConflict, fmt.Errorf("«%s» — это ваш аккаунт владельца (свои устройства добавляются на вкладке «Устройства»)", cleanUID))
		} else {
			writeIPCErr(w, http.StatusConflict, fmt.Errorf("пользователь «%s» уже существует", cleanUID))
		}
		return
	}

	reqID, _ := pki.GenerateRandomID("dusr")
	if _, err := uCli.UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		User: &pb.User{
			UserId:  cleanUID,
			Role:    pbRole,
			Enabled: req.Enabled,
		},
	}); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	if !alreadyExists && pbRole == pb.UserRole_USER_ROLE_USER && req.Enabled {
		m.autoGrantAllRoutesToUser(ctx, cc, prof.NetworkID, cleanUID)
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true, "created": !alreadyExists})
}

func (m *Manager) autoGrantRouteToAllUsers(ctx context.Context, cc *grpc.ClientConn, networkID, routeID string) {
	uList, err := pb.NewUsersServiceClient(cc).ListUsers(ctx, &pb.ListUsersRequest{})
	if err != nil {
		return
	}
	rCli := pb.NewRoutesServiceClient(cc)
	for _, u := range uList.GetUsers() {
		if u.GetRole() == pb.UserRole_USER_ROLE_OWNER || u.GetUserId() == "" {
			continue
		}
		gid, _ := pki.GenerateRandomID("agrt")
		_, _ = rCli.Grant(ctx, &pb.GrantRouteRequest{
			Header: &pb.WriteHeader{NetworkId: networkID, RequestId: gid},
			Grant: &pb.Grant{
				PrincipalId: u.GetUserId(),
				RouteId:     routeID,
				Permissions: []string{"use"},
			},
		})
	}
}

func (m *Manager) autoGrantAllRoutesToUser(ctx context.Context, cc *grpc.ClientConn, networkID, userID string) {
	rList, err := pb.NewRoutesServiceClient(cc).ListRoutes(ctx, &pb.ListRoutesRequest{})
	if err != nil {
		return
	}
	rCli := pb.NewRoutesServiceClient(cc)
	for _, r := range rList.GetRoutes() {
		if r.GetRouteId() == "" {
			continue
		}
		gid, _ := pki.GenerateRandomID("agrt")
		_, _ = rCli.Grant(ctx, &pb.GrantRouteRequest{
			Header: &pb.WriteHeader{NetworkId: networkID, RequestId: gid},
			Grant: &pb.Grant{
				PrincipalId: userID,
				RouteId:     r.GetRouteId(),
				Permissions: []string{"use"},
			},
		})
	}
}

func (m *Manager) ensureUserWithAllRouteGrants(ctx context.Context, cc *grpc.ClientConn, networkID, userID string) {
	uCli := pb.NewUsersServiceClient(cc)
	if uList, err := uCli.ListUsers(ctx, &pb.ListUsersRequest{}); err == nil {
		for _, u := range uList.GetUsers() {
			if u.GetUserId() == userID {
				return
			}
		}
	}
	uid, _ := pki.GenerateRandomID("ausr")
	if _, err := uCli.UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: networkID, RequestId: uid},
		User: &pb.User{
			UserId:  userID,
			Role:    pb.UserRole_USER_ROLE_USER,
			Enabled: true,
		},
	}); err == nil {
		m.autoGrantAllRoutesToUser(ctx, cc, networkID, userID)
	}
}

func (m *Manager) handleOwnerGrantSet(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		UserID  string `json:"user_id"`
		RouteID string `json:"route_id"`
		Granted bool   `json:"granted"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	cc, prof, err := m.dialControl(r.Context())
	if err != nil {
		writeIPCErr(w, http.StatusBadGateway, err)
		return
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("dgr")
	var perms []string
	var expNs int64
	if req.Granted {
		perms = []string{"use"}
	} else {
		expNs = 1
	}
	if _, err := pb.NewRoutesServiceClient(cc).Grant(ctx, &pb.GrantRouteRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		Grant: &pb.Grant{
			PrincipalId:     strings.TrimSpace(req.UserID),
			RouteId:         strings.TrimSpace(req.RouteID),
			Permissions:     perms,
			ExpiresAtUnixNs: expNs,
		},
	}); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleOwnerCAImport(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	var req struct {
		Content    string `json:"content"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	eng := &androidbridge.Engine{}
	if err := eng.ImportCA(m.opts.ConfigDir, req.Content, req.Passphrase); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) handleOwnerCARemove(w http.ResponseWriter, r *http.Request) {
	if !m.requireOwner(r.Context(), w) {
		return
	}
	eng := &androidbridge.Engine{}
	if err := eng.RemoveLocalCA(m.opts.ConfigDir); err != nil {
		writeIPCErr(w, http.StatusBadRequest, err)
		return
	}
	m.invalidateCache()
	writeIPCJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (m *Manager) probeServerFingerprint(ctx context.Context, endpoint string, caPEM []byte) (string, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", errors.New("invalid CA certificate")
	}
	var rawConn net.Conn
	var err error
	if m.sysCtrl != nil {
		rawConn, _, err = m.sysCtrl.DialMarkedTCP(ctx, "desktop-probe", 1, endpoint)
	}
	if rawConn == nil || err != nil {
		var d net.Dialer
		d.Timeout = 5 * time.Second
		rawConn, err = d.DialContext(ctx, "tcp", endpoint)
		if err != nil {
			return "", err
		}
	}
	host := endpoint
	if h, _, serr := net.SplitHostPort(endpoint); serr == nil {
		host = h
	}
	tc := tls.Client(rawConn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: host,
	})
	defer tc.Close()
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("no server TLS certificate")
	}
	return pki.FingerprintCert(certs[0]), nil
}

func slugifyRouteID(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if (r == ' ' || r == '-' || r == '_') && b.Len() > 0 {
			last := b.String()[b.Len()-1]
			if last != '-' {
				b.WriteByte('-')
			}
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		id, _ := pki.GenerateRandomID("route")
		return id
	}
	return s
}
