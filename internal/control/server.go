package control

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/probe"
	"wiretire/internal/state"
	"wiretire/internal/store"
	"wiretire/internal/topology"
)

const (
	DefaultInviteTTL = 5 * time.Minute
	MaxInviteTTL     = 24 * time.Hour
)

type ServerOptions struct {
	DataDir            string
	ListenAddr         string
	RaftListenAddr     string
	RaftAdvertiseAddr  string
	HeartbeatTimeout   time.Duration
	ElectionTimeout    time.Duration
	LeaderLeaseTimeout time.Duration
	PeerRevoker        PeerRevoker
	Dataplane          DataplaneExecutor
	PeerLeaseTTL       time.Duration
	DataplaneInfoFunc  func() (awgPubKey string, awgListenPort uint16, exitDNS string)
	Logger             *slog.Logger
	Now                func() time.Time
	// M06 directed topology monitoring options.
	EnableMonitoring bool
	ProbeInterval    time.Duration
	ProbeTTL         time.Duration
	ProbeMinGap      time.Duration
	ProbeBindIP      string
	ProbeBindPort    uint16

	// Optional transport dial hooks for simulating partial-mesh WAN filters in cluster tests.
	RaftDial    func(addr string, timeout time.Duration) (net.Conn, error)
	NodeTCPDial func(ctx context.Context, addr string) (net.Conn, error)
}

// DiagnosticsSnapshot holds non-sensitive runtime and certificate metadata for operators.
// It NEVER contains raw tokens, private keys, or passphrases.
type DiagnosticsSnapshot struct {
	NetworkID          string          `json:"network_id"`
	NodeID             string          `json:"node_id"`
	Label              string          `json:"label"`
	Bootstrapped       bool            `json:"bootstrapped"`
	ConfigRevision     uint64          `json:"config_revision"`
	UsersCount         int             `json:"users_count"`
	ActiveDevicesCount int             `json:"active_devices_count"`
	RevokedDevices     int             `json:"revoked_devices_count"`
	NodesCount         int             `json:"nodes_count"`
	PendingInvites     int             `json:"pending_invites_count"`
	ConsumedInvites    int             `json:"consumed_invites_count"`
	NodeCert           *pki.CertStatus `json:"node_cert,omitempty"`
}

// Server runs the single-node WireTire control-plane gRPC server with strict mTLS and RBAC.
type Server struct {
	pb.UnimplementedEnrollmentServiceServer
	pb.UnimplementedUsersServiceServer
	pb.UnimplementedDevicesServiceServer
	pb.UnimplementedNodesServiceServer
	pb.UnimplementedRoutesServiceServer
	pb.UnimplementedConnectionsServiceServer
	pb.UnimplementedTopologyServiceServer
	pb.UnimplementedClusterInternalServiceServer

	dataDir string
	meta    NodeMeta
	nodeKey ed25519.PrivateKey
	store   store.Store
	revoker PeerRevoker
	streams *StreamRegistry
	logger  *slog.Logger
	nowFn   func() time.Time

	tlsMu       sync.RWMutex
	bootState   BootstrapState
	bootCertPEM []byte
	nodeCertPEM []byte
	localCAPEM  []byte
	tlsCert     tls.Certificate
	clientCAs   *x509.CertPool
	bootDone    bool

	dpInfoFn     func() (string, uint16, string)
	dataplane    DataplaneExecutor
	peerLeaseTTL time.Duration

	probeTracker *probe.Tracker
	probeLis     *probe.Listener
	probeBindIP  string
	topoStore    *topology.Store
	topoSched    *topology.Scheduler

	watchCtx    context.Context
	watchCancel context.CancelFunc
	grpcServer  *grpc.Server
	listener    net.Listener

	// Optional test hooks for simulating blocked direct node-to-node TCP links on partial-mesh WANs.
	leaderTCPDial func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)
	nodeTCPDial   func(ctx context.Context, addr string) (net.Conn, error)
}

// NewServer loads an initialized server directory and configures dynamic bootstrap/mTLS gRPC serving.
// When RaftListenAddr (or meta.RaftAddr) is set, opens a durable HashiCorp Raft store with mTLS transport.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.DataDir == "" {
		return nil, errors.New("data-dir is required")
	}
	meta, boot, priv, bootCertPEM, nodeCertPEM, localCAPEM, err := loadNodeDiskState(opts.DataDir)
	if err != nil {
		return nil, err
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	revoker := opts.PeerRevoker
	if revoker == nil && opts.Dataplane != nil {
		revoker = opts.Dataplane
	}
	if revoker == nil {
		revoker = NoopPeerRevoker{}
	}
	dpInfoFn := opts.DataplaneInfoFunc
	if dpInfoFn == nil && opts.Dataplane != nil {
		dpInfoFn = opts.Dataplane.ExitInfo
	}

	probeTracker := probe.NewTracker(nowFn)
	var ownProbeLis *probe.Listener
	if dpProbe, ok := opts.Dataplane.(dataplaneProbeProvider); ok && dpProbe.ProbeTracker() != nil {
		probeTracker = dpProbe.ProbeTracker()
	} else {
		bindIP := opts.ProbeBindIP
		if bindIP == "" && len(meta.Endpoints) > 0 {
			bindIP = extractHost(meta.Endpoints)
		}
		if bindIP == "" {
			bindIP = "127.0.0.1"
		}
		if pl, perr := probe.StartListener(net.JoinHostPort(bindIP, fmt.Sprintf("%d", opts.ProbeBindPort)), probeTracker); perr == nil {
			ownProbeLis = pl
		}
	}

	probeEpoch := nextPersistentProbeEpoch(opts.DataDir, nowFn)
	topoStore := topology.NewStore(nowFn)

	s := &Server{
		dataDir:      opts.DataDir,
		meta:         meta,
		nodeKey:      priv,
		revoker:      revoker,
		streams:      NewStreamRegistry(),
		logger:       logger,
		nowFn:        nowFn,
		bootState:    boot,
		bootCertPEM:  bootCertPEM,
		nodeCertPEM:  nodeCertPEM,
		localCAPEM:   localCAPEM,
		dpInfoFn:     dpInfoFn,
		dataplane:    opts.Dataplane,
		peerLeaseTTL: opts.PeerLeaseTTL,
		probeTracker: probeTracker,
		probeLis:     ownProbeLis,
		probeBindIP:  opts.ProbeBindIP,
		topoStore:    topoStore,
		nodeTCPDial:  opts.NodeTCPDial,
	}
	s.topoSched = topology.NewScheduler(topology.SchedulerConfig{
		LocalNodeID: meta.NodeID,
		Epoch:       probeEpoch,
		Enabled:     opts.EnableMonitoring,
		Interval:    opts.ProbeInterval,
		TTL:         opts.ProbeTTL,
		MinProbeGap: opts.ProbeMinGap,
		Now:         nowFn,
	}, topoStore, &serverProber{srv: s})

	raftListen := opts.RaftListenAddr
	if raftListen == "" {
		raftListen = meta.RaftAddr
	}
	raftAdv := opts.RaftAdvertiseAddr
	if raftAdv == "" {
		raftAdv = meta.RaftAddr
	}
	if raftAdv == "" {
		raftAdv = raftListen
	}

	if raftListen != "" {
		var initSnap []byte
		initSnapPath := filepath.Join(opts.DataDir, "initial_restore.snap")
		if rawSnap, serr := os.ReadFile(initSnapPath); serr == nil {
			initSnap = rawSnap
		}
		rs, err := store.OpenRaftStore(store.RaftOptions{
			DataDir:            opts.DataDir,
			NetworkID:          meta.NetworkID,
			NodeID:             meta.NodeID,
			ListenAddr:         raftListen,
			AdvertiseAddr:      raftAdv,
			BootstrapCluster:   meta.BootstrapCluster,
			InitialSnapshot:    initSnap,
			TLSProvider:        &raftTLSAdapter{srv: s},
			DialFunc:           opts.RaftDial,
			HeartbeatTimeout:   opts.HeartbeatTimeout,
			ElectionTimeout:    opts.ElectionTimeout,
			LeaderLeaseTimeout: opts.LeaderLeaseTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("open raft store: %w", err)
		}
		if len(initSnap) > 0 {
			_ = os.Remove(initSnapPath)
		}
		s.tlsMu.Lock()
		s.store = rs
		if s.meta.RaftAddr == "" {
			s.meta.RaftAddr = rs.RaftAddr()
		}
		s.tlsMu.Unlock()
	} else {
		st, err := store.OpenSingleNodeStore(filepath.Join(opts.DataDir, "state"), meta.NetworkID)
		if err != nil {
			return nil, fmt.Errorf("open store: %w", err)
		}
		s.store = st
	}

	if err := s.refreshTLSConfigLocked(); err != nil {
		_ = s.store.Close()
		return nil, err
	}

	// Reconcile local dataplane on startup (idempotent after restart without duplicating listeners).
	if dp := s.getDataplane(); dp != nil {
		dp.ReconcileState(s.store.State())
	}

	// Keep TLS roots and local dataplane synchronized whenever Raft replicates state.
	watchCtx, watchCancel := context.WithCancel(context.Background())
	s.watchCtx = watchCtx
	s.watchCancel = watchCancel
	evCh, _ := s.store.Subscribe(watchCtx)
	go func() {
		reconcileTick := time.NewTicker(1 * time.Second)
		defer reconcileTick.Stop()
		var lastRev uint64
		reconcileNow := func(force bool) {
			curSt := s.store.State()
			if !force && curSt.Network.ConfigRevision == lastRev {
				return
			}
			lastRev = curSt.Network.ConfigRevision
			s.tlsMu.Lock()
			_ = s.refreshTLSConfigLocked()
			dp := s.dataplane
			s.tlsMu.Unlock()
			// Terminate active streams for any revoked device or disabled user on EVERY replica (not just leader)!
			for id, d := range curSt.Devices {
				u, uok := curSt.Users[d.UserID]
				userDisabled := !uok || !u.Enabled
				if (d.State == model.DeviceRevoked || userDisabled) && s.streams.ActiveCount(id) > 0 {
					revokeErr := status.Errorf(codes.Unauthenticated, "%s: access for device %q has been disabled or revoked", model.ReasonDeviceRevoked, id)
					s.streams.TerminateDevice(id, revokeErr)
				}
			}
			if dp != nil {
				dp.ReconcileState(curSt)
			}
		}
		for {
			select {
			case <-watchCtx.Done():
				return
			case _, ok := <-evCh:
				if !ok {
					return
				}
				reconcileNow(true)
			case <-reconcileTick.C:
				reconcileNow(false)
			}
		}
	}()

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		GetConfigForClient: s.getTLSConfigForClient,
	}

	s.grpcServer = grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             20 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.ChainUnaryInterceptor(s.unaryAuthInterceptor),
		grpc.ChainStreamInterceptor(s.streamAuthInterceptor),
	)

	pb.RegisterEnrollmentServiceServer(s.grpcServer, s)
	pb.RegisterUsersServiceServer(s.grpcServer, s)
	pb.RegisterDevicesServiceServer(s.grpcServer, s)
	pb.RegisterNodesServiceServer(s.grpcServer, s)
	pb.RegisterRoutesServiceServer(s.grpcServer, s)
	pb.RegisterConnectionsServiceServer(s.grpcServer, s)
	pb.RegisterTopologyServiceServer(s.grpcServer, s)
	pb.RegisterClusterInternalServiceServer(s.grpcServer, s)

	return s, nil
}

func (s *Server) now() time.Time {
	return s.nowFn().UTC()
}

func (s *Server) refreshTLSConfigLocked() error {
	keyPEM, err := pki.MarshalPrivateKeyPEM(s.nodeKey)
	if err != nil {
		return err
	}
	st := s.store.State()
	roots := st.Network.TrustRoots
	if len(roots) == 0 && len(s.localCAPEM) > 0 {
		roots = []string{string(s.localCAPEM)}
	}
	if len(s.nodeCertPEM) > 0 && len(roots) > 0 && (st.Network.BootstrapCompleted || !s.meta.BootstrapCluster) {
		cert, err := tls.X509KeyPair(s.nodeCertPEM, keyPEM)
		if err != nil {
			return fmt.Errorf("load node TLS keypair: %w", err)
		}
		pool := x509.NewCertPool()
		for _, root := range roots {
			if !pool.AppendCertsFromPEM([]byte(root)) {
				return errors.New("invalid trust root in state")
			}
		}
		s.tlsCert = cert
		s.clientCAs = pool
		s.bootDone = true
		return nil
	}

	if len(s.bootCertPEM) == 0 {
		return errors.New("bootstrap.crt missing before node bootstrap")
	}
	cert, err := tls.X509KeyPair(s.bootCertPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("load bootstrap TLS keypair: %w", err)
	}
	s.tlsCert = cert
	s.clientCAs = nil
	s.bootDone = false
	return nil
}

func (s *Server) getTLSConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()

	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.tlsCert},
		NextProtos:   []string{"h2"},
	}
	if s.bootDone && s.clientCAs != nil {
		// VerifyClientCertIfGiven rejects foreign-CA and expired client certs during handshake,
		// while permitting unauthenticated connections ONLY to reach the narrow EnrollmentService RPCs
		// enforced by unaryAuthInterceptor/streamAuthInterceptor.
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
		cfg.ClientCAs = s.clientCAs
		cfg.Time = s.now
	} else {
		cfg.ClientAuth = tls.NoClientCert
	}
	return cfg, nil
}

// Start binds listenAddr and begins serving gRPC in a background goroutine.
func (s *Server) Start(listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	s.listener = lis
	s.logger.Info("control-plane server started",
		"network_id", s.meta.NetworkID,
		"node_id", s.meta.NodeID,
		"addr", lis.Addr().String(),
		"bootstrapped", s.bootDone,
	)
	go func() {
		if err := s.grpcServer.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			s.logger.Error("grpc server error", "err", err)
		}
	}()
	if s.topoSched != nil {
		s.topoSched.Start()
	}
	go s.activeTrafficWatchLoop(s.watchCtx)
	go s.syncSelfNodeConfigLoop(s.watchCtx)
	go s.leaderConnectivityLoop(s.watchCtx)
	return lis.Addr().String(), nil
}

func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *Server) Stop() error {
	if s.topoSched != nil {
		s.topoSched.Stop()
	}
	if s.watchCancel != nil {
		s.watchCancel()
	}
	if s.grpcServer != nil {
		done := make(chan struct{})
		go func() {
			s.grpcServer.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			s.grpcServer.Stop()
		}
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.probeLis != nil {
		_ = s.probeLis.Close()
	}
	return s.store.Close()
}

func (s *Server) NetworkID() string { return s.meta.NetworkID }
func (s *Server) NodeID() string    { return s.meta.NodeID }
func (s *Server) Store() store.Store {
	return s.store
}

func (s *Server) SetDataplane(dp DataplaneExecutor) {
	s.tlsMu.Lock()
	s.dataplane = dp
	if dp != nil {
		s.dpInfoFn = dp.ExitInfo
		if dpProbe, ok := dp.(dataplaneProbeProvider); ok && dpProbe.ProbeTracker() != nil {
			s.probeTracker = dpProbe.ProbeTracker()
		}
	}
	s.tlsMu.Unlock()
}

func (s *Server) getDataplane() DataplaneExecutor {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	return s.dataplane
}

// ServerCertFingerprint returns the SHA-256 fingerprint of the currently active server TLS certificate.
func (s *Server) ServerCertFingerprint() (string, error) {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	pemBytes := s.bootCertPEM
	if s.bootDone && len(s.nodeCertPEM) > 0 {
		pemBytes = s.nodeCertPEM
	}
	cert, err := pki.ParseCertificatePEM(pemBytes)
	if err != nil {
		return "", err
	}
	return pki.FingerprintCert(cert), nil
}

// ExportDiagnostics returns safe operational metadata without any secret material.
func (s *Server) ExportDiagnostics() DiagnosticsSnapshot {
	st := s.store.State()
	diag := DiagnosticsSnapshot{
		NetworkID:      s.meta.NetworkID,
		NodeID:         s.meta.NodeID,
		Label:          s.meta.Label,
		Bootstrapped:   st.Network.BootstrapCompleted,
		ConfigRevision: st.Network.ConfigRevision,
		UsersCount:     len(st.Users),
		NodesCount:     len(st.Nodes),
	}
	for _, d := range st.Devices {
		switch d.State {
		case model.DeviceActive:
			diag.ActiveDevicesCount++
		case model.DeviceRevoked:
			diag.RevokedDevices++
		}
	}
	for _, inv := range st.Invites {
		switch inv.State {
		case model.InvitePending, model.InviteClaimed:
			diag.PendingInvites++
		case model.InviteConsumed:
			diag.ConsumedInvites++
		}
	}

	s.tlsMu.RLock()
	certPEM := s.nodeCertPEM
	if len(certPEM) == 0 {
		certPEM = s.bootCertPEM
	}
	s.tlsMu.RUnlock()
	if len(certPEM) > 0 {
		if cs, err := pki.InspectCertPEM(certPEM, s.now(), 7*24*time.Hour); err == nil {
			diag.NodeCert = &cs
		}
	}
	return diag
}

// --- EnrollmentService ---

func (s *Server) BootstrapOwner(ctx context.Context, req *pb.BootstrapOwnerRequest) (*pb.BootstrapOwnerResponse, error) {
	if req.GetNetworkId() != s.meta.NetworkID {
		return nil, status.Errorf(codes.InvalidArgument, "network_id mismatch: got %q want %q", req.GetNetworkId(), s.meta.NetworkID)
	}
	if req.GetNodeId() != "" && req.GetNodeId() != s.meta.NodeID {
		return nil, status.Errorf(codes.InvalidArgument, "node_id mismatch: got %q want %q", req.GetNodeId(), s.meta.NodeID)
	}
	if req.GetOwnerUserId() == "" || req.GetDeviceId() == "" || req.GetBootstrapToken() == "" {
		return nil, status.Error(codes.InvalidArgument, "owner_user_id, device_id, and bootstrap_token are required")
	}

	now := s.now()
	providedTokenHash := pki.HashToken(req.GetBootstrapToken())

	s.tlsMu.Lock()
	defer s.tlsMu.Unlock()

	if subtle.ConstantTimeCompare([]byte(s.bootState.TokenHashSHA256), []byte(providedTokenHash)) != 1 {
		return nil, status.Error(codes.PermissionDenied, "invalid bootstrap token")
	}

	// Verify CSR proof-of-possession and identity binding.
	parsedCSR, err := pki.VerifyCSR(req.GetDeviceCsrPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid owner device CSR: %v", err)
	}
	if parsedCSR.Kind != pki.KindDevice ||
		parsedCSR.NetworkID != s.meta.NetworkID ||
		parsedCSR.UserID != req.GetOwnerUserId() ||
		parsedCSR.DeviceID != req.GetDeviceId() {
		return nil, status.Error(codes.InvalidArgument, "device CSR identity does not match bootstrap request")
	}

	// Verify trust root CA cert.
	caCert, err := pki.VerifyTrustRoot(req.GetTrustRootPem(), s.meta.NetworkID, now)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid trust root certificate: %v", err)
	}
	trustRootFP := pki.FingerprintCert(caCert)

	// If bootstrap already completed, allow ONLY an exact idempotent retry from the same owner/device/keys.
	if s.bootState.Completed || s.store.State().Network.BootstrapCompleted {
		if s.bootState.Completed &&
			s.bootState.CompletedOwnerUserID == req.GetOwnerUserId() &&
			s.bootState.CompletedDeviceID == req.GetDeviceId() &&
			s.bootState.CompletedDeviceKeyFP == parsedCSR.PublicKeyFingerprint &&
			s.bootState.CompletedTrustRootFP == trustRootFP {
			return &pb.BootstrapOwnerResponse{
				NetworkId:      s.meta.NetworkID,
				DeviceCertPem:  req.GetDeviceCertPem(),
				ConfigRevision: s.bootState.CompletedConfigRevision,
			}, nil
		}
		return nil, status.Error(codes.FailedPrecondition, "network bootstrap already completed")
	}

	if now.After(s.bootState.ExpiresAt) {
		return nil, status.Error(codes.FailedPrecondition, "bootstrap token has expired")
	}

	// Verify CA-signed node certificate matches this server's node_id, network_id, and private key!
	nodeCert, err := pki.ParseCertificatePEM(req.GetNodeCertPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid node_cert_pem: %v", err)
	}
	nodePrinc, err := pki.VerifyCertificate(nodeCert, []string{string(req.GetTrustRootPem())}, s.meta.NetworkID, now)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "node_cert_pem failed CA verification: %v", err)
	}
	if nodePrinc.Kind != pki.KindNode || nodePrinc.NodeID != s.meta.NodeID {
		return nil, status.Errorf(codes.InvalidArgument, "node_cert_pem identity mismatch (kind=%s node_id=%s)", nodePrinc.Kind, nodePrinc.NodeID)
	}
	if !certMatchesKey(nodeCert, s.nodeKey) {
		return nil, status.Error(codes.InvalidArgument, "node_cert_pem public key does not match this server's key")
	}

	// Determine owner device cert expiry (verify optional device_cert_pem if supplied).
	deviceExpiresAt := now.Add(pki.DefaultDeviceLifetime)
	if len(req.GetDeviceCertPem()) > 0 {
		devCert, err := pki.ParseCertificatePEM(req.GetDeviceCertPem())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid device_cert_pem: %v", err)
		}
		devPrinc, err := pki.VerifyCertificate(devCert, []string{string(req.GetTrustRootPem())}, s.meta.NetworkID, now)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "device_cert_pem failed CA verification: %v", err)
		}
		if devPrinc.Kind != pki.KindDevice ||
			devPrinc.UserID != req.GetOwnerUserId() ||
			devPrinc.DeviceID != req.GetDeviceId() ||
			devPrinc.PublicKeyFingerprint != parsedCSR.PublicKeyFingerprint {
			return nil, status.Error(codes.InvalidArgument, "device_cert_pem does not match owner device CSR")
		}
		deviceExpiresAt = devCert.NotAfter.UTC()
	}

	// Persist CA-signed node.crt and public trust root ca.crt atomically BEFORE switching state/TLS
	// so Raft mTLS transport can always verify cluster peers immediately upon restart before log replay.
	if err := writeFileAtomic(filepath.Join(s.dataDir, "ca.crt"), req.GetTrustRootPem(), 0o644); err != nil {
		return nil, status.Errorf(codes.Internal, "save ca.crt: %v", err)
	}
	s.localCAPEM = append([]byte(nil), req.GetTrustRootPem()...)
	if err := writeFileAtomic(filepath.Join(s.dataDir, "node.crt"), req.GetNodeCertPem(), 0o600); err != nil {
		return nil, status.Errorf(codes.Internal, "save node.crt: %v", err)
	}
	s.nodeCertPEM = append([]byte(nil), req.GetNodeCertPem()...)

	// Deterministic RequestID derived from the verified public fingerprints makes retries idempotent.
	reqHash := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s",
		providedTokenHash, req.GetOwnerUserId(), req.GetDeviceId(), parsedCSR.PublicKeyFingerprint, trustRootFP)))
	reqID := "bootstrap-" + hex.EncodeToString(reqHash[:16])

	// Wait briefly for Raft single-node bootstrap leader election if using RaftStore.
	if cs, ok := s.clusterStore(); ok && !cs.IsLeader() {
		waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = cs.WaitForLeader(waitCtx)
		cancel()
	}

	var awgPub string
	var awgPort uint16
	var exitDNS string
	if s.dpInfoFn != nil {
		awgPub, awgPort, exitDNS = s.dpInfoFn()
	}
	exitCIDR := s.localExitTunnelCIDRLocked()

	cmd, err := state.MakeCommand(s.meta.NetworkID, state.SystemActorBootstrap, reqID, 0, false, now, state.CmdBootstrapNetwork, state.BootstrapNetworkPayload{
		TrustRootPEM: string(req.GetTrustRootPem()),
		Owner: model.User{
			UserID:  req.GetOwnerUserId(),
			Role:    model.RoleOwner,
			Enabled: true,
		},
		OwnerDevice: model.Device{
			DeviceID:       req.GetDeviceId(),
			UserID:         req.GetOwnerUserId(),
			PublicIdentity: parsedCSR.PublicKeyFingerprint,
			ExpiresAt:      deviceExpiresAt,
			State:          model.DeviceActive,
		},
		InitialNode: model.Node{
			NodeID:         s.meta.NodeID,
			Label:          s.meta.Label,
			Endpoints:      s.meta.Endpoints,
			Enabled:        true,
			Capabilities:   model.NodeCapabilities{Relay: true, Exit: true, Controller: true},
			IdentityRef:    nodePrinc.PublicKeyFingerprint,
			RaftVoter:      true,
			RaftAddr:       s.RaftAddr(),
			AWGPublicKey:   awgPub,
			AWGListenPort:  awgPort,
			ExitTunnelCIDR: exitCIDR,
			ExitDNSServer:  exitDNS,
			ProbeUDPPort:   s.localProbeUDPPortLocked(),
		},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build bootstrap command: %v", err)
	}

	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	s.bootState.Completed = true
	s.bootState.CompletedOwnerUserID = req.GetOwnerUserId()
	s.bootState.CompletedDeviceID = req.GetDeviceId()
	s.bootState.CompletedDeviceKeyFP = parsedCSR.PublicKeyFingerprint
	s.bootState.CompletedTrustRootFP = trustRootFP
	s.bootState.CompletedConfigRevision = res.CommittedRevision
	s.bootState.CompletedAt = now
	if err := writeJSONAtomic(filepath.Join(s.dataDir, "bootstrap.json"), s.bootState, 0o600); err != nil {
		return nil, status.Errorf(codes.Internal, "persist bootstrap completion: %v", err)
	}

	if err := s.refreshTLSConfigLocked(); err != nil {
		return nil, status.Errorf(codes.Internal, "activate mTLS config: %v", err)
	}

	s.logger.Info("network bootstrap completed",
		"network_id", s.meta.NetworkID,
		"node_id", s.meta.NodeID,
		"owner_user_id", req.GetOwnerUserId(),
		"device_id", req.GetDeviceId(),
		"config_revision", res.CommittedRevision,
	)

	return &pb.BootstrapOwnerResponse{
		NetworkId:      s.meta.NetworkID,
		DeviceCertPem:  req.GetDeviceCertPem(),
		ConfigRevision: res.CommittedRevision,
	}, nil
}

func (s *Server) CreateInvite(ctx context.Context, req *pb.CreateInviteRequest) (*pb.CreateInviteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if caller.Kind != CallerDevice {
		return nil, status.Error(codes.PermissionDenied, "only authenticated user or owner devices may create invites")
	}
	kind := model.InviteKind(req.GetInviteKind())
	if kind != model.InviteDevice && kind != model.InviteNode {
		return nil, status.Errorf(codes.InvalidArgument, "invite_kind must be %q or %q", model.InviteDevice, model.InviteNode)
	}
	targetUserID := strings.TrimSpace(req.GetTargetUserId())
	if kind == model.InviteNode {
		if !caller.IsOwner() {
			return nil, status.Error(codes.PermissionDenied, "only owner may create node invites")
		}
	} else {
		// Device invite: regular users may create invites strictly for their own user_id;
		// owner may create device invites for themselves (when omitted) or any target_user_id.
		if targetUserID == "" && !caller.IsOwner() {
			targetUserID = caller.UserID
		}
		if targetUserID == "" {
			return nil, status.Error(codes.InvalidArgument, "target_user_id is required for device invite")
		}
		if !caller.IsOwner() && targetUserID != caller.UserID {
			return nil, status.Error(codes.PermissionDenied, "regular user may only create device invites for themselves")
		}
	}

	ttl := time.Duration(req.GetTtlNs())
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}
	if ttl > MaxInviteTTL {
		return nil, status.Errorf(codes.InvalidArgument, "invite ttl exceeds max %s", MaxInviteTTL)
	}

	var rawToken, tokenHash string
	if req.GetTokenHashSha256() != "" {
		tokenHash = req.GetTokenHashSha256()
	} else {
		var err error
		rawToken, tokenHash, err = pki.GenerateToken()
		if err != nil {
			return nil, status.Errorf(codes.Internal, "generate invite token: %v", err)
		}
	}

	inviteID, err := pki.GenerateRandomID("inv")
	if err != nil {
		return nil, status.Errorf(codes.Internal, "generate invite id: %v", err)
	}

	now := s.now()
	expiresAt := now.Add(ttl)

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, now, state.CmdCreateInvite, state.CreateInvitePayload{
		Invite: model.Invite{
			InviteID:        inviteID,
			Kind:            kind,
			TargetUserID:    targetUserID,
			TokenHashSHA256: tokenHash,
			ExpiresAt:       expiresAt,
		},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal invite cmd: %v", err)
	}

	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	// Never log rawToken!
	s.logger.Info("invite created",
		"invite_id", inviteID,
		"kind", kind,
		"target_user_id", req.GetTargetUserId(),
		"expires_at", expiresAt.Format(time.RFC3339),
	)

	return &pb.CreateInviteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		InviteId:        inviteID,
		ExpiresAtUnixNs: expiresAt.UnixNano(),
		InviteToken:     rawToken,
	}, nil
}

func (s *Server) SubmitCSR(ctx context.Context, req *pb.SubmitCSRRequest) (*pb.SubmitCSRResponse, error) {
	if req.GetNetworkId() != s.meta.NetworkID {
		return nil, status.Errorf(codes.InvalidArgument, "network_id mismatch: got %q want %q", req.GetNetworkId(), s.meta.NetworkID)
	}
	if req.GetInviteId() == "" || req.GetInviteToken() == "" || req.GetApplicantId() == "" || len(req.GetCsrPem()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "invite_id, invite_token, applicant_id, and csr_pem are required")
	}

	// If this node is a follower, forward self-verifying SubmitCSR (token + CSR PoP) to leader over node mTLS.
	if cs, ok := s.clusterStore(); ok && !cs.IsLeader() {
		cc, err := s.dialLeaderAsNode()
		if err != nil {
			return nil, err
		}
		defer cc.Close()
		return pb.NewEnrollmentServiceClient(cc).SubmitCSR(ctx, req)
	}

	parsed, err := pki.VerifyCSR(req.GetCsrPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid CSR: %v", err)
	}
	if parsed.NetworkID != s.meta.NetworkID {
		return nil, status.Errorf(codes.InvalidArgument, "CSR network_id %q does not match %q", parsed.NetworkID, s.meta.NetworkID)
	}

	st := s.store.State()
	inv, ok := st.Invites[req.GetInviteId()]
	if !ok {
		return nil, status.Error(codes.PermissionDenied, "invalid invite_id or token")
	}
	tokenHash := pki.HashToken(req.GetInviteToken())
	if subtle.ConstantTimeCompare([]byte(inv.TokenHashSHA256), []byte(tokenHash)) != 1 {
		return nil, status.Error(codes.PermissionDenied, "invalid invite_id or token")
	}

	switch inv.Kind {
	case model.InviteDevice:
		if parsed.Kind != pki.KindDevice || parsed.DeviceID != req.GetApplicantId() || parsed.UserID != inv.TargetUserID {
			return nil, status.Error(codes.InvalidArgument, "device CSR identity does not match invite target_user_id and applicant_id")
		}
	case model.InviteNode:
		if parsed.Kind != pki.KindNode || parsed.NodeID != req.GetApplicantId() {
			return nil, status.Error(codes.InvalidArgument, "node CSR identity does not match applicant_id")
		}
	default:
		return nil, status.Error(codes.InvalidArgument, "unsupported invite kind")
	}

	// Deterministic EnrollmentID and RequestID derived from (invite, token_hash, applicant, public key)
	// so safe retries after a client crash or timeout deduplicate cleanly with identical payloads,
	// while remaining unguessable due to the 256-bit random invite token.
	enrHash := sha256.Sum256([]byte(fmt.Sprintf("enr|%s|%s|%s|%s", req.GetInviteId(), tokenHash, req.GetApplicantId(), parsed.PublicKeyFingerprint)))
	enrID := "enr-" + hex.EncodeToString(enrHash[:16])
	reqHash := sha256.Sum256([]byte(fmt.Sprintf("req|%s|%s|%s", req.GetInviteId(), req.GetApplicantId(), parsed.PublicKeyFingerprint)))
	reqID := "submit-" + hex.EncodeToString(reqHash[:16])

	cmd, err := state.MakeCommand(s.meta.NetworkID, state.SystemActorEnrollment, reqID, 0, false, s.now(), state.CmdSubmitEnrollment, state.SubmitEnrollmentPayload{
		EnrollmentID:         enrID,
		InviteID:             req.GetInviteId(),
		TokenHashSHA256:      tokenHash,
		Kind:                 inv.Kind,
		ApplicantID:          req.GetApplicantId(),
		CSRPEM:               string(req.GetCsrPem()),
		PublicKeyFingerprint: parsed.PublicKeyFingerprint,
		RaftAddr:             req.GetRaftAddr(),
		Endpoints:            append([]string(nil), req.GetEndpoints()...),
		Label:                req.GetLabel(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal submit cmd: %v", err)
	}

	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	// Never log req.InviteToken!
	s.logger.Info("enrollment CSR submitted",
		"enrollment_id", res.EnrollmentID,
		"invite_id", req.GetInviteId(),
		"applicant_id", req.GetApplicantId(),
		"status", res.EnrollmentStatus,
		"deduplicated", res.Deduplicated,
	)

	return &pb.SubmitCSRResponse{
		EnrollmentId: res.EnrollmentID,
		Status:       res.EnrollmentStatus,
	}, nil
}

func (s *Server) ListPending(ctx context.Context, _ *pb.ListPendingEnrollmentsRequest) (*pb.ListPendingEnrollmentsResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may list pending enrollments")
	}
	st := s.store.State()
	out := make([]*pb.PendingEnrollment, 0)
	for _, enr := range st.Enrollments {
		if enr.State != model.EnrollPendingApproval {
			continue
		}
		out = append(out, &pb.PendingEnrollment{
			EnrollmentId:         enr.EnrollmentID,
			InviteId:             enr.InviteID,
			NetworkId:            enr.NetworkID,
			InviteKind:           string(enr.Kind),
			TargetUserId:         enr.TargetUserID,
			ApplicantId:          enr.ApplicantID,
			CsrPem:               []byte(enr.CSRPEM),
			PublicKeyFingerprint: enr.PublicKeyFingerprint,
			Status:               string(enr.State),
			SubmittedAtUnixNs:    enr.SubmittedAt.UnixNano(),
			ExpiresAtUnixNs:      enr.ExpiresAt.UnixNano(),
			RaftAddr:             enr.RaftAddr,
			Endpoints:            append([]string(nil), enr.Endpoints...),
			Label:                enr.Label,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EnrollmentId < out[j].EnrollmentId })
	return &pb.ListPendingEnrollmentsResponse{
		Meta:        s.readMeta(st),
		Enrollments: out,
	}, nil
}

func (s *Server) Approve(ctx context.Context, req *pb.ApproveEnrollmentRequest) (*pb.ApproveEnrollmentResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may approve enrollments")
	}
	if req.GetEnrollmentId() == "" || req.GetExpectedFingerprint() == "" || len(req.GetSignedCertPem()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "enrollment_id, expected_fingerprint, and signed_cert_pem are required")
	}

	st := s.store.State()
	enr, ok := st.Enrollments[req.GetEnrollmentId()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "enrollment %q not found", req.GetEnrollmentId())
	}

	now := s.now()
	cert, err := pki.ParseCertificatePEM(req.GetSignedCertPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid signed_cert_pem: %v", err)
	}
	princ, err := pki.VerifyCertificate(cert, st.Network.TrustRoots, s.meta.NetworkID, now)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "signed_cert_pem failed CA verification: %v", err)
	}
	if princ.PublicKeyFingerprint != req.GetExpectedFingerprint() {
		return nil, status.Error(codes.InvalidArgument, "signed_cert_pem public key does not match expected_fingerprint")
	}

	switch enr.Kind {
	case model.InviteDevice:
		if princ.Kind != pki.KindDevice || princ.DeviceID != enr.ApplicantID || princ.UserID != enr.TargetUserID {
			return nil, status.Error(codes.InvalidArgument, "signed device certificate identity does not match enrollment")
		}
	case model.InviteNode:
		if princ.Kind != pki.KindNode || princ.NodeID != enr.ApplicantID {
			return nil, status.Error(codes.InvalidArgument, "signed node certificate identity does not match enrollment")
		}
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, now, state.CmdApproveEnrollment, state.ApproveEnrollmentPayload{
		EnrollmentID:        req.GetEnrollmentId(),
		ExpectedFingerprint: req.GetExpectedFingerprint(),
		SignedCertPEM:       string(req.GetSignedCertPem()),
		CertExpiresAt:       cert.NotAfter.UTC(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal approve cmd: %v", err)
	}

	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	s.logger.Info("enrollment approved",
		"enrollment_id", req.GetEnrollmentId(),
		"kind", enr.Kind,
		"applicant_id", enr.ApplicantID,
		"approved_by", caller.UserID,
		"config_revision", res.CommittedRevision,
	)

	return &pb.ApproveEnrollmentResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) GetResult(ctx context.Context, req *pb.GetEnrollmentResultRequest) (*pb.GetEnrollmentResultResponse, error) {
	if req.GetNetworkId() != s.meta.NetworkID {
		return nil, status.Errorf(codes.InvalidArgument, "network_id mismatch: got %q want %q", req.GetNetworkId(), s.meta.NetworkID)
	}
	st := s.store.State()
	enr, ok := st.Enrollments[req.GetEnrollmentId()]
	if (!ok || enr.State == model.EnrollPendingApproval) {
		if cs, isCluster := s.clusterStore(); isCluster && !cs.IsLeader() {
			if cc, err := s.dialLeaderAsNode(); err == nil {
				defer cc.Close()
				if leaderResp, lerr := pb.NewEnrollmentServiceClient(cc).GetResult(ctx, req); lerr == nil {
					return leaderResp, nil
				}
			}
		}
	}
	if !ok {
		return nil, status.Errorf(codes.NotFound, "enrollment %q not found", req.GetEnrollmentId())
	}
	if req.GetApplicantPublicKeyFp() != "" && req.GetApplicantPublicKeyFp() != enr.PublicKeyFingerprint {
		return nil, status.Error(codes.PermissionDenied, "public key fingerprint mismatch")
	}
	resp := &pb.GetEnrollmentResultResponse{
		Status: string(enr.State),
	}
	if enr.State == model.EnrollApproved {
		resp.SignedCertPem = []byte(enr.SignedCertPEM)
		if len(st.Network.TrustRoots) > 0 {
			resp.TrustRootPem = []byte(st.Network.TrustRoots[0])
		}
	}
	return resp, nil
}

func (s *Server) RecoverOwner(ctx context.Context, req *pb.RecoverOwnerRequest) (*pb.RecoverOwnerResponse, error) {
	if req.GetNetworkId() != s.meta.NetworkID {
		return nil, status.Errorf(codes.InvalidArgument, "network_id mismatch: got %q want %q", req.GetNetworkId(), s.meta.NetworkID)
	}
	if req.GetRequestId() == "" || req.GetOwnerUserId() == "" || req.GetNewDeviceId() == "" ||
		len(req.GetNewDeviceCsrPem()) == 0 || len(req.GetNewDeviceCertPem()) == 0 || len(req.GetCaSignature()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "request_id, owner_user_id, new_device_id, CSR, cert, and ca_signature are required")
	}
	// If follower, forward self-verifying CA-signed recovery request to leader over node mTLS.
	if cs, ok := s.clusterStore(); ok && !cs.IsLeader() {
		cc, err := s.dialLeaderAsNode()
		if err != nil {
			return nil, err
		}
		defer cc.Close()
		return pb.NewEnrollmentServiceClient(cc).RecoverOwner(ctx, req)
	}

	st := s.store.State()
	if !st.Network.BootstrapCompleted || len(st.Network.TrustRoots) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "network bootstrap is not completed")
	}

	now := s.now()
	parsedCSR, err := pki.VerifyCSR(req.GetNewDeviceCsrPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid recovery device CSR: %v", err)
	}
	if parsedCSR.Kind != pki.KindDevice ||
		parsedCSR.NetworkID != s.meta.NetworkID ||
		parsedCSR.UserID != req.GetOwnerUserId() ||
		parsedCSR.DeviceID != req.GetNewDeviceId() {
		return nil, status.Error(codes.InvalidArgument, "recovery CSR identity does not match request")
	}

	devCert, err := pki.ParseCertificatePEM(req.GetNewDeviceCertPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid recovery device cert: %v", err)
	}
	devPrinc, err := pki.VerifyCertificate(devCert, st.Network.TrustRoots, s.meta.NetworkID, now)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "recovery device cert failed CA verification: %v", err)
	}
	if devPrinc.Kind != pki.KindDevice ||
		devPrinc.UserID != req.GetOwnerUserId() ||
		devPrinc.DeviceID != req.GetNewDeviceId() ||
		devPrinc.PublicKeyFingerprint != parsedCSR.PublicKeyFingerprint {
		return nil, status.Error(codes.InvalidArgument, "recovery device cert identity does not match CSR")
	}

	stmt := pki.RecoveryStatement{
		NetworkID:         req.GetNetworkId(),
		RequestID:         req.GetRequestId(),
		OwnerUserID:       req.GetOwnerUserId(),
		NewDeviceID:       req.GetNewDeviceId(),
		NewDevicePubKeyFP: parsedCSR.PublicKeyFingerprint,
		IssuedAtUnixNs:    req.GetIssuedAtUnixNs(),
		ExpiresAtUnixNs:   req.GetExpiresAtUnixNs(),
		RevokeDeviceIDs:   append([]string(nil), req.GetRevokeDeviceIds()...),
	}
	if err := pki.VerifyRecoveryStatement(st.Network.TrustRoots, s.meta.NetworkID, stmt, req.GetCaSignature(), now); err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "recovery proof verification failed: %v", err)
	}

	cmd, err := state.MakeCommand(s.meta.NetworkID, state.SystemActorRecovery, req.GetRequestId(), 0, false, now, state.CmdRecoverOwner, state.RecoverOwnerPayload{
		OwnerUserID: req.GetOwnerUserId(),
		NewDevice: model.Device{
			DeviceID:       req.GetNewDeviceId(),
			UserID:         req.GetOwnerUserId(),
			PublicIdentity: parsedCSR.PublicKeyFingerprint,
			ExpiresAt:      devCert.NotAfter.UTC(),
			State:          model.DeviceActive,
		},
		RevokeDeviceIDs: append([]string(nil), req.GetRevokeDeviceIds()...),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal recover_owner cmd: %v", err)
	}

	stBefore := s.store.State()
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	var revoked []string
	afterSt := s.store.State()
	for _, rid := range req.GetRevokeDeviceIds() {
		if d, ok := afterSt.Devices[rid]; ok && d.State == model.DeviceRevoked {
			revoked = append(revoked, rid)
			revokeErr := status.Errorf(codes.Unauthenticated, "%s: device %q revoked during owner recovery", model.ReasonDeviceRevoked, rid)
			s.streams.TerminateDevice(rid, revokeErr)
			_ = s.revoker.RevokeDevicePeers(ctx, rid)
			s.fanOutRevokePeers(ctx, stBefore, rid)
		}
	}

	s.logger.Info("owner access recovered",
		"owner_user_id", req.GetOwnerUserId(),
		"new_device_id", req.GetNewDeviceId(),
		"revoked_count", len(revoked),
		"config_revision", res.CommittedRevision,
	)

	return &pb.RecoverOwnerResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		NetworkId:        s.meta.NetworkID,
		OwnerUserId:      req.GetOwnerUserId(),
		NewDeviceId:      req.GetNewDeviceId(),
		RevokedDeviceIds: revoked,
	}, nil
}

// --- UsersService ---

func (s *Server) UpsertUser(ctx context.Context, req *pb.UpsertUserRequest) (*pb.UpsertUserResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may manage users")
	}
	u := req.GetUser()
	if u == nil || u.GetUserId() == "" {
		return nil, status.Error(codes.InvalidArgument, "user.user_id is required")
	}
	var role model.UserRole
	switch u.GetRole() {
	case pb.UserRole_USER_ROLE_OWNER:
		role = model.RoleOwner
	case pb.UserRole_USER_ROLE_USER:
		role = model.RoleUser
	default:
		return nil, status.Error(codes.InvalidArgument, "valid user role is required")
	}

	if caller.UserID == u.GetUserId() && !u.GetEnabled() {
		return nil, status.Error(codes.FailedPrecondition, "cannot disable your own active owner user")
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	stBefore := s.store.State()
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdUpsertUser, state.UpsertUserPayload{
		User: model.User{
			UserID:  u.GetUserId(),
			Role:    role,
			Enabled: u.GetEnabled(),
		},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal user cmd: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	// When disabling a user, immediately drop active streams and active Exit AWG peer leases for all their devices
	// (while keeping Device.State == DeviceActive so re-enabling the user restores access without re-enrolling!).
	if !u.GetEnabled() {
		stAfter := s.store.State()
		for devID, dev := range stAfter.Devices {
			if dev.UserID == u.GetUserId() {
				disErr := status.Errorf(codes.Unauthenticated, "user %q has been disabled", u.GetUserId())
				s.streams.TerminateDevice(devID, disErr)
				if s.revoker != nil {
					_ = s.revoker.RevokeDevicePeers(ctx, devID)
				}
				s.fanOutRevokePeers(ctx, stBefore, devID)
			}
		}
	}
	return &pb.UpsertUserResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) ListUsers(ctx context.Context, _ *pb.ListUsersRequest) (*pb.ListUsersResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may list users")
	}
	st := s.store.State()
	users := make([]*pb.User, 0, len(st.Users))
	for _, u := range st.Users {
		users = append(users, toProtoUser(u))
	}
	sort.Slice(users, func(i, j int) bool { return users[i].UserId < users[j].UserId })
	return &pb.ListUsersResponse{
		Meta:  s.readMeta(st),
		Users: users,
	}, nil
}

// --- DevicesService ---

func (s *Server) ListOwn(ctx context.Context, _ *pb.ListDevicesRequest) (*pb.ListDevicesResponse, error) {
	caller, _ := callerFromContext(ctx)
	if caller.Kind != CallerDevice {
		return nil, status.Error(codes.PermissionDenied, "only user devices may list own devices")
	}
	st := s.store.State()
	return &pb.ListDevicesResponse{
		Meta:    s.readMeta(st),
		Devices: filterDevicesByUser(st, caller.UserID),
	}, nil
}

func (s *Server) ListByUser(ctx context.Context, req *pb.ListDevicesRequest) (*pb.ListDevicesResponse, error) {
	caller, _ := callerFromContext(ctx)
	if caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "node is not permitted to list user devices")
	}
	targetUser := req.GetUserId()
	if targetUser == "" {
		targetUser = caller.UserID
	}
	if !caller.IsOwner() && targetUser != caller.UserID {
		return nil, status.Error(codes.PermissionDenied, "cannot list devices belonging to another user")
	}
	st := s.store.State()
	return &pb.ListDevicesResponse{
		Meta:    s.readMeta(st),
		Devices: filterDevicesByUser(st, targetUser),
	}, nil
}

func (s *Server) RevokeDevice(ctx context.Context, req *pb.RevokeDeviceRequest) (*pb.RevokeDeviceResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may revoke devices")
	}
	if req.GetDeviceId() == "" {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdRevokeDevice, state.RevokeDevicePayload{
		DeviceID: req.GetDeviceId(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal revoke cmd: %v", err)
	}

	stBefore := s.store.State()
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}

	// Immediately terminate active streams belonging ONLY to the revoked device.
	revokeErr := status.Errorf(codes.Unauthenticated, "%s: device %q has been revoked", model.ReasonDeviceRevoked, req.GetDeviceId())
	closedStreams := s.streams.TerminateDevice(req.GetDeviceId(), revokeErr)

	// Invoke local dataplane VPN peer removal hook and fan out revocation to all affected Exit nodes.
	if err := s.revoker.RevokeDevicePeers(ctx, req.GetDeviceId()); err != nil {
		s.logger.Error("peer revoker failed", "device_id", req.GetDeviceId(), "err", err)
	}
	s.fanOutRevokePeers(ctx, stBefore, req.GetDeviceId())

	s.logger.Info("device revoked",
		"device_id", req.GetDeviceId(),
		"revoked_by", caller.UserID,
		"closed_streams", closedStreams,
		"config_revision", res.CommittedRevision,
	)

	return &pb.RevokeDeviceResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) DeleteDevice(ctx context.Context, req *pb.DeleteDeviceRequest) (*pb.DeleteDeviceResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() && !caller.IsUser() {
		return nil, status.Error(codes.PermissionDenied, "authenticated device required")
	}
	devID := strings.TrimSpace(req.GetDeviceId())
	if devID == "" {
		return nil, status.Error(codes.InvalidArgument, "device_id is required")
	}
	st := s.store.State()
	dev, ok := st.Devices[devID]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "device %q not found", devID)
	}
	if !caller.IsOwner() && dev.UserID != caller.UserID {
		return nil, status.Error(codes.PermissionDenied, "regular users may only delete their own revoked devices")
	}
	if dev.State != model.DeviceRevoked {
		return nil, status.Errorf(codes.FailedPrecondition, "device %q must be revoked before deletion", devID)
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("deldev")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdDeleteDevice, state.DeleteDevicePayload{
		DeviceID: devID,
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal delete_device cmd: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	s.logger.Info("revoked device deleted",
		"device_id", devID,
		"deleted_by", caller.UserID,
		"config_revision", res.CommittedRevision,
	)
	return &pb.DeleteDeviceResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

// --- NodesService ---

func (s *Server) ListNodes(ctx context.Context, _ *pb.ListNodesRequest) (*pb.ListNodesResponse, error) {
	caller, _ := callerFromContext(ctx)
	st := s.store.State()

	var allowed map[string]struct{}
	if caller.IsUser() {
		allowed = s.allowedNodesForUser(st, caller.UserID)
	}

	nodes := make([]*pb.Node, 0, len(st.Nodes))
	for _, n := range st.Nodes {
		if allowed != nil {
			if _, ok := allowed[n.NodeID]; !ok {
				continue
			}
		}
		nodes = append(nodes, toProtoNode(n))
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeId < nodes[j].NodeId })
	return &pb.ListNodesResponse{
		Meta:  s.readMeta(st),
		Nodes: nodes,
	}, nil
}

func (s *Server) GetNode(ctx context.Context, req *pb.GetNodeRequest) (*pb.GetNodeResponse, error) {
	caller, _ := callerFromContext(ctx)
	st := s.store.State()
	n, ok := st.Nodes[req.GetNodeId()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "node %q not found", req.GetNodeId())
	}
	if caller.IsUser() {
		allowed := s.allowedNodesForUser(st, caller.UserID)
		if _, ok := allowed[n.NodeID]; !ok {
			return nil, status.Error(codes.PermissionDenied, "node is not part of any route granted to this user")
		}
	}
	return &pb.GetNodeResponse{
		Meta: s.readMeta(st),
		Node: toProtoNode(n),
	}, nil
}

func (s *Server) SetEnabled(ctx context.Context, req *pb.SetNodeEnabledRequest) (*pb.SetNodeEnabledResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may change node enabled state")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdSetNodeEnable, state.SetNodeEnabledPayload{
		NodeID:  req.GetNodeId(),
		Enabled: req.GetEnabled(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal set_node_enabled: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.SetNodeEnabledResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		ImpactedRouteIds: impactedRoutesForNode(s.store.State(), req.GetNodeId()),
	}, nil
}

func (s *Server) Join(ctx context.Context, req *pb.JoinNodeRequest) (*pb.JoinNodeResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may add nodes")
	}
	if req.GetNode() == nil || req.GetNode().GetNodeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "node.node_id is required")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdUpsertNode, state.UpsertNodePayload{
		Node: fromProtoNode(req.GetNode()),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal upsert_node: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.JoinNodeResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

func (s *Server) Remove(ctx context.Context, req *pb.RemoveNodeRequest) (*pb.RemoveNodeResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may remove nodes")
	}
	if req.GetNodeId() == "" {
		return nil, status.Error(codes.InvalidArgument, "node_id is required")
	}
	if cs, ok := s.clusterStore(); ok {
		if !cs.IsLeader() {
			info := cs.ClusterInfo()
			if info.LeaderID == "" {
				return nil, status.Errorf(codes.Unavailable, "%s: raft quorum unavailable", model.ReasonQuorumUnavailable)
			}
			return nil, status.Errorf(codes.FailedPrecondition, "NOT_LEADER: leader=%s", info.LeaderID)
		}
	}

	st := s.store.State()
	node, exists := st.Nodes[req.GetNodeId()]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "node %q not found", req.GetNodeId())
	}
	impacted := impactedRoutesForNode(st, req.GetNodeId())

	// Require explicit confirmation before removing a voting controller or a node referenced by routes (M04.5 / T08).
	if (len(impacted) > 0 || node.RaftVoter) && !req.GetConfirmQuorumImpact() {
		return nil, status.Errorf(codes.FailedPrecondition,
			"confirm_quorum_impact=true required before removing node %q (raft_voter=%v, impacted_routes=%v)",
			req.GetNodeId(), node.RaftVoter, impacted)
	}

	// Remove from Raft membership via majority consensus BEFORE deleting node from state.
	if cs, ok := s.clusterStore(); ok {
		info := cs.ClusterInfo()
		inRaft := false
		for _, m := range append(info.Voters, info.NonVoters...) {
			if m.NodeID == req.GetNodeId() {
				inRaft = true
				break
			}
		}
		if inRaft {
			if len(info.Voters) <= 1 && node.RaftVoter {
				return nil, status.Error(codes.FailedPrecondition, "cannot remove the last Raft voter from cluster")
			}
			if err := cs.RemoveServer(ctx, req.GetNodeId()); err != nil {
				return nil, status.Errorf(codes.Unavailable, "%s: raft RemoveServer(%s): %v", model.ReasonQuorumUnavailable, req.GetNodeId(), err)
			}
		}
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdRemoveNode, state.RemoveNodePayload{
		NodeID: req.GetNodeId(),
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal remove_node: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.RemoveNodeResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		ImpactedRouteIds: impacted,
	}, nil
}

// --- RoutesService ---

func (s *Server) ListRoutes(ctx context.Context, _ *pb.ListRoutesRequest) (*pb.ListRoutesResponse, error) {
	caller, _ := callerFromContext(ctx)
	st := s.store.State()
	routes := s.visibleRoutesForCaller(st, caller)
	return &pb.ListRoutesResponse{
		Meta:   s.readMeta(st),
		Routes: routes,
	}, nil
}

func (s *Server) GetRevision(ctx context.Context, req *pb.GetRevisionRequest) (*pb.GetRevisionResponse, error) {
	caller, _ := callerFromContext(ctx)
	st := s.store.State()
	if caller.IsUser() && !s.userHasRouteGrant(st, caller.UserID, req.GetRouteId()) {
		return nil, status.Error(codes.PermissionDenied, "route is not granted to this user")
	}
	r, ok := st.Routes[req.GetRouteId()]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "route %q not found", req.GetRouteId())
	}
	revNum := req.GetRevision()
	if revNum == 0 {
		revNum = r.ActiveRevision
		if revNum == 0 {
			revNum = r.LatestRevision
		}
	}
	rev, ok := r.Revisions[revNum]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "route %q revision %d not found", req.GetRouteId(), revNum)
	}
	return &pb.GetRevisionResponse{
		Meta:          s.readMeta(st),
		Revision:      toProtoRouteRevision(rev),
		ApplyStatuses: sortedApplyStatusesForRevision(st, r.RouteID, revNum),
	}, nil
}

func (s *Server) Save(ctx context.Context, req *pb.SaveRouteRequest) (*pb.SaveRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may save shared routes")
	}
	if req.GetRevision() == nil {
		return nil, status.Error(codes.InvalidArgument, "revision is required")
	}
	protoName := model.ProtocolAmneziaWG
	if req.GetRevision().GetProtocol() != pb.Protocol_PROTOCOL_AMNEZIAWG {
		protoName = req.GetRevision().GetProtocol().String()
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdSaveRoute, state.SaveRoutePayload{
		RouteID:     req.GetRouteId(),
		Name:        req.GetName(),
		AllowDirect: req.GetAllowDirect(),
		Revision: model.RouteRevision{
			Relays:        append([]string(nil), req.GetRevision().GetRelays()...),
			ExitID:        req.GetRevision().GetExitId(),
			Protocol:      protoName,
			AWGProfileRef: req.GetRevision().GetAwgProfileRef(),
		},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal save_route: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.SaveRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		SavedRevision: res.RouteRevision,
	}, nil
}

func (s *Server) Grant(ctx context.Context, req *pb.GrantRouteRequest) (*pb.GrantRouteResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may grant route access")
	}
	g := req.GetGrant()
	if g == nil || g.GetPrincipalId() == "" || g.GetRouteId() == "" {
		return nil, status.Error(codes.InvalidArgument, "grant.principal_id and grant.route_id are required")
	}
	perms := make([]model.GrantPermission, 0, len(g.GetPermissions()))
	for _, p := range g.GetPermissions() {
		perms = append(perms, model.GrantPermission(p))
	}
	var exp time.Time
	if g.GetExpiresAtUnixNs() > 0 {
		exp = time.Unix(0, g.GetExpiresAtUnixNs()).UTC()
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("req")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0

	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(), state.CmdGrantRoute, state.GrantRoutePayload{
		Grant: model.Grant{
			PrincipalID: g.GetPrincipalId(),
			RouteID:     g.GetRouteId(),
			Permissions: perms,
			ExpiresAt:   exp,
		},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal grant_route: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.GrantRouteResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

// (TopologyService and PublishObservation implemented in topology.go)

// --- ClusterInternalService (Node ONLY!) ---

func (s *Server) ApplyReport(ctx context.Context, req *pb.ApplyReportRequest) (*pb.ApplyReportResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsNode() {
		return nil, status.Error(codes.PermissionDenied, "only authenticated nodes may call ClusterInternalService")
	}
	stProto := req.GetStatus()
	if stProto == nil || stProto.GetRouteId() == "" {
		return nil, status.Error(codes.InvalidArgument, "status.route_id is required")
	}
	if stProto.GetNodeId() != caller.NodeID {
		return nil, status.Errorf(codes.PermissionDenied, "node %q cannot submit ApplyReport for node %q", caller.NodeID, stProto.GetNodeId())
	}

	resCode := model.ApplyApplied
	switch stProto.GetResult() {
	case pb.ApplyResultCode_APPLY_RESULT_CODE_FAILED:
		resCode = model.ApplyFailed
	case pb.ApplyResultCode_APPLY_RESULT_CODE_PENDING:
		resCode = model.ApplyPending
	}

	reqID, _ := pki.GenerateRandomID("apply")
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.NodeID, reqID, 0, false, s.now(), state.CmdRecordApply, state.RecordApplyPayload{
		Status: model.ApplyStatus{
			RouteID:   stProto.GetRouteId(),
			Revision:  stProto.GetRevision(),
			NodeID:    caller.NodeID,
			Result:    resCode,
			Detail:    stProto.GetDetail(),
			AppliedAt: s.now(),
		},
	})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal record_apply: %v", err)
	}
	if _, err := s.applyStoreCommand(ctx, cmd); err != nil {
		return nil, err
	}
	return &pb.ApplyReportResponse{Accepted: true}, nil
}

// --- Helpers ---

func (s *Server) readMeta(st state.State) *pb.ReadMeta {
	asOf := s.now()
	stale := false
	if cs, ok := s.clusterStore(); ok {
		info := cs.ClusterInfo()
		if !cs.IsLeader() {
			if !info.HasQuorum {
				stale = true
				if !info.LastContact.IsZero() {
					asOf = info.LastContact.UTC()
				}
			}
		}
	}
	return &pb.ReadMeta{
		AsOfUnixNs:     asOf.UnixNano(),
		SourceNodeId:   s.meta.NodeID,
		Stale:          stale,
		ConfigRevision: st.Network.ConfigRevision,
	}
}

func (s *Server) userHasRouteGrant(st state.State, userID, routeID string) bool {
	g, ok := st.Grants[userID+":"+routeID]
	if !ok {
		return false
	}
	if !g.ExpiresAt.IsZero() && s.now().After(g.ExpiresAt) {
		return false
	}
	return true
}

func (s *Server) visibleRoutesForCaller(st state.State, caller Caller) []*pb.Route {
	out := make([]*pb.Route, 0, len(st.Routes))
	for _, r := range st.Routes {
		if caller.IsUser() && !s.userHasRouteGrant(st, caller.UserID, r.RouteID) {
			continue
		}
		out = append(out, toProtoRoute(r))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RouteId < out[j].RouteId })
	return out
}

func (s *Server) allowedNodesForUser(st state.State, userID string) map[string]struct{} {
	allowed := make(map[string]struct{})
	for _, r := range st.Routes {
		if !s.userHasRouteGrant(st, userID, r.RouteID) {
			continue
		}
		for _, rev := range r.Revisions {
			for _, rel := range rev.Relays {
				allowed[rel] = struct{}{}
			}
			if rev.ExitID != "" {
				allowed[rev.ExitID] = struct{}{}
			}
		}
	}
	return allowed
}

func impactedRoutesForNode(st state.State, nodeID string) []string {
	var ids []string
	for _, r := range st.Routes {
		hit := false
		for _, rev := range r.Revisions {
			if rev.ExitID == nodeID {
				hit = true
				break
			}
			for _, rel := range rev.Relays {
				if rel == nodeID {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if hit {
			ids = append(ids, r.RouteID)
		}
	}
	sort.Strings(ids)
	return ids
}

func filterDevicesByUser(st state.State, userID string) []*pb.Device {
	out := make([]*pb.Device, 0)
	for _, d := range st.Devices {
		if d.UserID != userID {
			continue
		}
		out = append(out, toProtoDevice(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceId < out[j].DeviceId })
	return out
}

func toProtoUser(u model.User) *pb.User {
	role := pb.UserRole_USER_ROLE_USER
	if u.Role == model.RoleOwner {
		role = pb.UserRole_USER_ROLE_OWNER
	}
	return &pb.User{
		UserId:  u.UserID,
		Role:    role,
		Enabled: u.Enabled,
	}
}

func toProtoDevice(d model.Device) *pb.Device {
	st := pb.DeviceState_DEVICE_STATE_UNSPECIFIED
	switch d.State {
	case model.DevicePending:
		st = pb.DeviceState_DEVICE_STATE_PENDING
	case model.DeviceActive:
		st = pb.DeviceState_DEVICE_STATE_ACTIVE
	case model.DeviceRevoked:
		st = pb.DeviceState_DEVICE_STATE_REVOKED
	}
	return &pb.Device{
		DeviceId:        d.DeviceID,
		UserId:          d.UserID,
		PublicIdentity:  d.PublicIdentity,
		ExpiresAtUnixNs: d.ExpiresAt.UnixNano(),
		State:           st,
	}
}

func toProtoNode(n model.Node) *pb.Node {
	return &pb.Node{
		NodeId:    n.NodeID,
		Label:     n.Label,
		Endpoints: append([]string(nil), n.Endpoints...),
		Enabled:   n.Enabled,
		Capabilities: &pb.NodeCapabilities{
			Relay:      n.Capabilities.Relay,
			Exit:       n.Capabilities.Exit,
			Controller: n.Capabilities.Controller,
		},
		IdentityRef:   n.IdentityRef,
		RaftVoter:     n.RaftVoter,
		RaftAddr:      n.RaftAddr,
		AwgPublicKey:   n.AWGPublicKey,
		AwgListenPort:  uint32(n.AWGListenPort),
		ExitDnsServer:  n.ExitDNSServer,
		ProbeUdpPort:   uint32(n.ProbeUDPPort),
		ExitTunnelCidr: n.ExitTunnelCIDR,
	}
}

func fromProtoNode(n *pb.Node) model.Node {
	caps := model.NodeCapabilities{Relay: true, Exit: true, Controller: true}
	if n.GetCapabilities() != nil {
		caps = model.NodeCapabilities{
			Relay:      n.GetCapabilities().GetRelay(),
			Exit:       n.GetCapabilities().GetExit(),
			Controller: n.GetCapabilities().GetController(),
		}
	}
	return model.Node{
		NodeID:         n.GetNodeId(),
		Label:          n.GetLabel(),
		Endpoints:      append([]string(nil), n.GetEndpoints()...),
		Enabled:        n.GetEnabled(),
		Capabilities:   caps,
		IdentityRef:    n.GetIdentityRef(),
		RaftVoter:      n.GetRaftVoter(),
		RaftAddr:       n.GetRaftAddr(),
		AWGPublicKey:   n.GetAwgPublicKey(),
		AWGListenPort:  uint16(n.GetAwgListenPort()),
		ExitTunnelCIDR: n.GetExitTunnelCidr(),
		ExitDNSServer:  n.GetExitDnsServer(),
		ProbeUDPPort:   uint16(n.GetProbeUdpPort()),
	}
}

func toProtoRoute(r model.Route) *pb.Route {
	revs := make([]*pb.RouteRevision, 0, len(r.Revisions))
	for _, rev := range r.Revisions {
		revs = append(revs, toProtoRouteRevision(rev))
	}
	sort.Slice(revs, func(i, j int) bool { return revs[i].Revision < revs[j].Revision })
	return &pb.Route{
		RouteId:        r.RouteID,
		Name:           r.Name,
		OwnerId:        r.OwnerID,
		ActiveRevision: r.ActiveRevision,
		LatestRevision: r.LatestRevision,
		Revisions:      revs,
	}
}

func toProtoRouteRevision(rev model.RouteRevision) *pb.RouteRevision {
	links := make([]*pb.Binding, 0, len(rev.Links))
	for _, l := range rev.Links {
		links = append(links, toProtoBinding(l))
	}
	return &pb.RouteRevision{
		RouteId:       rev.RouteID,
		Revision:      rev.Revision,
		Relays:        append([]string(nil), rev.Relays...),
		ExitId:        rev.ExitID,
		Protocol:      pb.Protocol_PROTOCOL_AMNEZIAWG,
		AwgProfileRef: rev.AWGProfileRef,
		State:         toProtoRouteRevisionState(rev.State),
		Links:         links,
	}
}
