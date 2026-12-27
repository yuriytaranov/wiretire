package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
	"wiretire/internal/recovery"
	"wiretire/internal/state"
)

// --- Server RPCs for M10 Snapshot, Lockdown, Reauthorization, and Identity Rotation ---

// ExportSnapshot returns a quorum-verified, checksummed, secret-free cluster snapshot S (owner-only).
func (s *Server) ExportSnapshot(ctx context.Context, _ *pb.ExportSnapshotRequest) (*pb.ExportSnapshotResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may export confirmed cluster snapshots")
	}
	if cs, ok := s.clusterStore(); ok {
		if !cs.IsLeader() {
			info := cs.ClusterInfo()
			if info.LeaderID == "" {
				return nil, status.Errorf(codes.Unavailable, "%s: raft quorum unavailable", model.ReasonQuorumUnavailable)
			}
			return nil, status.Errorf(codes.FailedPrecondition, "NOT_LEADER: leader=%s", info.LeaderID)
		}
		if err := cs.VerifyLeader(ctx); err != nil {
			return nil, status.Errorf(codes.Unavailable, "%s: leader quorum verification failed: %v", model.ReasonQuorumUnavailable, err)
		}
	}

	snapJSON, err := s.store.Snapshot()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal snapshot: %v", err)
	}
	st := s.store.State()
	genID := st.Network.GenerationID
	if genID == "" {
		genID = "gen-1"
	}
	now := s.now()
	bundle, _, err := recovery.BuildBackupBundle(
		st.Network.NetworkID,
		genID,
		s.meta.NodeID,
		"0.1.0-dev",
		st.Network.SchemaVersion,
		st.Network.ConfigRevision,
		now,
		snapJSON,
	)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "build backup bundle: %v", err)
	}
	return &pb.ExportSnapshotResponse{
		Meta:              s.readMeta(st),
		NetworkId:         bundle.NetworkID,
		GenerationId:      bundle.GenerationID,
		SchemaVersion:     bundle.SchemaVersion,
		ConfigRevision:    bundle.ConfigRevision,
		ExportedAtUnixNs:  bundle.ExportedAt.UnixNano(),
		StateSnapshotJson: snapJSON,
		BundleSha256:      bundle.BundleSHA256,
	}, nil
}

// SetRecoveryLockdown locks or unlocks user data-plane access after disaster recovery (owner-only).
func (s *Server) SetRecoveryLockdown(ctx context.Context, req *pb.SetRecoveryLockdownRequest) (*pb.SetRecoveryLockdownResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may change recovery lockdown")
	}
	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("lockdown")
	}
	checkRev := hdr != nil && hdr.GetExpectedRevision() > 0
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), checkRev, s.now(),
		state.CmdSetRecoveryLockdown, state.SetRecoveryLockdownPayload{Lockdown: req.GetLockdown()})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal set_recovery_lockdown: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.SetRecoveryLockdownResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		RecoveryLockdown: req.GetLockdown(),
	}, nil
}

// ReauthorizeDevice explicitly re-authorizes a pending post-recovery device with a new-generation certificate (owner-only).
// Permanently revoked devices CANNOT be reauthorized here!
func (s *Server) ReauthorizeDevice(ctx context.Context, req *pb.ReauthorizeDeviceRequest) (*pb.ReauthorizeDeviceResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may reauthorize devices")
	}
	if req.GetDeviceId() == "" || len(req.GetCsrPem()) == 0 || len(req.GetSignedCertPem()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "device_id, csr_pem, and signed_cert_pem are required")
	}
	st := s.store.State()
	dev, exists := st.Devices[req.GetDeviceId()]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "device %q not found", req.GetDeviceId())
	}
	if dev.State == model.DeviceRevoked {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: device %q is revoked and cannot be reauthorized", model.ReasonDeviceRevoked, req.GetDeviceId())
	}

	parsedCSR, err := pki.VerifyCSR(req.GetCsrPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid CSR: %v", err)
	}
	cert, err := pki.ParseCertificatePEM(req.GetSignedCertPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid signed cert: %v", err)
	}
	princ, err := pki.VerifyCertificate(cert, st.Network.TrustRoots, s.meta.NetworkID, s.now())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "signed cert failed trust-root verification: %v", err)
	}
	if princ.Kind != pki.KindDevice || princ.DeviceID != req.GetDeviceId() || princ.UserID != dev.UserID || princ.PublicKeyFingerprint != parsedCSR.PublicKeyFingerprint {
		return nil, status.Error(codes.InvalidArgument, "signed certificate identity does not match device CSR")
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("reauth")
	}
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), hdr != nil && hdr.GetExpectedRevision() > 0, s.now(),
		state.CmdReauthorizeDevice, state.ReauthorizeDevicePayload{
			DeviceID:       req.GetDeviceId(),
			PublicIdentity: princ.PublicKeyFingerprint,
			ExpiresAt:      cert.NotAfter.UTC(),
		})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal reauthorize_device: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.ReauthorizeDeviceResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		SignedCertPem: req.GetSignedCertPem(),
	}, nil
}

// RenewIdentity rotates an active device's certificate to a new keypair/certificate signed by the local CA (owner-only).
// Immediately invalidates the device's old certificate fingerprint in the registry!
func (s *Server) RenewIdentity(ctx context.Context, req *pb.RenewIdentityRequest) (*pb.RenewIdentityResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner with local CA signer may renew device identities")
	}
	if req.GetDeviceId() == "" || len(req.GetCsrPem()) == 0 || len(req.GetSignedCertPem()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "device_id, csr_pem, and signed_cert_pem are required")
	}
	st := s.store.State()
	dev, exists := st.Devices[req.GetDeviceId()]
	if !exists {
		return nil, status.Errorf(codes.NotFound, "device %q not found", req.GetDeviceId())
	}
	if dev.State != model.DeviceActive {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: device %q is not active", model.ReasonDeviceRevoked, req.GetDeviceId())
	}
	parsedCSR, err := pki.VerifyCSR(req.GetCsrPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid CSR: %v", err)
	}
	cert, err := pki.ParseCertificatePEM(req.GetSignedCertPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid signed cert: %v", err)
	}
	princ, err := pki.VerifyCertificate(cert, st.Network.TrustRoots, s.meta.NetworkID, s.now())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "signed cert failed trust-root verification: %v", err)
	}
	if princ.Kind != pki.KindDevice || princ.DeviceID != req.GetDeviceId() || princ.UserID != dev.UserID || princ.PublicKeyFingerprint != parsedCSR.PublicKeyFingerprint {
		return nil, status.Error(codes.InvalidArgument, "signed cert identity does not match device CSR")
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("renew")
	}
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), hdr != nil && hdr.GetExpectedRevision() > 0, s.now(),
		state.CmdRenewDeviceIdentity, state.RenewDeviceIdentityPayload{
			DeviceID:       req.GetDeviceId(),
			PublicIdentity: princ.PublicKeyFingerprint,
			ExpiresAt:      cert.NotAfter.UTC(),
		})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal renew_device_identity: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	// Terminate any open streams authenticated under the previous certificate fingerprint.
	s.streams.TerminateDevice(req.GetDeviceId(), status.Error(codes.Unauthenticated, "device certificate rotated; reconnect with renewed identity"))
	return &pb.RenewIdentityResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
		SignedCertPem: req.GetSignedCertPem(),
	}, nil
}

// RotateNodeIdentity rotates a server node's certificate identity fingerprint in the registry (owner-only).
func (s *Server) RotateNodeIdentity(ctx context.Context, req *pb.RotateNodeIdentityRequest) (*pb.RotateNodeIdentityResponse, error) {
	caller, _ := callerFromContext(ctx)
	if !caller.IsOwner() {
		return nil, status.Error(codes.PermissionDenied, "only owner may rotate node identities")
	}
	if req.GetNodeId() == "" || len(req.GetCsrPem()) == 0 || len(req.GetSignedCertPem()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "node_id, csr_pem, and signed_cert_pem are required")
	}
	st := s.store.State()
	if _, ok := st.Nodes[req.GetNodeId()]; !ok {
		return nil, status.Errorf(codes.NotFound, "node %q not found", req.GetNodeId())
	}
	parsedCSR, err := pki.VerifyCSR(req.GetCsrPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid node CSR: %v", err)
	}
	cert, err := pki.ParseCertificatePEM(req.GetSignedCertPem())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid signed node cert: %v", err)
	}
	princ, err := pki.VerifyCertificate(cert, st.Network.TrustRoots, s.meta.NetworkID, s.now())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "signed node cert failed trust-root verification: %v", err)
	}
	if princ.Kind != pki.KindNode || princ.NodeID != req.GetNodeId() || princ.PublicKeyFingerprint != parsedCSR.PublicKeyFingerprint {
		return nil, status.Error(codes.InvalidArgument, "signed node cert identity does not match CSR")
	}

	hdr := req.GetHeader()
	reqID := hdr.GetRequestId()
	if reqID == "" {
		reqID, _ = pki.GenerateRandomID("rotatenode")
	}
	cmd, err := state.MakeCommand(s.meta.NetworkID, caller.ActorID(), reqID, hdr.GetExpectedRevision(), hdr != nil && hdr.GetExpectedRevision() > 0, s.now(),
		state.CmdRotateNodeIdentity, state.RotateNodeIdentityPayload{
			NodeID:      req.GetNodeId(),
			IdentityRef: princ.PublicKeyFingerprint,
		})
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal rotate_node_identity: %v", err)
	}
	res, err := s.applyStoreCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &pb.RotateNodeIdentityResponse{
		Ack: &pb.WriteAck{
			RequestId:         res.RequestID,
			CommittedRevision: res.CommittedRevision,
			Deduplicated:      res.Deduplicated,
			ApplyState:        pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED,
		},
	}, nil
}

// --- Offline Disaster-Recovery Bootstrap of a New Generation from Verified Snapshot S (M10 T19) ---

type RestoreClusterOptions struct {
	SnapshotFile          string
	RevocationReceipts    []string
	DataDir               string // empty directory for new-generation first controller
	OwnerOutDir           string // directory to write new-generation CA + owner admin device profile
	NewGenerationID       string
	NodeID                string
	Label                 string
	Endpoints             []string
	RaftAddr              string
	OwnerUserID           string
	OwnerDeviceID         string
	RequireReauthDevices  bool
	StartInLockdown       bool
	Now                   func() time.Time
}

// InitRestoredServer initializes a brand-new, isolated WireTire cluster generation from a verified BackupBundle S:
// 1. Verifies bundle SHA-256, schema version, and absence of private keys.
// 2. Generates a brand-new generation CA (stored ONLY in OwnerOutDir, NEVER in server DataDir or Raft!).
// 3. Verifies any off-cluster RevocationReceipts against old trust roots from S.
// 4. Creates a fresh server node keypair & cert + fresh owner device keypair & cert under the new generation CA.
// 5. Transforms S into a new-generation snapshot (new TrustRoots, cleared old peers/nodes, applied revocations,
//    pending reauth for unverified devices, RecoveryLockdown=true) and writes initial_restore.snap for Raft bootstrap!
func InitRestoredServer(opts RestoreClusterOptions) (*recovery.RestoreSummary, error) {
	if opts.SnapshotFile == "" || opts.DataDir == "" || opts.OwnerOutDir == "" {
		return nil, errors.New("snapshot-file, data-dir, and owner-out-dir are required")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	// Refuse overwriting non-empty DataDir.
	if entries, err := os.ReadDir(opts.DataDir); err == nil {
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".") {
				return nil, fmt.Errorf("%w: %s is not empty (found %s)", ErrAlreadyInitialized, opts.DataDir, e.Name())
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	rawBundle, err := os.ReadFile(opts.SnapshotFile)
	if err != nil {
		return nil, fmt.Errorf("read snapshot bundle: %w", err)
	}
	bundle, oldState, err := recovery.VerifyBackupBundle(rawBundle)
	if err != nil {
		return nil, fmt.Errorf("verify snapshot bundle: %w", err)
	}

	// Verify off-cluster revocation receipts against old generation's TrustRoots from snapshot S!
	var verifiedReceipts []*recovery.RevocationReceipt
	for _, rp := range opts.RevocationReceipts {
		rawRec, rerr := os.ReadFile(rp)
		if rerr != nil {
			return nil, fmt.Errorf("read revocation receipt %s: %w", rp, rerr)
		}
		rec, verr := recovery.VerifyRevocationReceipt(rawRec, oldState.Network.TrustRoots, bundle.NetworkID, now)
		if verr != nil {
			return nil, fmt.Errorf("verify revocation receipt %s: %w", rp, verr)
		}
		verifiedReceipts = append(verifiedReceipts, rec)
	}

	newGenID := strings.TrimSpace(opts.NewGenerationID)
	if newGenID == "" {
		newGenID, _ = pki.GenerateRandomID("gen")
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = "node-1"
	}
	label := strings.TrimSpace(opts.Label)
	if label == "" {
		label = nodeID
	}
	endpoints := opts.Endpoints
	if len(endpoints) == 0 {
		endpoints = []string{"127.0.0.1:7443"}
	}
	ownerUser := strings.TrimSpace(opts.OwnerUserID)
	if ownerUser == "" {
		for uid, u := range oldState.Users {
			if u.Role == model.RoleOwner && u.Enabled {
				ownerUser = uid
				break
			}
		}
		if ownerUser == "" {
			ownerUser = "owner"
		}
	}
	ownerDevID := strings.TrimSpace(opts.OwnerDeviceID)
	if ownerDevID == "" {
		ownerDevID = "owner-" + newGenID
	}

	// Create brand-new generation CA (NEVER written to server DataDir!).
	newCA, err := pki.NewCA(bundle.NetworkID, now, pki.DefaultCALifetime)
	if err != nil {
		return nil, fmt.Errorf("create new-generation CA: %w", err)
	}

	// Generate fresh node keypair & sign node cert under new generation CA.
	nodePub, nodePriv, err := pki.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	sanDNS, sanIPs := pki.ParseEndpoints(endpoints)
	nodeCSR, err := pki.CreateNodeCSR(nodePriv, bundle.NetworkID, nodeID, sanDNS, sanIPs)
	if err != nil {
		return nil, err
	}
	nodeCertPEM, _, err := newCA.SignNodeCSR(nodeCSR, nodeID, sanDNS, sanIPs, now, pki.DefaultNodeLifetime)
	if err != nil {
		return nil, fmt.Errorf("sign new-generation node cert: %w", err)
	}
	nodeFP, err := pki.FingerprintPublicKey(nodePub)
	if err != nil {
		return nil, err
	}

	// Generate fresh owner admin device keypair & sign device cert under new generation CA.
	ownerPub, ownerPriv, err := pki.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	ownerCSR, err := pki.CreateDeviceCSR(ownerPriv, bundle.NetworkID, ownerUser, ownerDevID)
	if err != nil {
		return nil, err
	}
	ownerCertPEM, ownerCert, err := newCA.SignDeviceCSR(ownerCSR, ownerUser, ownerDevID, now, pki.DefaultDeviceLifetime)
	if err != nil {
		return nil, fmt.Errorf("sign new-generation owner cert: %w", err)
	}
	ownerFP, err := pki.FingerprintPublicKey(ownerPub)
	if err != nil {
		return nil, err
	}

	newNode := model.Node{
		NodeID:    nodeID,
		Label:     label,
		Endpoints: endpoints,
		Enabled:   true,
		Capabilities: model.NodeCapabilities{
			Relay:      true,
			Exit:       true,
			Controller: true,
		},
		IdentityRef: nodeFP,
		RaftVoter:   true,
		RaftAddr:    opts.RaftAddr,
	}
	newOwnerDev := model.Device{
		DeviceID:       ownerDevID,
		UserID:         ownerUser,
		PublicIdentity: ownerFP,
		ExpiresAt:      ownerCert.NotAfter.UTC(),
		State:          model.DeviceActive,
	}

	restoredSnapBytes, summary, err := recovery.TransformSnapshotForNewGeneration(bundle, oldState, recovery.RestoreOptions{
		NewGenerationID:      newGenID,
		NewTrustRootPEM:      string(newCA.CertPEM),
		NewInitialNode:       newNode,
		NewOwnerDevice:       newOwnerDev,
		RevocationReceipts:   verifiedReceipts,
		RequireReauthDevices: opts.RequireReauthDevices,
		StartInLockdown:      opts.StartInLockdown,
	})
	if err != nil {
		return nil, fmt.Errorf("transform snapshot for new generation: %w", err)
	}

	// Write server DataDir (NO CA private key!).
	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return nil, err
	}
	nodeKeyPEM, err := pki.MarshalPrivateKeyPEM(nodePriv)
	if err != nil {
		return nil, err
	}
	meta := NodeMeta{
		NetworkID:        bundle.NetworkID,
		NodeID:           nodeID,
		Label:            label,
		Endpoints:        endpoints,
		RaftAddr:         opts.RaftAddr,
		BootstrapCluster: true,
		InitializedAt:    now,
	}
	boot := BootstrapState{
		NetworkID:               bundle.NetworkID,
		NodeID:                  nodeID,
		Completed:               true,
		CompletedOwnerUserID:    ownerUser,
		CompletedDeviceID:       ownerDevID,
		CompletedDeviceKeyFP:    ownerFP,
		CompletedTrustRootFP:    pki.FingerprintCert(newCA.Cert),
		CompletedConfigRevision: bundle.ConfigRevision + 1,
		CompletedAt:             now,
	}
	if err := writeFileAtomic(filepath.Join(opts.DataDir, "node.key"), nodeKeyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.DataDir, "node.crt"), nodeCertPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.DataDir, "bootstrap.crt"), nodeCertPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.DataDir, "ca.crt"), newCA.CertPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(opts.DataDir, "meta.json"), meta, 0o600); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(opts.DataDir, "bootstrap.json"), boot, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.DataDir, "initial_restore.snap"), restoredSnapBytes, 0o600); err != nil {
		return nil, err
	}

	// Write new-generation Owner admin directory (including new CA private key strictly on owner admin machine!).
	if err := os.MkdirAll(opts.OwnerOutDir, 0o700); err != nil {
		return nil, err
	}
	caKeyPEM, err := pki.MarshalPrivateKeyPEM(newCA.Key)
	if err != nil {
		return nil, err
	}
	ownerKeyPEM, err := pki.MarshalPrivateKeyPEM(ownerPriv)
	if err != nil {
		return nil, err
	}
	ownerProf := ClientProfile{
		NetworkID: bundle.NetworkID,
		UserID:    ownerUser,
		DeviceID:  ownerDevID,
		Endpoint:  endpoints[0],
		HasCA:     true,
	}
	if err := writeFileAtomic(filepath.Join(opts.OwnerOutDir, "ca.crt"), newCA.CertPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.OwnerOutDir, "ca.key"), caKeyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.OwnerOutDir, "device.key"), ownerKeyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(opts.OwnerOutDir, "device.crt"), ownerCertPEM, 0o644); err != nil {
		return nil, err
	}
	if err := writeJSONAtomic(filepath.Join(opts.OwnerOutDir, "profile.json"), ownerProf, 0o600); err != nil {
		return nil, err
	}
	return &summary, nil
}

// --- Client-side Flows for Reauthorization & Certificate Rotation (M10 T19/T20) ---

// ReauthorizeDeviceFlow generates a fresh keypair & CSR for deviceID in devDir, signs it with owner's new-generation CA,
// commits ReauthorizeDevice on the cluster, and updates devDir's credentials + ca.crt!
func ReauthorizeDeviceFlow(ctx context.Context, ownerDir, endpoint, deviceID, userID, devDir string, ttl time.Duration, nowFn func() time.Time) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	if ttl <= 0 {
		ttl = pki.DefaultDeviceLifetime
	}
	ca, err := LoadLocalCA(ownerDir)
	if err != nil {
		return fmt.Errorf("load owner CA (local signer unavailable): %w", err)
	}
	cc, ownerProf, err := DialClientDirEndpoint(ownerDir, endpoint, nowFn)
	if err != nil {
		return err
	}
	defer cc.Close()

	_, priv, err := pki.GenerateKeyPair()
	if err != nil {
		return err
	}
	csrPEM, err := pki.CreateDeviceCSR(priv, ownerProf.NetworkID, userID, deviceID)
	if err != nil {
		return err
	}
	signedCertPEM, _, err := ca.SignDeviceCSR(csrPEM, userID, deviceID, nowFn().UTC(), ttl)
	if err != nil {
		return err
	}
	reqID, _ := pki.GenerateRandomID("reauth")
	_, err = pb.NewDevicesServiceClient(cc).ReauthorizeDevice(ctx, &pb.ReauthorizeDeviceRequest{
		Header:        &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: reqID},
		DeviceId:      deviceID,
		CsrPem:        csrPEM,
		SignedCertPem: signedCertPEM,
	})
	if err != nil {
		return err
	}

	if err := os.MkdirAll(devDir, 0o700); err != nil {
		return err
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	ep := ownerProf.Endpoint
	if endpoint != "" {
		ep = endpoint
	}
	prof := ClientProfile{
		NetworkID: ownerProf.NetworkID,
		UserID:    userID,
		DeviceID:  deviceID,
		Endpoint:  ep,
	}
	if err := writeFileAtomic(filepath.Join(devDir, "ca.crt"), ca.CertPEM, 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(devDir, "device.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(devDir, "device.crt"), signedCertPEM, 0o644); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(devDir, "profile.json"), prof, 0o600)
}

// RenewDeviceCertFlow rotates an active device's keypair & certificate (immediately invalidating the old cert!).
func RenewDeviceCertFlow(ctx context.Context, ownerDir, endpoint, devDir string, ttl time.Duration, nowFn func() time.Time) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	if ttl <= 0 {
		ttl = pki.DefaultDeviceLifetime
	}
	ca, err := LoadLocalCA(ownerDir)
	if err != nil {
		return fmt.Errorf("load owner CA (signer unavailable): %w", err)
	}
	devProf, err := LoadClientProfile(devDir)
	if err != nil {
		return fmt.Errorf("load device profile: %w", err)
	}
	cc, ownerProf, err := DialClientDirEndpoint(ownerDir, endpoint, nowFn)
	if err != nil {
		return err
	}
	defer cc.Close()

	_, priv, err := pki.GenerateKeyPair()
	if err != nil {
		return err
	}
	csrPEM, err := pki.CreateDeviceCSR(priv, devProf.NetworkID, devProf.UserID, devProf.DeviceID)
	if err != nil {
		return err
	}
	signedCertPEM, _, err := ca.SignDeviceCSR(csrPEM, devProf.UserID, devProf.DeviceID, nowFn().UTC(), ttl)
	if err != nil {
		return err
	}
	reqID, _ := pki.GenerateRandomID("renew")
	if _, err := pb.NewDevicesServiceClient(cc).RenewIdentity(ctx, &pb.RenewIdentityRequest{
		Header:        &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: reqID},
		DeviceId:      devProf.DeviceID,
		CsrPem:        csrPEM,
		SignedCertPem: signedCertPEM,
	}); err != nil {
		return err
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(devDir, "device.key"), keyPEM, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(devDir, "device.crt"), signedCertPEM, 0o644)
}

// RotateNodeCertFlow rotates a server node's keypair & certificate and updates its registered identity fingerprint.
func RotateNodeCertFlow(ctx context.Context, ownerDir, endpoint, nodeDir string, ttl time.Duration, nowFn func() time.Time) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	if ttl <= 0 {
		ttl = pki.DefaultNodeLifetime
	}
	ca, err := LoadLocalCA(ownerDir)
	if err != nil {
		return fmt.Errorf("load owner CA (signer unavailable): %w", err)
	}
	rawMeta, err := os.ReadFile(filepath.Join(nodeDir, "meta.json"))
	if err != nil {
		return fmt.Errorf("read node meta.json: %w", err)
	}
	var meta NodeMeta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		return err
	}
	cc, ownerProf, err := DialClientDirEndpoint(ownerDir, endpoint, nowFn)
	if err != nil {
		return err
	}
	defer cc.Close()

	_, priv, err := pki.GenerateKeyPair()
	if err != nil {
		return err
	}
	sanDNS, sanIPs := pki.ParseEndpoints(meta.Endpoints)
	csrPEM, err := pki.CreateNodeCSR(priv, meta.NetworkID, meta.NodeID, sanDNS, sanIPs)
	if err != nil {
		return err
	}
	signedCertPEM, _, err := ca.SignNodeCSR(csrPEM, meta.NodeID, sanDNS, sanIPs, nowFn().UTC(), ttl)
	if err != nil {
		return err
	}
	reqID, _ := pki.GenerateRandomID("rotnode")
	if _, err := pb.NewClusterInternalServiceClient(cc).RotateNodeIdentity(ctx, &pb.RotateNodeIdentityRequest{
		Header:        &pb.WriteHeader{NetworkId: ownerProf.NetworkID, RequestId: reqID},
		NodeId:        meta.NodeID,
		CsrPem:        csrPEM,
		SignedCertPem: signedCertPEM,
	}); err != nil {
		return err
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(nodeDir, "node.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(nodeDir, "node.crt"), signedCertPEM, 0o644); err != nil {
		return err
	}
	// If this node was originally initialized with --init (has bootstrap.crt), update bootstrap.crt
	// to match the rotated node.key during initial Raft log replay before state.BootstrapCompleted loads.
	bootCertPath := filepath.Join(nodeDir, "bootstrap.crt")
	if _, serr := os.Stat(bootCertPath); serr == nil {
		_ = writeFileAtomic(bootCertPath, signedCertPEM, 0o644)
	}
	return nil
}
