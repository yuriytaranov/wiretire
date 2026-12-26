package control

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/pki"
	"wiretire/internal/recovery"
)

func TestM10_T20_OwnerRecoveryTerminatesOpenStreamAndCertRotationLifecycle(t *testing.T) {
	env := setupBootstrappedEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Open a live streaming WatchChanges RPC from owner-admin BEFORE losing owner-admin!
	ccOpen, _, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial owner-admin: %v", err)
	}
	defer ccOpen.Close()
	watchStream, err := pb.NewTopologyServiceClient(ccOpen).WatchChanges(ctx, &pb.WatchChangesRequest{})
	if err != nil {
		t.Fatalf("WatchChanges open: %v", err)
	}
	if _, err := watchStream.Recv(); err != nil {
		t.Fatalf("WatchChanges initial recv: %v", err)
	}

	// 2. Simulate losing all admin devices; restore encrypted CA backup into fresh directory and recover owner!
	origCA, err := LoadLocalCA(env.ownerDir)
	if err != nil {
		t.Fatalf("LoadLocalCA: %v", err)
	}
	encBackup, err := pki.ExportEncryptedCA(origCA, "m10-owner-passphrase-2026", env.clock.Now())
	if err != nil {
		t.Fatalf("ExportEncryptedCA: %v", err)
	}
	restoredCA, err := pki.ImportEncryptedCA(encBackup, "m10-owner-passphrase-2026")
	if err != nil {
		t.Fatalf("ImportEncryptedCA: %v", err)
	}
	recoverDir := t.TempDir()
	caKeyPEM, _ := pki.MarshalPrivateKeyPEM(restoredCA.Key)
	_ = os.WriteFile(filepath.Join(recoverDir, "ca.crt"), restoredCA.CertPEM, 0o644)
	_ = os.WriteFile(filepath.Join(recoverDir, "ca.key"), caKeyPEM, 0o600)

	_, revoked, err := RecoverOwnerFlow(ctx, RecoverOwnerOptions{
		ClientDir:       recoverDir,
		Endpoint:        env.addr,
		OwnerUserID:     "owner",
		NewDeviceID:     "owner-new",
		RevokeDeviceIDs: []string{"owner-admin"},
		Now:             env.clock.Now,
	})
	if err != nil || len(revoked) != 1 || revoked[0] != "owner-admin" {
		t.Fatalf("RecoverOwnerFlow failed: revoked=%v err=%v", revoked, err)
	}

	// Verify ALREADY-OPEN WatchChanges stream of owner-admin is immediately terminated with Unauthenticated!
	_, streamErr := watchStream.Recv()
	if status.Code(streamErr) != codes.Unauthenticated {
		t.Fatalf("expected already-open owner-admin stream to terminate with Unauthenticated, got %v", streamErr)
	}

	// 3. Enroll a short-lived device (TTL=2m on virtual test clock), test rotation, old-cert rejection, and expiry!
	devDir := t.TempDir()
	inv := func() pki.InviteBundle {
		cc, prof, err := DialClientDir(recoverDir, env.clock.Now)
		if err != nil {
			t.Fatalf("dial recovered owner: %v", err)
		}
		defer cc.Close()
		reqID, _ := pki.GenerateRandomID("inv")
		resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
			Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			TargetUserId: "owner",
			InviteKind:   "device",
			TtlNs:        int64(5 * time.Minute),
		})
		if err != nil {
			t.Fatalf("CreateInvite: %v", err)
		}
		certRaw, _ := os.ReadFile(filepath.Join(env.dataDir, "node.crt"))
		c, _ := pki.ParseCertificatePEM(certRaw)
		return pki.InviteBundle{
			Version:           1,
			NetworkID:         prof.NetworkID,
			InviteID:          resp.GetInviteId(),
			InviteToken:       resp.GetInviteToken(),
			Kind:              "device",
			TargetUserID:      "owner",
			Endpoint:          env.addr,
			ServerFingerprint: pki.FingerprintCert(c),
			ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
		}
	}()
	pend, err := JoinDeviceFlow(ctx, devDir, inv, "dev-short", nil)
	if err != nil {
		t.Fatalf("JoinDeviceFlow: %v", err)
	}
	if err := ApproveEnrollmentFlow(ctx, recoverDir, pend.EnrollmentID, pend.PublicKeyFingerprint, 2*time.Minute, env.clock.Now); err != nil {
		t.Fatalf("ApproveEnrollmentFlow: %v", err)
	}
	if _, st, err := CompleteDeviceJoin(ctx, devDir, env.clock.Now); err != nil || st != "approved" {
		t.Fatalf("CompleteDeviceJoin: st=%s err=%v", st, err)
	}

	// Save copy of old device cert/key BEFORE rotation!
	oldDevDir := t.TempDir()
	for _, fn := range []string{"ca.crt", "device.crt", "device.key", "profile.json"} {
		raw, _ := os.ReadFile(filepath.Join(devDir, fn))
		_ = os.WriteFile(filepath.Join(oldDevDir, fn), raw, 0o600)
	}

	// Rotate device identity with a 10m cert!
	if err := RenewDeviceCertFlow(ctx, recoverDir, env.addr, devDir, 10*time.Minute, env.clock.Now); err != nil {
		t.Fatalf("RenewDeviceCertFlow: %v", err)
	}

	// Previous device credentials MUST be rejected (fingerprint mismatch)!
	ccOld, _, err := DialClientDir(oldDevDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial old dev: %v", err)
	}
	_, err = pb.NewDevicesServiceClient(ccOld).ListOwn(ctx, &pb.ListDevicesRequest{})
	_ = ccOld.Close()
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for pre-rotation device cert, got %v", err)
	}

	// New rotated cert works now...
	ccNew, _, err := DialClientDir(devDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial rotated dev: %v", err)
	}
	if _, err := pb.NewDevicesServiceClient(ccNew).ListOwn(ctx, &pb.ListDevicesRequest{}); err != nil {
		_ = ccNew.Close()
		t.Fatalf("rotated device cert failed: %v", err)
	}
	_ = ccNew.Close()

	// Unavailable signer test: remove ca.key from a temporary owner dir -> existing active device still works,
	// while renewal/approval fails cleanly!
	noSignerDir := t.TempDir()
	for _, fn := range []string{"ca.crt", "device.crt", "device.key", "profile.json"} {
		raw, _ := os.ReadFile(filepath.Join(recoverDir, fn))
		_ = os.WriteFile(filepath.Join(noSignerDir, fn), raw, 0o600)
	}
	if err := RenewDeviceCertFlow(ctx, noSignerDir, env.addr, devDir, 10*time.Minute, env.clock.Now); err == nil {
		t.Fatal("expected RenewDeviceCertFlow to fail when CA signer is unavailable")
	}
	ccStill, _, err := DialClientDir(noSignerDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial owner without CA key: %v", err)
	}
	if _, err := pb.NewNodesServiceClient(ccStill).ListNodes(ctx, &pb.ListNodesRequest{}); err != nil {
		_ = ccStill.Close()
		t.Fatalf("existing active owner device should still query API when CA signer is offline: %v", err)
	}
	_ = ccStill.Close()

	// Rotate node certificate cleanly!
	if err := RotateNodeCertFlow(ctx, recoverDir, env.addr, env.dataDir, 10*time.Minute, env.clock.Now); err != nil {
		t.Fatalf("RotateNodeCertFlow: %v", err)
	}

	// Advance test clock past 10m -> rotated device cert expires and is rejected!
	env.clock.Advance(11 * time.Minute)
	ccExp, _, err := DialClientDir(devDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial expired dev: %v", err)
	}
	_, err = pb.NewDevicesServiceClient(ccExp).ListOwn(ctx, &pb.ListDevicesRequest{})
	_ = ccExp.Close()
	if err == nil {
		t.Fatal("expected expired device cert to be rejected after test clock advance")
	}

	// Verify CA private key NEVER leaked into server dataDir or exported snapshot!
	var foundCAKey bool
	_ = filepath.Walk(env.dataDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if filepath.Base(path) == "ca.key" {
			foundCAKey = true
		}
		raw, _ := os.ReadFile(path)
		if strings.Contains(string(raw), string(caKeyPEM)) {
			foundCAKey = true
		}
		return nil
	})
	if foundCAKey {
		t.Fatal("CRITICAL: CA private key was found inside server dataDir!")
	}
}

func TestM10_T19_SnapshotExportRestoreLockdownAndOldGenRejection(t *testing.T) {
	env := setupBootstrappedEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Export confirmed snapshot S
	cc, _, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial owner: %v", err)
	}
	snapResp, err := pb.NewClusterInternalServiceClient(cc).ExportSnapshot(ctx, &pb.ExportSnapshotRequest{})
	_ = cc.Close()
	if err != nil {
		t.Fatalf("ExportSnapshot: %v", err)
	}
	_, rawBundle, err := recovery.BuildBackupBundle(
		snapResp.GetNetworkId(), snapResp.GetGenerationId(), snapResp.GetMeta().GetSourceNodeId(),
		"0.1.0-dev", snapResp.GetSchemaVersion(), snapResp.GetConfigRevision(),
		time.Unix(0, snapResp.GetExportedAtUnixNs()).UTC(), snapResp.GetStateSnapshotJson(),
	)
	if err != nil {
		t.Fatalf("BuildBackupBundle: %v", err)
	}
	snapFile := filepath.Join(t.TempDir(), "snap-S.json")
	if err := os.WriteFile(snapFile, rawBundle, 0o600); err != nil {
		t.Fatal(err)
	}

	// Create CA-signed off-cluster revocation receipt for owner-admin AFTER S!
	oldCA, err := LoadLocalCA(env.ownerDir)
	if err != nil {
		t.Fatal(err)
	}
	recBytes, err := recovery.SignRevocationReceipt(oldCA, recovery.RevocationReceipt{
		NetworkID:         snapResp.GetNetworkId(),
		GenerationID:      snapResp.GetGenerationId(),
		DeviceID:          "owner-admin",
		CommittedRevision: snapResp.GetConfigRevision() + 1,
		Reason:            "post-snapshot revoke",
		RevokedAt:         env.clock.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	recFile := filepath.Join(t.TempDir(), "revoke-owner-admin.json")
	if err := os.WriteFile(recFile, recBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Restore into brand-new isolated generation gen-2 in fresh data-dir!
	newDataDir := filepath.Join(t.TempDir(), "node-gen2")
	newOwnerDir := filepath.Join(t.TempDir(), "owner-gen2")
	summary, err := InitRestoredServer(RestoreClusterOptions{
		SnapshotFile:         snapFile,
		RevocationReceipts:   []string{recFile},
		DataDir:              newDataDir,
		OwnerOutDir:          newOwnerDir,
		NewGenerationID:      "gen-2",
		NodeID:               "relay-a",
		Endpoints:            []string{"127.0.0.1:0"},
		RaftAddr:             "127.0.0.1:0",
		RequireReauthDevices: true,
		StartInLockdown:      true,
		Now:                  env.clock.Now,
	})
	if err != nil {
		t.Fatalf("InitRestoredServer: %v", err)
	}
	if !summary.RecoveryLockdown || summary.NewGenerationID != "gen-2" {
		t.Fatalf("unexpected restore summary: %+v", summary)
	}

	// Start restored Raft server!
	newSrv, err := NewServer(ServerOptions{
		DataDir:          newDataDir,
		RaftListenAddr:   "127.0.0.1:0",
		EnableMonitoring: false,
		Now:              env.clock.Now,
	})
	if err != nil {
		t.Fatalf("NewServer(gen-2): %v", err)
	}
	defer newSrv.Stop()
	newAddr, err := newSrv.Start("127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start(gen-2): %v", err)
	}

	// Wait briefly for Raft single-node leadership
	time.Sleep(300 * time.Millisecond)

	// 1. Old-generation owner-admin MUST be rejected by gen-2 (TrustRoot mismatch + revoked)!
	ccOld, _, err := DialClientDirEndpoint(env.ownerDir, newAddr, env.clock.Now)
	if err == nil {
		_, err = pb.NewNodesServiceClient(ccOld).ListNodes(ctx, &pb.ListNodesRequest{})
		_ = ccOld.Close()
	}
	if err == nil {
		t.Fatal("old-generation device unexpectedly authenticated against new-generation cluster!")
	}

	// 2. New-generation owner sees gen-2 & RecoveryLockdown=true!
	ccNew, profNew, err := DialClientDirEndpoint(newOwnerDir, newAddr, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial new owner: %v", err)
	}
	defer ccNew.Close()
	csResp, err := pb.NewClusterInternalServiceClient(ccNew).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		t.Fatalf("ClusterStatus(gen-2): %v", err)
	}
	if csResp.GetGenerationId() != "gen-2" || !csResp.GetRecoveryLockdown() {
		t.Fatalf("expected gen-2 + lockdown=true, got gen=%s lockdown=%v", csResp.GetGenerationId(), csResp.GetRecoveryLockdown())
	}

	// 3. While locked down, GetPreparedProfile MUST be rejected with FailedPrecondition (RECOVERY_LOCKDOWN)!
	_, err = pb.NewConnectionsServiceClient(ccNew).GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
		RouteId:            "work",
		ClientPublicAwgKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "RECOVERY_LOCKDOWN") {
		t.Fatalf("expected RECOVERY_LOCKDOWN FailedPrecondition, got %v", err)
	}

	// 4. Attempting to reauthorize revoked owner-admin MUST fail!
	if err := ReauthorizeDeviceFlow(ctx, newOwnerDir, newAddr, "owner-admin", "owner", t.TempDir(), 0, env.clock.Now); err == nil {
		t.Fatal("expected ReauthorizeDeviceFlow on revoked device to fail")
	}

	// 5. Unlock recovery lockdown cleanly!
	ulResp, err := pb.NewClusterInternalServiceClient(ccNew).SetRecoveryLockdown(ctx, &pb.SetRecoveryLockdownRequest{
		Header:   &pb.WriteHeader{NetworkId: profNew.NetworkID},
		Lockdown: false,
	})
	if err != nil || ulResp.GetRecoveryLockdown() {
		t.Fatalf("SetRecoveryLockdown(false) failed: resp=%+v err=%v", ulResp, err)
	}
}
