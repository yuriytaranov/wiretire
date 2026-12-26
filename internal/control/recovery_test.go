package control

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/pki"
)

func TestOwnerAccessRecoveryFlowAndSecurityBoundaries(t *testing.T) {
	env := setupBootstrappedEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Enroll a second owner device (owner-phone) and a third (owner-tablet).
	phoneDir := t.TempDir()
	tabletDir := t.TempDir()
	for _, item := range []struct {
		dir, id string
	}{
		{phoneDir, "owner-phone"},
		{tabletDir, "owner-tablet"},
	} {
		inv := env.createDeviceInvite("owner", 5*time.Minute)
		pending, err := JoinDeviceFlow(ctx, item.dir, inv, item.id, nil)
		if err != nil {
			t.Fatalf("JoinDeviceFlow(%s): %v", item.id, err)
		}
		if err := ApproveEnrollmentFlow(ctx, env.ownerDir, pending.EnrollmentID, pending.PublicKeyFingerprint, 0, env.clock.Now); err != nil {
			t.Fatalf("ApproveEnrollmentFlow(%s): %v", item.id, err)
		}
		if _, st, err := CompleteDeviceJoin(ctx, item.dir, env.clock.Now); err != nil || st != "approved" {
			t.Fatalf("CompleteDeviceJoin(%s): st=%s err=%v", item.id, st, err)
		}
	}

	// Verify distinct certificates between server node and user devices.
	nodeCertRaw, err := os.ReadFile(filepath.Join(env.dataDir, "node.crt"))
	if err != nil {
		t.Fatalf("read node.crt: %v", err)
	}
	devCertRaw, err := os.ReadFile(filepath.Join(phoneDir, "device.crt"))
	if err != nil {
		t.Fatalf("read device.crt: %v", err)
	}
	nodeSt, err := pki.InspectCertPEM(nodeCertRaw, env.clock.Now(), time.Hour)
	if err != nil || nodeSt.Kind != pki.KindNode {
		t.Fatalf("expected KindNode cert, got %+v err=%v", nodeSt, err)
	}
	devSt, err := pki.InspectCertPEM(devCertRaw, env.clock.Now(), time.Hour)
	if err != nil || devSt.Kind != pki.KindDevice {
		t.Fatalf("expected KindDevice cert, got %+v err=%v", devSt, err)
	}

	// Revoke owner-phone; verify owner-admin and owner-tablet remain unaffected.
	{
		cc, prof, err := DialClientDir(env.ownerDir, env.clock.Now)
		if err != nil {
			t.Fatalf("Dial owner: %v", err)
		}
		reqID, _ := pki.GenerateRandomID("rev")
		_, err = pb.NewDevicesServiceClient(cc).RevokeDevice(ctx, &pb.RevokeDeviceRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			DeviceId: "owner-phone",
		})
		_ = cc.Close()
		if err != nil {
			t.Fatalf("RevokeDevice owner-phone: %v", err)
		}

		// owner-phone rejected
		ccP, _, err := DialClientDir(phoneDir, env.clock.Now)
		if err != nil {
			t.Fatalf("Dial phone: %v", err)
		}
		_, err = pb.NewDevicesServiceClient(ccP).ListOwn(ctx, &pb.ListDevicesRequest{})
		_ = ccP.Close()
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("expected Unauthenticated for revoked owner-phone, got %v", err)
		}

		// owner-tablet still works
		ccT, _, err := DialClientDir(tabletDir, env.clock.Now)
		if err != nil {
			t.Fatalf("Dial tablet: %v", err)
		}
		if _, err := pb.NewDevicesServiceClient(ccT).ListOwn(ctx, &pb.ListDevicesRequest{}); err != nil {
			_ = ccT.Close()
			t.Fatalf("owner-tablet should remain active after revoking owner-phone: %v", err)
		}
		_ = ccT.Close()
	}

	// Export encrypted CA backup, simulate losing owner-admin, restore CA into a brand-new recovery dir.
	origCA, err := LoadLocalCA(env.ownerDir)
	if err != nil {
		t.Fatalf("LoadLocalCA: %v", err)
	}
	encBackup, err := pki.ExportEncryptedCA(origCA, "super-secret-recovery-pass-2026", env.clock.Now())
	if err != nil {
		t.Fatalf("ExportEncryptedCA: %v", err)
	}
	restoredCA, err := pki.ImportEncryptedCA(encBackup, "super-secret-recovery-pass-2026")
	if err != nil {
		t.Fatalf("ImportEncryptedCA: %v", err)
	}

	// Negative test: foreign CA MUST NOT be able to execute RecoverOwner.
	foreignDir := t.TempDir()
	foreignCA, err := pki.NewCA(origCA.NetworkID, env.clock.Now(), pki.DefaultCALifetime)
	if err != nil {
		t.Fatalf("foreign NewCA: %v", err)
	}
	fKeyPEM, _ := pki.MarshalPrivateKeyPEM(foreignCA.Key)
	_ = os.WriteFile(filepath.Join(foreignDir, "ca.crt"), foreignCA.CertPEM, 0o644)
	_ = os.WriteFile(filepath.Join(foreignDir, "ca.key"), fKeyPEM, 0o600)
	if _, _, err := RecoverOwnerFlow(ctx, RecoverOwnerOptions{
		ClientDir:   foreignDir,
		Endpoint:    env.addr,
		OwnerUserID: "owner",
		NewDeviceID: "attacker-dev",
		Now:         env.clock.Now,
	}); err == nil {
		t.Fatal("foreign CA recovery unexpectedly succeeded")
	}

	// Positive test: restore real CA into fresh directory, recover owner on 'owner-recovered' and revoke lost 'owner-admin'.
	recoverDir := t.TempDir()
	rKeyPEM, _ := pki.MarshalPrivateKeyPEM(restoredCA.Key)
	_ = os.WriteFile(filepath.Join(recoverDir, "ca.crt"), restoredCA.CertPEM, 0o644)
	_ = os.WriteFile(filepath.Join(recoverDir, "ca.key"), rKeyPEM, 0o600)

	prof, revoked, err := RecoverOwnerFlow(ctx, RecoverOwnerOptions{
		ClientDir:       recoverDir,
		Endpoint:        env.addr,
		OwnerUserID:     "owner",
		NewDeviceID:     "owner-recovered",
		RevokeDeviceIDs: []string{"owner-admin"},
		Now:             env.clock.Now,
	})
	if err != nil {
		t.Fatalf("RecoverOwnerFlow: %v", err)
	}
	if prof.DeviceID != "owner-recovered" || len(revoked) != 1 || revoked[0] != "owner-admin" {
		t.Fatalf("unexpected recovery result: prof=%+v revoked=%v", prof, revoked)
	}

	// Lost owner-admin must now be rejected.
	ccLost, _, err := DialClientDir(env.ownerDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial lost owner-admin: %v", err)
	}
	_, err = pb.NewNodesServiceClient(ccLost).ListNodes(ctx, &pb.ListNodesRequest{})
	_ = ccLost.Close()
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected lost owner-admin to be Unauthenticated after recovery revocation, got %v", err)
	}

	// Recovered owner device has full owner privileges (can create invites and list nodes).
	ccRec, recProf, err := DialClientDir(recoverDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial recovered owner: %v", err)
	}
	defer ccRec.Close()
	reqID, _ := pki.GenerateRandomID("post-rec-inv")
	if _, err := pb.NewEnrollmentServiceClient(ccRec).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: recProf.NetworkID, RequestId: reqID},
		TargetUserId: "owner",
		InviteKind:   "device",
		TtlNs:        int64(5 * time.Minute),
	}); err != nil {
		t.Fatalf("recovered owner CreateInvite failed: %v", err)
	}

	// owner-tablet (not in RevokeDeviceIDs) remains active!
	ccT, _, err := DialClientDir(tabletDir, env.clock.Now)
	if err != nil {
		t.Fatalf("Dial tablet: %v", err)
	}
	if _, err := pb.NewDevicesServiceClient(ccT).ListOwn(ctx, &pb.ListDevicesRequest{}); err != nil {
		_ = ccT.Close()
		t.Fatalf("owner-tablet should remain active after recovering owner-admin: %v", err)
	}
	_ = ccT.Close()
}
