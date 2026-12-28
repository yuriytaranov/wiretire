package androidbridge

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wiretire/internal/control"
	"wiretire/internal/pki"
)

func reserveFreeTCPAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestParseInviteAndEntryRestriction(t *testing.T) {
	b := pki.InviteBundle{
		Version:           1,
		NetworkID:         "net-android-test",
		InviteID:          "inv-123",
		InviteToken:       "secret-token-for-test-only",
		Kind:              "device",
		TargetUserID:      "alice",
		Endpoint:          "192.0.2.11:7443",
		ServerFingerprint: "abcd1234",
		ExpiresAt:         time.Now().UTC().Add(5 * time.Minute),
	}
	uri, err := b.EncodeManual()
	if err != nil {
		t.Fatalf("EncodeManual: %v", err)
	}
	eng := &Engine{}
	prev, err := eng.ParseInvite(uri)
	if err != nil {
		t.Fatalf("ParseInvite: %v", err)
	}
	if prev.NetworkID != "net-android-test" || prev.Endpoint != "192.0.2.11:7443" || prev.ServerFingerprint != "abcd1234" || prev.Expired {
		t.Fatalf("unexpected InvitePreview: %+v", prev)
	}

	// Entry-only enforcement (M12.4): foreign leader/Exit endpoints must be rejected.
	if !endpointAllowed("192.0.2.11:20000", []string{"192.0.2.11"}) {
		t.Fatal("expected entry IP 192.0.2.11 to be allowed")
	}
	if endpointAllowed("198.51.100.21:51820", []string{"192.0.2.11"}) {
		t.Fatal("expected foreign Exit IP 198.51.100.21 to be rejected when pinned to 192.0.2.11")
	}
}

func TestAndroidBridge_UsersGrantsDevicesCAImportEndpointSwitchAndOfflineCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Start local control server (exit-a) and bootstrap workstation owner (desktop-1).
	srvDir := t.TempDir()
	ctrlAddr := reserveFreeTCPAddr(t)
	initRes, err := control.InitServer(control.InitOptions{
		DataDir:   srvDir,
		NetworkID: "wt-bridge-test",
		NodeID:    "exit-a",
		Label:     "Узел A",
		Endpoints: []string{ctrlAddr},
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}
	srv, err := control.NewServer(control.ServerOptions{
		DataDir:      srvDir,
		PeerLeaseTTL: 30 * time.Minute,
		DataplaneInfoFunc: func() (string, uint16, string) {
			return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 51820, "10.99.0.1"
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if _, err := srv.Start(ctrlAddr); err != nil {
		_ = srv.Stop()
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()

	desktopDir := t.TempDir()
	initRes.BootstrapBundle.Endpoint = ctrlAddr
	if _, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:     desktopDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "desktop-1",
		NodeEndpoints: []string{ctrlAddr},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	// 2. Enroll Android phone (mobile-1) for owner — initially WITHOUT ca.key on phone!
	engDesktop := &Engine{}
	if err := engDesktop.Init(desktopDir, ""); err != nil {
		t.Fatalf("engDesktop.Init: %v", err)
	}
	ownerPhoneInvite, err := engDesktop.InviteCreate(desktopDir, "owner", "device", 600)
	if err != nil {
		t.Fatalf("InviteCreate(owner): %v", err)
	}

	mobileOwnerDir := t.TempDir()
	engMobile := &Engine{}
	if err := engMobile.Init(mobileOwnerDir, ""); err != nil {
		t.Fatalf("engMobile.Init: %v", err)
	}

	// Cold start before enrollment -> enrolled=false
	preSnap, err := engMobile.GetCachedState(mobileOwnerDir)
	if err != nil || preSnap.Enrolled {
		t.Fatalf("expected unenrolled cached state, got %+v err=%v", preSnap, err)
	}

	subRes, err := engMobile.JoinSubmit(mobileOwnerDir, ownerPhoneInvite, "mobile-1")
	if err != nil {
		t.Fatalf("JoinSubmit(mobile-1): %v", err)
	}
	if err := engDesktop.ApproveEnrollment(desktopDir, subRes.EnrollmentID, subRes.PublicKeyFingerprint); err != nil {
		t.Fatalf("desktop ApproveEnrollment(mobile-1): %v", err)
	}
	compRes, err := engMobile.JoinComplete(mobileOwnerDir)
	if err != nil || compRes.Status != "approved" {
		t.Fatalf("JoinComplete(mobile-1): res=%+v err=%v", compRes, err)
	}

	// 3. On mobile-1 (owner phone without ca.key yet), create a route "Работа", create another user "guest", and grant route!
	savedRev, err := engMobile.RouteSave(mobileOwnerDir, "work", "Работа", "", "exit-a", true)
	if err != nil {
		t.Fatalf("RouteSave: %v", err)
	}
	if err := engMobile.RoutePreparePublish(mobileOwnerDir, "work", savedRev); err != nil {
		t.Fatalf("RoutePreparePublish: %v", err)
	}

	if err := engMobile.UserUpsert(mobileOwnerDir, "guest", "user", true); err != nil {
		t.Fatalf("UserUpsert(guest): %v", err)
	}
	if err := engMobile.RouteSetGrant(mobileOwnerDir, "guest", "work", true); err != nil {
		t.Fatalf("RouteSetGrant(guest, work, true): %v", err)
	}

	// 4. Import encrypted CA backup onto mobile-1 so mobile-1 can approve new devices autonomously!
	ca, err := control.LoadLocalCA(desktopDir)
	if err != nil {
		t.Fatalf("LoadLocalCA: %v", err)
	}
	encBackup, err := pki.ExportEncryptedCA(ca, "correct-passphrase", time.Now().UTC())
	if err != nil {
		t.Fatalf("ExportEncryptedCA: %v", err)
	}
	// Wrong passphrase MUST fail.
	if err := engMobile.ImportCA(mobileOwnerDir, string(encBackup), "wrong-passphrase"); err == nil {
		t.Fatal("expected ImportCA with wrong passphrase to fail")
	}
	// Foreign CA MUST fail.
	foreignCA, _ := pki.NewCA("other-net", time.Now().UTC(), pki.DefaultCALifetime)
	foreignKeyPEM, _ := pki.MarshalPrivateKeyPEM(foreignCA.Key)
	if err := engMobile.ImportCA(mobileOwnerDir, string(foreignKeyPEM), ""); err == nil {
		t.Fatal("expected ImportCA with foreign CA key to fail")
	}
	// Valid encrypted backup succeeds!
	if err := engMobile.ImportCA(mobileOwnerDir, string(encBackup), "correct-passphrase"); err != nil {
		t.Fatalf("ImportCA valid encrypted backup: %v", err)
	}

	// 5. From mobile-1 alone, create invite for "guest", submit CSR on mobile-2, and APPROVE right from mobile-1!
	guestInvite, err := engMobile.InviteCreateWithEndpoint(mobileOwnerDir, "guest", "device", 600, ctrlAddr)
	if err != nil {
		t.Fatalf("InviteCreateWithEndpoint(guest): %v", err)
	}
	guestPhoneDir := t.TempDir()
	engGuest := &Engine{}
	_ = engGuest.Init(guestPhoneDir, "")
	guestSub, err := engGuest.JoinSubmit(guestPhoneDir, guestInvite, "mobile-2")
	if err != nil {
		t.Fatalf("JoinSubmit(mobile-2): %v", err)
	}
	if err := engMobile.ApproveEnrollment(mobileOwnerDir, guestSub.EnrollmentID, guestSub.PublicKeyFingerprint); err != nil {
		t.Fatalf("mobile-1 ApproveEnrollment(mobile-2) failed: %v", err)
	}
	if comp2, err := engGuest.JoinComplete(guestPhoneDir); err != nil || comp2.Status != "approved" {
		t.Fatalf("JoinComplete(mobile-2): %+v err=%v", comp2, err)
	}

	// 6. Verify GetState on mobile-1 sees both users (owner, guest), all 3 devices (desktop-1, mobile-1, mobile-2), and active grant!
	// A previous timeout must disappear on the first successful refresh.
	engMobile.recordControlErr(context.DeadlineExceeded)
	snap, err := engMobile.GetState(mobileOwnerDir)
	if err != nil {
		t.Fatalf("GetState(mobile-1): %v", err)
	}
	if snap.ControlState != "connected" || snap.ControlLastError != "" {
		t.Fatalf("first refresh after timeout: state=%s, error=%q", snap.ControlState, snap.ControlLastError)
	}
	if !snap.HasLocalCA || len(snap.Users) != 2 || len(snap.Devices) != 3 || len(snap.Grants) != 1 {
		t.Fatalf("unexpected GetState snapshot: hasCA=%v users=%+v devices=%+v grants=%+v",
			snap.HasLocalCA, snap.Users, snap.Devices, snap.Grants)
	}

	// Verify GetCachedState returns enrolled=true with cached routes & users instantly with zero network!
	cachedSnap, err := engMobile.GetCachedState(mobileOwnerDir)
	if err != nil || !cachedSnap.Enrolled || len(cachedSnap.Routes) != 1 || len(cachedSnap.Users) != 2 {
		t.Fatalf("unexpected GetCachedState: %+v err=%v", cachedSnap, err)
	}

	// Guest sees granted route "work" and prepares tunnel (populating offline prepared_profiles.json cache).
	guestSnap, err := engGuest.GetState(guestPhoneDir)
	if err != nil || len(guestSnap.Routes) != 1 {
		t.Fatalf("guest GetState expected 1 granted route, got %+v err=%v", guestSnap, err)
	}
	prep1, err := engGuest.PrepareTunnel(guestPhoneDir, "work", 0)
	if err != nil || prep1.EntryEndpoint == "" {
		t.Fatalf("guest live PrepareTunnel: %+v err=%v", prep1, err)
	}

	// 7. Simulate device pointed at an unreachable endpoint (e.g. blocked without VPN):
	//    - PrepareTunnel STILL succeeds using the valid non-expired cached prepared profile!
	//    - SetControlEndpoint switches back to the reachable entry node without losing keys!
	deadAddr := reserveFreeTCPAddr(t)
	if err := engGuest.SetControlEndpoint(guestPhoneDir, deadAddr); err != nil {
		t.Fatalf("SetControlEndpoint(deadAddr): %v", err)
	}
	prepOffline, err := engGuest.PrepareTunnel(guestPhoneDir, "work", 0)
	if err != nil || prepOffline.TunnelAddress != prep1.TunnelAddress {
		t.Fatalf("expected offline PrepareTunnel fallback within valid lease to succeed, got %+v err=%v", prepOffline, err)
	}
	if err := engGuest.SetControlEndpoint(guestPhoneDir, ctrlAddr); err != nil {
		t.Fatalf("SetControlEndpoint(ctrlAddr): %v", err)
	}

	// 8. Revoking route grant removes route access for guest immediately!
	if err := engMobile.RouteSetGrant(mobileOwnerDir, "guest", "work", false); err != nil {
		t.Fatalf("RouteSetGrant(false): %v", err)
	}
	if _, err := engGuest.PrepareTunnel(guestPhoneDir, "work", 0); err == nil {
		t.Fatal("expected PrepareTunnel after grant revocation to fail with PermissionDenied (not use stale cache!)")
	}

	// RemoveLocalCA deletes ca.key cleanly.
	if err := engMobile.RemoveLocalCA(mobileOwnerDir); err != nil {
		t.Fatalf("RemoveLocalCA: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mobileOwnerDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatal("expected ca.key to be deleted by RemoveLocalCA")
	}
	_ = strings.TrimSpace
}
