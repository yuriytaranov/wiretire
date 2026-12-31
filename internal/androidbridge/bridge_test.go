package androidbridge

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"wiretire/internal/awg"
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

type fakeAndroidTun struct {
	mu            sync.Mutex
	hsSec         int64
	txBytes       uint64
	rxBytes       uint64
	peerEPs       []string
	forcedHandshk int
	onForceHS     func()
	closed        atomic.Bool
}

func (f *fakeAndroidTun) HandshakeStatus() (int64, uint64, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hsSec, f.txBytes, f.rxBytes, nil
}

func (f *fakeAndroidTun) UpdatePeer(p awg.PeerConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peerEPs = append(f.peerEPs, p.Endpoint)
	return nil
}

func (f *fakeAndroidTun) ForceHandshake(p awg.PeerConfig) error {
	f.mu.Lock()
	f.peerEPs = append(f.peerEPs, p.Endpoint)
	f.forcedHandshk++
	cb := f.onForceHS
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

func (f *fakeAndroidTun) Close() error {
	f.closed.Store(true)
	return nil
}

type fakeAndroidBind struct {
	rebinds atomic.Int64
}

func (b *fakeAndroidBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	return nil, uport, nil
}
func (b *fakeAndroidBind) Close() error                                  { return nil }
func (b *fakeAndroidBind) SetMark(mark uint32) error                     { return nil }
func (b *fakeAndroidBind) Send(bufs [][]byte, ep conn.Endpoint) error    { return nil }
func (b *fakeAndroidBind) ParseEndpoint(s string) (conn.Endpoint, error) { return nil, nil }
func (b *fakeAndroidBind) BatchSize() int                                { return 1 }
func (b *fakeAndroidBind) Rebind() error {
	b.rebinds.Add(1)
	return nil
}

func TestAndroidBridge_PostDozeLeaseRecoveryStaleHandshakeRebindAndTerminalRevoke(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Simulated clock shared between control server and Android bridge Engine so we can deterministically
	// advance across 1-hour lease boundaries (Deep Doze / offline) in milliseconds!
	var clockMu sync.Mutex
	simNow := time.Now().UTC().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return simNow
	}
	advanceClock := func(d time.Duration) time.Time {
		clockMu.Lock()
		simNow = simNow.Add(d)
		cur := simNow
		clockMu.Unlock()
		return cur
	}

	srvDir := t.TempDir()
	ctrlAddr := reserveFreeTCPAddr(t)
	initRes, err := control.InitServer(control.InitOptions{
		DataDir:   srvDir,
		NetworkID: "wt-doze-recovery-test",
		NodeID:    "exit-a",
		Label:     "Exit A",
		Endpoints: []string{ctrlAddr},
	})
	if err != nil {
		t.Fatalf("InitServer: %v", err)
	}
	exitKey, err := awg.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}

	startServerAt := func(addr string) *control.Server {
		s, serr := control.NewServer(control.ServerOptions{
			DataDir:      srvDir,
			PeerLeaseTTL: 1 * time.Hour,
			Now:          nowFn,
			DataplaneInfoFunc: func() (string, uint16, string) {
				return exitKey.PublicKey().Base64(), 51820, "10.99.0.1"
			},
		})
		if serr != nil {
			t.Fatalf("NewServer: %v", serr)
		}
		if _, serr := s.Start(addr); serr != nil {
			_ = s.Stop()
			t.Fatalf("s.Start(%s): %v", addr, serr)
		}
		return s
	}

	srv := startServerAt(ctrlAddr)
	defer func() {
		if srv != nil {
			_ = srv.Stop()
		}
	}()

	ownerDir := t.TempDir()
	initRes.BootstrapBundle.Endpoint = ctrlAddr
	if _, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:     ownerDir,
		Bundle:        initRes.BootstrapBundle,
		OwnerUserID:   "owner",
		DeviceID:      "desktop-1",
		NodeEndpoints: []string{ctrlAddr},
	}); err != nil {
		t.Fatalf("BootstrapOwnerFlow: %v", err)
	}

	engOwner := &Engine{}
	_ = engOwner.Init(ownerDir, "")
	savedRev, err := engOwner.RouteSave(ownerDir, "ro", "RO", "", "exit-a", true)
	if err != nil {
		t.Fatalf("RouteSave: %v", err)
	}
	if err := engOwner.RoutePreparePublish(ownerDir, "ro", savedRev); err != nil {
		t.Fatalf("RoutePreparePublish: %v", err)
	}
	if err := engOwner.UserUpsert(ownerDir, "user-1", "user", true); err != nil {
		t.Fatalf("UserUpsert: %v", err)
	}
	if err := engOwner.RouteSetGrant(ownerDir, "user-1", "ro", true); err != nil {
		t.Fatalf("RouteSetGrant: %v", err)
	}
	inviteURI, err := engOwner.InviteCreateWithEndpoint(ownerDir, "user-1", "device", 600, ctrlAddr)
	if err != nil {
		t.Fatalf("InviteCreate: %v", err)
	}

	mobileDir := t.TempDir()
	var tunMu sync.Mutex
	var createdTuns []*fakeAndroidTun
	var latestBind *fakeAndroidBind

	engMobile := &Engine{
		nowFn:            nowFn,
		watchdogInterval: 25 * time.Millisecond,
		rebindCooldown:   40 * time.Millisecond,
		handshakeTimeout: 300 * time.Millisecond,
		udpBindFactory: func(_ ProtectFunc) androidUDPBind {
			b := &fakeAndroidBind{}
			tunMu.Lock()
			latestBind = b
			tunMu.Unlock()
			return b
		},
		tunnelStarter: func(cfg awg.DeviceConfig, _ int) (androidTunnelHandle, error) {
			if !cfg.RejectIPv6 {
				t.Errorf("expected Android DeviceConfig.RejectIPv6 to be enabled")
			}
			ft := &fakeAndroidTun{
				hsSec:   nowFn().Unix(),
				txBytes: 1200,
				rxBytes: 2400,
			}
			tunMu.Lock()
			createdTuns = append(createdTuns, ft)
			tunMu.Unlock()
			return ft, nil
		},
	}
	if err := engMobile.Init(mobileDir, ""); err != nil {
		t.Fatalf("engMobile.Init: %v", err)
	}

	sub, err := engMobile.JoinSubmit(mobileDir, inviteURI, "mobile-1")
	if err != nil {
		t.Fatalf("JoinSubmit: %v", err)
	}
	if err := engOwner.ApproveEnrollment(ownerDir, sub.EnrollmentID, sub.PublicKeyFingerprint); err != nil {
		t.Fatalf("ApproveEnrollment: %v", err)
	}
	if _, err := engMobile.JoinComplete(mobileDir); err != nil {
		t.Fatalf("JoinComplete: %v", err)
	}

	// Provide a valid temporary file fd so dupAndroidTunFD succeeds on Unix/macOS/Linux.
	dummyTunFile, err := os.CreateTemp(t.TempDir(), "dummy-tun-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	defer dummyTunFile.Close()

	dto, err := engMobile.StartTunnel(mobileDir, "ro", 0, int(dummyTunFile.Fd()))
	if err != nil || dto.State != "connected" {
		t.Fatalf("StartTunnel: dto=%+v err=%v", dto, err)
	}
	defer engMobile.StopTunnel("test_cleanup")

	// 1. Simulate Deep Doze / offline outage across the 1-hour lease boundary:
	//    Stop control server, jump simulated clock +65 minutes past validUntil.
	_ = srv.Stop()
	srv = nil
	advanceClock(65 * time.Minute)
	engMobile.PokeWatchdog()

	// Wait until watchdog closes the expired tunnel and enters non-terminal "retrying" (NOT permanently dead!).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := engMobile.TunnelStats()
		tunMu.Lock()
		firstClosed := len(createdTuns) == 1 && createdTuns[0].closed.Load()
		tunMu.Unlock()
		if firstClosed && st.State == "retrying" && !st.TerminalError {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	stDuringOutage := engMobile.TunnelStats()
	tunMu.Lock()
	firstTunClosed := createdTuns[0].closed.Load()
	tunMu.Unlock()
	if !firstTunClosed || stDuringOutage.State != "retrying" || stDuringOutage.TerminalError {
		t.Fatalf("expected expired tunnel closed & supervisor retrying (non-terminal), got closed=%v stats=%+v",
			firstTunClosed, stDuringOutage)
	}

	// 2. Device exits Deep Doze / Wi-Fi returns -> restart control server on same endpoint and call NotifyNetworkChanged().
	//    Supervisor MUST autonomously acquire a fresh 1h lease and restart AWG tunnel to "connected"!
	srv = startServerAt(ctrlAddr)
	_ = engMobile.NotifyNetworkChanged()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := engMobile.TunnelStats()
		tunMu.Lock()
		tunCount := len(createdTuns)
		tunMu.Unlock()
		if st.State == "connected" && st.Active && tunCount >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stRecovered := engMobile.TunnelStats()
	tunMu.Lock()
	tunCountAfter := len(createdTuns)
	curTun := createdTuns[len(createdTuns)-1]
	curBind := latestBind
	tunMu.Unlock()
	if stRecovered.State != "connected" || !stRecovered.Active || tunCountAfter < 2 {
		t.Fatalf("expected autonomous post-Doze tunnel recovery to connected, got count=%d stats=%+v",
			tunCountAfter, stRecovered)
	}

	// 3. Simulate post-sleep stale handshake (>180s wall-clock):
	//    (a) When Exit responds promptly to ForceHandshake, tunnel MUST stay "connected" (no false "retrying" flash!).
	//    (b) When Exit genuinely stops answering past the grace period, tunnel MUST transition to "retrying".
	advanceClock(1 * time.Second)
	curTun.mu.Lock()
	curTun.hsSec = nowFn().Add(-240 * time.Second).Unix()
	curTun.onForceHS = func() {
		curTun.mu.Lock()
		curTun.hsSec = nowFn().Unix()
		curTun.mu.Unlock()
	}
	curTun.mu.Unlock()
	rebindsBefore := curBind.rebinds.Load()
	engMobile.PokeWatchdog()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		curTun.mu.Lock()
		forced := curTun.forcedHandshk
		curTun.mu.Unlock()
		if curBind.rebinds.Load() > rebindsBefore && forced >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	stAfterFastWake := engMobile.TunnelStats()
	if curBind.rebinds.Load() <= rebindsBefore || stAfterFastWake.State != "connected" {
		t.Fatalf("expected silent post-sleep ForceHandshake without false retrying flash, rebinds=%d stats=%+v",
			curBind.rebinds.Load(), stAfterFastWake)
	}

	// Now simulate genuine upstream outage (ForceHandshake receives no reply past grace window) -> MUST show "retrying".
	advanceClock(1 * time.Second)
	curTun.mu.Lock()
	curTun.hsSec = nowFn().Add(-240 * time.Second).Unix()
	curTun.txBytes += 4096
	curTun.onForceHS = nil
	curTun.mu.Unlock()
	engMobile.PokeWatchdog()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		advanceClock(100 * time.Millisecond)
		if engMobile.TunnelStats().State == "retrying" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if stOutage := engMobile.TunnelStats(); stOutage.State != "retrying" {
		t.Fatalf("expected state=retrying after grace period when exit does not respond, got %+v", stOutage)
	}
	// Restore handshake before step 4
	curTun.mu.Lock()
	curTun.hsSec = nowFn().Unix()
	curTun.mu.Unlock()

	// 4. Simulate explicit device revocation while approaching renewal window -> supervisor MUST mark TerminalError=true
	//    so WireTireVpnService immediately tears down Android's tun1 instead of leaving a blackhole!
	if err := engOwner.RevokeDevice(ownerDir, "mobile-1", "test revoke"); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	advanceClock(57 * time.Minute) // inside 5-minute proactive renewal window
	engMobile.PokeWatchdog()

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := engMobile.TunnelStats()
		if st.TerminalError && st.State == "auth_required" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stRevoked := engMobile.TunnelStats()
	if !stRevoked.TerminalError || stRevoked.State != "auth_required" {
		t.Fatalf("expected TerminalError=true and state=auth_required on device revocation, got %+v", stRevoked)
	}

	// 5. Verify RecentLogs were persisted to tunnel.log and returned in StateSnapshot with zero private key leakage!
	snap, err := engMobile.GetCachedState(mobileDir)
	if err != nil {
		t.Fatalf("GetCachedState: %v", err)
	}
	if len(snap.RecentLogs) == 0 {
		t.Fatal("expected non-empty sanitized RecentLogs in StateSnapshot")
	}
	joinedLogs := strings.Join(snap.RecentLogs, "\n")
	if !strings.Contains(joinedLogs, "automatically restored after lease renewal") {
		t.Fatalf("expected recovery event in RecentLogs, got:\n%s", joinedLogs)
	}
	if strings.Contains(joinedLogs, "PRIVATE KEY") {
		t.Fatal("RecentLogs must never contain private keys")
	}
}
