//go:build linux

package sysvpn

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDetectDNSBackend_ModesAndRefusal(t *testing.T) {
	tmp := t.TempDir()

	// 1. Custom non-/etc/resolv.conf path in auto mode -> resolvconf (netns lab compat).
	customPath := filepath.Join(tmp, "netns-resolv.conf")
	info, err := DetectDNSBackend(DNSModeAuto, customPath)
	if err != nil || info.Backend != "resolvconf" {
		t.Fatalf("custom path auto detect: info=%+v err=%v", info, err)
	}

	// 2. Stub 127.0.0.53 with systemd-resolved active -> systemd-resolved.
	stubPath := filepath.Join(tmp, "stub-resolv.conf")
	if err := os.WriteFile(stubPath, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	origLook := execLookPath
	origRun := checkResolvectlRun
	defer func() {
		execLookPath = origLook
		checkResolvectlRun = origRun
	}()
	execLookPath = func(file string) (string, error) { return "/usr/bin/resolvectl", nil }
	checkResolvectlRun = func() error { return nil }

	info, err = detectSystemEtcResolv(stubPath)
	if err != nil || info.Backend != "systemd-resolved" {
		t.Fatalf("expected systemd-resolved for 127.0.0.53 with resolvectl, got info=%+v err=%v", info, err)
	}

	// 3. Stub 127.0.0.53 when systemd-resolved is NOT running -> REFUSE with UNSUPPORTED_DNS_BACKEND!
	checkResolvectlRun = func() error { return errors.New("dbus inactive") }
	if _, err := detectSystemEtcResolv(stubPath); err == nil || !strings.Contains(err.Error(), "UNSUPPORTED_DNS_BACKEND") {
		t.Fatalf("expected UNSUPPORTED_DNS_BACKEND when systemd-resolved inactive, got %v", err)
	}

	// 4. Unknown local loopback resolver (e.g. dnsmasq on 127.0.0.1) -> REFUSE!
	dnsmasqPath := filepath.Join(tmp, "dnsmasq-resolv.conf")
	if err := os.WriteFile(dnsmasqPath, []byte("nameserver 127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := detectSystemEtcResolv(dnsmasqPath); err == nil || !strings.Contains(err.Error(), "UNSUPPORTED_DNS_BACKEND") {
		t.Fatalf("expected UNSUPPORTED_DNS_BACKEND for 127.0.0.1 stub, got %v", err)
	}

	// 5. Unknown symlink (e.g. openresolv / NetworkManager private stub) -> REFUSE!
	unknownTarget := filepath.Join(tmp, "nm-resolv.conf")
	_ = os.WriteFile(unknownTarget, []byte("nameserver 1.1.1.1\n"), 0o644)
	symPath := filepath.Join(tmp, "sym-resolv.conf")
	if err := os.Symlink(unknownTarget, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := detectSystemEtcResolv(symPath); err == nil || !strings.Contains(err.Error(), "UNSUPPORTED_DNS_BACKEND") {
		t.Fatalf("expected UNSUPPORTED_DNS_BACKEND for unknown symlink, got %v", err)
	}

	// 6. Plain static resolv.conf with public nameserver -> resolvconf.
	staticPath := filepath.Join(tmp, "static-resolv.conf")
	if err := os.WriteFile(staticPath, []byte("nameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err = detectSystemEtcResolv(staticPath)
	if err != nil || info.Backend != "resolvconf" {
		t.Fatalf("expected resolvconf for plain static resolv.conf, got info=%+v err=%v", info, err)
	}
}
