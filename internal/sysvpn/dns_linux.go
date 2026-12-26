//go:build linux

package sysvpn

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DNSMode selects how wiretire-syshelper manages system DNS on Linux.
//   - "auto" (default): uses resolvconf for custom non-/etc/resolv.conf paths (e.g. netns),
//     systemd-resolved (resolvectl) when active on /etc/resolv.conf, or static resolvconf
//     for a plain non-stub /etc/resolv.conf. Refuses unknown/unmanaged stub configs before
//     modifying routes or firewall.
//   - "systemd-resolved": forces resolvectl per-interface DNS on wt0.
//   - "resolvconf": forces SHA-256-guarded direct resolv.conf editing.
type DNSMode string

const (
	DNSModeAuto            DNSMode = "auto"
	DNSModeSystemdResolved DNSMode = "systemd-resolved"
	DNSModeResolvConf      DNSMode = "resolvconf"
)

// DNSBackendInfo describes the resolved Linux DNS management mechanism.
type DNSBackendInfo struct {
	Backend string // "systemd-resolved" | "resolvconf"
	Detail  string
}

var (
	execLookPath       = exec.LookPath
	checkResolvectlRun = func() error {
		_, err := runCmd("resolvectl", "status")
		return err
	}
)

// DetectDNSBackend inspects the host DNS configuration WITHOUT mutating anything.
// If the configuration is unrecognized or unsupported, it returns an explicit error
// so the helper can refuse BEFORE touching nftables, TUN, or routes.
func DetectDNSBackend(mode DNSMode, resolvConfPath string) (DNSBackendInfo, error) {
	if resolvConfPath == "" {
		resolvConfPath = "/etc/resolv.conf"
	}
	if mode == "" {
		mode = DNSModeAuto
	}

	switch mode {
	case DNSModeResolvConf:
		return DNSBackendInfo{
			Backend: "resolvconf",
			Detail:  "isolated-resolv.conf:" + resolvConfPath,
		}, nil

	case DNSModeSystemdResolved:
		if _, err := execLookPath("resolvectl"); err != nil {
			return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: --dns-mode=systemd-resolved requested, but resolvectl is not installed")
		}
		if err := checkResolvectlRun(); err != nil {
			return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: systemd-resolved is not running (%v)", err)
		}
		return DNSBackendInfo{
			Backend: "systemd-resolved",
			Detail:  "systemd-resolved:resolvectl",
		}, nil

	case DNSModeAuto:
		// Custom resolv.conf path (e.g. /etc/netns/<ns>/resolv.conf in isolated netns lab) -> direct resolvconf.
		if filepath.Clean(resolvConfPath) != "/etc/resolv.conf" {
			return DNSBackendInfo{
				Backend: "resolvconf",
				Detail:  "isolated-resolv.conf:" + resolvConfPath,
			}, nil
		}
		return detectSystemEtcResolv(resolvConfPath)

	default:
		return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: unknown --dns-mode %q (expected auto|systemd-resolved|resolvconf)", mode)
	}
}

func detectSystemEtcResolv(path string) (DNSBackendInfo, error) {
	fi, lerr := os.Lstat(path)
	if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: cannot inspect %s: %v", path, lerr)
	}

	var linkTarget string
	isSymlink := lerr == nil && fi.Mode()&os.ModeSymlink != 0
	if isSymlink {
		linkTarget, _ = os.Readlink(path)
	}

	raw, rerr := os.ReadFile(path)
	content := string(raw)
	nameservers := parseResolvNameservers(content)

	pointsToSystemdResolved := strings.Contains(linkTarget, "systemd/resolve") ||
		hasNameserver(nameservers, "127.0.0.53")

	if pointsToSystemdResolved {
		if _, err := execLookPath("resolvectl"); err != nil {
			return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: %s uses systemd-resolved (%s), but resolvectl was not found; refusing to alter network", path, linkTarget)
		}
		if err := checkResolvectlRun(); err != nil {
			return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: %s points to systemd-resolved stub, but systemd-resolved service is unavailable (%v); refusing to alter network", path, err)
		}
		return DNSBackendInfo{
			Backend: "systemd-resolved",
			Detail:  "systemd-resolved:resolvectl (" + path + ")",
		}, nil
	}

	// Refuse unknown symlinks (e.g. resolvconf, openresolv, NetworkManager private stubs) before altering network.
	if isSymlink {
		return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: %s is a symlink to unsupported resolver manager %q; refusing to alter network (configure systemd-resolved or pass --dns-mode=resolvconf explicitly)", path, linkTarget)
	}

	// Refuse unknown local loopback stub resolvers (e.g. dnsmasq/unbound on 127.0.0.1) whose upstream we cannot safely control.
	for _, ns := range nameservers {
		if ip, err := netip.ParseAddr(ns); err == nil && ip.IsLoopback() {
			return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: %s points to unmanaged local loopback resolver %s; refusing to alter network to prevent DNS leaks or breakage", path, ns)
		}
	}

	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return DNSBackendInfo{}, fmt.Errorf("UNSUPPORTED_DNS_BACKEND: cannot read %s: %v", path, rerr)
	}

	// Plain regular static /etc/resolv.conf with non-loopback upstream servers.
	return DNSBackendInfo{
		Backend: "resolvconf",
		Detail:  "static-resolv.conf:" + path,
	}, nil
}

func parseResolvNameservers(content string) []string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

func hasNameserver(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// applySystemdResolvedDNS configures systemd-resolved to route all DNS (~.) through tunName -> dnsIP.
// Physical interface DNS settings are left completely untouched.
func applySystemdResolvedDNS(tunName, dnsIP string) error {
	if _, err := runCmd("resolvectl", "dns", tunName, dnsIP); err != nil {
		return fmt.Errorf("resolvectl dns %s %s: %w", tunName, dnsIP, err)
	}
	if _, err := runCmd("resolvectl", "domain", tunName, "~."); err != nil {
		return fmt.Errorf("resolvectl domain %s ~.: %w", tunName, err)
	}
	if _, err := runCmd("resolvectl", "default-route", tunName, "yes"); err != nil {
		return fmt.Errorf("resolvectl default-route %s yes: %w", tunName, err)
	}
	_, _ = runCmd("resolvectl", "flush-caches")
	return nil
}

// revertSystemdResolvedDNS reverts ONLY WireTire's TUN interface DNS config in systemd-resolved.
func revertSystemdResolvedDNS(tunName string) error {
	if tunName == "" {
		return nil
	}
	// If the TUN interface still exists, explicitly revert its DNS config; ignore ENODEV if already deleted.
	if _, err := runCmd("ip", "link", "show", "dev", tunName); err == nil {
		if _, rerr := runCmd("resolvectl", "revert", tunName); rerr != nil {
			return fmt.Errorf("resolvectl revert %s: %w", tunName, rerr)
		}
	}
	_, _ = runCmd("resolvectl", "flush-caches")
	return nil
}
