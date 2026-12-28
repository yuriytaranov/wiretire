//go:build linux

package sysvpn

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func runCmdStdin(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// discoverUnderlay inspects the main IPv4 routing table for the current physical default route,
// skipping WireTire's own TUN interface. Never modifies main routes.
func discoverUnderlay(tunName string) (iface string, gw string, err error) {
	out, err := runCmd("ip", "-4", "route", "show", "table", "main", "default")
	if err != nil {
		return "", "", err
	}
	bestMetric := int(^uint(0) >> 1)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		var dev, via string
		metric := 0
		for i := 1; i < len(fields); i++ {
			switch fields[i] {
			case "dev":
				if i+1 < len(fields) {
					dev = fields[i+1]
					i++
				}
			case "via":
				if i+1 < len(fields) {
					via = fields[i+1]
					i++
				}
			case "metric":
				if i+1 < len(fields) {
					if m, perr := strconv.Atoi(fields[i+1]); perr == nil {
						metric = m
					}
					i++
				}
			}
		}
		if dev == "" || dev == tunName || strings.HasPrefix(dev, "wt") {
			continue
		}
		if !isInterfaceUp(dev) {
			continue
		}
		if metric < bestMetric {
			bestMetric = metric
			iface = dev
			gw = via
		}
	}
	if iface == "" {
		return "", "", errors.New("no active IPv4 default underlay interface found in main routing table")
	}
	return iface, gw, nil
}

func isInterfaceUp(name string) bool {
	out, err := runCmd("ip", "-o", "link", "show", "dev", name)
	if err != nil {
		return false
	}
	// Check UP flag in <...,UP,...> (not NO-CARRIER / DOWN)
	start := strings.IndexByte(out, '<')
	end := strings.IndexByte(out, '>')
	if start < 0 || end <= start {
		return false
	}
	flags := strings.Split(out[start+1:end], ",")
	hasUp := false
	for _, f := range flags {
		if f == "UP" {
			hasUp = true
		}
		if f == "NO-CARRIER" {
			return false
		}
	}
	return hasUp
}

// underlayLAN is discovered locally. Callers cannot supply firewall exceptions over IPC.
type underlayLAN struct {
	Interface string   `json:"interface,omitempty"`
	Subnets   []string `json:"subnets,omitempty"`
}

func discoverUnderlayLAN(iface string) underlayLAN {
	if iface == "" || strings.ContainsAny(iface, "*\\") {
		return underlayLAN{}
	}
	out, err := runCmd("ip", "-4", "route", "show", "table", "main", "dev", iface, "scope", "link")
	if err != nil {
		return underlayLAN{}
	}
	return underlayLAN{Interface: iface, Subnets: privateLinkSubnets(out)}
}

func privateLinkSubnets(routes string) []string {
	var subnets []string
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || slices.Contains(fields, "via") || slices.Contains(fields, "linkdown") {
			continue
		}
		p, err := netip.ParsePrefix(fields[0])
		if err != nil || !p.Addr().Is4() || !p.Masked().Addr().IsPrivate() {
			continue
		}
		// 192.168.0.0/13 starts at a private address but also covers public IPs.
		minBits := map[byte]int{10: 8, 172: 12, 192: 16}[p.Addr().As4()[0]]
		if p.Bits() >= minBits && p.Bits() < 32 {
			subnets = append(subnets, p.Masked().String())
		}
	}
	slices.Sort(subnets)
	return slices.Compact(subnets)
}

// renderNFTKillSwitch builds the nftables script for WireTire's owned kill-switch table.
func renderNFTKillSwitch(nftTable, tunName string, fwmark uint32, allowedEntries []string, controlPort uint16, allowedUDPPorts []uint16, lan underlayLAN, allowTUN bool) (string, error) {
	if controlPort == 0 {
		controlPort = 27443
	}
	if len(allowedEntries) == 0 {
		return "", errors.New("cannot arm kill-switch without explicit allowed entry IPs")
	}
	entrySet := strings.Join(allowedEntries, ", ")
	ctrlPorts := fmt.Sprintf("%d, 7443, 27443", controlPort)
	if controlPort == 7443 || controlPort == 27443 {
		ctrlPorts = "7443, 27443"
	}

	extraUDP := ExtraAWGUDPPorts(allowedUDPPorts)
	var extraUDPRule string
	if len(extraUDP) == 1 {
		extraUDPRule = fmt.Sprintf("udp dport %d", extraUDP[0])
	} else {
		parts := make([]string, len(extraUDP))
		for i, p := range extraUDP {
			parts[i] = strconv.FormatUint(uint64(p), 10)
		}
		extraUDPRule = fmt.Sprintf("udp dport { %s }", strings.Join(parts, ", "))
	}

	var b strings.Builder
	// Atomically ensure table exists, flush ONLY our own table (NEVER global ruleset!), then load rules.
	fmt.Fprintf(&b, "table inet %s\n", nftTable)
	fmt.Fprintf(&b, "flush table inet %s\n", nftTable)
	fmt.Fprintf(&b, "table inet %s {\n", nftTable)
	fmt.Fprintf(&b, "  chain output {\n")
	fmt.Fprintf(&b, "    type filter hook output priority -10; policy drop;\n")
	fmt.Fprintf(&b, "    oifname \"lo\" accept\n")
	fmt.Fprintf(&b, "    ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept\n")
	fmt.Fprintf(&b, "    meta mark 0x%x ip daddr { %s } tcp dport { %s } accept\n", fwmark, entrySet, ctrlPorts)
	fmt.Fprintf(&b, "    meta mark 0x%x ip daddr { %s } udp dport 20000-29999 accept\n", fwmark, entrySet)
	fmt.Fprintf(&b, "    meta mark 0x%x ip daddr { %s } %s accept\n", fwmark, entrySet, extraUDPRule)
	if lan.Interface != "" && len(lan.Subnets) > 0 {
		// Match the actual physical interface, including while TUN is blocked.
		// An overlapping tunnel DNS address must remain reachable through TUN.
		match := fmt.Sprintf("oifname %q ip daddr { %s }", lan.Interface, strings.Join(lan.Subnets, ", "))
		fmt.Fprintf(&b, "    %s udp dport 53 counter reject with icmp admin-prohibited\n", match)
		fmt.Fprintf(&b, "    %s tcp dport 53 counter reject with icmp admin-prohibited\n", match)
		fmt.Fprintf(&b, "    %s accept\n", match)
	}
	if allowTUN && tunName != "" {
		fmt.Fprintf(&b, "    oifname %q meta nfproto ipv4 accept\n", tunName)
	}
	fmt.Fprintf(&b, "    meta nfproto ipv6 counter reject with icmpv6 admin-prohibited\n")
	fmt.Fprintf(&b, "    counter reject with icmp admin-prohibited\n")
	fmt.Fprintf(&b, "  }\n")
	fmt.Fprintf(&b, "  chain forward {\n")
	fmt.Fprintf(&b, "    type filter hook forward priority -10; policy drop;\n")
	fmt.Fprintf(&b, "  }\n")
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

func applyNFTKillSwitch(nftTable, tunName string, fwmark uint32, allowedEntries []string, controlPort uint16, allowedUDPPorts []uint16, lan underlayLAN, allowTUN bool) error {
	script, err := renderNFTKillSwitch(nftTable, tunName, fwmark, allowedEntries, controlPort, allowedUDPPorts, lan, allowTUN)
	if err != nil {
		return err
	}
	if _, err := runCmdStdin(script, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("apply nftables kill-switch: %w", err)
	}
	return nil
}

// removeNFTKillSwitch deletes ONLY WireTire's own nftables table (never touches foreign rules/tables).
func removeNFTKillSwitch(nftTable string) error {
	// Check if our table exists first so teardown is cleanly idempotent.
	if _, err := runCmd("nft", "list", "table", "inet", nftTable); err != nil {
		return nil
	}
	_, err := runCmd("nft", "delete", "table", "inet", nftTable)
	return err
}

// openAndConfigureTUN creates a Linux TUN interface (IFF_TUN | IFF_NO_PI), configures its IPv4 address,
// MTU, and brings it UP, returning the open TUN fd to be passed to the unprivileged daemon via SCM_RIGHTS.
func openAndConfigureTUN(tunName string, cidr netip.Prefix, mtu int) (int, error) {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	// Remove any stale TUN interface with our owned name left behind by an earlier crash.
	_, _ = runCmd("ip", "link", "del", "dev", tunName)

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(tunName)
	if err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("new ifreq %q: %w", tunName, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("TUNSETIFF %q: %w", tunName, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("set tun nonblock: %w", err)
	}

	if _, err := runCmd("ip", "link", "set", "dev", tunName, "mtu", strconv.Itoa(mtu)); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if _, err := runCmd("ip", "addr", "replace", cidr.String(), "dev", tunName); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if _, err := runCmd("ip", "link", "set", "dev", tunName, "up"); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func deleteOwnedTUN(tunName string) {
	if tunName == "" {
		return
	}
	_, _ = runCmd("ip", "link", "del", "dev", tunName)
}

// Only mirror connected private networks into our own table. A blanket lookup
// of main would also divert unrelated host routes and DHCP-injected routes.
// Only LAN routes use proto static here. Keep the TUN default and DNS pin intact.
func replaceLANRoutes(table int, lan underlayLAN) error {
	tableStr := strconv.Itoa(table)
	if _, err := runCmd("ip", "-4", "route", "flush", "table", tableStr, "proto", "static"); err != nil {
		return fmt.Errorf("clear LAN routes: %w", err)
	}
	for _, subnet := range lan.Subnets {
		if _, err := runCmd("ip", "-4", "route", "replace", subnet, "dev", lan.Interface, "scope", "link", "proto", "static", "table", tableStr); err != nil {
			return fmt.Errorf("add LAN route for %s: %w", subnet, err)
		}
	}
	return nil
}

// applyPolicyRoutes configures ONLY WireTire's dedicated routing table (51820) and priority-1000
// ip rules (`not fwmark 0x5754 lookup 51820`) for IPv4 (via wt0) and IPv6 (unreachable default).
// The OS `main` routing table is NEVER modified, so third-party/DHCP route updates remain untouched!
func applyPolicyRoutes(tunName string, fwmark uint32, table, prio int) error {
	markHex := fmt.Sprintf("0x%x", fwmark)
	tableStr := strconv.Itoa(table)
	prioStr := strconv.Itoa(prio)

	// Ensure idempotency: remove any duplicate priority-1000 WireTire rules first.
	removePolicyRoutes(fwmark, table, prio)

	// IPv4: route all unmarked non-local traffic via wt0; marked (0x5754) WireTire sockets skip to main!
	if _, err := runCmd("ip", "-4", "route", "replace", "default", "dev", tunName, "table", tableStr); err != nil {
		return fmt.Errorf("add v4 policy route: %w", err)
	}
	if _, err := runCmd("ip", "-4", "rule", "add", "not", "fwmark", markHex, "table", tableStr, "priority", prioStr); err != nil {
		return fmt.Errorf("add v4 ip rule: %w", err)
	}

	// IPv6: explicitly unreachable in our table so unsupported IPv6 fails fast & never leaks!
	if _, err := runCmd("ip", "-6", "route", "replace", "unreachable", "default", "table", tableStr); err != nil {
		// Best effort if IPv6 is disabled in kernel; nftables still blocks IPv6.
		_ = err
	} else {
		_, _ = runCmd("ip", "-6", "rule", "add", "not", "fwmark", markHex, "table", tableStr, "priority", prioStr)
	}
	return nil
}

// removePolicyRoutes deletes ONLY WireTire's priority-1000 rules and flushes ONLY table 51820.
func removePolicyRoutes(fwmark uint32, table, prio int) {
	markHex := fmt.Sprintf("0x%x", fwmark)
	tableStr := strconv.Itoa(table)
	prioStr := strconv.Itoa(prio)

	// Loop to clean any duplicate entries if an earlier crash occurred mid-apply.
	for i := 0; i < 8; i++ {
		if _, err := runCmd("ip", "-4", "rule", "del", "not", "fwmark", markHex, "table", tableStr, "priority", prioStr); err != nil {
			break
		}
	}
	for i := 0; i < 8; i++ {
		if _, err := runCmd("ip", "-6", "rule", "del", "not", "fwmark", markHex, "table", tableStr, "priority", prioStr); err != nil {
			break
		}
	}
	_, _ = runCmd("ip", "-4", "route", "flush", "table", tableStr)
	_, _ = runCmd("ip", "-6", "route", "flush", "table", tableStr)
}

// openMarkedUDPSocket creates an IPv4 UDP socket with SO_MARK=fwmark and optional SO_BINDTODEVICE=underlayIface.
func openMarkedUDPSocket(fwmark uint32, underlayIface string) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
	if err != nil {
		return -1, fmt.Errorf("socket(UDP): %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(fwmark)); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("setsockopt SO_MARK: %w", err)
	}
	if underlayIface != "" {
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, underlayIface); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("setsockopt SO_BINDTODEVICE(%s): %w", underlayIface, err)
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 0}); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("bind UDP: %w", err)
	}
	return fd, nil
}

// dialMarkedTCPSocket creates and connects an IPv4 TCP socket with SO_MARK=fwmark and optional SO_BINDTODEVICE.
func dialMarkedTCPSocket(fwmark uint32, underlayIface string, targetIP netip.Addr, targetPort uint16, timeout time.Duration) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return -1, fmt.Errorf("socket(TCP): %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(fwmark)); err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("setsockopt SO_MARK: %w", err)
	}
	if underlayIface != "" {
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, underlayIface); err != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("setsockopt SO_BINDTODEVICE(%s): %w", underlayIface, err)
		}
	}
	sa := &unix.SockaddrInet4{Port: int(targetPort), Addr: targetIP.As4()}
	err = unix.Connect(fd, sa)
	if err != nil && !errors.Is(err, unix.EINPROGRESS) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("connect %s:%d: %w", targetIP, targetPort, err)
	}
	if errors.Is(err, unix.EINPROGRESS) {
		if timeout <= 0 {
			timeout = 4 * time.Second
		}
		pollFds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, perr := unix.Poll(pollFds, int(timeout.Milliseconds()))
		if perr != nil || n <= 0 {
			_ = unix.Close(fd)
			if perr != nil {
				return -1, fmt.Errorf("poll connect %s:%d: %w", targetIP, targetPort, perr)
			}
			return -1, fmt.Errorf("connect %s:%d timed out", targetIP, targetPort)
		}
		soErr, serr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
		if serr != nil {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("getsockopt SO_ERROR: %w", serr)
		}
		if soErr != 0 {
			_ = unix.Close(fd)
			return -1, fmt.Errorf("connect %s:%d failed: %w", targetIP, targetPort, syscall.Errno(soErr))
		}
	}
	return fd, nil
}

// --- Safe isolated resolv.conf management (preserving external network updates!) ---

const wiretireDNSHeaderPrefix = "# Managed by WireTire sysvpn"

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func writeFileSafeBindMount(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Never unlink/replace symlinks or bind-mounted files (such as /etc/resolv.conf inside netns):
	// writing in-place with O_TRUNC preserves symlinks and updates the bind-mounted backing file safely!
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func formatManagedResolvConf(runID, routeID, dnsIP string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s (run=%s route=%s)\n", wiretireDNSHeaderPrefix, runID, routeID)
	fmt.Fprintf(&b, "nameserver %s\n", dnsIP)
	fmt.Fprintf(&b, "options edns0 timeout:2 attempts:2\n")
	return b.Bytes()
}

// restoreResolvConf restores the pre-VPN resolv.conf ONLY IF the current file still matches
// the exact WireTire-managed content (SHA-256). If another network/DHCP updated resolv.conf
// while VPN was active, we preserve that newer configuration instead of clobbering it!
func restoreResolvConf(path string, origPresent bool, origContent []byte, managedSHA256 string) (preservedExternal bool, err error) {
	if managedSHA256 == "" {
		return false, nil
	}
	cur, rerr := os.ReadFile(path)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return false, nil
		}
		return false, rerr
	}
	if sha256Hex(cur) != managedSHA256 {
		// External tool / new network updated resolv.conf while VPN was active!
		// Do NOT overwrite with stale pre-VPN snapshot! Strip any WireTire-managed lines if mixed, else leave untouched.
		if !bytes.Contains(cur, []byte(wiretireDNSHeaderPrefix)) {
			return true, nil
		}
		var kept []string
		for _, line := range strings.Split(string(cur), "\n") {
			if strings.HasPrefix(line, wiretireDNSHeaderPrefix) {
				continue
			}
			kept = append(kept, line)
		}
		return true, writeFileSafeBindMount(path, []byte(strings.Join(kept, "\n")))
	}
	if !origPresent {
		_ = os.Remove(path)
		return false, nil
	}
	return false, writeFileSafeBindMount(path, origContent)
}
