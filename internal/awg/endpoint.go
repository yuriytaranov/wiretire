package awg

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

const DefaultMTU = 1280

// PeerConfig describes a single AmneziaWG peer.
type PeerConfig struct {
	PublicKey           Key
	Endpoint            string // optional host:port (required on client, optional on exit)
	AllowedIPs          []netip.Prefix
	PersistentKeepalive uint16
	Remove              bool
}

// DeviceConfig configures a local AmneziaWG endpoint (client or exit).
type DeviceConfig struct {
	InterfaceName string // used in kernel TUN mode (e.g. "awg0")
	MTU           int
	PrivateKey    Key
	ListenPort    uint16
	Profile       Profile
	Peers         []PeerConfig
	LogLevel      int // device.LogLevelSilent, LogLevelError, LogLevelVerbose

	// Netstack-only fields (used by StartNetstack).
	LocalAddresses []netip.Addr
	DNSServers     []netip.Addr

	// Optional authenticated one-way UDP probe interceptor (M06, strictly non-echoing).
	ProbeInterceptor ProbeInterceptor

	// Optional custom conn.Bind (e.g. MarkedUDPBind backed by privileged syshelper SO_MARK sockets).
	CustomBind conn.Bind

	// RejectIPv6 drops outbound IPv6 packets read from the OS TUN device and immediately replies
	// with ICMPv6 Destination Unreachable (Administratively Prohibited) so dual-stack OSes with
	// ::/0 anti-leak routes fail AF_INET6 connects in <1ms instead of hanging in TCP_SYN_SENT.
	RejectIPv6 bool
}

// Tunnel wraps a running amneziawg-go Device with clean lifecycle management.
type Tunnel struct {
	dev     *device.Device
	tunDev  tun.Device
	tnet    *netstack.Net
	ifName  string
	closeMu sync.Mutex
	closed  bool
}

// BuildUAPI builds the UAPI configuration string for IpcSet.
// The returned string contains the private key and MUST NOT be logged.
func BuildUAPI(cfg DeviceConfig) (string, error) {
	if cfg.PrivateKey.IsZero() {
		return "", fmt.Errorf("private key is required")
	}
	if err := cfg.Profile.Validate(); err != nil {
		return "", fmt.Errorf("invalid AWG profile: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", cfg.PrivateKey.Hex())
	if cfg.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	}
	cfg.Profile.WriteUAPI(&b)
	for _, p := range cfg.Peers {
		if p.PublicKey.IsZero() {
			return "", fmt.Errorf("peer public key is required")
		}
		fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
		if p.Remove {
			b.WriteString("remove=true\n")
			continue
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, pfx := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
		}
	}
	return b.String(), nil
}

// StartTUN creates a real OS TUN device and starts an AmneziaWG device on it.
func StartTUN(cfg DeviceConfig) (*Tunnel, error) {
	if cfg.InterfaceName == "" {
		return nil, fmt.Errorf("interface name is required for TUN mode")
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	uapi, err := BuildUAPI(cfg)
	if err != nil {
		return nil, err
	}

	tunDev, err := tun.CreateTUN(cfg.InterfaceName, mtu)
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w", cfg.InterfaceName, err)
	}
	realName, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		return nil, fmt.Errorf("query tun name: %w", err)
	}

	logger := device.NewLogger(cfg.LogLevel, fmt.Sprintf("(%s) ", realName))
	baseBind := cfg.CustomBind
	if baseBind == nil {
		baseBind = defaultAWGDeviceBind(cfg.ListenPort)
	}
	bind := newProbeAwareBind(baseBind, cfg.ProbeInterceptor)
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("apply awg uapi: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring awg device up: %w", err)
	}
	return &Tunnel{
		dev:    dev,
		tunDev: tunDev,
		ifName: realName,
	}, nil
}

// StartTUNFromFile starts an AmneziaWG device on an already-opened kernel TUN file descriptor
// (e.g. received via SCM_RIGHTS from the privileged wiretire-syshelper so the daemon stays unprivileged).
func StartTUNFromFile(cfg DeviceConfig, tunFile *os.File) (*Tunnel, error) {
	if tunFile == nil {
		return nil, fmt.Errorf("tun file is required")
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	uapi, err := BuildUAPI(cfg)
	if err != nil {
		_ = tunFile.Close()
		return nil, err
	}

	tunDev, realName, err := createTUNFromPassedFile(tunFile, mtu)
	if err != nil {
		return nil, err
	}
	if cfg.RejectIPv6 {
		tunDev = wrapIPv6RejectingTUN(tunDev)
	}

	logger := device.NewLogger(cfg.LogLevel, fmt.Sprintf("(%s) ", realName))
	baseBind := cfg.CustomBind
	if baseBind == nil {
		baseBind = defaultAWGDeviceBind(cfg.ListenPort)
	}
	bind := newProbeAwareBind(baseBind, cfg.ProbeInterceptor)
	dev := device.NewDevice(tunDev, bind, logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("apply awg uapi: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring awg device up: %w", err)
	}
	return &Tunnel{
		dev:    dev,
		tunDev: tunDev,
		ifName: realName,
	}, nil
}

// StartNetstack creates an unprivileged userspace gVisor netstack TUN and starts AmneziaWG on it.
func StartNetstack(cfg DeviceConfig) (*Tunnel, error) {
	if len(cfg.LocalAddresses) == 0 {
		return nil, fmt.Errorf("at least one local address is required for netstack mode")
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	uapi, err := BuildUAPI(cfg)
	if err != nil {
		return nil, err
	}

	tunDev, tnet, err := netstack.CreateNetTUN(cfg.LocalAddresses, cfg.DNSServers, mtu)
	if err != nil {
		return nil, fmt.Errorf("create netstack tun: %w", err)
	}
	prefix := cfg.InterfaceName
	if prefix == "" {
		prefix = "awg-netstack"
	}
	logger := device.NewLogger(cfg.LogLevel, fmt.Sprintf("(%s) ", prefix))
	baseBind := cfg.CustomBind
	if baseBind == nil {
		baseBind = defaultAWGDeviceBind(cfg.ListenPort)
	}
	dev := device.NewDevice(tunDev, baseBind, logger)
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("apply awg uapi: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("bring awg netstack device up: %w", err)
	}
	return &Tunnel{
		dev:    dev,
		tunDev: tunDev,
		tnet:   tnet,
		ifName: prefix,
	}, nil
}

// InterfaceName returns the created interface name.
func (t *Tunnel) InterfaceName() string {
	return t.ifName
}

// Net returns the userspace netstack instance (non-nil only for StartNetstack).
func (t *Tunnel) Net() *netstack.Net {
	return t.tnet
}

// UpdatePeer dynamically updates or removes a peer on the running device.
func (t *Tunnel) UpdatePeer(p PeerConfig) error {
	if p.PublicKey.IsZero() {
		return fmt.Errorf("peer public key is required")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
	if p.Remove {
		b.WriteString("remove=true\n")
	} else {
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, pfx := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
		}
	}
	return t.dev.IpcSet(b.String())
}

// ForceHandshake atomically removes and re-adds the peer via UAPI under device.ipcMutex
// with persistent_keepalive_interval > 0 so amneziawg-go drops any post-suspend stale
// monotonic keypair and immediately transmits a fresh Handshake Initiation packet.
func (t *Tunnel) ForceHandshake(p PeerConfig) error {
	if p.PublicKey.IsZero() {
		return fmt.Errorf("peer public key is required")
	}
	keepalive := p.PersistentKeepalive
	if keepalive <= 0 {
		keepalive = 25
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\nremove=true\n", p.PublicKey.Hex())
	fmt.Fprintf(&b, "public_key=%s\n", p.PublicKey.Hex())
	if p.Endpoint != "" {
		fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", keepalive)
	b.WriteString("replace_allowed_ips=true\n")
	for _, pfx := range p.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", pfx.String())
	}
	return t.dev.IpcSet(b.String())
}

// RedactedStatus returns the current UAPI status with private_key and preshared_key stripped.
func (t *Tunnel) RedactedStatus() (string, error) {
	raw, err := t.dev.IpcGet()
	if err != nil {
		return "", err
	}
	var out strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "private_key=") || strings.HasPrefix(line, "preshared_key=") {
			continue
		}
		if line != "" {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	return out.String(), nil
}

// HandshakeStatus returns the latest peer handshake Unix timestamp (seconds) and byte counters
// from amneziawg-go UAPI (without touching any private keys).
func (t *Tunnel) HandshakeStatus() (lastHandshakeSec int64, txBytes uint64, rxBytes uint64, err error) {
	raw, err := t.dev.IpcGet()
	if err != nil {
		return 0, 0, 0, err
	}
	for _, line := range strings.Split(raw, "\n") {
		switch {
		case strings.HasPrefix(line, "last_handshake_time_sec="):
			if v, perr := strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64); perr == nil && v > lastHandshakeSec {
				lastHandshakeSec = v
			}
		case strings.HasPrefix(line, "tx_bytes="):
			if v, perr := strconv.ParseUint(strings.TrimPrefix(line, "tx_bytes="), 10, 64); perr == nil {
				txBytes += v
			}
		case strings.HasPrefix(line, "rx_bytes="):
			if v, perr := strconv.ParseUint(strings.TrimPrefix(line, "rx_bytes="), 10, 64); perr == nil {
				rxBytes += v
			}
		}
	}
	return lastHandshakeSec, txBytes, rxBytes, nil
}

// Close shuts down the AmneziaWG device and releases its TUN/UDP resources cleanly.
func (t *Tunnel) Close() error {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return nil
	}
	t.closed = true
	t.closeMu.Unlock()

	t.dev.Close()
	return nil
}
