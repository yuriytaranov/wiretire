package sysvpn

import (
	"context"
	"net"
	"os"
)

// Controller abstracts privileged OS-wide System VPN operations across Linux (narrow Unix-socket
// wiretire-syshelper with SCM_RIGHTS + nftables + policy routing), macOS (privileged LaunchDaemon
// utun + physical host-route pinning + IP_BOUND_IF + pf + networksetup DNS), and Windows
// (privileged SCM service Wintun + physical host-route pinning + IP_UNICAST_IF + Windows Firewall + netsh DNS).
type Controller interface {
	Health(ctx context.Context) (HelperStatus, error)
	PrepareKillSwitch(ctx context.Context, req HelperRequest) (HelperStatus, error)
	OpenTUN(ctx context.Context, req HelperRequest) (*os.File, HelperStatus, error)
	ApplyRoutes(ctx context.Context, req HelperRequest) (HelperStatus, error)
	ApplyDNS(ctx context.Context, req HelperRequest) (HelperStatus, error)
	Activate(ctx context.Context, req HelperRequest) (HelperStatus, error)
	BlockTunnel(ctx context.Context, req HelperRequest) (HelperStatus, error)
	Teardown(ctx context.Context, req HelperRequest) (HelperStatus, error)
	RefreshUnderlay(ctx context.Context, runID string, gen uint64) (HelperStatus, error)
	OpenMarkedUDP(ctx context.Context, runID string, gen uint64, targetIP string, targetPort uint16) (*net.UDPConn, string, error)
	DialMarkedTCP(ctx context.Context, runID string, gen uint64, addr string) (net.Conn, string, error)
}

// DirectTUNController is implemented by in-process privileged controllers (macOS utun, Windows Wintun)
// where amneziawg-go creates the OS TUN device directly in-process instead of receiving an SCM_RIGHTS fd.
type DirectTUNController interface {
	Controller
	UsesDirectTUN() bool
	ConfigureCreatedTUN(ctx context.Context, tunName string, req HelperRequest) (HelperStatus, error)
	PreferredTUNName() string
}
