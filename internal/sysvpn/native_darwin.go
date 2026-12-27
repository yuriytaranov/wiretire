//go:build darwin

package sysvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type darwinUnderlayDetector struct{}

func defaultUnderlayDetector() UnderlayDetector {
	return darwinUnderlayDetector{}
}

// DefaultPrivilegedController returns a ready NativeController when running as root on macOS.
func DefaultPrivilegedController(stateDir string) (Controller, error) {
	return NewNativeController(NativeControllerOptions{
		Platform:      "darwin",
		StateFilePath: stateDir + "/macos_sysvpn_state.json",
	})
}

func (darwinUnderlayDetector) CheckPrivileges() error {
	if os.Geteuid() != 0 {
		return errors.New("macOS System VPN requires root privileges (run WireTire service via LaunchDaemon)")
	}
	return nil
}

func (darwinUnderlayDetector) DetectUnderlay(ctx context.Context, runner CommandRunner) (UnderlayInfo, error) {
	// Detect whether an external full-tunnel VPN utun already owns split-default 0.0.0.0/1 (`route -n get 1.1.1.1`).
	var activeTun string
	if splitOut, _ := runner.Run(ctx, CommandSpec{Name: "route", Args: []string{"-n", "get", "1.1.1.1"}, Ignore: true}); splitOut != "" {
		_, splitIf := parseDarwinRouteGet(splitOut)
		if strings.HasPrefix(splitIf, "utun") {
			activeTun = splitIf
		}
	}

	// Query physical default route (`route -n get default`).
	// If a utun is currently default, also check physical hardware interfaces (`route -n get -ifscope en0 default` etc.).
	out, err := runner.Run(ctx, CommandSpec{Name: "route", Args: []string{"-n", "get", "default"}, Ignore: true})
	if err != nil && out == "" {
		return UnderlayInfo{}, err
	}
	gw, iface := parseDarwinRouteGet(out)
	if strings.HasPrefix(iface, "utun") || iface == "" {
		if strings.HasPrefix(iface, "utun") && activeTun == "" {
			activeTun = iface
		}
		for _, candidate := range listDarwinPhysicalCandidates() {
			scopedOut, _ := runner.Run(ctx, CommandSpec{Name: "route", Args: []string{"-n", "get", "-ifscope", candidate, "default"}, Ignore: true})
			cgw, cif := parseDarwinRouteGet(scopedOut)
			if cif != "" && !strings.HasPrefix(cif, "utun") && cgw != "" {
				gw, iface = cgw, cif
				break
			}
		}
	}
	if iface == "" {
		return UnderlayInfo{}, errors.New("could not determine macOS physical underlay interface")
	}

	var ifIdx int
	if nif, nerr := net.InterfaceByName(iface); nerr == nil {
		ifIdx = nif.Index
	}

	hwOrder, _ := runner.Run(ctx, CommandSpec{Name: "networksetup", Args: []string{"-listnetworkserviceorder"}, Ignore: true})
	hwPort := matchDarwinHardwareService(hwOrder, iface)

	var prevDNS []string
	if hwPort != "" {
		dnsOut, _ := runner.Run(ctx, CommandSpec{Name: "networksetup", Args: []string{"-getdnsservers", hwPort}, Ignore: true})
		prevDNS = parseDarwinDNSOutput(dnsOut)
	}

	return UnderlayInfo{
		InterfaceName:     iface,
		InterfaceIndex:    ifIdx,
		GatewayIP:         gw,
		HardwarePort:      hwPort,
		PreviousDNS:       prevDNS,
		ActiveExternalTUN: activeTun,
	}, nil
}

func (darwinUnderlayDetector) OpenBoundUDP(_ context.Context, info UnderlayInfo, _ string, targetPort uint16) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			if info.InterfaceIndex <= 0 {
				return nil
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, info.InterfaceIndex)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", targetPort))
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("expected *net.UDPConn, got %T", pc)
	}
	return uc, nil
}

func (darwinUnderlayDetector) DialBoundTCP(ctx context.Context, info UnderlayInfo, addr string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: 4 * time.Second,
		Control: func(_, _ string, c syscall.RawConn) error {
			if info.InterfaceIndex <= 0 {
				return nil
			}
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, info.InterfaceIndex)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return d.DialContext(ctx, "tcp4", addr)
}

func listDarwinPhysicalCandidates() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return []string{"en0", "en1", "en2"}
	}
	var out []string
	for _, nif := range ifs {
		if (nif.Flags&net.FlagUp) == 0 || (nif.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if strings.HasPrefix(nif.Name, "en") || strings.HasPrefix(nif.Name, "bridge") {
			out = append(out, nif.Name)
		}
	}
	return out
}

func parseDarwinRouteGet(out string) (gateway, iface string) {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "gateway:") {
			gateway = strings.TrimSpace(strings.TrimPrefix(trimmed, "gateway:"))
		} else if strings.HasPrefix(trimmed, "interface:") {
			iface = strings.TrimSpace(strings.TrimPrefix(trimmed, "interface:"))
		}
	}
	return gateway, iface
}

var reDarwinServiceOrder = regexp.MustCompile(`^\(\d+\)\s+(.+)$`)
var reDarwinDeviceLine = regexp.MustCompile(`Device:\s*([a-zA-Z0-9_.-]+)`)

func matchDarwinHardwareService(orderOut, iface string) string {
	var lastService string
	for _, line := range strings.Split(orderOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if m := reDarwinServiceOrder.FindStringSubmatch(trimmed); len(m) == 2 {
			svc := strings.TrimSpace(m[1])
			if !strings.HasPrefix(svc, "*") {
				lastService = svc
			} else {
				lastService = ""
			}
			continue
		}
		if lastService != "" {
			if m := reDarwinDeviceLine.FindStringSubmatch(trimmed); len(m) == 2 && m[1] == iface {
				return lastService
			}
		}
	}
	return ""
}

func parseDarwinDNSOutput(out string) []string {
	var servers []string
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.Contains(strings.ToLower(s), "aren't any dns") {
			continue
		}
		if _, err := ValidateIPv4(s); err == nil {
			servers = append(servers, s)
		} else if ip := net.ParseIP(s); ip != nil {
			servers = append(servers, s)
		}
	}
	return servers
}
