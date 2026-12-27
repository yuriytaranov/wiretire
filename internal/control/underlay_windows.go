//go:build windows

package control

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const winIPUnicastIFOpt = 31

// platformUnderlayDialer returns a TCPv4 dialer bound via IP_UNICAST_IF to the physical
// Windows IPv4 network interface (bypassing split-default 0.0.0.0/1 TUN adapters when a
// third-party VPN split-tunnel or stale TUN blocks default-routed sockets for LocalSystem).
// Only IPv4 literal host:port targets are dialed so dead tunnel DNS servers are never queried.
func platformUnderlayDialer() func(context.Context, string) (net.Conn, error) {
	ifIdx := detectWindowsPhysicalIPv4IfIndex()
	if ifIdx <= 0 {
		return nil
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(ifIdx))
	netOrderIdx := int(binary.LittleEndian.Uint32(b[:]))

	return func(ctx context.Context, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(strings.TrimSpace(host))
		if ip == nil || ip.To4() == nil {
			return nil, errors.New("skip non-IPv4 literal on physical underlay fallback")
		}
		d := net.Dialer{
			Timeout: perEndpointDialTimeout,
			Control: func(_, _ string, c syscall.RawConn) error {
				var sockErr error
				if cerr := c.Control(func(fd uintptr) {
					sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, winIPUnicastIFOpt, netOrderIdx)
				}); cerr != nil {
					return cerr
				}
				return sockErr
			},
		}
		return d.DialContext(ctx, "tcp4", addr)
	}
}

func detectWindowsPhysicalIPv4IfIndex() int {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "route", "print", "0.0.0.0")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, _ := cmd.Output()

	bestIfaceIP := ""
	bestMetric := 1<<30 - 1
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		// IPv4 Route Table entry: 0.0.0.0  0.0.0.0  <Gateway>  <InterfaceIP>  <Metric>
		if len(fields) == 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			gw := net.ParseIP(fields[2])
			ifIP := net.ParseIP(fields[3])
			if gw == nil || gw.To4() == nil || ifIP == nil || ifIP.To4() == nil {
				continue
			}
			// Skip self-gateway / point-to-point TUN routes where Gateway == InterfaceIP or 0.0.0.0.
			if gw.Equal(ifIP) || gw.IsUnspecified() {
				continue
			}
			m, err := strconv.Atoi(fields[4])
			if err != nil {
				m = 9999
			}
			if m < bestMetric {
				bestMetric = m
				bestIfaceIP = ifIP.To4().String()
			}
		}
	}

	ifs, err := net.Interfaces()
	if err != nil {
		return 0
	}
	fallbackIdx := 0
	for _, nif := range ifs {
		if nif.Flags&net.FlagUp == 0 || nif.Flags&net.FlagLoopback != 0 {
			continue
		}
		lowerName := strings.ToLower(nif.Name)
		if strings.Contains(lowerName, "wiretire") ||
			strings.Contains(lowerName, "amnezia") ||
			strings.Contains(lowerName, "wintun") ||
			strings.Contains(lowerName, "wireguard") ||
			strings.Contains(lowerName, "tap") ||
			strings.Contains(lowerName, "tun") {
			continue
		}
		addrs, _ := nif.Addrs()
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			if bestIfaceIP != "" && ip4.String() == bestIfaceIP {
				return nif.Index
			}
			if fallbackIdx == 0 && len(nif.HardwareAddr) >= 6 {
				fallbackIdx = nif.Index
			}
		}
	}
	return fallbackIdx
}
