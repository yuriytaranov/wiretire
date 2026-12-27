//go:build windows

package sysvpn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winIPUnicastIF           = 31
	winIpDadStatePreferred   = 4
	winErrObjectAlreadyExist = 5010
	winSIOUDPConnReset       = 0x9800000C
)

var (
	modIphlpapi                        = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeUnicastIpAddressEntry = modIphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = modIphlpapi.NewProc("CreateUnicastIpAddressEntry")
	procSetUnicastIpAddressEntry        = modIphlpapi.NewProc("SetUnicastIpAddressEntry")
	procDeleteUnicastIpAddressEntry     = modIphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	procFreeMibTable                    = modIphlpapi.NewProc("FreeMibTable")
)

type windowsUnderlayDetector struct{}

func defaultUnderlayDetector() UnderlayDetector {
	return windowsUnderlayDetector{}
}

// DefaultPrivilegedController returns a ready NativeController when running elevated / as LocalSystem on Windows.
func DefaultPrivilegedController(stateDir string) (Controller, error) {
	return NewNativeController(NativeControllerOptions{
		Platform:      "windows",
		StateFilePath: filepath.Join(stateDir, "windows_sysvpn_state.json"),
	})
}

func (windowsUnderlayDetector) CheckPrivileges() error {
	tok := windows.GetCurrentProcessToken()
	if !tok.IsElevated() {
		return errors.New("Windows System VPN requires Administrator / Windows Service privileges (WireTireService in services.msc)")
	}
	return nil
}

func isVirtualTUNInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == strings.ToLower(windowsTUNName) ||
		strings.Contains(lower, "wiretire") ||
		strings.Contains(lower, "amnezia") ||
		strings.Contains(lower, "wintun") ||
		strings.Contains(lower, "wireguard") ||
		strings.Contains(lower, "tap") ||
		strings.Contains(lower, "tun")
}

func (windowsUnderlayDetector) DetectUnderlay(ctx context.Context, runner CommandRunner) (UnderlayInfo, error) {
	out, err := runner.Run(ctx, CommandSpec{
		Name:   "route",
		Args:   []string{"print", "0.0.0.0"},
		Ignore: true,
	})
	if err != nil && out == "" {
		return UnderlayInfo{}, err
	}

	// Collect virtual TUN local IPv4s so we never pick another active VPN's virtual gateway as physical underlay.
	virtualIPs := make(map[string]bool)
	var fallbackName string
	var fallbackIdx int
	if ifs, ierr := net.Interfaces(); ierr == nil {
		for _, nif := range ifs {
			addrs, _ := nif.Addrs()
			isVirt := isVirtualTUNInterfaceName(nif.Name)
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
				if isVirt {
					virtualIPs[ip4.String()] = true
				} else if fallbackIdx == 0 && nif.Flags&net.FlagUp != 0 && len(nif.HardwareAddr) >= 6 {
					fallbackName = nif.Name
					fallbackIdx = nif.Index
				}
			}
		}
	}

	gw, ifaceIP := parseWindowsPhysicalRoutePrint(out, virtualIPs)
	if gw == "" {
		return UnderlayInfo{}, errors.New("could not determine Windows physical IPv4 default gateway")
	}
	var ifName string
	var ifIdx int
	if ifs, ierr := net.Interfaces(); ierr == nil {
		for _, nif := range ifs {
			if isVirtualTUNInterfaceName(nif.Name) {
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
				if ip != nil && ip.To4() != nil && ip.To4().String() == ifaceIP {
					ifName = nif.Name
					ifIdx = nif.Index
					break
				}
			}
			if ifIdx > 0 {
				break
			}
		}
	}
	if ifIdx == 0 && fallbackIdx > 0 {
		ifIdx = fallbackIdx
		ifName = fallbackName
	}
	if ifName == "" {
		ifName = ifaceIP
	}
	return UnderlayInfo{
		InterfaceName:  ifName,
		InterfaceIndex: ifIdx,
		GatewayIP:      gw,
	}, nil
}

// configurePlatformTUNDirect assigns the /32 IPv4 tunnel address directly via Win32 IP Helper API
// (CreateUnicastIpAddressEntry with OnLinkPrefixLength=32 and DadState=IpDadStatePreferred) so the
// Wintun interface becomes Preferred immediately with zero DAD delay and without netsh /32 mask errors.
func configurePlatformTUNDirect(tunName, ipStr string, _ int) (bool, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.To4() == nil {
		return true, fmt.Errorf("invalid IPv4 tunnel address %q", ipStr)
	}
	ip4 := ip.To4()

	var ifIdx uint32
	deadline := time.Now().Add(2 * time.Second)
	for {
		if ifs, err := net.Interfaces(); err == nil {
			for _, nif := range ifs {
				if strings.EqualFold(nif.Name, tunName) && nif.Index > 0 {
					ifIdx = uint32(nif.Index)
					break
				}
			}
		}
		if ifIdx > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if ifIdx == 0 {
		return false, nil
	}

	// Remove any stale IPv4 addresses on this Wintun interface from previous sessions.
	var table *windows.MibUnicastIpAddressTable
	if windows.GetUnicastIpAddressTable(windows.AF_INET, &table) == nil && table != nil {
		rows := unsafe.Slice(&table.Table[0], table.NumEntries)
		for i := range rows {
			if rows[i].InterfaceIndex == ifIdx {
				r := rows[i]
				_, _, _ = procDeleteUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&r)))
			}
		}
		_, _, _ = procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))
	}

	var row windows.MibUnicastIpAddressRow
	_, _, _ = procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceIndex = ifIdx
	row.OnLinkPrefixLength = 32
	row.DadState = winIpDadStatePreferred
	row.SkipAsSource = 0
	row.ValidLifetime = 0xffffffff
	row.PreferredLifetime = 0xffffffff
	sa4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
	sa4.Family = windows.AF_INET
	copy(sa4.Addr[:], ip4)

	ret, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret == winErrObjectAlreadyExist {
		ret, _, _ = procSetUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	}
	if ret != 0 {
		return true, fmt.Errorf("CreateUnicastIpAddressEntry(%s/32 on %s if=%d): Win32 error %d", ip4.String(), tunName, ifIdx, ret)
	}

	// Wait briefly until Windows TCP/IP reports the new /32 IPv4 on the Wintun interface
	// so subsequent route additions and tunnel DNS probes bind the tunnel source IP immediately.
	confirmDeadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(confirmDeadline) {
		if nif, err := net.InterfaceByIndex(int(ifIdx)); err == nil {
			addrs, _ := nif.Addrs()
			found := false
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil && ipnet.IP.To4() != nil && ipnet.IP.To4().Equal(ip4) {
					found = true
					break
				}
			}
			if found {
				break
			}
		}
		time.Sleep(35 * time.Millisecond)
	}
	return true, nil
}

func disableWindowsUDPConnReset(fd uintptr) {
	var newBehavior uint32 = 0
	var bytesReturned uint32
	_ = windows.WSAIoctl(
		windows.Handle(fd),
		winSIOUDPConnReset,
		(*byte)(unsafe.Pointer(&newBehavior)),
		uint32(unsafe.Sizeof(newBehavior)),
		nil,
		0,
		&bytesReturned,
		nil,
		0,
	)
}

func bindWinSocketToInterface(c syscall.RawConn, ifIndex int) error {
	if ifIndex <= 0 {
		return nil
	}
	// Windows IP_UNICAST_IF expects the 32-bit interface index in network (big-endian) byte order.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(ifIndex))
	netOrder := int(binary.LittleEndian.Uint32(b[:]))
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, winIPUnicastIF, netOrder)
	}); err != nil {
		return err
	}
	return sockErr
}

func (windowsUnderlayDetector) OpenBoundUDP(_ context.Context, info UnderlayInfo, _ string, targetPort uint16) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			_ = c.Control(disableWindowsUDPConnReset)
			return bindWinSocketToInterface(c, info.InterfaceIndex)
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

func (windowsUnderlayDetector) DialBoundTCP(ctx context.Context, info UnderlayInfo, addr string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: 4 * time.Second,
		Control: func(_, _ string, c syscall.RawConn) error {
			return bindWinSocketToInterface(c, info.InterfaceIndex)
		},
	}
	return d.DialContext(ctx, "tcp4", addr)
}

func parseWindowsRoutePrint(out string) (bestGW, bestIfaceIP string) {
	return parseWindowsPhysicalRoutePrint(out, nil)
}

func parseWindowsPhysicalRoutePrint(out string, virtualIPs map[string]bool) (bestGW, bestIfaceIP string) {
	bestMetric := 1<<30 - 1
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		// IPv4 Route Table entry: 0.0.0.0  0.0.0.0  <Gateway>  <InterfaceIP>  <Metric>
		if len(fields) == 5 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			gwAddr, err := ValidateIPv4(fields[2])
			if err != nil {
				continue
			}
			ifAddr, err := ValidateIPv4(fields[3])
			if err != nil {
				continue
			}
			// Skip point-to-point / self-gateway TUN routes and virtual TUN adapter IPs.
			if gwAddr == ifAddr || virtualIPs[ifAddr.String()] {
				continue
			}
			metric, err := strconv.Atoi(fields[4])
			if err != nil {
				metric = 9999
			}
			if metric < bestMetric {
				bestMetric = metric
				bestGW = gwAddr.String()
				bestIfaceIP = ifAddr.String()
			}
		}
	}
	return bestGW, bestIfaceIP
}
