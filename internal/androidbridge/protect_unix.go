//go:build linux || android

package androidbridge

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"wiretire/internal/awg"
)

func newProtectedDialer(protectFn func(fd int) bool) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		d := net.Dialer{
			Timeout: 6 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				if protectFn == nil {
					return nil
				}
				var protectErr error
				err := c.Control(func(fd uintptr) {
					if !protectFn(int(fd)) {
						protectErr = fmt.Errorf("android VpnService.protect(tcp fd=%d) failed", fd)
					}
				})
				if err != nil {
					return err
				}
				return protectErr
			},
		}
		return d.DialContext(ctx, "tcp4", addr)
	}
}

func newProtectedUDPBind(protectFn func(fd int) bool) *awg.MarkedUDPBind {
	return awg.NewMarkedUDPBind(func() (*net.UDPConn, error) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
		if err != nil {
			return nil, fmt.Errorf("socket(AF_INET, SOCK_DGRAM): %w", err)
		}
		if protectFn != nil && !protectFn(fd) {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("android VpnService.protect(udp fd=%d) failed", fd)
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Port: 0}); err != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("bind protected UDP socket: %w", err)
		}
		f := os.NewFile(uintptr(fd), "android-awg-udp")
		if f == nil {
			_ = unix.Close(fd)
			return nil, errors.New("os.NewFile returned nil for UDP fd")
		}
		pc, err := net.FilePacketConn(f)
		_ = f.Close() // FilePacketConn dups the fd; close wrapper cleanly
		if err != nil {
			return nil, fmt.Errorf("FilePacketConn: %w", err)
		}
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return nil, errors.New("protected socket is not *net.UDPConn")
		}
		return uc, nil
	})
}

func dupAndroidTunFD(callerTunFD int) (int, error) {
	if callerTunFD < 0 {
		return -1, fmt.Errorf("invalid Android TUN fd %d", callerTunFD)
	}
	dupFD, err := unix.Dup(callerTunFD)
	if err != nil {
		return -1, fmt.Errorf("dup Android TUN fd %d: %w", callerTunFD, err)
	}
	unix.CloseOnExec(dupFD)
	return dupFD, nil
}

func closeAndroidTunFD(fd int) {
	if fd >= 0 {
		_ = unix.Close(fd)
	}
}

// startAndroidAWGTunnel duplicates callerTunFD so Go has exclusive ownership of its own fd
// while Android's VpnService (and Engine's session recovery holder) keeps ownership of callerTunFD.
func startAndroidAWGTunnel(cfg awg.DeviceConfig, callerTunFD int) (*awg.Tunnel, error) {
	dupFD, err := dupAndroidTunFD(callerTunFD)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), "android-vpn-tun")
	if f == nil {
		_ = unix.Close(dupFD)
		return nil, errors.New("os.NewFile returned nil for duplicated TUN fd")
	}
	// StartTUNFromFile dups f.Fd() and closes f, giving amneziawg-go sole ownership of the fd.
	return awg.StartTUNFromFile(cfg, f)
}
