//go:build linux

package sysvpn

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
)

type linuxNoopDetector struct{}

func defaultUnderlayDetector() UnderlayDetector {
	return linuxNoopDetector{}
}

func (linuxNoopDetector) CheckPrivileges() error {
	return errors.New("Linux uses wiretire-syshelper / StartHelperServer")
}

func (linuxNoopDetector) DetectUnderlay(_ context.Context, _ CommandRunner) (UnderlayInfo, error) {
	return UnderlayInfo{}, errors.New("Linux uses wiretire-syshelper")
}

func (linuxNoopDetector) OpenBoundUDP(_ context.Context, _ UnderlayInfo, _ string, _ uint16) (*net.UDPConn, error) {
	return nil, errors.New("Linux uses wiretire-syshelper")
}

func (linuxNoopDetector) DialBoundTCP(_ context.Context, _ UnderlayInfo, _ string) (net.Conn, error) {
	return nil, errors.New("Linux uses wiretire-syshelper")
}

// DefaultPrivilegedController on Linux connects to /run/wiretire/syshelper.sock if running,
// or starts an embedded in-process HelperServer when running as root (systemd system service mode).
func DefaultPrivilegedController(stateDir string) (Controller, error) {
	const packagedSock = "/run/wiretire/syshelper.sock"
	if _, err := os.Stat(packagedSock); err == nil {
		cli := NewClient(packagedSock)
		if cli.Ping(context.Background()) {
			return cli, nil
		}
	}
	if os.Geteuid() != 0 {
		return nil, &HelperError{
			Code:    "PERMISSION_DENIED",
			Message: "Linux System VPN requires wiretire-syshelper.service or wiretire.service (system mode)",
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	inprocSock := filepath.Join(stateDir, "inproc-syshelper.sock")
	if len(inprocSock) > 95 {
		inprocSock = "/run/wiretire-inproc-helper.sock"
	}
	_, err := StartHelperServer(HelperOptions{
		SocketPath:    inprocSock,
		AllowedUID:    0,
		DNSMode:       DNSModeAuto,
		StateFilePath: filepath.Join(stateDir, "syshelper.state.json"),
	})
	if err != nil {
		return nil, err
	}
	return NewClient(inprocSock), nil
}
