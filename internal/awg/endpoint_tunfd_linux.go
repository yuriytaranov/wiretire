//go:build linux

package awg

import (
	"fmt"
	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

func createTUNFromPassedFile(tunFile *os.File, _ int) (tun.Device, string, error) {
	// Dup the fd so we can close the wrapper *os.File cleanly while handing sole ownership of rawFD
	// to tun.CreateUnmonitoredTUNFromFD (which does NOT require CAP_NET_ADMIN!).
	rawFD, err := unix.Dup(int(tunFile.Fd()))
	_ = tunFile.Close()
	if err != nil {
		return nil, "", fmt.Errorf("dup tun fd: %w", err)
	}
	unix.CloseOnExec(rawFD)
	tunDev, realName, err := tun.CreateUnmonitoredTUNFromFD(rawFD)
	if err != nil {
		_ = unix.Close(rawFD)
		return nil, "", fmt.Errorf("create unmonitored tun from fd: %w", err)
	}
	return tunDev, realName, nil
}
