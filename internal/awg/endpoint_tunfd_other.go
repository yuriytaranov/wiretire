//go:build !linux && !windows

package awg

import (
	"fmt"
	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

func createTUNFromPassedFile(tunFile *os.File, mtu int) (tun.Device, string, error) {
	tunDev, err := tun.CreateTUNFromFile(tunFile, mtu)
	if err != nil {
		_ = tunFile.Close()
		return nil, "", fmt.Errorf("create tun from fd: %w", err)
	}
	realName, err := tunDev.Name()
	if err != nil {
		_ = tunDev.Close()
		return nil, "", fmt.Errorf("query tun name: %w", err)
	}
	return tunDev, realName, nil
}
