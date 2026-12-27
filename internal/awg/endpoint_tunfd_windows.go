//go:build windows

package awg

import (
	"errors"
	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

func createTUNFromPassedFile(tunFile *os.File, _ int) (tun.Device, string, error) {
	if tunFile != nil {
		_ = tunFile.Close()
	}
	return nil, "", errors.New("SCM_RIGHTS passed TUN fd is not used on Windows; use StartTUN with Wintun")
}
