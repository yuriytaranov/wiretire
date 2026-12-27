//go:build windows

package awg

import (
	"errors"
	"os"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/windows"
)

// deterministicWintunGUID ensures Windows Wintun reuses a single stable WireTire adapter GUID
// across route switches and reconnects instead of spawning new "WireGuard Tunnel #N" adapters.
var deterministicWintunGUID = windows.GUID{
	Data1: 0x7d9b45a4,
	Data2: 0x5f71,
	Data3: 0x4e53,
	Data4: [8]byte{0x9a, 0x2e, 0x1b, 0x88, 0xe4, 0x0b, 0x31, 0xf9},
}

func init() {
	tun.WintunStaticRequestedGUID = &deterministicWintunGUID
}

func createTUNFromPassedFile(tunFile *os.File, _ int) (tun.Device, string, error) {
	if tunFile != nil {
		_ = tunFile.Close()
	}
	return nil, "", errors.New("SCM_RIGHTS passed TUN fd is not used on Windows; use StartTUN with Wintun")
}
