package model

import (
	"errors"
	"testing"
)

func TestLocalDeviceConfigValidation(t *testing.T) {
	okCfg := LocalDeviceConfig{
		DeviceID: "desktop-1",
		Platform: "linux",
		Bindings: []LocalBinding{
			{DeviceID: "desktop-1", RouteID: "daily", Mode: ModeSystem, SocksPort: 1080, Autostart: true},
			{DeviceID: "desktop-1", RouteID: "work", Mode: ModeSOCKS5, SocksPort: 1081, Autostart: true},
			// Preserved port in ModeOff must remain valid even if it matches an inactive route or stays reserved.
			{DeviceID: "desktop-1", RouteID: "reserve", Mode: ModeOff, SocksPort: 1082, Autostart: false},
		},
	}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	// Two active system VPN bindings on one device must fail.
	twoSys := LocalDeviceConfig{
		DeviceID: "desktop-1",
		Bindings: []LocalBinding{
			{DeviceID: "desktop-1", RouteID: "daily", Mode: ModeSystem},
			{DeviceID: "desktop-1", RouteID: "work", Mode: ModeSystem},
		},
	}
	if err := twoSys.Validate(); !errors.Is(err, ErrLocalBindingConflict) {
		t.Fatalf("expected ErrLocalBindingConflict for two system bindings, got %v", err)
	}

	// Conflicting SOCKS5 ports on two active socks5 bindings must fail.
	dupPort := LocalDeviceConfig{
		DeviceID: "desktop-1",
		Bindings: []LocalBinding{
			{DeviceID: "desktop-1", RouteID: "work", Mode: ModeSOCKS5, SocksPort: 1081},
			{DeviceID: "desktop-1", RouteID: "reserve", Mode: ModeSOCKS5, SocksPort: 1081},
		},
	}
	if err := dupPort.Validate(); !errors.Is(err, ErrLocalBindingConflict) {
		t.Fatalf("expected ErrLocalBindingConflict for duplicate socks5 port, got %v", err)
	}
}
