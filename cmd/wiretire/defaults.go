package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	ExitOK              = 0
	ExitError           = 1
	ExitUsage           = 2
	ExitCertExpiring    = 3
	ExitEnrollPending   = 4
	ExitBindingConflict = 5
)

// defaultConfigDir resolves the default single-profile client configuration directory so ordinary users
// do not need to pass --config-dir on every command while preserving --config-dir for automation.
func defaultConfigDir() string {
	for _, env := range []string{"WIRETIRE_CONFIG_DIR", "WIRETIR_CONFIG_DIR"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "wiretire", "default")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".wiretire"
	}
	// If legacy ~/.wiretire/default already has a profile, honor it; otherwise use XDG ~/.config/wiretire/default.
	legacy := filepath.Join(home, ".wiretire", "default")
	if _, err := os.Stat(filepath.Join(legacy, "profile.json")); err == nil {
		return legacy
	}
	return filepath.Join(home, ".config", "wiretire", "default")
}

// defaultSysHelperSocket resolves the privileged Linux system VPN helper Unix socket path.
// On Linux, if the packaged systemd socket /run/wiretire/syshelper.sock is present, it is discovered automatically.
func defaultSysHelperSocket() string {
	for _, env := range []string{"WIRETIRE_SYSHELPER_SOCK", "WIRETIR_SYSHELPER_SOCK"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	if runtime.GOOS == "linux" {
		const packagedSock = "/run/wiretire/syshelper.sock"
		if _, err := os.Stat(packagedSock); err == nil {
			return packagedSock
		}
	}
	return ""
}
