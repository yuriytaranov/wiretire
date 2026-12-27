package desktopsvc

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type ServiceMode string

const (
	ServiceModeSystem ServiceMode = "system"
	ServiceModeUser   ServiceMode = "user"
	ServiceModeAuto   ServiceMode = "auto"
)

func NormalizeMode(raw string) ServiceMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "system":
		return ServiceModeSystem
	case "user":
		return ServiceModeUser
	case "auto", "":
		if HasSystemServicePrivileges() {
			return ServiceModeSystem
		}
		return ServiceModeUser
	default:
		return ServiceModeUser
	}
}

// DefaultConfigDir returns the canonical profile directory for the chosen service mode.
func DefaultConfigDir(mode ServiceMode) string {
	for _, env := range []string{"WIRETIRE_CONFIG_DIR", "WIRETIR_CONFIG_DIR"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	if mode == ServiceModeSystem {
		switch runtime.GOOS {
		case "darwin":
			return "/Library/Application Support/WireTire/client"
		case "windows":
			pd := strings.TrimSpace(os.Getenv("ProgramData"))
			if pd == "" {
				pd = `C:\ProgramData`
			}
			return filepath.Join(pd, "WireTire", "client")
		default:
			return "/var/lib/wiretire/client"
		}
	}

	// User mode:
	switch runtime.GOOS {
	case "windows":
		appData := strings.TrimSpace(os.Getenv("APPDATA"))
		if appData != "" {
			return filepath.Join(appData, "WireTire", "default")
		}
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			// Honor existing CLI ~/.config/wiretire/default or ~/.wiretire/default if already enrolled!
			for _, existing := range []string{
				filepath.Join(home, ".config", "wiretire", "default"),
				filepath.Join(home, ".wiretire", "default"),
			} {
				if _, serr := os.Stat(filepath.Join(existing, "profile.json")); serr == nil {
					return existing
				}
			}
			return filepath.Join(home, "Library", "Application Support", "WireTire", "default")
		}
	}

	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "wiretire", "default")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".wiretire"
	}
	legacy := filepath.Join(home, ".wiretire", "default")
	if _, err := os.Stat(filepath.Join(legacy, "profile.json")); err == nil {
		return legacy
	}
	return filepath.Join(home, ".config", "wiretire", "default")
}
