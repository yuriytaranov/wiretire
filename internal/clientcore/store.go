package clientcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"wiretire/internal/awg"
	"wiretire/internal/model"
)

// DefaultSocksBasePort is WireTire's unassigned high loopback SOCKS5 base port (avoiding crowded 1080/1081).
const DefaultSocksBasePort uint16 = 23480

// localConfigFile stores strictly device-local settings (NEVER synced to Raft or shared config).
type localConfigFile struct {
	DeviceID             string                        `json:"device_id"`
	AllowedRemoteEntries []string                      `json:"allowed_remote_entries,omitempty"`
	PrimarySystemRouteID string                        `json:"primary_system_route_id,omitempty"`
	DesiredSystemRouteID string                        `json:"desired_system_route_id,omitempty"`
	Bindings             map[string]model.LocalBinding `json:"bindings,omitempty"`
	AutostartModes       map[string]RunMode            `json:"autostart_modes,omitempty"`
	AndroidPolicy        *model.AndroidPolicy          `json:"android_policy,omitempty"`
}

func localConfigPath(configDir string) string {
	return filepath.Join(configDir, "local_bindings.json")
}

func loadLocalConfig(configDir, deviceID string) (localConfigFile, error) {
	cfg := localConfigFile{
		DeviceID: deviceID,
		Bindings: make(map[string]model.LocalBinding),
	}
	raw, err := os.ReadFile(localConfigPath(configDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse local_bindings.json: %w", err)
	}
	if cfg.Bindings == nil {
		cfg.Bindings = make(map[string]model.LocalBinding)
	}
	if cfg.DeviceID == "" {
		cfg.DeviceID = deviceID
	}
	return cfg, nil
}

func saveLocalConfig(configDir string, cfg localConfigFile) error {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	p := localConfigPath(configDir)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// loadOrCreateRouteAWGKey returns a stable per-route AWG private key stored ONLY on this device (0600).
// Distinct routes on the same device ALWAYS get distinct AWG private keys so two simultaneous routes
// to the same Exit never collide or hijack each other's peer!
func loadOrCreateRouteAWGKey(configDir, routeID string) (awg.Key, error) {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, routeID)
	dir := filepath.Join(configDir, "route_keys")
	keyPath := filepath.Join(dir, safe+".key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		return awg.ParseKeyBase64(strings.TrimSpace(string(raw)))
	}
	priv, err := awg.GeneratePrivateKey()
	if err != nil {
		return awg.Key{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return awg.Key{}, err
	}
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(priv.Base64()+"\n"), 0o600); err != nil {
		return awg.Key{}, err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		_ = os.Remove(tmp)
		return awg.Key{}, err
	}
	return priv, nil
}

// pickDefaultSocksPort selects the first loopback port >= DefaultSocksBasePort (23480) not already assigned to another local binding.
func pickDefaultSocksPort(bindings map[string]model.LocalBinding, routeID string) uint16 {
	if existing, ok := bindings[routeID]; ok && existing.SocksPort > 0 {
		return existing.SocksPort
	}
	used := make(map[uint16]bool, len(bindings))
	for _, b := range bindings {
		if b.SocksPort > 0 {
			used[b.SocksPort] = true
		}
	}
	for p := DefaultSocksBasePort; p < 65000; p++ {
		if !used[p] {
			if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
				_ = ln.Close()
				return p
			}
		}
	}
	return DefaultSocksBasePort
}

func sortedBindings(m map[string]model.LocalBinding) []model.LocalBinding {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]model.LocalBinding, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}
