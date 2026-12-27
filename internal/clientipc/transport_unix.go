//go:build !windows

package clientipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
)

// SystemEndpoint returns the default OS-level IPC socket path for the system service.
func SystemEndpoint() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/wiretire/daemon.sock"
	}
	return "/run/wiretire/daemon.sock"
}

// UserEndpoint returns the canonical per-user IPC Unix domain socket path for configDir.
func UserEndpoint(configDir string) string {
	p := filepath.Join(configDir, "daemon.sock")
	if len(p) <= 95 {
		return p
	}
	abs, err := filepath.Abs(configDir)
	if err != nil {
		abs = configDir
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join("/tmp", "wt-ipc-"+hex.EncodeToString(sum[:8])+".sock")
}

func listenIPC(endpoint string, systemMode bool, allowedGroup string) (net.Listener, func(), error) {
	dir := filepath.Dir(endpoint)
	dirPerm := os.FileMode(0o700)
	if systemMode {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, nil, fmt.Errorf("mkdir ipc dir %s: %w", dir, err)
	}
	_ = os.Remove(endpoint)
	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("listen unix %s: %w", endpoint, err)
	}

	if systemMode {
		// Allow local authorized desktop users (wiretire group on Linux, admin/staff on macOS) to talk to the system daemon.
		appliedGroup := false
		candidates := []string{allowedGroup}
		if runtime.GOOS == "darwin" {
			candidates = append(candidates, "admin", "staff")
		} else {
			candidates = append(candidates, "wiretire", "sudo", "wheel")
		}
		for _, gname := range candidates {
			if gname == "" {
				continue
			}
			if grp, gerr := user.LookupGroup(gname); gerr == nil {
				if gid, perr := strconv.Atoi(grp.Gid); perr == nil {
					if os.Chown(endpoint, -1, gid) == nil {
						appliedGroup = true
						break
					}
				}
			}
		}
		if appliedGroup {
			_ = os.Chmod(endpoint, 0o660)
		} else {
			_ = os.Chmod(endpoint, 0o600)
		}
	} else {
		_ = os.Chmod(endpoint, 0o600)
	}

	cleanup := func() {
		_ = os.Remove(endpoint)
	}
	return ln, cleanup, nil
}

func dialIPC(ctx context.Context, endpoint string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", endpoint)
}
