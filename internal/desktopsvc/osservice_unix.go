//go:build !windows

package desktopsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"wiretire/internal/clientipc"
)

// HasSystemServicePrivileges returns true when the current process has root privileges
// required to register a system-wide LaunchDaemon (macOS) or systemd system unit (Linux).
func HasSystemServicePrivileges() bool {
	return os.Geteuid() == 0
}

func ConfigureInstallerHostSetup(_ string) error { return nil }
func CleanupInstallerHostSetup() error           { return nil }

// RunService runs the WireTire client service in foreground under launchd, systemd, or CLI.
func RunService(opts Options) error {
	mgr, err := Start(opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wiretire daemon (%s) listening on %s (pid=%d)\n",
		opts.Mode, mgr.IPCEndpoint(), os.Getpid())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-mgr.StopCh():
	}
	_ = mgr.Close()
	fmt.Fprintf(os.Stderr, "wiretire daemon (%s) shut down cleanly\n", opts.Mode)
	return nil
}

func InstallOSService(mode ServiceMode, exePath, configDir string) error {
	if mode == "" || mode == ServiceModeAuto {
		mode = NormalizeMode(string(mode))
	}
	if exePath == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return err
		}
	}
	exePath, _ = filepath.Abs(exePath)

	if runtime.GOOS == "darwin" {
		return installLaunchd(mode, exePath, configDir)
	}
	return installSystemd(mode, exePath, configDir)
}

func UninstallOSService(mode ServiceMode) error {
	if runtime.GOOS == "darwin" {
		return uninstallLaunchd(mode)
	}
	return uninstallSystemd(mode)
}

func ControlOSService(action string, mode ServiceMode) error {
	if runtime.GOOS == "darwin" {
		return controlLaunchd(action, mode)
	}
	return controlSystemd(action, mode)
}

func QueryOSServiceStatus(mode ServiceMode, configDir string) ServiceStatusInfo {
	if configDir == "" {
		configDir = DefaultConfigDir(mode)
	}
	ipcEP := clientipc.UserEndpoint(configDir)
	if mode == ServiceModeSystem {
		ipcEP = clientipc.SystemEndpoint()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	ipcOK := clientipc.NewClientAt(ipcEP).Ping(ctx)
	cancel()

	if runtime.GOOS == "darwin" {
		label := MacUserLabel
		plistPath := darwinPlistPath(mode)
		domain := fmt.Sprintf("gui/%d/%s", os.Getuid(), label)
		if mode == ServiceModeSystem {
			label = MacSystemLabel
			domain = "system/" + label
		}
		_, statErr := os.Stat(plistPath)
		out, err := exec.Command("launchctl", "print", domain).CombinedOutput()
		running := err == nil && strings.Contains(string(out), "state = running")
		return ServiceStatusInfo{
			OS:          "darwin",
			Mode:        mode,
			ServiceName: label,
			Installed:   statErr == nil,
			Running:     running || ipcOK,
			IPCReady:    ipcOK,
			IPCEndpoint: ipcEP,
			Detail:      plistPath,
		}
	}

	// Linux systemd
	unit := LinuxUserUnit
	var cmd *exec.Cmd
	if mode == ServiceModeSystem {
		unit = LinuxSystemUnit
		cmd = exec.Command("systemctl", "is-active", unit)
	} else {
		cmd = exec.Command("systemctl", "--user", "is-active", unit)
	}
	out, err := cmd.CombinedOutput()
	stateStr := strings.TrimSpace(string(out))
	installed := systemdUnitExists(mode)
	return ServiceStatusInfo{
		OS:          runtime.GOOS,
		Mode:        mode,
		ServiceName: unit,
		Installed:   installed,
		Running:     (err == nil && stateStr == "active") || ipcOK,
		IPCReady:    ipcOK,
		IPCEndpoint: ipcEP,
		Detail:      stateStr,
	}
}

// --- macOS launchd helpers ---

func darwinPlistPath(mode ServiceMode) string {
	if mode == ServiceModeSystem {
		return "/Library/LaunchDaemons/" + MacSystemLabel + ".plist"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", MacUserLabel+".plist")
}

func installLaunchd(mode ServiceMode, exePath, configDir string) error {
	if mode == ServiceModeSystem && os.Geteuid() != 0 {
		return errors.New("установка системной службы macOS LaunchDaemon требует прав администратора (sudo)")
	}
	plistPath := darwinPlistPath(mode)
	label := MacUserLabel
	logPath := ""
	if mode == ServiceModeSystem {
		label = MacSystemLabel
		logPath = "/var/log/wiretire-daemon.log"
	} else if home, err := os.UserHomeDir(); err == nil {
		logDir := filepath.Join(home, "Library", "Logs", "WireTire")
		_ = os.MkdirAll(logDir, 0o700)
		logPath = filepath.Join(logDir, "agent.log")
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return err
	}
	content := RenderLaunchdPlist(label, exePath, mode, configDir, logPath)
	perm := os.FileMode(0o644)
	if err := os.WriteFile(plistPath, []byte(content), perm); err != nil {
		return err
	}
	return controlLaunchd("restart", mode)
}

func uninstallLaunchd(mode ServiceMode) error {
	if mode == ServiceModeSystem && os.Geteuid() != 0 {
		return errors.New("удаление системной службы macOS LaunchDaemon требует прав администратора (sudo)")
	}
	_ = controlLaunchd("stop", mode)
	plistPath := darwinPlistPath(mode)
	if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func controlLaunchd(action string, mode ServiceMode) error {
	plistPath := darwinPlistPath(mode)
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	serviceTarget := fmt.Sprintf("%s/%s", domain, MacUserLabel)
	if mode == ServiceModeSystem {
		domain = "system"
		serviceTarget = "system/" + MacSystemLabel
	}
	switch action {
	case "start":
		out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput()
		if err != nil && !strings.Contains(string(out), "already") {
			out2, err2 := exec.Command("launchctl", "kickstart", serviceTarget).CombinedOutput()
			if err2 != nil {
				return fmt.Errorf("launchctl start: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
			}
		}
		return nil
	case "stop":
		_, _ = exec.Command("launchctl", "bootout", serviceTarget).CombinedOutput()
		return nil
	case "restart":
		_, _ = exec.Command("launchctl", "bootout", serviceTarget).CombinedOutput()
		time.Sleep(350 * time.Millisecond)
		out, err := exec.Command("launchctl", "bootstrap", domain, plistPath).CombinedOutput()
		if err != nil {
			out2, err2 := exec.Command("launchctl", "kickstart", "-k", serviceTarget).CombinedOutput()
			if err2 != nil {
				return fmt.Errorf("launchctl restart: %v (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported service action %q", action)
	}
}

// --- Linux systemd helpers ---

func systemdUnitExists(mode ServiceMode) bool {
	if mode == ServiceModeSystem {
		for _, p := range []string{"/etc/systemd/system/" + LinuxSystemUnit, "/usr/lib/systemd/system/" + LinuxSystemUnit} {
			if _, err := os.Stat(p); err == nil {
				return true
			}
		}
		return false
	}
	home, _ := os.UserHomeDir()
	for _, p := range []string{
		filepath.Join(home, ".config", "systemd", "user", LinuxUserUnit),
		filepath.Join(home, ".config", "autostart", "wiretire-daemon.desktop"),
		"/usr/lib/systemd/user/" + LinuxUserUnit,
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func installSystemd(mode ServiceMode, exePath, configDir string) error {
	if mode == ServiceModeSystem {
		if os.Geteuid() != 0 {
			return errors.New("установка системного юнита systemd требует прав root (sudo)")
		}
		unitPath := "/etc/systemd/system/" + LinuxSystemUnit
		if _, err := os.Stat("/usr/lib/systemd/system/" + LinuxSystemUnit); err != nil {
			if err := os.WriteFile(unitPath, []byte(RenderSystemdUnit(exePath, mode, configDir)), 0o644); err != nil {
				return err
			}
		}
		_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
		out, err := exec.Command("systemctl", "enable", "--now", LinuxSystemUnit).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl enable --now %s: %v (%s)", LinuxSystemUnit, err, strings.TrimSpace(string(out)))
		}
		return nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	userUnitDir := filepath.Join(home, ".config", "systemd", "user")
	if _, serr := os.Stat("/usr/lib/systemd/user/" + LinuxUserUnit); serr != nil {
		if err := os.MkdirAll(userUnitDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(userUnitDir, LinuxUserUnit), []byte(RenderSystemdUnit(exePath, mode, configDir)), 0o644); err != nil {
			return err
		}
	}
	_, _ = exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput()
	if _, err := exec.Command("systemctl", "--user", "enable", "--now", LinuxUserUnit).CombinedOutput(); err == nil {
		return nil
	}

	// Fallback for non-systemd Linux desktops / sessions without a user D-Bus systemd instance:
	// register XDG autostart desktop entry and spawn detached user daemon immediately.
	autostartDir := filepath.Join(home, ".config", "autostart")
	if err := os.MkdirAll(autostartDir, 0o755); err == nil {
		execCmd := fmt.Sprintf("%s daemon --mode user", exePath)
		if strings.TrimSpace(configDir) != "" {
			execCmd += fmt.Sprintf(" --config-dir %s", configDir)
		}
		desktopEntry := "[Desktop Entry]\nType=Application\nName=WireTire User Service\nExec=" + execCmd + "\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
		_ = os.WriteFile(filepath.Join(autostartDir, "wiretire-daemon.desktop"), []byte(desktopEntry), 0o644)
	}
	return startDetachedUnixUserDaemon(exePath, configDir)
}

func startDetachedUnixUserDaemon(exePath, configDir string) error {
	dir := configDir
	if dir == "" {
		dir = DefaultConfigDir(ServiceModeUser)
	}
	ep := clientipc.UserEndpoint(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	alive := clientipc.NewClientAt(ep).Ping(ctx)
	cancel()
	if alive {
		return nil
	}
	_ = os.MkdirAll(dir, 0o700)
	logFile, err := os.OpenFile(filepath.Join(dir, "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	args := []string{"daemon", "--mode", "user", "--config-dir", dir}
	cmd := exec.Command(exePath, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = logFile.Close()
	_ = cmd.Process.Release()
	return nil
}

func uninstallSystemd(mode ServiceMode) error {
	if mode == ServiceModeSystem {
		if os.Geteuid() != 0 {
			return errors.New("удаление системного юнита systemd требует прав root (sudo)")
		}
		_, _ = exec.Command("systemctl", "disable", "--now", LinuxSystemUnit).CombinedOutput()
		_ = os.Remove("/etc/systemd/system/" + LinuxSystemUnit)
		_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
		return nil
	}
	_, _ = exec.Command("systemctl", "--user", "disable", "--now", LinuxUserUnit).CombinedOutput()
	if home, err := os.UserHomeDir(); err == nil {
		_ = os.Remove(filepath.Join(home, ".config", "systemd", "user", LinuxUserUnit))
		_ = os.Remove(filepath.Join(home, ".config", "autostart", "wiretire-daemon.desktop"))
	}
	_, _ = exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput()
	return nil
}

func controlSystemd(action string, mode ServiceMode) error {
	switch action {
	case "start", "stop", "restart", "enable", "disable":
	default:
		return fmt.Errorf("unsupported systemd action %q", action)
	}
	if mode == ServiceModeSystem {
		out, err := exec.Command("systemctl", action, LinuxSystemUnit).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s %s: %v (%s)", action, LinuxSystemUnit, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	out, err := exec.Command("systemctl", "--user", action, LinuxUserUnit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl --user %s %s: %v (%s)", action, LinuxUserUnit, err, strings.TrimSpace(string(out)))
	}
	return nil
}
