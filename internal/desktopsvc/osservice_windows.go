//go:build windows

package desktopsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"wiretire/internal/clientipc"
)

const winUserRunRegPath = `Software\Microsoft\Windows\CurrentVersion\Run`
const winUserRunValueName = "WireTireUserDaemon"
const winUserTrayRunValueName = "WireTireTray"
const winFirewallRuleOutbound = "WireTire Service Outbound"
const winFirewallRuleInbound = "WireTire Service Inbound"
const winFirewallRuleTrayOutbound = "WireTire Desktop Outbound"

func ensureWindowsOutboundFirewallRules(exePath string) {
	if strings.TrimSpace(exePath) == "" {
		if p, err := os.Executable(); err == nil {
			exePath = p
		}
	}
	exePath, _ = filepath.Abs(exePath)
	if exePath == "" {
		return
	}
	runNetsh := func(args ...string) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "netsh", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmd.Run()
	}
	runNetsh("advfirewall", "firewall", "delete", "rule", "name="+winFirewallRuleOutbound)
	runNetsh("advfirewall", "firewall", "add", "rule",
		"name="+winFirewallRuleOutbound, "dir=out", "action=allow", "program="+exePath, "enable=yes", "profile=any")

	// Also allow inbound UDP replies / local SOCKS5 listener on wiretire.exe so Windows Defender
	// Firewall never shows a blocking popup when binding AmneziaWG UDP or 127.0.0.1 SOCKS5 ports.
	runNetsh("advfirewall", "firewall", "delete", "rule", "name="+winFirewallRuleInbound)
	runNetsh("advfirewall", "firewall", "add", "rule",
		"name="+winFirewallRuleInbound, "dir=in", "action=allow", "program="+exePath, "enable=yes", "profile=any")

	trayExe := filepath.Join(filepath.Dir(exePath), "wiretire-desktop.exe")
	if st, err := os.Stat(trayExe); err == nil && !st.IsDir() {
		runNetsh("advfirewall", "firewall", "delete", "rule", "name="+winFirewallRuleTrayOutbound)
		runNetsh("advfirewall", "firewall", "add", "rule",
			"name="+winFirewallRuleTrayOutbound, "dir=out", "action=allow", "program="+trayExe, "enable=yes", "profile=any")
	}
}

func removeWindowsOutboundFirewallRules() {
	for _, rule := range []string{winFirewallRuleOutbound, winFirewallRuleInbound, winFirewallRuleTrayOutbound} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cmd := exec.CommandContext(ctx, "netsh", "advfirewall", "firewall", "delete", "rule", "name="+rule)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmd.Run()
		cancel()
	}
}

// ConfigureInstallerHostSetup runs during elevated Windows MSI installation (after InstallServices,
// before StartServices) to configure Windows Defender Firewall rules, ensure C:\ProgramData\WireTire\client,
// and configure automatic service crash recovery in Windows SCM.
func ConfigureInstallerHostSetup(exePath string) error {
	if strings.TrimSpace(exePath) == "" {
		if p, err := os.Executable(); err == nil {
			exePath = p
		}
	}
	exePath, _ = filepath.Abs(exePath)
	ensureWindowsOutboundFirewallRules(exePath)

	_ = os.MkdirAll(DefaultConfigDir(ServiceModeSystem), 0o700)

	if m, err := mgr.Connect(); err == nil {
		defer m.Disconnect()
		if s, oerr := m.OpenService(WinServiceName); oerr == nil {
			_ = s.SetRecoveryActions([]mgr.RecoveryAction{
				{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
				{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			}, 86400)
			_ = s.Close()
		}
	}
	return nil
}

// CleanupInstallerHostSetup runs during elevated Windows MSI uninstallation to remove
// WireTire Windows Defender Firewall rules cleanly.
func CleanupInstallerHostSetup() error {
	removeWindowsOutboundFirewallRules()
	return nil
}

// HasSystemServicePrivileges returns true when the current Windows process holds Administrator
// privileges allowing write access to the Windows Service Control Manager (services.msc).
func HasSystemServicePrivileges() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	_ = m.Disconnect()
	return true
}

type winSCMHandler struct {
	opts Options
}

func openRotatingServiceLog(logDir string) *os.File {
	_ = os.MkdirAll(logDir, 0o700)
	logPath := filepath.Join(logDir, "daemon.log")
	if st, err := os.Stat(logPath); err == nil && st.Size() > 2*1024*1024 {
		_ = os.Rename(logPath, logPath+".1")
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil
	}
	return f
}

func (h *winSCMHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	go ensureWindowsOutboundFirewallRules("")

	logDir := h.opts.ConfigDir
	if strings.TrimSpace(logDir) == "" {
		logDir = DefaultConfigDir(ServiceModeSystem)
	}
	logFile := openRotatingServiceLog(logDir)
	if logFile != nil {
		defer logFile.Close()
		if h.opts.Logger == nil {
			h.opts.Logger = slog.New(slog.NewTextHandler(logFile, &slog.HandlerOptions{Level: slog.LevelInfo}))
		}
	}

	m, err := Start(h.opts)
	if err != nil {
		_ = os.MkdirAll(logDir, 0o700)
		_ = os.WriteFile(
			filepath.Join(logDir, "service-error.log"),
			[]byte(fmt.Sprintf("%s WireTireService start failed: %v\r\n", time.Now().UTC().Format(time.RFC3339), err)),
			0o600,
		)
		changes <- svc.Status{State: svc.Stopped}
		return false, 1
	}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for {
		select {
		case <-m.StopCh():
			changes <- svc.Status{State: svc.StopPending}
			_ = m.Close()
			changes <- svc.Status{State: svc.Stopped}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				_ = m.Close()
				changes <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		}
	}
}

// RunService automatically detects when started by Windows Service Control Manager (services.msc)
// at OS boot and runs as a native Windows Service; otherwise runs in foreground.
func RunService(opts Options) error {
	isWinSvc, err := svc.IsWindowsService()
	if err == nil && isWinSvc {
		if opts.Mode == "" {
			opts.Mode = ServiceModeSystem
		}
		return svc.Run(WinServiceName, &winSCMHandler{opts: opts})
	}

	m, err := Start(opts)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wiretire daemon (%s) listening on %s (pid=%d)\n",
		opts.Mode, m.IPCEndpoint(), os.Getpid())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-m.StopCh():
	}
	_ = m.Close()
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

	if mode == ServiceModeUser {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, winUserRunRegPath, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("register HKCU Run startup: %w", err)
		}
		defer k.Close()
		cmdStr := fmt.Sprintf(`"%s" daemon --mode user`, exePath)
		if strings.TrimSpace(configDir) != "" {
			cmdStr += fmt.Sprintf(` --config-dir "%s"`, configDir)
		}
		if err := k.SetStringValue(winUserRunValueName, cmdStr); err != nil {
			return err
		}
		// Also register colocated wiretire-desktop.exe tray for user logon if present.
		trayExe := filepath.Join(filepath.Dir(exePath), "wiretire-desktop.exe")
		if st, serr := os.Stat(trayExe); serr == nil && !st.IsDir() {
			_ = k.SetStringValue(winUserTrayRunValueName, fmt.Sprintf(`"%s"`, trayExe))
		}
		return ControlOSService("start", ServiceModeUser)
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows Service Control Manager (requires Administrator): %w", err)
	}
	defer m.Disconnect()

	ensureWindowsOutboundFirewallRules(exePath)

	args := []string{"daemon", "--mode", "system"}
	if strings.TrimSpace(configDir) != "" {
		args = append(args, "--config-dir", configDir)
	}

	if s, oerr := m.OpenService(WinServiceName); oerr == nil {
		_ = s.Close()
		return ControlOSService("restart", ServiceModeSystem)
	}

	s, err := m.CreateService(WinServiceName, exePath, mgr.Config{
		DisplayName: WinServiceDisplayName,
		Description: "WireTire background AmneziaWG System VPN and local SOCKS5 tunnel service",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return fmt.Errorf("CreateService %s: %w", WinServiceName, err)
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
	}, 86400)
	return s.Start()
}

func UninstallOSService(mode ServiceMode) error {
	if mode == ServiceModeUser {
		_ = ControlOSService("stop", ServiceModeUser)
		if k, err := registry.OpenKey(registry.CURRENT_USER, winUserRunRegPath, registry.SET_VALUE); err == nil {
			_ = k.DeleteValue(winUserRunValueName)
			_ = k.DeleteValue(winUserTrayRunValueName)
			_ = k.Close()
		}
		return nil
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM (requires Administrator): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(WinServiceName)
	if err != nil {
		removeWindowsOutboundFirewallRules()
		return nil
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	time.Sleep(500 * time.Millisecond)
	removeWindowsOutboundFirewallRules()
	return s.Delete()
}

func ControlOSService(action string, mode ServiceMode) error {
	if mode == ServiceModeUser {
		ep := clientipc.UserEndpoint(DefaultConfigDir(ServiceModeUser))
		cli := clientipc.NewClientAt(ep)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		switch action {
		case "stop":
			if cli.Ping(ctx) {
				return cli.Shutdown(ctx)
			}
			return nil
		case "start", "restart":
			if action == "restart" && cli.Ping(ctx) {
				_ = cli.Shutdown(ctx)
				time.Sleep(300 * time.Millisecond)
			}
			if cli.Ping(ctx) {
				return nil
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			cmd := exec.Command(exe, "daemon", "--mode", "user")
			cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | 0x08000000}
			return cmd.Start()
		default:
			return fmt.Errorf("unsupported user service action %q", action)
		}
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect Windows SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(WinServiceName)
	if err != nil {
		return fmt.Errorf("service %s is not installed: %w", WinServiceName, err)
	}
	defer s.Close()

	switch action {
	case "start":
		return s.Start()
	case "stop":
		_, err := s.Control(svc.Stop)
		return err
	case "restart":
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			st, qerr := s.Query()
			if qerr != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		return s.Start()
	default:
		return errors.New("unsupported service action: " + action)
	}
}

func QueryOSServiceStatus(mode ServiceMode, configDir string) ServiceStatusInfo {
	if configDir == "" {
		configDir = DefaultConfigDir(mode)
	}
	ipcEP := clientipc.UserEndpoint(configDir)
	svcName := winUserRunValueName
	if mode == ServiceModeSystem {
		ipcEP = clientipc.SystemEndpoint()
		svcName = WinServiceName
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	ipcOK := clientipc.NewClientAt(ipcEP).Ping(ctx)
	cancel()

	if mode == ServiceModeUser {
		installed := false
		if k, err := registry.OpenKey(registry.CURRENT_USER, winUserRunRegPath, registry.QUERY_VALUE); err == nil {
			if _, _, verr := k.GetStringValue(winUserRunValueName); verr == nil {
				installed = true
			}
			_ = k.Close()
		}
		return ServiceStatusInfo{
			OS:          "windows",
			Mode:        mode,
			ServiceName: svcName,
			Installed:   installed,
			Running:     ipcOK,
			IPCReady:    ipcOK,
			IPCEndpoint: ipcEP,
		}
	}

	var installed, running bool
	var detail string
	// Use read-only SC_MANAGER_CONNECT + SERVICE_QUERY_STATUS so unprivileged interactive users
	// can check whether WireTireService is installed and running/starting without needing Admin.
	if scmHandle, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err == nil {
		if svcNamePtr, perr := windows.UTF16PtrFromString(WinServiceName); perr == nil {
			if svcHandle, oerr := windows.OpenService(scmHandle, svcNamePtr, windows.SERVICE_QUERY_STATUS); oerr == nil {
				installed = true
				var st windows.SERVICE_STATUS
				if qerr := windows.QueryServiceStatus(svcHandle, &st); qerr == nil {
					running = st.CurrentState == windows.SERVICE_RUNNING || st.CurrentState == windows.SERVICE_START_PENDING
					detail = fmt.Sprintf("scm_state=%d", st.CurrentState)
				}
				_ = windows.CloseServiceHandle(svcHandle)
			}
		}
		_ = windows.CloseServiceHandle(scmHandle)
	}
	return ServiceStatusInfo{
		OS:          "windows",
		Mode:        mode,
		ServiceName: svcName,
		Installed:   installed,
		Running:     running || ipcOK,
		IPCReady:    ipcOK,
		IPCEndpoint: ipcEP,
		Detail:      detail,
	}
}
