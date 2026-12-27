package desktopsvc

import (
	"bytes"
	"fmt"
	"strings"
	"time"
)

const (
	WinServiceName        = "WireTireService"
	WinServiceDisplayName = "WireTire Client Service"
	MacSystemLabel        = "io.wiretire.daemon"
	MacUserLabel          = "io.wiretire.agent"
	LinuxSystemUnit       = "wiretire.service"
	LinuxUserUnit         = "wiretire-daemon.service"
)

type ServiceStatusInfo struct {
	OS          string      `json:"os"`
	Mode        ServiceMode `json:"mode"`
	ServiceName string      `json:"service_name"`
	Installed   bool        `json:"installed"`
	Running     bool        `json:"running"`
	IPCReady    bool        `json:"ipc_ready"`
	IPCEndpoint string      `json:"ipc_endpoint"`
	Detail      string      `json:"detail,omitempty"`
}

// InstallAutoOSService installs and starts the system-level service if the current process
// holds OS administrator/root privileges, otherwise installs and starts the user-level autostart service.
func InstallAutoOSService(exePath, configDir string) (ServiceStatusInfo, error) {
	target := ServiceModeUser
	if HasSystemServicePrivileges() {
		target = ServiceModeSystem
	}
	if err := InstallOSService(target, exePath, configDir); err != nil {
		return ServiceStatusInfo{}, err
	}
	return QueryOSServiceStatus(target, configDir), nil
}

// EnsureAutoOSService guarantees that a persistent OS-boot or user-login WireTire service is
// installed and running:
//  1. If the system-wide service is already active (or installed and current user has admin rights), uses/starts it.
//  2. If the current process has admin/root rights, installs & starts the system-wide service.
//  3. Otherwise, installs (if not yet registered) and starts the unprivileged user-mode service.
func EnsureAutoOSService(exePath, configDir string) (ServiceStatusInfo, error) {
	sysSt := QueryOSServiceStatus(ServiceModeSystem, "")
	if sysSt.IPCReady {
		return sysSt, nil
	}
	if sysSt.Installed && sysSt.Running {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(150 * time.Millisecond)
			sysSt = QueryOSServiceStatus(ServiceModeSystem, "")
			if sysSt.IPCReady {
				return sysSt, nil
			}
		}
	}
	if HasSystemServicePrivileges() {
		if err := InstallOSService(ServiceModeSystem, exePath, ""); err != nil {
			return ServiceStatusInfo{}, err
		}
		return QueryOSServiceStatus(ServiceModeSystem, ""), nil
	}

	usrSt := QueryOSServiceStatus(ServiceModeUser, configDir)
	if usrSt.Installed && usrSt.IPCReady {
		return usrSt, nil
	}
	if err := InstallOSService(ServiceModeUser, exePath, configDir); err != nil {
		return ServiceStatusInfo{}, err
	}
	return QueryOSServiceStatus(ServiceModeUser, configDir), nil
}

// RenderLaunchdPlist builds a valid macOS launchd plist for either system (/Library/LaunchDaemons)
// or user (~/Library/LaunchAgents) automatic startup.
func RenderLaunchdPlist(label, exePath string, mode ServiceMode, configDir, logPath string) string {
	args := []string{exePath, "daemon", "--mode", string(mode)}
	if strings.TrimSpace(configDir) != "" {
		args = append(args, "--config-dir", configDir)
	}
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0"><dict>` + "\n")
	fmt.Fprintf(&b, "  <key>Label</key><string>%s</string>\n", xmlEscape(label))
	b.WriteString("  <key>ProgramArguments</key><array>\n")
	for _, a := range args {
		fmt.Fprintf(&b, "    <string>%s</string>\n", xmlEscape(a))
	}
	b.WriteString("  </array>\n")
	b.WriteString("  <key>RunAtLoad</key><true/>\n")
	b.WriteString("  <key>KeepAlive</key><true/>\n")
	if logPath != "" {
		fmt.Fprintf(&b, "  <key>StandardOutPath</key><string>%s</string>\n", xmlEscape(logPath))
		fmt.Fprintf(&b, "  <key>StandardErrorPath</key><string>%s</string>\n", xmlEscape(logPath))
	}
	b.WriteString("</dict></plist>\n")
	return b.String()
}

// RenderSystemdUnit builds a Linux systemd unit file for either system (/etc/systemd/system/wiretire.service)
// or user (~/.config/systemd/user/wiretire-daemon.service) mode.
func RenderSystemdUnit(exePath string, mode ServiceMode, configDir string) string {
	var b bytes.Buffer
	if mode == ServiceModeSystem {
		b.WriteString("[Unit]\n")
		b.WriteString("Description=WireTire System Client Service (AmneziaWG System VPN & SOCKS5 Tunnels)\n")
		b.WriteString("After=network-online.target systemd-resolved.service\n")
		b.WriteString("Wants=network-online.target\n\n")
		b.WriteString("[Service]\n")
		b.WriteString("Type=simple\n")
		b.WriteString("RuntimeDirectory=wiretire\n")
		b.WriteString("RuntimeDirectoryMode=0755\n")
		b.WriteString("StateDirectory=wiretire\n")
		b.WriteString("StateDirectoryMode=0700\n")
		cmd := fmt.Sprintf("%s daemon --mode system", exePath)
		if strings.TrimSpace(configDir) != "" {
			cmd += fmt.Sprintf(" --config-dir %s", configDir)
		}
		fmt.Fprintf(&b, "ExecStart=%s\n", cmd)
		b.WriteString("Restart=on-failure\n")
		b.WriteString("RestartSec=3s\n")
		b.WriteString("LimitNOFILE=65536\n\n")
		b.WriteString("[Install]\n")
		b.WriteString("WantedBy=multi-user.target\n")
		return b.String()
	}

	b.WriteString("[Unit]\n")
	b.WriteString("Description=WireTire User Client Service (Control Plane & SOCKS5 AmneziaWG Tunnels)\n")
	b.WriteString("After=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	cmd := fmt.Sprintf("%s daemon --mode user", exePath)
	if strings.TrimSpace(configDir) != "" {
		cmd += fmt.Sprintf(" --config-dir %s", configDir)
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", cmd)
	b.WriteString("Restart=on-failure\n")
	b.WriteString("RestartSec=3s\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return b.String()
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}
