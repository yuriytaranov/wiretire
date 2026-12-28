package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"wiretire/internal/buildinfo"
	"wiretire/internal/clientipc"
	"wiretire/internal/desktopsvc"
	"wiretire/internal/desktopui"
)

var desktopVersion = buildinfo.Version

func main() {
	fs := flag.NewFlagSet("wiretire-desktop", flag.ExitOnError)
	mode := fs.String("mode", "auto", "target service mode: auto|system|user")
	cfgDir := fs.String("config-dir", "", "optional override profile directory")
	ipcSock := fs.String("socket", "", "optional override IPC Unix socket or Windows Named Pipe")
	bridgeOnly := fs.Bool("bridge-only", false, "run authenticated local UI HTTP bridge only and print JSON connection info on stdout")
	openTab := fs.String("open", "", "open GUI window immediately on startup (routes|editor|network|settings)")
	noTray := fs.Bool("no-tray", false, "open GUI window without persistent tray icon")
	showVer := fs.Bool("version", false, "show version")
	_ = fs.Parse(os.Args[1:])

	if *showVer {
		fmt.Printf("wiretire-desktop %s\n", desktopVersion)
		return
	}

	ensureFn := func(ctx context.Context) error {
		return ensureBackgroundService(ctx, *mode, *cfgDir, *ipcSock)
	}
	// Best-effort ensure background service is alive on launch.
	initCtx, initCancel := context.WithTimeout(context.Background(), 4*time.Second)
	_ = ensureFn(initCtx)
	initCancel()

	bridge, err := desktopui.StartBridge(desktopui.BridgeOptions{
		Mode:         *mode,
		ConfigDir:    *cfgDir,
		IPCSocket:    *ipcSock,
		EnsureDaemon: ensureFn,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "wiretire-desktop: start UI bridge: %v\n", err)
		os.Exit(1)
	}
	defer bridge.Close()

	if *bridgeOnly {
		info := map[string]string{
			"addr":  bridge.Addr(),
			"token": bridge.Token(),
			"url":   bridge.URL(*openTab),
		}
		_ = json.NewEncoder(os.Stdout).Encode(info)
		sigCh := make(chan os.Signal, 2)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		return
	}

	if err := runPlatformDesktop(bridge, *openTab, *noTray); err != nil {
		fmt.Fprintf(os.Stderr, "wiretire-desktop: %v\n", err)
		os.Exit(1)
	}
}

// ensureBackgroundService guarantees a persistent OS service is installed and running:
// - When explicitSock is unset and mode is "auto" (default), registers & starts the system service
//   if running with Administrator/root privileges, or registers & starts the persistent user-mode
//   service (LaunchAgent / systemd --user / Windows HKCU\...\Run) if unprivileged.
func ensureBackgroundService(ctx context.Context, mode, cfgDir, explicitSock string) error {
	dir := cfgDir
	if dir == "" {
		if mode == "system" {
			dir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeSystem)
		} else {
			dir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeUser)
		}
	}
	if explicitSock != "" {
		if clientipc.NewClientAt(explicitSock).Ping(ctx) {
			return nil
		}
		return fmt.Errorf("explicit IPC socket %s is not reachable", explicitSock)
	}

	wiretireBin := findSiblingBinary("wiretire")
	if (mode == "" || strings.EqualFold(mode, "auto")) && wiretireBin != "" {
		if st, err := desktopsvc.EnsureAutoOSService(wiretireBin, cfgDir); err == nil && st.IPCReady {
			return nil
		}
	}

	ep, _ := clientipc.ResolveEndpoint(mode, dir, explicitSock)
	if clientipc.NewClientAt(ep).Ping(ctx) {
		return nil
	}
	if strings.EqualFold(mode, "system") {
		if desktopsvc.HasSystemServicePrivileges() && wiretireBin != "" {
			if err := desktopsvc.InstallOSService(desktopsvc.ServiceModeSystem, wiretireBin, cfgDir); err == nil {
				return nil
			}
		}
		return fmt.Errorf("system service is not running on %s", ep)
	}

	if wiretireBin == "" {
		return fmt.Errorf("wiretire binary not found in PATH")
	}
	// Register persistent user service first; fall back to detached daemon if OS service manager is unavailable.
	if err := desktopsvc.InstallOSService(desktopsvc.ServiceModeUser, wiretireBin, cfgDir); err == nil {
		userDir := cfgDir
		if userDir == "" {
			userDir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeUser)
		}
		userEP := clientipc.UserEndpoint(userDir)
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if clientipc.NewClientAt(userEP).Ping(ctx) {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	userDir := cfgDir
	if userDir == "" {
		userDir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeUser)
	}
	_ = os.MkdirAll(userDir, 0o700)
	logFile, err := os.OpenFile(filepath.Join(userDir, "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(wiretireBin, "daemon", "--mode", "user", "--config-dir", userDir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	detachDesktopChild(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = logFile.Close()
	_ = cmd.Process.Release()

	userEP := clientipc.UserEndpoint(userDir)
	cli := clientipc.NewClientAt(userEP)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Ping(ctx) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("spawned user daemon did not become ready on %s", userEP)
}

func findSiblingBinary(name string) string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, cand := range []string{
			filepath.Join(dir, name),
			filepath.Join(dir, name+".exe"),
		} {
			if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
				return cand
			}
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}
