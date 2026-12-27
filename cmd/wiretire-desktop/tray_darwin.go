//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"wiretire/internal/desktopui"
)

func detachDesktopChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func runPlatformDesktop(bridge *desktopui.BridgeServer, openTab string, noTray bool) error {
	// On macOS, launch the 100% native SwiftUI/AppKit client (WireTireMacHost) talking directly over the Unix domain socket.
	if !noTray {
		if hostBin := findSiblingBinary("WireTireMacHost"); hostBin != "" {
			_ = bridge.Close()
			var args []string
			if openTab != "" {
				args = append(args, "--open", openTab)
			}
			cmd := exec.Command(hostBin, args...)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			return cmd.Run()
		}
	}

	url := bridge.URL(openTab)
	fmt.Fprintf(os.Stderr, "WireTire GUI running at %s\n", url)
	_ = exec.Command("open", url).Start()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return nil
}
