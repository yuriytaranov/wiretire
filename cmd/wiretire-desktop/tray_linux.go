//go:build linux

package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"wiretire/internal/desktopui"
)

//go:embed linux_tray_host.py
var linuxTrayScript string

func detachDesktopChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func runPlatformDesktop(bridge *desktopui.BridgeServer, openTab string, noTray bool) error {
	if !noTray {
		if py3, err := exec.LookPath("python3"); err == nil && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "") {
			tmpDir, terr := os.MkdirTemp("", "wt-linux-tray-*")
			if terr == nil {
				defer os.RemoveAll(tmpDir)
				scriptPath := filepath.Join(tmpDir, "tray.py")
				if os.WriteFile(scriptPath, []byte(linuxTrayScript), 0o700) == nil {
					args := []string{scriptPath, "--addr", bridge.Addr(), "--token", bridge.Token()}
					if openTab != "" {
						args = append(args, "--open", openTab)
					}
					cmd := exec.Command(py3, args...)
					cmd.Stdout = os.Stdout
					cmd.Stderr = os.Stderr
					if err := cmd.Run(); err == nil {
						return nil
					}
				}
			}
		}
	}

	// Fallback window launch (e.g. --no-tray or minimal X11 without python3-gi):
	url := bridge.URL(openTab)
	openLinuxAppWindow(url)
	fmt.Fprintf(os.Stderr, "WireTire GUI bridge active on 127.0.0.1 (%s)\n", bridge.Addr())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	return nil
}

func openLinuxAppWindow(url string) {
	for _, browser := range []string{"chromium", "chromium-browser", "google-chrome", "brave-browser"} {
		if bin, err := exec.LookPath(browser); err == nil {
			_ = exec.Command(bin, "--app="+url, "--window-size=980,680").Start()
			return
		}
	}
	if xdg, err := exec.LookPath("xdg-open"); err == nil {
		_ = exec.Command(xdg, url).Start()
	}
}
