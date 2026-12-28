package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"wiretire/internal/buildinfo"
	"wiretire/internal/clientcore"
	"wiretire/internal/clientipc"
	"wiretire/internal/desktopsvc"
)

var ctlVersion = buildinfo.Version

type targetOpts struct {
	socket    string
	mode      string // "auto" | "system" | "user"
	configDir string
	jsonOut   bool
}

func main() {
	tOpts, rest := extractGlobalFlags(os.Args[1:])
	if len(rest) == 0 {
		rest = []string{"status"}
	}

	switch rest[0] {
	case "-h", "--help", "help":
		printCtlUsage()
		return
	case "-v", "--version", "version":
		fmt.Printf("wiretirectl %s\n", ctlVersion)
		return
	case "ping":
		runCtlPing(tOpts)
	case "status":
		runCtlStatus(tOpts, rest[1:])
	case "routes":
		runCtlRoutes(tOpts)
	case "watch":
		runCtlWatch(tOpts)
	case "connect", "up":
		runCtlConnect(tOpts, rest[1:])
	case "disconnect", "down":
		runCtlDisconnect(tOpts, rest[1:])
	case "autostart":
		runCtlAutostart(tOpts, rest[1:])
	case "check":
		runCtlCheck(tOpts, rest[1:])
	case "enroll":
		runCtlEnroll(tOpts, rest[1:])
	case "unit", "systemd", "service":
		runCtlUnit(tOpts, rest[1:])
	default:
		ctlDie("unknown command %q (run 'wiretirectl --help')", rest[0])
	}
}

func extractGlobalFlags(args []string) (targetOpts, []string) {
	opts := targetOpts{mode: "auto"}
	var rem []string
	seenSubcmd := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !seenSubcmd && a == "--system":
			opts.mode = "system"
		case !seenSubcmd && a == "--user":
			opts.mode = "user"
		case a == "--unit-system" || (seenSubcmd && rem[0] == "unit" && a == "--system") || (seenSubcmd && rem[0] == "systemd" && a == "--system") || (seenSubcmd && rem[0] == "service" && a == "--system"):
			opts.mode = "system"
		case a == "--unit-user" || (seenSubcmd && rem[0] == "unit" && a == "--user") || (seenSubcmd && rem[0] == "systemd" && a == "--user") || (seenSubcmd && rem[0] == "service" && a == "--user"):
			opts.mode = "user"
		case a == "--json":
			opts.jsonOut = true
		case a == "--socket" && i+1 < len(args):
			i++
			opts.socket = args[i]
		case strings.HasPrefix(a, "--socket="):
			opts.socket = strings.TrimPrefix(a, "--socket=")
		case a == "--config-dir" && i+1 < len(args):
			i++
			opts.configDir = args[i]
		case strings.HasPrefix(a, "--config-dir="):
			opts.configDir = strings.TrimPrefix(a, "--config-dir=")
		default:
			if !strings.HasPrefix(a, "-") {
				seenSubcmd = true
			}
			rem = append(rem, a)
		}
	}
	return opts, rem
}

func resolveClient(opts targetOpts) (*clientipc.Client, string, string) {
	cfgDir := opts.configDir
	if cfgDir == "" {
		if opts.mode == "system" {
			cfgDir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeSystem)
		} else {
			cfgDir = desktopsvc.DefaultConfigDir(desktopsvc.ServiceModeUser)
		}
	}
	ep, resolvedMode := clientipc.ResolveEndpoint(opts.mode, cfgDir, opts.socket)
	return clientipc.NewClientAt(ep), ep, resolvedMode
}

func runCtlPing(opts targetOpts) {
	cli, ep, mode := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h, err := cli.Health(ctx)
	if err != nil {
		if opts.jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": false, "endpoint": ep, "mode": mode, "error": err.Error()})
		} else {
			fmt.Fprintf(os.Stderr, "wiretirectl: daemon unreachable at %s (%v)\n", ep, err)
		}
		os.Exit(1)
	}
	if opts.jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(h)
		return
	}
	fmt.Printf("OK · endpoint=%s pid=%v enrolled=%v\n", ep, h["pid"], h["enrolled"])
}

func runCtlStatus(opts targetOpts, args []string) {
	refresh := false
	for _, a := range args {
		if a == "--refresh" || a == "-r" {
			refresh = true
		}
	}
	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	path := "/v1/desktop/state"
	if refresh {
		path += "?refresh=1"
	}
	var st desktopsvc.DesktopState
	if err := cli.DoJSON(ctx, http.MethodGet, path, nil, &st); err != nil {
		ctlDie("cannot query service via %s: %v", ep, err)
	}
	if opts.jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return
	}

	fmt.Printf("WireTire Service (%s) · IPC: %s (PID %d)\n", st.ServiceMode, st.IPCEndpoint, st.PID)
	if !st.Enrolled {
		fmt.Println("  Status:  Устройство не подключено к сети (ожидает приглашения)")
		if st.PendingEnrollment != nil {
			fmt.Printf("  Pending: enrollment=%s device=%s fp=%s\n",
				st.PendingEnrollment.EnrollmentID, st.PendingEnrollment.DeviceID, st.PendingEnrollment.PublicKeyFingerprint)
		}
		return
	}
	roleLabel := "пользователь"
	if st.IsOwner {
		roleLabel = "владелец сети"
	}
	fmt.Printf("  Network: %s · Device: %s · User: %s (%s)\n", st.NetworkID, st.DeviceID, st.UserID, roleLabel)
	fmt.Printf("  Control: %s (%s) · System VPN available: %v\n", st.ControlState, st.ControlEndpoint, st.CanSystemVPN)
	if st.SystemVPNRouteID != "" {
		fmt.Printf("  Primary OS VPN: %s (kill-switch=%v, blocked=%v)\n", st.SystemVPNRouteID, st.KillSwitchActive, st.TrafficBlocked)
	}
	if len(st.Routes) == 0 {
		fmt.Println("  Routes:  (нет доступных маршрутов)")
		return
	}
	fmt.Println("  Routes:")
	for _, r := range st.Routes {
		chain := append(append([]string(nil), r.Relays...), r.ExitID)
		modeDesc := string(r.Mode)
		if r.Mode == clientcore.ModeSOCKS5 && r.SocksPort > 0 {
			modeDesc = fmt.Sprintf("socks5 (127.0.0.1:%d)", r.SocksPort)
		} else if r.Mode == clientcore.ModeSystem {
			modeDesc = "system (основной маршрут ОС)"
		}
		autoDesc := ""
		if r.Autostart {
			autoDesc = fmt.Sprintf(" [autostart:%s]", r.AutostartMode)
		}
		fmt.Printf("    - %-14s %-28s state=%-10s path=%s%s\n",
			r.Name+" ("+r.RouteID+")", modeDesc, r.VPNState, strings.Join(chain, " -> "), autoDesc)
		if r.ProblemEdge != nil {
			fmt.Printf("      ! Проблема перехода: %s -> %s (%s)\n", r.ProblemEdge.Source, r.ProblemEdge.Destination, r.ProblemEdge.Reason)
		}
		if r.LastError != "" {
			fmt.Printf("      ! Ошибка: %s\n", r.LastError)
		}
	}
}

func runCtlRoutes(opts targetOpts) {
	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var st desktopsvc.DesktopState
	if err := cli.DoJSON(ctx, http.MethodGet, "/v1/desktop/state", nil, &st); err != nil {
		ctlDie("query routes via %s: %v", ep, err)
	}
	if opts.jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(st.Routes)
		return
	}
	for _, r := range st.Routes {
		chain := append(append([]string(nil), r.Relays...), r.ExitID)
		fmt.Printf("%-16s name=%-16q mode=%-8s state=%-10s socks_port=%-5d autostart=%-5v path=%s\n",
			r.RouteID, r.Name, r.Mode, r.VPNState, r.SocksPort, r.Autostart, strings.Join(chain, "->"))
	}
}

func runCtlWatch(opts targetOpts) {
	cli, ep, _ := resolveClient(opts)
	err := cli.Watch(context.Background(), func(snap clientcore.CoreSnapshot) bool {
		if opts.jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(snap)
		} else {
			fmt.Printf("[%s] control=%s sys_vpn=%q routes=%d summary=%q\n",
				snap.ObservedAt.Format(time.RFC3339), snap.ControlState, snap.SystemVPNRouteID, len(snap.Routes), snap.HumanSummary)
		}
		return true
	})
	if err != nil {
		ctlDie("watch %s: %v", ep, err)
	}
}

func runCtlConnect(opts targetOpts, args []string) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		ctlDie("usage: wiretirectl connect <route> [--system | --socks [port]] [--replace] [--autostart] [--revision N]")
	}
	routeRef := args[0]
	var mode clientcore.RunMode
	var socksPort uint16
	var replace bool
	var autostartSet bool
	var autostartVal bool
	var rev uint64

	for i := 1; i < len(args); i++ {
		switch args[i] {
		case "--system":
			mode = clientcore.ModeSystem
		case "--socks", "--socks5":
			mode = clientcore.ModeSOCKS5
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				p, err := strconv.ParseUint(args[i+1], 10, 16)
				if err != nil {
					ctlDie("invalid SOCKS5 port %q", args[i+1])
				}
				socksPort = uint16(p)
				i++
			}
		case "--replace":
			replace = true
		case "--autostart":
			autostartSet = true
			autostartVal = true
		case "--no-autostart":
			autostartSet = true
			autostartVal = false
		case "--revision":
			if i+1 >= len(args) {
				ctlDie("--revision requires a number")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil {
				ctlDie("invalid revision %q", args[i])
			}
			rev = v
		default:
			ctlDie("unknown connect option %q", args[i])
		}
	}
	if mode == "" {
		mode = clientcore.ModeSOCKS5
	}

	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	req := clientcore.ConnectRequest{
		RouteRef:  routeRef,
		Revision:  rev,
		Mode:      mode,
		SocksPort: socksPort,
		Replace:   replace,
	}
	if autostartSet {
		req.Autostart = &autostartVal
	}
	snap, err := cli.Connect(ctx, req)
	if err != nil {
		ctlDie("connect %q via %s: %v", routeRef, ep, err)
	}
	if opts.jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(snap)
		return
	}
	if snap.Mode == clientcore.ModeSOCKS5 {
		fmt.Printf("Connected %s (%s) as SOCKS5 tunnel interface on 127.0.0.1:%d (state=%s)\n",
			snap.RouteName, snap.RouteID, snap.SocksPort, snap.VPNState)
	} else {
		fmt.Printf("Connected %s (%s) as primary OS System VPN on %s (state=%s)\n",
			snap.RouteName, snap.RouteID, snap.SystemTUN, snap.VPNState)
	}
}

func runCtlDisconnect(opts targetOpts, args []string) {
	if len(args) == 0 {
		ctlDie("usage: wiretirectl disconnect <route>")
	}
	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	snap, err := cli.Disconnect(ctx, args[0])
	if err != nil {
		ctlDie("disconnect %q via %s: %v", args[0], ep, err)
	}
	if opts.jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(snap)
		return
	}
	fmt.Printf("Disconnected %s (state=%s)\n", snap.RouteID, snap.VPNState)
}

func runCtlAutostart(opts targetOpts, args []string) {
	if len(args) < 2 {
		ctlDie("usage: wiretirectl autostart <route> <on|off> [--system | --socks [port]]")
	}
	routeRef := args[0]
	var enabled bool
	switch strings.ToLower(args[1]) {
	case "on", "true", "1", "enable", "enabled":
		enabled = true
	case "off", "false", "0", "disable", "disabled":
		enabled = false
	default:
		ctlDie("expected on|off, got %q", args[1])
	}

	var autoMode clientcore.RunMode
	var socksPort *uint16
	for i := 2; i < len(args); i++ {
		switch args[i] {
		case "--system":
			autoMode = clientcore.ModeSystem
		case "--socks", "--socks5":
			autoMode = clientcore.ModeSOCKS5
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				p, err := strconv.ParseUint(args[i+1], 10, 16)
				if err != nil {
					ctlDie("invalid SOCKS5 port %q", args[i+1])
				}
				pv := uint16(p)
				socksPort = &pv
				i++
			}
		default:
			ctlDie("unknown autostart option %q", args[i])
		}
	}

	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	b, err := cli.ConfigureBinding(ctx, routeRef, socksPort, autoMode, &enabled)
	if err != nil {
		ctlDie("configure autostart via %s: %v", ep, err)
	}
	if opts.jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(b)
		return
	}
	fmt.Printf("Route %s autostart=%v (socks_port=%d)\n", b.RouteID, b.Autostart, b.SocksPort)
}

func runCtlCheck(opts targetOpts, args []string) {
	if len(args) == 0 {
		ctlDie("usage: wiretirectl check <route>")
	}
	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	res, err := cli.CheckRoute(ctx, args[0], 0)
	if err != nil {
		ctlDie("check route via %s: %v", ep, err)
	}
	if opts.jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(res)
		return
	}
	fmt.Printf("Route %s (%s) rev=%d exit=%s awg=%s:\n", res.RouteName, res.RouteID, res.Revision, res.ExitID, res.AWGResult)
	for _, h := range res.Hops {
		fmt.Printf("  %s -> %s  control=%s (%.1fms)  udp=%s (%.1fms) %s\n",
			h.From, h.To, h.ControlResult, h.ControlRTTMs, h.UDPResult, h.UDPRTTMs, h.UDPReason)
	}
}

func runCtlEnroll(opts targetOpts, args []string) {
	if len(args) == 0 {
		ctlDie("usage: wiretirectl enroll <preview|submit|complete> ...")
	}
	cli, ep, _ := resolveClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	switch args[0] {
	case "preview":
		fs := flag.NewFlagSet("enroll preview", flag.ExitOnError)
		invite := fs.String("invite", "", "invite URI")
		_ = fs.Parse(args[1:])
		if *invite == "" && fs.NArg() > 0 {
			*invite = fs.Arg(0)
		}
		var out map[string]any
		if err := cli.DoJSON(ctx, http.MethodPost, "/v1/desktop/enroll/preview", map[string]string{"invite_uri": *invite}, &out); err != nil {
			ctlDie("enroll preview (%s): %v", ep, err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
	case "submit":
		fs := flag.NewFlagSet("enroll submit", flag.ExitOnError)
		invite := fs.String("invite", "", "invite URI")
		device := fs.String("device", "", "device ID")
		_ = fs.Parse(args[1:])
		var out map[string]any
		if err := cli.DoJSON(ctx, http.MethodPost, "/v1/desktop/enroll/submit", map[string]string{"invite_uri": *invite, "device_id": *device}, &out); err != nil {
			ctlDie("enroll submit (%s): %v", ep, err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
	case "complete":
		var out map[string]any
		if err := cli.DoJSON(ctx, http.MethodPost, "/v1/desktop/enroll/complete", map[string]any{}, &out); err != nil {
			ctlDie("enroll complete (%s): %v", ep, err)
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
	default:
		ctlDie("unknown enroll subcommand %q (expected preview|submit|complete)", args[0])
	}
}

// --- systemd / OS Service Unit Management ---

func runCtlUnit(opts targetOpts, args []string) {
	action := "status"
	if len(args) > 0 {
		action = strings.ToLower(strings.TrimSpace(args[0]))
	}
	mode := desktopsvc.ServiceModeSystem
	if opts.mode == "user" {
		mode = desktopsvc.ServiceModeUser
	} else if opts.mode == "auto" {
		// On Linux/macOS, default to system unit if installed or running as root, otherwise user unit.
		sysSt := desktopsvc.QueryOSServiceStatus(desktopsvc.ServiceModeSystem, "")
		if !sysSt.Installed && !sysSt.Running && os.Geteuid() != 0 {
			usrSt := desktopsvc.QueryOSServiceStatus(desktopsvc.ServiceModeUser, opts.configDir)
			if usrSt.Installed || usrSt.Running {
				mode = desktopsvc.ServiceModeUser
			}
		}
	}

	switch action {
	case "status":
		sysSt := desktopsvc.QueryOSServiceStatus(desktopsvc.ServiceModeSystem, "")
		usrSt := desktopsvc.QueryOSServiceStatus(desktopsvc.ServiceModeUser, opts.configDir)
		if opts.jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"selected_mode": mode,
				"system":        sysSt,
				"user":          usrSt,
			})
			return
		}
		fmt.Printf("System service (%s): installed=%v running=%v ipc_ready=%v (%s) [%s]\n",
			sysSt.ServiceName, sysSt.Installed, sysSt.Running, sysSt.IPCReady, sysSt.IPCEndpoint, sysSt.Detail)
		fmt.Printf("User service   (%s): installed=%v running=%v ipc_ready=%v (%s) [%s]\n",
			usrSt.ServiceName, usrSt.Installed, usrSt.Running, usrSt.IPCReady, usrSt.IPCEndpoint, usrSt.Detail)
		if runtime.GOOS == "linux" {
			_ = runSystemctlPassthrough(mode, "status", "--no-pager", "-n", "10")
		}

	case "start", "stop", "restart":
		if runtime.GOOS == "linux" {
			if err := runSystemctlAction(mode, action, extractFlagBool(args[1:], "--now")); err != nil {
				ctlDie("%v", err)
			}
		} else {
			if err := desktopsvc.ControlOSService(action, mode); err != nil {
				ctlDie("%v", err)
			}
		}
		st := desktopsvc.QueryOSServiceStatus(mode, opts.configDir)
		if opts.jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		fmt.Printf("%s (%s): running=%v ipc_ready=%v (%s)\n", st.ServiceName, mode, st.Running, st.IPCReady, st.IPCEndpoint)

	case "enable", "disable":
		if runtime.GOOS != "linux" {
			if action == "enable" {
				if err := desktopsvc.InstallOSService(mode, "", opts.configDir); err != nil {
					ctlDie("%v", err)
				}
			} else {
				if err := desktopsvc.UninstallOSService(mode); err != nil {
					ctlDie("%v", err)
				}
			}
			fmt.Printf("%sd WireTire %s service\n", action, mode)
			return
		}
		withNow := true
		for _, a := range args[1:] {
			if a == "--no-now" {
				withNow = false
			}
		}
		if err := runSystemctlAction(mode, action, withNow); err != nil {
			ctlDie("%v", err)
		}
		st := desktopsvc.QueryOSServiceStatus(mode, opts.configDir)
		if opts.jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		fmt.Printf("systemd unit %s (%s): %sd (running=%v, ipc=%s)\n", st.ServiceName, mode, action, st.Running, st.IPCEndpoint)

	case "logs", "journal":
		if runtime.GOOS != "linux" {
			ctlDie("systemd journal logs are supported on Linux (use 'journalctl' on Linux or inspect service log file)")
		}
		follow := extractFlagBool(args[1:], "-f") || extractFlagBool(args[1:], "--follow")
		lines := "50"
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "-n" || args[i] == "--lines" {
				lines = args[i+1]
			}
		}
		jArgs := []string{}
		unit := desktopsvc.LinuxSystemUnit
		if mode == desktopsvc.ServiceModeUser {
			jArgs = append(jArgs, "--user")
			unit = desktopsvc.LinuxUserUnit
		}
		jArgs = append(jArgs, "-u", unit, "-n", lines, "--no-pager")
		if follow {
			jArgs = append(jArgs, "-f")
		}
		cmd := exec.Command("journalctl", jArgs...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			ctlDie("journalctl: %v", err)
		}

	case "install":
		if err := desktopsvc.InstallOSService(mode, "", opts.configDir); err != nil {
			ctlDie("install %s service: %v", mode, err)
		}
		fmt.Printf("Installed and enabled WireTire %s service\n", mode)

	case "uninstall":
		if err := desktopsvc.UninstallOSService(mode); err != nil {
			ctlDie("uninstall %s service: %v", mode, err)
		}
		fmt.Printf("Uninstalled WireTire %s service\n", mode)

	default:
		ctlDie("unknown unit action %q (expected status|start|stop|restart|enable|disable|logs|install|uninstall)", action)
	}
}

func runSystemctlAction(mode desktopsvc.ServiceMode, action string, withNow bool) error {
	var args []string
	unit := desktopsvc.LinuxSystemUnit
	if mode == desktopsvc.ServiceModeUser {
		args = append(args, "--user")
		unit = desktopsvc.LinuxUserUnit
	} else if os.Geteuid() != 0 {
		return errors.New("managing system systemd unit wiretire.service requires root privileges (run with sudo or pass --user)")
	}
	args = append(args, action)
	if (action == "enable" || action == "disable") && withNow {
		args = append(args, "--now")
	}
	args = append(args, unit)
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runSystemctlPassthrough(mode desktopsvc.ServiceMode, extra ...string) error {
	var args []string
	unit := desktopsvc.LinuxSystemUnit
	if mode == desktopsvc.ServiceModeUser {
		args = append(args, "--user")
		unit = desktopsvc.LinuxUserUnit
	}
	args = append(args, extra...)
	args = append(args, unit)
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func extractFlagBool(args []string, flagName string) bool {
	for _, a := range args {
		if a == flagName {
			return true
		}
	}
	return false
}

func printCtlUsage() {
	fmt.Fprintf(os.Stderr, `wiretirectl %s — WireTire Unix-socket client & systemd unit controller

Usage:
  wiretirectl [--system | --user] [--socket <path>] [--json] <command> [args]

Commands (over Unix domain socket):
  status [--refresh]                          Show daemon, role, System VPN, and SOCKS5 status
  routes                                      List available routes and local bindings
  connect <route> [--system | --socks [port]] Connect route as primary OS VPN or local SOCKS5 tunnel
                  [--replace] [--autostart]
  disconnect <route>                          Disconnect active route
  autostart <route> <on|off> [--system|--socks [port]]
                                              Configure route restoration on OS boot
  check <route>                               Diagnose directed hops and AmneziaWG tunnel
  watch                                       Stream live state changes over Unix socket
  enroll <preview|submit|complete>            Enroll device into WireTire network
  ping                                        Verify Unix socket liveness

systemd unit management:
  unit status [--system | --user]             Inspect systemd system & user units and IPC state
  unit start|stop|restart [--system | --user] Start, stop, or restart systemd unit
  unit enable|disable [--system | --user]     Enable or disable autostart on OS boot (--now)
  unit logs [-f] [-n 50] [--system | --user]  Show journalctl logs for the unit
  unit install|uninstall [--system | --user]  Install or remove systemd/launchd service unit
`, ctlVersion)
}

func ctlDie(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "wiretirectl: "+format+"\n", a...)
	os.Exit(1)
}
