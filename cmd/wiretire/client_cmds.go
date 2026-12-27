package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/clientcore"
	"wiretire/internal/clientipc"
	"wiretire/internal/control"
	"wiretire/internal/desktopsvc"
)

func runTopology(args []string) {
	if len(args) > 0 && args[0] == "check" {
		fs := flag.NewFlagSet("topology check", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
		from := fs.String("from", "", "source node_id")
		to := fs.String("to", "", "destination node_id")
		chStr := fs.String("channel", "udp", "channel: udp|control")
		port := fs.Uint("port", 0, "optional target UDP port (0 = auto/route port)")
		routeID := fs.String("route", "", "optional route_id to resolve actual hop port")
		rev := fs.Uint64("revision", 0, "optional route revision")
		jsonOut := fs.Bool("json", false, "JSON output")
		_ = fs.Parse(args[1:])
		if *cfgDir == "" || *from == "" || *to == "" {
			die("--config-dir, --from, and --to are required")
		}
		pbCh := pb.ObservationChannel_OBSERVATION_CHANNEL_UDP
		switch strings.ToLower(*chStr) {
		case "udp":
			pbCh = pb.ObservationChannel_OBSERVATION_CHANNEL_UDP
		case "control":
			pbCh = pb.ObservationChannel_OBSERVATION_CHANNEL_CONTROL
		default:
			die("--channel must be udp or control")
		}
		cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := pb.NewTopologyServiceClient(cc).CheckEdge(ctx, &pb.CheckEdgeRequest{
			SourceNodeId:      *from,
			DestinationNodeId: *to,
			Channel:           pbCh,
			TargetPort:        uint32(*port),
			RouteId:           *routeID,
			Revision:          *rev,
		})
		if err != nil {
			die("CheckEdge: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(resp.GetObservation())
			return
		}
		o := resp.GetObservation()
		fmt.Printf("%s -> %s [%s %s] result=%s uni_confirmed=%v rtt=%.2fms reason=%s detail=%q\n",
			o.GetSource(), o.GetDestination(), o.GetChannel(), o.GetTargetEndpoint(),
			o.GetResult(), o.GetUnidirectionalConfirmed(), o.GetRttMs(), o.GetReason(), o.GetDetail())
		return
	}

	fs := flag.NewFlagSet("topology", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
	from := fs.String("from", "", "filter observations by source node_id")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	if *cfgDir == "" {
		die("--config-dir is required")
	}
	cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
	if err != nil {
		die("connect: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := pb.NewTopologyServiceClient(cc).GetGraph(ctx, &pb.GetGraphRequest{FromNodeId: *from})
	if err != nil {
		die("GetGraph: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		return
	}
	fmt.Printf("Topology snapshot (source_node=%s rev=%d stale=%v, nodes=%d, observations=%d):\n",
		resp.GetMeta().GetSourceNodeId(), resp.GetMeta().GetConfigRevision(), resp.GetMeta().GetStale(),
		len(resp.GetNodes()), len(resp.GetObservations()))
	for _, o := range resp.GetObservations() {
		obsTime := ""
		if o.GetObservedAtUnixNs() > 0 {
			obsTime = time.Unix(0, o.GetObservedAtUnixNs()).UTC().Format(time.RFC3339)
		}
		fmt.Printf("  %s -> %s  channel=%-7s ep=%-22s result=%-12s uni=%-5v rtt=%.2fms at=%s detail=%q\n",
			o.GetSource(), o.GetDestination(),
			strings.TrimPrefix(o.GetChannel().String(), "OBSERVATION_CHANNEL_"),
			o.GetTargetEndpoint(),
			strings.TrimPrefix(o.GetResult().String(), "OBSERVATION_RESULT_"),
			o.GetUnidirectionalConfirmed(), o.GetRttMs(), obsTime, o.GetDetail())
	}
}

func runRouteCheck(rest []string) {
	fs := flag.NewFlagSet("route check", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint")
	routeID := fs.String("id", "", "route_id or name")
	rev := fs.Uint64("revision", 0, "optional revision (0 = active/latest)")
	jsonOut := fs.Bool("json", false, "JSON output")
	posRoute, flagArgs := splitOptionalPositional(rest)
	_ = fs.Parse(flagArgs)
	ref := *routeID
	if ref == "" {
		ref = posRoute
	}
	if *cfgDir == "" || ref == "" {
		die("--config-dir and --id (or positional route) are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Use temporary non-autostart core to perform multi-layer route check (control + directed UDP + AWG).
	core, err := clientcore.Open(clientcore.Options{
		ConfigDir:        *cfgDir,
		EndpointOverride: *endpoint,
		SkipAutostart:    true,
	})
	if err != nil {
		die("open client core: %v", err)
	}
	defer core.Shutdown(ctx)

	res, err := core.CheckRoute(ctx, ref, *rev)
	if err != nil {
		die("route check: %v", err)
	}
	// If daemon is running, overlay live AWG status from daemon!
	ipcCli := clientipc.NewClient(*cfgDir)
	if ipcCli.Ping(ctx) {
		if st, serr := ipcCli.Status(ctx); serr == nil {
			for _, rs := range st.Routes {
				if rs.RouteID == res.RouteID {
					if rs.VPNState == clientcore.VPNConnected {
						res.AWGResult = "available"
						res.AWGDetail = "live daemon AWG tunnel verified"
						res.VerifiedExit = rs.VerifiedExit
					} else if rs.VPNState == clientcore.VPNRetrying || rs.VPNState == clientcore.VPNError {
						res.AWGResult = "unreachable"
						res.AWGDetail = rs.LastError
					}
					break
				}
			}
		}
	}

	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(res)
		return
	}
	fmt.Printf("Route %s (%q) rev=%d path=%v -> exit=%s\n", res.RouteID, res.RouteName, res.Revision, res.Relays, res.ExitID)
	for _, h := range res.Hops {
		fmt.Printf("  hop %s -> %s:\n", h.From, h.To)
		fmt.Printf("    control: %-11s rtt=%.2fms (%s)\n", h.ControlResult, h.ControlRTTMs, h.ControlDetail)
		fmt.Printf("    udp:     %-11s ep=%s uni_confirmed=%v rtt=%.2fms reason=%s (%s)\n",
			h.UDPResult, h.UDPEndpoint, h.UDPUnidirectionalProof, h.UDPRTTMs, h.UDPReason, h.UDPDetail)
	}
	fmt.Printf("  awg end-to-end: %s (%s)\n", res.AWGResult, res.AWGDetail)
}

func runDaemon(args []string) {
	if len(args) > 0 && args[0] == "stop" {
		fs := flag.NewFlagSet("daemon stop", flag.ExitOnError)
		modeStr := fs.String("mode", "user", "service mode: user|system")
		cfgDir := fs.String("config-dir", "", "client profile directory")
		ipcSock := fs.String("socket", "", "explicit IPC socket/pipe address")
		_ = fs.Parse(args[1:])
		mode := desktopsvc.NormalizeMode(*modeStr)
		dir := strings.TrimSpace(*cfgDir)
		if dir == "" {
			if mode == desktopsvc.ServiceModeSystem {
				dir = desktopsvc.DefaultConfigDir(mode)
			} else {
				dir = defaultConfigDir()
			}
		}
		ep, _ := clientipc.ResolveEndpoint(string(mode), dir, *ipcSock)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cli := clientipc.NewClientAt(ep)
		if !cli.Ping(ctx) {
			fmt.Println("Daemon is not running")
			return
		}
		if err := cli.Shutdown(ctx); err != nil {
			die("daemon stop: %v", err)
		}
		for i := 0; i < 30; i++ {
			if !cli.Ping(ctx) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		fmt.Println("Daemon stopped")
		return
	}

	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	modeStr := fs.String("mode", "user", "service mode: user|system")
	cfgDir := fs.String("config-dir", "", "client profile directory")
	ipcSock := fs.String("socket", "", "optional override IPC Unix socket or Windows Named Pipe")
	allowedGroup := fs.String("allowed-group", "", "optional Unix group granted access to system IPC socket")
	endpoint := fs.String("endpoint", "", "optional override control endpoint")
	allowedEntries := fs.String("allowed-entries", "", "comma-separated allowed remote entry IPs/hosts (M07.4)")
	sysHelperSock := fs.String("sys-helper-socket", defaultSysHelperSocket(), "optional wiretire-syshelper Unix socket path for Linux System VPN (M09)")
	crashAfter := fs.String("crash-after", "", "test-only fault injection: exit(98) after stage (killswitch|tun|routes|dns|replace)")
	healthInterval := fs.Duration("health-interval", 3*time.Second, "in-tunnel AWG health check interval")
	_ = fs.Parse(args)

	mode := desktopsvc.NormalizeMode(*modeStr)
	dir := strings.TrimSpace(*cfgDir)
	if dir == "" {
		if mode == desktopsvc.ServiceModeSystem {
			dir = desktopsvc.DefaultConfigDir(mode)
		} else {
			dir = defaultConfigDir()
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	err := desktopsvc.RunService(desktopsvc.Options{
		Mode:                 mode,
		ConfigDir:            dir,
		IPCEndpoint:          *ipcSock,
		AllowedGroup:         *allowedGroup,
		EndpointOverride:     *endpoint,
		AllowedRemoteEntries: parseCSV(*allowedEntries),
		SysHelperSocket:      *sysHelperSock,
		CrashAfterStage:      *crashAfter,
		HealthCheckInterval:  *healthInterval,
		Logger:               logger,
	})
	if err != nil {
		die("wiretire daemon: %v", err)
	}
}

func runService(args []string) {
	if len(args) == 0 {
		die("usage: wiretire service <install|ensure|uninstall|start|stop|restart|status> [--mode auto|system|user] [--config-dir <dir>] [--json]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("service "+action, flag.ExitOnError)
	modeStr := fs.String("mode", "auto", "service mode: auto|system|user (auto = system if privileged, else user)")
	cfgDir := fs.String("config-dir", "", "optional override profile directory")
	exePath := fs.String("exe", "", "optional path to wiretire binary")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args[1:])

	mode := desktopsvc.NormalizeMode(*modeStr)
	switch action {
	case "install":
		if strings.EqualFold(strings.TrimSpace(*modeStr), "auto") || strings.TrimSpace(*modeStr) == "" {
			st, err := desktopsvc.InstallAutoOSService(*exePath, *cfgDir)
			if err != nil {
				die("service install (auto -> %s): %v", mode, err)
			}
			if *jsonOut {
				_ = json.NewEncoder(os.Stdout).Encode(st)
				return
			}
			fmt.Printf("Installed and started WireTire %s service (%s) -> IPC %s\n", st.Mode, st.ServiceName, st.IPCEndpoint)
			return
		}
		if err := desktopsvc.InstallOSService(mode, *exePath, *cfgDir); err != nil {
			die("service install (%s): %v", mode, err)
		}
		st := desktopsvc.QueryOSServiceStatus(mode, *cfgDir)
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		fmt.Printf("Installed and started WireTire %s service (%s) -> IPC %s\n", mode, st.ServiceName, st.IPCEndpoint)
	case "ensure":
		st, err := desktopsvc.EnsureAutoOSService(*exePath, *cfgDir)
		if err != nil {
			die("service ensure: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		fmt.Printf("WireTire %s service ready (%s) -> IPC %s\n", st.Mode, st.ServiceName, st.IPCEndpoint)
	case "uninstall":
		if err := desktopsvc.UninstallOSService(mode); err != nil {
			die("service uninstall (%s): %v", mode, err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"ok": true, "mode": mode})
			return
		}
		fmt.Printf("Uninstalled WireTire %s service\n", mode)
	case "start", "stop", "restart":
		if err := desktopsvc.ControlOSService(action, mode); err != nil {
			die("service %s (%s): %v", action, mode, err)
		}
		st := desktopsvc.QueryOSServiceStatus(mode, *cfgDir)
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		fmt.Printf("Service %s (%s): running=%v ipc_ready=%v (%s)\n", st.ServiceName, mode, st.Running, st.IPCReady, st.IPCEndpoint)
	case "status":
		st := desktopsvc.QueryOSServiceStatus(mode, *cfgDir)
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
			return
		}
		fmt.Printf("OS=%s mode=%s service=%s installed=%v running=%v ipc_ready=%v ipc=%s detail=%q\n",
			st.OS, st.Mode, st.ServiceName, st.Installed, st.Running, st.IPCReady, st.IPCEndpoint, st.Detail)
	case "firewall-setup", "postinstall-msi":
		if err := desktopsvc.ConfigureInstallerHostSetup(*exePath); err != nil {
			die("service %s: %v", action, err)
		}
	case "firewall-cleanup", "preuninstall-msi":
		if err := desktopsvc.CleanupInstallerHostSetup(); err != nil {
			die("service %s: %v", action, err)
		}
	default:
		die("unknown service action %q (expected install|ensure|uninstall|start|stop|restart|status)", action)
	}
}

func ensureDaemonRunning(ctx context.Context, cfgDir, endpoint, allowedEntries, sysHelperSock string) (*clientipc.Client, error) {
	cli := clientipc.NewClient(cfgDir)
	if cli.Ping(ctx) {
		return cli, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable: %w", err)
	}
	cmdArgs := []string{"daemon", "--config-dir", cfgDir}
	if endpoint != "" {
		cmdArgs = append(cmdArgs, "--endpoint", endpoint)
	}
	if allowedEntries != "" {
		cmdArgs = append(cmdArgs, "--allowed-entries", allowedEntries)
	}
	if sysHelperSock != "" {
		cmdArgs = append(cmdArgs, "--sys-helper-socket", sysHelperSock)
	}
	logPath := filepath.Join(cfgDir, "daemon.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open daemon log: %w", err)
	}
	cmd := exec.Command(exe, cmdArgs...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	configureDetachedProcess(cmd)
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("spawn wiretire daemon: %w", err)
	}
	_ = logFile.Close()
	_ = cmd.Process.Release()

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Ping(ctx) {
			return cli, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("daemon did not become ready on %s (see %s)", clientipc.SocketPath(cfgDir), logPath)
}

func runConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	endpoint := fs.String("endpoint", "", "optional override control endpoint")
	routeRef := fs.String("route", "", "route_id or route name")
	rev := fs.Uint64("revision", 0, "optional revision to pin (0 = saved pinned or active)")
	socksPort := fs.Uint("socks", 0, "run route as local loopback SOCKS5 on 127.0.0.1:<port>")
	socksAuto := fs.Bool("socks-auto", false, "run route as local SOCKS5 reusing saved port or assigning default >=23480")
	systemMode := fs.Bool("system", false, "run route as Linux system VPN via wiretire-syshelper (M09)")
	replaceMode := fs.Bool("replace", false, "explicitly replace an already-active system VPN route")
	sysHelperSock := fs.String("sys-helper-socket", defaultSysHelperSocket(), "optional wiretire-syshelper Unix socket path")
	verifyURL := fs.String("verify-url", "", "optional controlled HTTP URL inside tunnel to verify exit egress IP")
	verifyDNS := fs.String("verify-dns", "", "optional hostname to resolve via tunnel DNS during verification")
	autostart := fs.Bool("autostart", false, "enable autostart for this route on daemon startup")
	setAutostart := false
	allowedEntries := fs.String("allowed-entries", "", "comma-separated allowed remote entry IPs/hosts (M07.4)")
	jsonOut := fs.Bool("json", false, "JSON output")

	posRoute, flagArgs := splitOptionalPositional(args)
	_ = fs.Parse(flagArgs)
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "autostart" {
			setAutostart = true
		}
	})

	ref := *routeRef
	if ref == "" {
		ref = posRoute
	}
	if *cfgDir == "" || ref == "" {
		die("usage: wiretire connect [route] --config-dir <dir> [--route <id|name>] [--system [--replace]] [--socks <port>] [--revision <n>] [--autostart] [--json]")
	}
	if *systemMode && (*socksPort > 0 || *socksAuto) {
		die("cannot combine --system and --socks on the same connect command")
	}

	var mode clientcore.RunMode
	if *systemMode {
		mode = clientcore.ModeSystem
	} else if *socksPort > 0 || *socksAuto {
		mode = clientcore.ModeSOCKS5
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cli, err := ensureDaemonRunning(ctx, *cfgDir, *endpoint, *allowedEntries, *sysHelperSock)
	if err != nil {
		die("%v", err)
	}

	req := clientcore.ConnectRequest{
		RouteRef:      ref,
		Revision:      *rev,
		Mode:          mode,
		SocksPort:     uint16(*socksPort),
		Replace:       *replaceMode,
		VerifyURL:     *verifyURL,
		VerifyDNSName: *verifyDNS,
		WaitTimeout:   8 * time.Second,
	}
	if setAutostart {
		v := *autostart
		req.Autostart = &v
	}

	snap, err := cli.Connect(ctx, req)
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(snap)
		if err != nil {
			if strings.Contains(err.Error(), "LOCAL_PORT_IN_USE") || strings.Contains(err.Error(), "SYSTEM_VPN_ALREADY_ACTIVE") {
				os.Exit(ExitBindingConflict)
			}
			os.Exit(ExitError)
		}
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "LOCAL_PORT_IN_USE") || strings.Contains(err.Error(), "SYSTEM_VPN_ALREADY_ACTIVE") {
			fmt.Fprintf(os.Stderr, "error: connect %s: %v\n", ref, err)
			os.Exit(ExitBindingConflict)
		}
		die("connect %s: %v", ref, err)
	}
	fmt.Printf("Route %s (%q) rev=%d mode=%s state=%s socks=%s entry=%s tun=%s exit=%s\n",
		snap.RouteID, snap.RouteName, snap.PinnedRevision, snap.Mode, snap.VPNState,
		snap.SocksAddr, snap.EntryEndpoint, snap.TunnelAddress, snap.ExitID)
}

func runDisconnect(args []string) {
	fs := flag.NewFlagSet("disconnect", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	routeRef := fs.String("route", "", "route_id or route name")
	jsonOut := fs.Bool("json", false, "JSON output")
	posRoute, flagArgs := splitOptionalPositional(args)
	_ = fs.Parse(flagArgs)
	ref := *routeRef
	if ref == "" {
		ref = posRoute
	}
	if *cfgDir == "" || ref == "" {
		die("usage: wiretire disconnect [route] --config-dir <dir> [--route <id|name>] [--json]")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cli := clientipc.NewClient(*cfgDir)
	if !cli.Ping(ctx) {
		die("daemon is not running for %s", *cfgDir)
	}
	snap, err := cli.Disconnect(ctx, ref)
	if err != nil {
		die("disconnect %s: %v", ref, err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(snap)
		return
	}
	fmt.Printf("Disconnected route %s (state=%s, preserved_socks_port=%d)\n", snap.RouteID, snap.VPNState, snap.SocksPort)
}

func runAutostart(args []string) {
	fs := flag.NewFlagSet("autostart", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	routeRef := fs.String("route", "", "route_id or route name")
	enabled := fs.Bool("enabled", true, "enable or disable autostart")
	jsonOut := fs.Bool("json", false, "JSON output")
	posRoute, flagArgs := splitOptionalPositional(args)
	_ = fs.Parse(flagArgs)
	ref := *routeRef
	if ref == "" {
		ref = posRoute
	}
	if *cfgDir == "" || ref == "" {
		die("usage: wiretire autostart [route] --config-dir <dir> --enabled=<true|false>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cli := clientipc.NewClient(*cfgDir)
	if cli.Ping(ctx) {
		b, err := cli.SetAutostart(ctx, ref, *enabled)
		if err != nil {
			die("autostart: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(b)
			return
		}
		fmt.Printf("Route %s autostart=%v (saved_socks_port=%d)\n", b.RouteID, b.Autostart, b.SocksPort)
		return
	}
	core, err := clientcore.Open(clientcore.Options{ConfigDir: *cfgDir, SkipAutostart: true})
	if err != nil {
		die("open core: %v", err)
	}
	defer core.Shutdown(ctx)
	b, err := core.SetAutostart(ctx, ref, *enabled)
	if err != nil {
		die("autostart: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(b)
		return
	}
	fmt.Printf("Route %s autostart=%v (saved_socks_port=%d)\n", b.RouteID, b.Autostart, b.SocksPort)
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	endpoint := fs.String("endpoint", "", "optional override control endpoint")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	if *cfgDir == "" {
		die("--config-dir is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var snap clientcore.CoreSnapshot
	cli := clientipc.NewClient(*cfgDir)
	if cli.Ping(ctx) {
		var err error
		snap, err = cli.Status(ctx)
		if err != nil {
			die("daemon status: %v", err)
		}
	} else {
		core, err := clientcore.Open(clientcore.Options{
			ConfigDir:        *cfgDir,
			EndpointOverride: *endpoint,
			SkipAutostart:    true,
		})
		if err != nil {
			die("open client core: %v", err)
		}
		snap = core.Status()
		_ = core.Shutdown(ctx)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snap)
		return
	}
	fmt.Printf("Device:  %s (user=%s network=%s)\n", snap.DeviceID, snap.UserID, snap.NetworkID)
	fmt.Printf("Control: %s (endpoint=%s rev=%d at=%s)\n",
		snap.ControlState, snap.ControlEndpoint, snap.ConfigRevision, snap.ControlObservedAt.Format(time.RFC3339))
	if snap.ControlLastError != "" {
		fmt.Printf("  control_error: %s\n", snap.ControlLastError)
	}
	if snap.HumanSummary != "" || snap.KillSwitchActive || snap.SystemVPNRouteID != "" {
		fmt.Printf("System:  %s (route=%s kill_switch=%v blocked=%v reason=%q stage=%s underlay=%s)\n",
			snap.HumanSummary, snap.SystemVPNRouteID, snap.KillSwitchActive, snap.TrafficBlocked, snap.BlockReason, snap.ProtectionBoundary, snap.UnderlayInterface)
	}
	for _, r := range snap.Routes {
		fmt.Printf("  route %-12s name=%-14q rev=%d/%d mode=%-6s desired=%-9s actual=%-10s blocked=%-5v socks=%-15s auto=%-5v exit=%s (%s)\n",
			r.RouteID, r.RouteName, r.PinnedRevision, r.ActiveRevision, r.Mode, r.DesiredState, r.ActualState, r.TrafficBlocked, r.SocksAddr, r.Autostart, r.ExitID, r.HumanSummary)
		if !r.LeaseValidUntil.IsZero() {
			fmt.Printf("    lease: valid_until=%s renewals=%d completed_periods=%d\n",
				r.LeaseValidUntil.Format(time.RFC3339), r.LeaseRenewalCount, r.LeaseCompletedPeriods)
		}
		if r.ProblemEdge != nil {
			fmt.Printf("    problem_edge: %s -> %s (%s %s uni=%v: %s)\n",
				r.ProblemEdge.Source, r.ProblemEdge.Destination, r.ProblemEdge.Channel,
				r.ProblemEdge.Result, r.ProblemEdge.UnidirectionalConfirmed, r.ProblemEdge.Detail)
		}
		if r.LastError != "" {
			fmt.Printf("    last_error: [%s] %s\n", r.LastErrorReason, r.LastError)
		}
	}
}

func runWatch(args []string) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	count := fs.Int("count", 0, "stop after receiving N snapshots (0 = stream until Ctrl+C)")
	_ = fs.Parse(args)
	if *cfgDir == "" {
		die("--config-dir is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cli := clientipc.NewClient(*cfgDir)
	if !cli.Ping(ctx) {
		die("daemon is not running for %s (start via wiretire daemon or wiretire connect)", *cfgDir)
	}
	enc := json.NewEncoder(os.Stdout)
	seen := 0
	if err := cli.Watch(ctx, func(snap clientcore.CoreSnapshot) bool {
		_ = enc.Encode(snap)
		seen++
		if *count > 0 && seen >= *count {
			return false
		}
		return true
	}); err != nil && ctx.Err() == nil {
		die("watch: %v", err)
	}
}

func splitOptionalPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}
