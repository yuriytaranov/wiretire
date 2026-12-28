package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"wiretire/internal/buildinfo"
	"wiretire/internal/sysvpn"
)

var version = buildinfo.Version

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	socketPath := flag.String("socket", "/run/wiretire/syshelper.sock", "Unix domain socket path for narrow typed IPC")
	allowedUID := flag.Uint("allowed-uid", uint(os.Getuid()), "local UID authorized to call helper (verified via SO_PEERCRED)")
	allowedGroup := flag.String("allowed-group", "", "optional Unix group name whose members are also authorized via SO_PEERCRED (e.g. wiretire)")
	dnsMode := flag.String("dns-mode", "auto", "Linux DNS backend mode: auto|systemd-resolved|resolvconf")
	resolvConf := flag.String("resolv-conf", "/etc/resolv.conf", "resolv.conf path inspected/managed by helper (NEVER accepted via IPC)")
	stateFile := flag.String("state-file", "", "persisted helper state file path (defaults to <socket>.state.json)")
	allowedEntries := flag.String("allowed-entries", "", "optional comma-separated startup allowlist of entry IPv4 addresses")
	fwmark := flag.Uint("fwmark", uint(sysvpn.DefaultFWMark), "kernel SO_MARK applied to WireTire underlay sockets")
	routeTable := flag.Int("route-table", sysvpn.DefaultRouteTable, "dedicated Linux policy routing table ID")
	rulePrio := flag.Int("rule-prio", sysvpn.DefaultRulePrio, "dedicated Linux ip rule priority")
	tunName := flag.String("tun-name", sysvpn.DefaultTUNName, "owned Linux TUN interface name")
	nftTable := flag.String("nft-table", sysvpn.DefaultNFTTable, "owned nftables inet table name")
	crashAfter := flag.String("crash-after", "", "test-only fault injection: exit(99) immediately after stage (killswitch|tun|routes|dns|replace)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("wiretire-syshelper %s\n", version)
		return
	}

	var entries []string
	if strings.TrimSpace(*allowedEntries) != "" {
		var err error
		entries, err = sysvpn.ValidateEntryIPs(strings.Split(*allowedEntries, ","))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid --allowed-entries: %v\n", err)
			os.Exit(2)
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	srv, err := sysvpn.StartHelperServer(sysvpn.HelperOptions{
		SocketPath:     *socketPath,
		AllowedUID:     uint32(*allowedUID),
		AllowedGroup:   *allowedGroup,
		DNSMode:        sysvpn.DNSMode(*dnsMode),
		ResolvConfPath: *resolvConf,
		StateFilePath:  *stateFile,
		StartupEntries: entries,
		FWMark:         uint32(*fwmark),
		RouteTable:     *routeTable,
		RulePrio:       *rulePrio,
		TUNName:        *tunName,
		NFTTable:       *nftTable,
		CrashAfter:     *crashAfter,
		Logger:         logger,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: start wiretire-syshelper: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "wiretire-syshelper listening on %s (pid=%d allowed_uid=%d allowed_group=%q dns_mode=%s resolv=%s nft=inet:%s table=%d)\n",
		*socketPath, os.Getpid(), *allowedUID, *allowedGroup, *dnsMode, *resolvConf, *nftTable, *routeTable)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	_ = srv.Close()
	fmt.Fprintf(os.Stderr, "wiretire-syshelper stopped cleanly\n")
}
