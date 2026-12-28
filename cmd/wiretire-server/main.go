package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strings"
	"syscall"
	"time"

	"wiretire/internal/buildinfo"
	"wiretire/internal/control"
	"wiretire/internal/dataplane"
	"wiretire/internal/diag"
	"wiretire/internal/pki"
	"wiretire/internal/relay"
)

var version = buildinfo.Version

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")

	// Standalone M01 UDP relay flags (preserved for M01 compatibility).
	relayListen := flag.String("relay-listen", "", "run standalone UDP relay listening on addr:port")
	relayNext := flag.String("relay-next", "", "fixed next-hop UDP addr:port for standalone relay")
	maxMappings := flag.Int("relay-max-mappings", relay.DefaultMaxMappings, "maximum concurrent relay client mappings")
	idleTimeout := flag.Duration("relay-idle-timeout", relay.DefaultIdleTimeout, "idle timeout for relay mappings")

	// M03/M04 control-plane & Raft cluster flags.
	doInit := flag.Bool("init", false, "initialize a new WireTire network in --data-dir")
	joinAddr := flag.String("join", "", "join an existing WireTire cluster via any member control endpoint host:port")
	inviteFile := flag.String("invite-file", "", "node invite URI file for --join (or stdin)")
	joinPrepareOnly := flag.Bool("join-prepare-only", false, "submit node CSR for --join and exit (for scripted approval tests)")
	dataDir := flag.String("data-dir", "", "server data directory for keys, certificates, and state")
	listenAddr := flag.String("listen", "127.0.0.1:27443", "control-plane gRPC TLS listen address")
	raftListen := flag.String("raft-listen", "", "Raft mTLS TCP listen address (enables HashiCorp Raft cluster mode)")
	raftAddr := flag.String("raft-addr", "", "advertised Raft mTLS TCP address (defaults to --raft-listen)")
	raftHeartbeat := flag.Duration("raft-heartbeat-timeout", 0, "optional Raft heartbeat timeout override (e.g. 1500ms for high-RTT WAN)")
	raftElection := flag.Duration("raft-election-timeout", 0, "optional Raft election timeout override (e.g. 1500ms for high-RTT WAN)")
	raftLease := flag.Duration("raft-lease-timeout", 0, "optional Raft leader lease timeout override (e.g. 800ms for high-RTT WAN)")
	networkID := flag.String("network-id", "", "optional network_id for --init (random if omitted)")
	nodeID := flag.String("node-id", "", "node_id for --init or --join")
	label := flag.String("label", "", "human-readable node label for --init or --join")
	endpoint := flag.String("endpoint", "", "advertised control endpoint host:port (defaults to --listen)")
	bootstrapTTL := flag.Duration("bootstrap-ttl", control.DefaultBootstrapTTL, "bootstrap token TTL for --init")
	bootstrapOut := flag.String("bootstrap-out", "", "optional 0600 file path to write the one-time bootstrap URI")
	doDiag := flag.Bool("diag", false, "print non-secret diagnostics JSON for --data-dir and exit")
	diagBundle := flag.String("diag-bundle", "", "export sanitized .tar.gz server diagnostic archive and exit (M10 T21)")
	diagLogs := flag.String("diag-logs", "", "optional comma-separated server log/crash files to redact into --diag-bundle")
	doCertCheck := flag.Bool("cert-check", false, "check node certificate expiry in --data-dir and exit")
	warnWithin := flag.Duration("warn-within", 7*24*time.Hour, "expiry warning window for --cert-check")
	jsonOut := flag.Bool("json", false, "machine-readable JSON output")

	// M10 disaster-recovery restore flags (new isolated generation from verified snapshot S).
	restoreSnapshot := flag.String("restore-snapshot", "", "restore a brand-new isolated generation from verified BackupBundle JSON into empty --data-dir")
	newGeneration := flag.String("new-generation", "", "new generation_id for --restore-snapshot (must differ from snapshot)")
	ownerOutDir := flag.String("owner-out-dir", "", "directory to write new-generation CA & owner admin credentials on --restore-snapshot")
	revocationReceipts := flag.String("revocation-receipt", "", "optional comma-separated CA-signed off-cluster revocation receipt files")
	requireReauth := flag.Bool("require-reauth", true, "require owner re-authorization for non-revoked pre-snapshot devices")
	startLockdown := flag.Bool("lockdown", true, "start restored cluster in recovery lockdown until owner unlocks")

	// M05 integrated data-plane executor flags (UDP relays + real AmneziaWG Exit TUN).
	enableDataplane := flag.Bool("enable-dataplane", false, "enable integrated UDP relay + optional Exit AWG dataplane executor")
	relayBindIP := flag.String("relay-bind-ip", "0.0.0.0", "IP address to bind managed UDP relay listeners on")
	enableExit := flag.Bool("enable-exit", false, "enable real AmneziaWG Exit TUN interface on this node")
	exitInterface := flag.String("exit-interface", "awg0", "Exit AmneziaWG TUN interface name")
	exitListenPort := flag.Uint("exit-listen-port", 24782, "Exit AmneziaWG UDP listen port")
	exitTunnelCIDR := flag.String("exit-tunnel-cidr", "", "Exit TUN IPv4 CIDR (defaults to 10.99.0.1/16 when --enable-exit is set)")
	exitDNS := flag.String("exit-dns", "auto", "DNS server advertised to clients ('auto' uses Exit TUN IP with built-in DNS forwarder)")
	exitDNSUpstream := flag.String("exit-dns-upstream", "", "optional comma-separated upstream DNS servers for built-in Exit DNS forwarder")
	peerLeaseTTL := flag.Duration("peer-lease-ttl", control.DefaultPeerLeaseTTL, "autonomous VPN peer lease TTL")
	failPrepare := flag.Bool("fail-prepare", false, "fault-injection flag: fail PrepareHop calls on this node")
	metricsFile := flag.String("metrics-file", "", "optional file path to periodically write runtime/metrics + dataplane JSON snapshot")
	metricsInterval := flag.Duration("metrics-interval", 2*time.Second, "interval for writing --metrics-file")

	// M06 directed topology monitoring flags.
	enableMonitoring := flag.Bool("enable-monitoring", true, "enable periodic directed control+UDP link monitoring")
	probeInterval := flag.Duration("probe-interval", 8*time.Second, "directed topology probe sweep interval")
	probeTTL := flag.Duration("probe-ttl", 22*time.Second, "directed observation freshness TTL")
	probeMinGap := flag.Duration("probe-min-gap", 1*time.Second, "minimum per-edge probe cooldown")
	probeBindPort := flag.Uint("probe-bind-port", 27445, "non-echoing UDP probe port (0 = auto)")

	flag.Parse()

	if *showVersion {
		fmt.Printf("wiretire-server %s\n", version)
		return
	}

	if *relayListen != "" {
		if *relayNext == "" {
			fmt.Fprintln(os.Stderr, "error: --relay-next is required when --relay-listen is set")
			os.Exit(2)
		}
		r, err := relay.Start(relay.Config{
			ListenAddr:  *relayListen,
			NextAddr:    *relayNext,
			MaxMappings: *maxMappings,
			IdleTimeout: *idleTimeout,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: start relay: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "wiretire-server relay listening on %s -> %s\n", r.ListenAddr(), r.NextAddr())
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		_ = r.Close()
		st := r.Stats()
		fmt.Fprintf(os.Stderr, "wiretire-server relay stopped: c2n=%d n2c=%d created=%d evicted=%d\n",
			st.PacketsClientToNext, st.PacketsNextToClient, st.TotalMappingsCreated, st.MappingsEvictedIdle)
		return
	}

	if *dataDir == "" {
		fmt.Fprintln(os.Stderr, "error: --data-dir is required for control-plane mode (or use --relay-listen for M01 relay mode)")
		os.Exit(2)
	}

	if *restoreSnapshot != "" {
		ep := *endpoint
		if ep == "" {
			ep = *listenAddr
		}
		ra := *raftAddr
		if ra == "" {
			ra = *raftListen
		}
		var receipts []string
		for _, p := range strings.Split(*revocationReceipts, ",") {
			if p = strings.TrimSpace(p); p != "" {
				receipts = append(receipts, p)
			}
		}
		summary, err := control.InitRestoredServer(control.RestoreClusterOptions{
			SnapshotFile:         *restoreSnapshot,
			RevocationReceipts:   receipts,
			DataDir:              *dataDir,
			OwnerOutDir:          *ownerOutDir,
			NewGenerationID:      *newGeneration,
			NodeID:               *nodeID,
			Label:                *label,
			Endpoints:            splitEndpointsCSV(ep),
			RaftAddr:             ra,
			RequireReauthDevices: *requireReauth,
			StartInLockdown:      *startLockdown,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: restore snapshot failed: %v\n", err)
			os.Exit(1)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(summary)
		} else {
			fmt.Printf("Restored network %s into new generation %s (from rev=%d gen=%s, lockdown=%v, revoked=%v, pending_reauth=%d)\n",
				summary.NetworkID, summary.NewGenerationID, summary.RestoredFromRevision, summary.OldGenerationID,
				summary.RecoveryLockdown, summary.RevokedByReceipts, len(summary.PendingReauthDevices))
		}
		return
	}

	if *diagBundle != "" {
		srv, err := control.NewServer(control.ServerOptions{
			DataDir:          *dataDir,
			RaftListenAddr:   *raftListen,
			EnableMonitoring: false,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: open server for diag bundle: %v\n", err)
			os.Exit(1)
		}
		snap := srv.ExportDiagnostics()
		_ = srv.Stop()
		snapJSON, _ := json.MarshalIndent(snap, "", "  ")
		entries := []diag.Entry{
			{Name: "server/diagnostics.json", Content: append(snapJSON, '\n')},
		}
		for idx, p := range strings.Split(*diagLogs, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if raw, rerr := diag.ReadTailRedacted(p, 256*1024); rerr == nil {
				entries = append(entries, diag.Entry{Name: fmt.Sprintf("logs/server-%d-%s", idx, filepath.Base(p)), Content: raw})
			}
		}
		meta := map[string]any{
			"kind":             "wiretire-server-diagnostics",
			"software_version": version,
			"generated_at_utc": time.Now().UTC().Format(time.RFC3339),
			"node_id":          snap.NodeID,
			"network_id":       snap.NetworkID,
		}
		if err := diag.BuildArchive(*diagBundle, meta, entries); err != nil {
			fmt.Fprintf(os.Stderr, "error: build server diag bundle: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Sanitized server diagnostic archive written to %s\n", *diagBundle)
		return
	}

	if *doInit {
		ep := *endpoint
		if ep == "" {
			ep = *listenAddr
		}
		ra := *raftAddr
		if ra == "" {
			ra = *raftListen
		}
		res, err := control.InitServer(control.InitOptions{
			DataDir:      *dataDir,
			NetworkID:    *networkID,
			NodeID:       *nodeID,
			Label:        *label,
			Endpoints:    splitEndpointsCSV(ep),
			RaftAddr:     ra,
			BootstrapTTL: *bootstrapTTL,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: init failed: %v\n", err)
			os.Exit(1)
		}
		uri, err := res.BootstrapBundle.EncodeManual()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: encode bootstrap bundle: %v\n", err)
			os.Exit(1)
		}
		if *bootstrapOut != "" {
			if err := os.WriteFile(*bootstrapOut, []byte(uri+"\n"), 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "error: write bootstrap bundle file: %v\n", err)
				os.Exit(1)
			}
		}
		if *jsonOut {
			out := map[string]any{
				"network_id":         res.Meta.NetworkID,
				"node_id":            res.Meta.NodeID,
				"endpoint":           res.BootstrapBundle.Endpoint,
				"server_fingerprint": res.BootstrapBundle.ServerFingerprint,
				"expires_at":         res.BootstrapBundle.ExpiresAt,
			}
			if *bootstrapOut == "" {
				out["bootstrap_uri"] = uri
			} else {
				out["bootstrap_file"] = *bootstrapOut
			}
			_ = json.NewEncoder(os.Stdout).Encode(out)
			return
		}
		fmt.Printf("Initialized WireTire network %s (node=%s)\n", res.Meta.NetworkID, res.Meta.NodeID)
		fmt.Printf("Server cert SHA-256 fingerprint: %s\n", res.BootstrapBundle.ServerFingerprint)
		fmt.Printf("Bootstrap expires at:            %s\n", res.BootstrapBundle.ExpiresAt.Format(time.RFC3339))
		if *bootstrapOut != "" {
			fmt.Printf("One-time bootstrap bundle saved (0600): %s\n", *bootstrapOut)
		} else {
			fmt.Printf("One-time bootstrap bundle (QR/manual):\n%s\n", uri)
		}
		return
	}

	if *doCertCheck {
		certPath := filepath.Join(*dataDir, "node.crt")
		if _, err := os.Stat(certPath); os.IsNotExist(err) {
			certPath = filepath.Join(*dataDir, "bootstrap.crt")
		}
		raw, err := os.ReadFile(certPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: read %s: %v\n", certPath, err)
			os.Exit(1)
		}
		st, err := pki.InspectCertPEM(raw, time.Now().UTC(), *warnWithin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: inspect cert: %v\n", err)
			os.Exit(1)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(st)
		} else {
			fmt.Printf("cert=%s kind=%s network=%s node=%s not_after=%s remaining=%s expired=%v expiring_soon=%v\n",
				certPath, st.Kind, st.NetworkID, st.NodeID, st.NotAfter.Format(time.RFC3339), st.Remaining.Round(time.Second), st.Expired, st.ExpiringSoon)
		}
		if st.Expired || st.ExpiringSoon {
			os.Exit(3)
		}
		return
	}

	if *joinAddr != "" {
		ep := *endpoint
		if ep == "" {
			ep = *listenAddr
		}
		ra := *raftAddr
		if ra == "" {
			ra = *raftListen
		}
		if *inviteFile != "" {
			raw, err := os.ReadFile(*inviteFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: read invite file: %v\n", err)
				os.Exit(1)
			}
			inv, err := pki.DecodeInviteBundle(strings.TrimSpace(string(raw)))
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: decode node invite: %v\n", err)
				os.Exit(1)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			pending, completed, err := control.PrepareNodeJoin(ctx, control.NodeJoinPrepareOptions{
				DataDir:         *dataDir,
				JoinEndpoint:    *joinAddr,
				NodeID:          *nodeID,
				Label:           *label,
				Endpoints:       splitEndpointsCSV(ep),
				RaftAddr:        ra,
				Invite:          inv,
				WaitForApproval: !*joinPrepareOnly,
				ApprovalTimeout: 2 * time.Minute,
			})
			cancel()
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: node join enrollment failed: %v\n", err)
				os.Exit(1)
			}
			if *joinPrepareOnly {
				if *jsonOut {
					_ = json.NewEncoder(os.Stdout).Encode(pending)
				} else if pending != nil {
					fmt.Printf("Submitted node CSR: enrollment_id=%s node=%s fingerprint=%s\n",
						pending.EnrollmentID, pending.NodeID, pending.PublicKeyFingerprint)
				} else if completed {
					fmt.Printf("Node %s enrollment already completed\n", *nodeID)
				}
				return
			}
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var dpExec *dataplane.Executor
	var dpIface control.DataplaneExecutor
	if *enableDataplane && !*doDiag {
		dpNodeID := *nodeID
		if dpNodeID == "" {
			if rawMeta, err := os.ReadFile(filepath.Join(*dataDir, "meta.json")); err == nil {
				var m control.NodeMeta
				if json.Unmarshal(rawMeta, &m) == nil {
					dpNodeID = m.NodeID
				}
			}
		}
		var upstreams []string
		for _, u := range strings.Split(*exitDNSUpstream, ",") {
			if u = strings.TrimSpace(u); u != "" {
				upstreams = append(upstreams, u)
			}
		}
		var err error
		dpExec, err = dataplane.Start(dataplane.Options{
			DataDir:          *dataDir,
			NodeID:           dpNodeID,
			RelayBindIP:      *relayBindIP,
			EnableExit:       *enableExit,
			ExitInterface:    *exitInterface,
			ExitListenPort:   uint16(*exitListenPort),
			ExitTunnelCIDR:   *exitTunnelCIDR,
			ExitDNSServer:    *exitDNS,
			ExitDNSUpstreams: upstreams,
			RelayIdleTimeout: *idleTimeout,
			ProbeBindPort:    uint16(*probeBindPort),
			Logger:           logger,
			FailPrepare:      *failPrepare,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: start dataplane executor: %v\n", err)
			os.Exit(1)
		}
		defer dpExec.Close()
		dpIface = dpExec
	}

	srv, err := control.NewServer(control.ServerOptions{
		DataDir:            *dataDir,
		RaftListenAddr:     *raftListen,
		RaftAdvertiseAddr:  *raftAddr,
		HeartbeatTimeout:   *raftHeartbeat,
		ElectionTimeout:    *raftElection,
		LeaderLeaseTimeout: *raftLease,
		Dataplane:          dpIface,
		PeerLeaseTTL:      *peerLeaseTTL,
		EnableMonitoring:  *enableMonitoring,
		ProbeInterval:     *probeInterval,
		ProbeTTL:          *probeTTL,
		ProbeMinGap:       *probeMinGap,
		ProbeBindIP:       *relayBindIP,
		ProbeBindPort:     uint16(*probeBindPort),
		Logger:            logger,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: open server: %v\n", err)
		os.Exit(1)
	}

	if *doDiag {
		diag := srv.ExportDiagnostics()
		_ = srv.Stop()
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(diag)
		return
	}

	addr, err := srv.Start(*listenAddr)
	if err != nil {
		_ = srv.Stop()
		fmt.Fprintf(os.Stderr, "error: start server: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "wiretire-server listening on %s (network=%s node=%s raft=%s dataplane=%v)\n",
		addr, srv.NetworkID(), srv.NodeID(), srv.RaftAddr(), dpExec != nil)

	if *joinAddr != "" {
		joinCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		jresp, jerr := srv.CompleteRaftJoin(joinCtx, *joinAddr)
		cancel()
		if jerr != nil {
			fmt.Fprintf(os.Stderr, "error: complete Raft join via %s: %v\n", *joinAddr, jerr)
			_ = srv.Stop()
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "wiretire-server joined Raft cluster via %s (state=%s voter=%v leader=%s rev=%d)\n",
			*joinAddr, jresp.GetState(), jresp.GetRaftVoter(), jresp.GetLeaderId(), jresp.GetConfigRevision())
	}

	// Optional periodic runtime/metrics + dataplane JSON writer for VPS resource profiling (never contains secrets).
	metricsStop := make(chan struct{})
	if *metricsFile != "" {
		iv := *metricsInterval
		if iv < 200*time.Millisecond {
			iv = 200 * time.Millisecond
		}
		go writeMetricsLoop(*metricsFile, iv, srv, dpExec, metricsStop)
	}

	// SIGUSR1 stops ONLY the Control Plane (gRPC + Raft) while keeping the Data Plane Executor
	// (active UDP relays + Exit AWG TUN + autonomous expiry watchdog) running until SIGTERM/SIGINT!
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	controlStopped := false
	for sig := range sigCh {
		if sig == syscall.SIGUSR1 {
			if !controlStopped {
				controlStopped = true
				fmt.Fprintf(os.Stderr, "wiretire-server SIGUSR1: stopping Control Plane (gRPC+Raft); Data Plane remains autonomous\n")
				_ = srv.Stop()
			}
			continue
		}
		break
	}
	close(metricsStop)
	if !controlStopped {
		_ = srv.Stop()
	}
}

func splitEndpointsCSV(raw string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		out = append(out, part)
	}
	return out
}

func writeMetricsLoop(path string, interval time.Duration, srv *control.Server, dp *dataplane.Executor, stopCh <-chan struct{}) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/gc/gomemlimit:bytes"},
		{Name: "/sched/goroutines:goroutines"},
	}
	writeOnce := func() {
		metrics.Read(samples)
		val := func(i int) uint64 {
			if samples[i].Value.Kind() == metrics.KindUint64 {
				return samples[i].Value.Uint64()
			}
			return 0
		}
		snap := map[string]any{
			"timestamp_unix_s":    time.Now().UTC().Unix(),
			"pid":                 os.Getpid(),
			"node_id":             srv.NodeID(),
			"live_heap_bytes":     val(0),
			"heap_unused_bytes":   val(1),
			"heap_free_bytes":     val(2),
			"heap_released_bytes": val(3),
			"runtime_total_bytes": val(4),
			"gc_cycles":           val(5),
			"gomemlimit_bytes":    val(6),
			"goroutines":          val(7),
			"num_cpu":             runtime.NumCPU(),
		}
		if dp != nil {
			snap["active_relays"] = dp.ActiveRelayCount()
			snap["active_mappings"] = dp.ActiveMappingsCount()
			snap["active_peers"] = dp.ActivePeerCount()
		}
		if raw, err := json.Marshal(snap); err == nil {
			tmp := path + ".tmp"
			if os.WriteFile(tmp, append(raw, '\n'), 0o644) == nil {
				_ = os.Rename(tmp, path)
			}
		}
	}
	writeOnce()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stopCh:
			writeOnce()
			return
		case <-t.C:
			writeOnce()
		}
	}
}
