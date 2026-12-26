package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/clientipc"
	"wiretire/internal/control"
	"wiretire/internal/diag"
	"wiretire/internal/recovery"
	"wiretire/internal/sysvpn"
)

func runClusterSnapshot(args []string) {
	if len(args) == 0 {
		die("usage: wiretire cluster snapshot <export|verify> ...")
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("cluster snapshot export", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		outFile := fs.String("out", "", "output snapshot bundle JSON file")
		jsonOut := fs.Bool("json", false, "JSON output")
		_ = fs.Parse(args[1:])
		if *cfgDir == "" || *outFile == "" {
			die("--config-dir and --out are required")
		}
		cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := pb.NewClusterInternalServiceClient(cc).ExportSnapshot(ctx, &pb.ExportSnapshotRequest{})
		if err != nil {
			die("ExportSnapshot: %v", err)
		}
		bundle, raw, err := recovery.BuildBackupBundle(
			resp.GetNetworkId(),
			resp.GetGenerationId(),
			resp.GetMeta().GetSourceNodeId(),
			version,
			resp.GetSchemaVersion(),
			resp.GetConfigRevision(),
			time.Unix(0, resp.GetExportedAtUnixNs()).UTC(),
			resp.GetStateSnapshotJson(),
		)
		if err != nil {
			die("build backup bundle: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(*outFile), 0o700); err != nil {
			die("mkdir: %v", err)
		}
		if err := os.WriteFile(*outFile, raw, 0o600); err != nil {
			die("write snapshot: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"file":            *outFile,
				"network_id":      bundle.NetworkID,
				"generation_id":   bundle.GenerationID,
				"config_revision": bundle.ConfigRevision,
				"schema_version":  bundle.SchemaVersion,
				"exported_at":     bundle.ExportedAt,
				"bundle_sha256":   bundle.BundleSHA256,
			})
			return
		}
		fmt.Printf("Exported confirmed snapshot %s (network=%s gen=%s rev=%d sha256=%s)\n",
			*outFile, bundle.NetworkID, bundle.GenerationID, bundle.ConfigRevision, bundle.BundleSHA256[:16])

	case "verify":
		fs := flag.NewFlagSet("cluster snapshot verify", flag.ExitOnError)
		filePath := fs.String("file", "", "snapshot bundle JSON file")
		jsonOut := fs.Bool("json", false, "JSON output")
		_ = fs.Parse(args[1:])
		if *filePath == "" {
			die("--file is required")
		}
		raw, err := os.ReadFile(*filePath)
		if err != nil {
			die("read snapshot: %v", err)
		}
		b, st, err := recovery.VerifyBackupBundle(raw)
		if err != nil {
			die("snapshot verification FAILED: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
				"valid":           true,
				"network_id":      b.NetworkID,
				"generation_id":   b.GenerationID,
				"config_revision": b.ConfigRevision,
				"schema_version":  b.SchemaVersion,
				"exported_at":     b.ExportedAt,
				"bundle_sha256":   b.BundleSHA256,
				"nodes":           len(st.Nodes),
				"devices":         len(st.Devices),
				"routes":          len(st.Routes),
			})
			return
		}
		fmt.Printf("Snapshot VALID: network=%s gen=%s rev=%d schema=%d nodes=%d devices=%d routes=%d sha256=%s\n",
			b.NetworkID, b.GenerationID, b.ConfigRevision, b.SchemaVersion, len(st.Nodes), len(st.Devices), len(st.Routes), b.BundleSHA256[:16])

	default:
		die("usage: wiretire cluster snapshot <export|verify> ...")
	}
}

func runClusterRecovery(args []string) {
	if len(args) == 0 || (args[0] != "unlock" && args[0] != "lock") {
		die("usage: wiretire cluster recovery <unlock|lock> --config-dir <dir> [--endpoint <host:port>]")
	}
	lockdown := args[0] == "lock"
	fs := flag.NewFlagSet("cluster recovery", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint")
	_ = fs.Parse(args[1:])
	if *cfgDir == "" {
		die("--config-dir is required")
	}
	cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
	if err != nil {
		die("connect: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := pb.NewClusterInternalServiceClient(cc).SetRecoveryLockdown(ctx, &pb.SetRecoveryLockdownRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID},
		Lockdown: lockdown,
	})
	if err != nil {
		die("SetRecoveryLockdown: %v", err)
	}
	fmt.Printf("Cluster recovery_lockdown=%v (rev=%d)\n", resp.GetRecoveryLockdown(), resp.GetAck().GetCommittedRevision())
}

func runDeviceReauthorize(args []string) {
	fs := flag.NewFlagSet("device reauthorize", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory (with new-generation CA)")
	endpoint := fs.String("endpoint", "", "optional override server endpoint")
	deviceID := fs.String("device", "", "device_id to reauthorize")
	userID := fs.String("user", "owner", "user_id owning the device")
	devDir := fs.String("device-dir", "", "target device config directory to receive new-generation credentials")
	ttl := fs.Duration("ttl", 0, "optional certificate lifetime")
	_ = fs.Parse(args)
	if *cfgDir == "" || *deviceID == "" || *devDir == "" {
		die("--config-dir, --device, and --device-dir are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := control.ReauthorizeDeviceFlow(ctx, *cfgDir, *endpoint, *deviceID, *userID, *devDir, *ttl, nil); err != nil {
		die("reauthorize device: %v", err)
	}
	fmt.Printf("Reauthorized device %s (user=%s) with new-generation credentials in %s\n", *deviceID, *userID, *devDir)
}

func runDeviceRenew(args []string) {
	fs := flag.NewFlagSet("device renew", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory (with local CA)")
	endpoint := fs.String("endpoint", "", "optional override server endpoint")
	devDir := fs.String("device-dir", "", "device config directory to rotate")
	ttl := fs.Duration("ttl", 0, "optional new certificate lifetime")
	_ = fs.Parse(args)
	if *cfgDir == "" || *devDir == "" {
		die("--config-dir and --device-dir are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := control.RenewDeviceCertFlow(ctx, *cfgDir, *endpoint, *devDir, *ttl, nil); err != nil {
		die("renew device identity: %v", err)
	}
	fmt.Printf("Rotated device certificate in %s (previous certificate invalidated)\n", *devDir)
}

func runNodeRotateCert(args []string) {
	fs := flag.NewFlagSet("node rotate-cert", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory (with local CA)")
	endpoint := fs.String("endpoint", "", "optional override server endpoint")
	nodeDir := fs.String("node-dir", "", "node data directory to rotate")
	ttl := fs.Duration("ttl", 0, "optional new node certificate lifetime")
	_ = fs.Parse(args)
	if *cfgDir == "" || *nodeDir == "" {
		die("--config-dir and --node-dir are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := control.RotateNodeCertFlow(ctx, *cfgDir, *endpoint, *nodeDir, *ttl, nil); err != nil {
		die("rotate node cert: %v", err)
	}
	fmt.Printf("Rotated node certificate in %s (restart node to serve new cert)\n", *nodeDir)
}

func runDiag(args []string) {
	if len(args) == 0 || args[0] != "bundle" {
		die("usage: wiretire diag bundle --config-dir <dir> --out <archive.tar.gz> [--sys-helper-socket <sock>] [--extra-log <file>]")
	}
	fs := flag.NewFlagSet("diag bundle", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	outPath := fs.String("out", "", "output .tar.gz path")
	helperSock := fs.String("sys-helper-socket", defaultSysHelperSocket(), "optional syshelper socket")
	extraLogs := fs.String("extra-log", "", "optional comma-separated extra log files (redacted)")
	_ = fs.Parse(args[1:])
	if *cfgDir == "" || *outPath == "" {
		die("--config-dir and --out are required")
	}

	var entries []diag.Entry
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Safe client profile metadata (no keys)
	if prof, err := control.LoadClientProfile(*cfgDir); err == nil {
		if b, err := json.MarshalIndent(prof, "", "  "); err == nil {
			entries = append(entries, diag.Entry{Name: "client/profile.json", Content: append(b, '\n')})
		}
	}
	// 2. Live daemon status snapshot if running
	cli := clientipc.NewClient(*cfgDir)
	if cli.Ping(ctx) {
		if st, err := cli.Status(ctx); err == nil {
			if b, err := json.MarshalIndent(st, "", "  "); err == nil {
				entries = append(entries, diag.Entry{Name: "client/status.json", Content: append(b, '\n')})
			}
		}
	}
	// 3. Helper status if configured
	if *helperSock != "" {
		if hst, err := sysvpn.NewClient(*helperSock).Health(ctx); err == nil {
			if b, err := json.MarshalIndent(hst, "", "  "); err == nil {
				entries = append(entries, diag.Entry{Name: "client/syshelper_status.json", Content: append(b, '\n')})
			}
		}
	}
	// 4. Local bindings (non-secret)
	if raw, err := os.ReadFile(filepath.Join(*cfgDir, "local_bindings.json")); err == nil {
		entries = append(entries, diag.Entry{Name: "client/local_bindings.json", Content: raw})
	}
	// 5. Redacted daemon.log & any extra crash/service logs
	if raw, err := diag.ReadTailRedacted(filepath.Join(*cfgDir, "daemon.log"), 256*1024); err == nil {
		entries = append(entries, diag.Entry{Name: "logs/daemon.log", Content: raw})
	}
	for idx, p := range parseCSV(*extraLogs) {
		if raw, err := diag.ReadTailRedacted(p, 256*1024); err == nil {
			base := filepath.Base(strings.TrimSpace(p))
			entries = append(entries, diag.Entry{Name: fmt.Sprintf("logs/extra-%d-%s", idx, base), Content: raw})
		}
	}

	meta := map[string]any{
		"kind":             "wiretire-client-diagnostics",
		"software_version": version,
		"generated_at_utc": time.Now().UTC().Format(time.RFC3339),
		"entries_count":    len(entries),
	}
	if err := diag.BuildArchive(*outPath, meta, entries); err != nil {
		die("build diagnostic archive: %v", err)
	}
	fmt.Printf("Sanitized diagnostic archive written to %s (%d entries)\n", *outPath, len(entries))
}
