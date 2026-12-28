package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	pb "wiretire/api/v1"
	"wiretire/internal/buildinfo"
	"wiretire/internal/control"
	"wiretire/internal/pki"
	"wiretire/internal/qrcode"
	"wiretire/internal/recovery"
)

var version = buildinfo.Version

func main() {
	if len(os.Args) < 2 {
		if maybeRunImplicitOSService() {
			return
		}
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "--version", "-version", "version":
		fmt.Printf("wiretire %s\n", version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	case "bootstrap":
		runBootstrap(os.Args[2:])
	case "user":
		runUser(os.Args[2:])
	case "invite":
		runInvite(os.Args[2:])
	case "join":
		runJoin(os.Args[2:])
	case "pending":
		runPending(os.Args[2:])
	case "approve":
		runApprove(os.Args[2:])
	case "devices":
		runDevices(os.Args[2:])
	case "device":
		runDevice(os.Args[2:])
	case "nodes":
		runNodes(os.Args[2:])
	case "node":
		runNode(os.Args[2:])
	case "cluster":
		runCluster(os.Args[2:])
	case "routes":
		runRoutes(os.Args[2:])
	case "route":
		runRoute(os.Args[2:])
	case "topology":
		runTopology(os.Args[2:])
	case "connect":
		runConnect(os.Args[2:])
	case "disconnect":
		runDisconnect(os.Args[2:])
	case "autostart":
		runAutostart(os.Args[2:])
	case "status":
		runStatus(os.Args[2:])
	case "watch":
		runWatch(os.Args[2:])
	case "daemon":
		runDaemon(os.Args[2:])
	case "service":
		runService(os.Args[2:])
	case "ca":
		runCA(os.Args[2:])
	case "owner":
		runOwner(os.Args[2:])
	case "cert":
		runCert(os.Args[2:])
	case "diag":
		runDiag(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `wiretire %s — WireTire Control Plane, Topology Diagnostics, Client Core, SOCKS5 & Linux System VPN

Usage:
  wiretire <command> [arguments]
  wiretire <command> --help

Defaults (override via flags or environment):
  --config-dir         %s  (env: WIRETIRE_CONFIG_DIR)
  --sys-helper-socket  /run/wiretire/syshelper.sock when present  (env: WIRETIRE_SYSHELPER_SOCK)
  Daemon log           <config-dir>/daemon.log  (or journalctl --user -u wiretire-daemon)

Quick start (single profile):
  1. Bootstrap owner or join a device:
       wiretire bootstrap --owner owner --device linux-1 < bootstrap.uri
       wiretire join --device linux-2 < invite.uri
       wiretire join complete
  2. Inspect network & create a manual route:
       wiretire nodes
       wiretire topology --from relay-a
       wiretire route create work --name "Работа" --via relay-a --exit exit-a
       wiretire route prepare work --revision 1 && wiretire route publish work --revision 1
  3. Check, connect, observe, disconnect:
       wiretire routes
       wiretire route check work
       wiretire connect work --socks 23480 --autostart
       wiretire connect reserve --socks 23481
       wiretire connect daily --system
       wiretire status [--json]
       wiretire watch
       wiretire disconnect daily

Commands:
  bootstrap              Complete one-time owner bootstrap (reads bundle from stdin or --bundle-file)
  user create            Create or update a user (owner|user)
  invite create          Create a one-time device or node invite bundle
  join                   Generate local key and submit CSR using invite bundle (stdin or --bundle-file)
  join complete          Fetch signed certificate after owner approval
  pending                List pending enrollment requests (owner)
  approve                Verify fingerprint, sign CSR with local CA, and approve enrollment (owner)
  devices                List devices
  device revoke          Revoke a device (owner, optional --receipt-out <file>)
  device reauthorize     Re-authorize a pending device after disaster recovery (owner)
  device renew           Rotate a device certificate and invalidate the previous one (owner)
  nodes                  List nodes, capabilities, roles, and Exit subnet/DNS
  node set-label         Change a node's display label without changing node_id or interrupting VPN
  node set-enabled       Enable/disable a node for user traffic (does not change Raft membership)
  node remove            Remove a node from Raft and cluster (requires --confirm-quorum-impact)
  node rotate-cert       Rotate a server node certificate and update registry (owner)
  cluster status         Show live Raft consensus state, leader, quorum, generation, and voters
  cluster snapshot       Export or verify a confirmed secret-free cluster backup snapshot S
  cluster recovery       Unlock or lock post-recovery lockdown (owner)
  diag bundle            Export a sanitized .tar.gz diagnostic archive (secrets & domains redacted)
  topology               Show directed control & UDP reachability graph (--from <node>, --json)
  topology check         Execute on-demand directed edge probe (--from <src> --to <dst> --channel udp|control)
  routes                 List saved routes, chains, and revisions
  route <create|save|rename|delete|validate|prepare|publish|retire|grant|show|check|profile>
                         Manage, check, and prepare manual routes via Control Plane API
  connect                Start a route (--socks <port>, --system [--replace], or saved mode) via local daemon
  disconnect             Stop a route session (preserves saved local port, halts retries)
  autostart              Configure per-device autostart for a route on daemon startup
  status                 Show control-plane and VPN/SOCKS5 status snapshot (--json)
  watch                  Stream live JSON state snapshots from the local client daemon
  daemon [stop]          Run or stop the long-lived local client core daemon (0600 Unix IPC)
  ca backup export       Export Argon2id+AES-256-GCM encrypted CA backup
  ca backup restore      Restore administrative CA from encrypted backup
  owner recover          Recover owner access on a new device using restored CA backup
  cert check             Inspect certificate identity and expiration status

Exit codes:
  0  Success
  1  Operational / network / RPC error
  2  Invalid usage or arguments
  3  Certificate expired or expiring soon (cert check)
  4  Enrollment still pending owner approval (join complete)
  5  Local port already in use or system VPN already active (explicit --replace required)
`, version, defaultConfigDir())
}

func readSecretInput(filePath string, envVar string) (string, error) {
	if filePath != "" {
		b, err := os.ReadFile(filePath)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if envVar != "" {
		if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
			return v, nil
		}
	}
	r := bufio.NewReader(os.Stdin)
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func runBootstrap(args []string) {
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	ownerID := fs.String("owner", "owner", "owner user_id")
	deviceID := fs.String("device", "admin-1", "owner first device_id")
	bundleFile := fs.String("bundle-file", "", "file containing bootstrap URI (defaults to stdin)")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)

	if *cfgDir == "" {
		die("--config-dir is required")
	}
	raw, err := readSecretInput(*bundleFile, "")
	if err != nil {
		die("read bootstrap bundle: %v", err)
	}
	bundle, err := pki.DecodeBootstrapBundle(raw)
	if err != nil {
		die("decode bootstrap bundle: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	prof, err := control.BootstrapOwnerFlow(ctx, control.BootstrapFlowOptions{
		ClientDir:   *cfgDir,
		Bundle:      bundle,
		OwnerUserID: *ownerID,
		DeviceID:    *deviceID,
	})
	if err != nil {
		die("bootstrap failed: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(prof)
		return
	}
	fmt.Printf("Bootstrapped network %s as owner=%s device=%s (endpoint=%s)\n",
		prof.NetworkID, prof.UserID, prof.DeviceID, prof.Endpoint)
}

func runUser(args []string) {
	if len(args) == 0 || args[0] != "create" {
		die("usage: wiretire user create --config-dir <dir> --user <id> --role <owner|user>")
	}
	fs := flag.NewFlagSet("user create", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
	userID := fs.String("user", "", "user_id")
	role := fs.String("role", "user", "role: owner|user")
	_ = fs.Parse(args[1:])

	if *cfgDir == "" || *userID == "" {
		die("--config-dir and --user are required")
	}
	pbRole := pb.UserRole_USER_ROLE_USER
	if *role == "owner" {
		pbRole = pb.UserRole_USER_ROLE_OWNER
	} else if *role != "user" {
		die("--role must be owner or user")
	}

	cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
	if err != nil {
		die("connect: %v", err)
	}
	defer cc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("user")
	resp, err := pb.NewUsersServiceClient(cc).UpsertUser(ctx, &pb.UpsertUserRequest{
		Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		User:   &pb.User{UserId: *userID, Role: pbRole, Enabled: true},
	})
	if err != nil {
		die("UpsertUser: %v", err)
	}
	fmt.Printf("User %s (role=%s) saved at revision %d\n", *userID, *role, resp.GetAck().GetCommittedRevision())
}

func runInvite(args []string) {
	if len(args) == 0 || args[0] != "create" {
		die("usage: wiretire invite create --config-dir <dir> --user <id> [--kind device|node] [--ttl 5m] [--out <file>]")
	}
	fs := flag.NewFlagSet("invite create", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
	userID := fs.String("user", "", "target user_id for device invite")
	kind := fs.String("kind", "device", "invite kind: device|node")
	ttl := fs.Duration("ttl", control.DefaultInviteTTL, "invite TTL")
	outFile := fs.String("out", "", "optional 0600 file path to write invite bundle")
	showQR := fs.Bool("qr", false, "render scannable QR code in terminal")
	qrSVGOut := fs.String("qr-svg", "", "optional file path to write QR code SVG")
	jsonOut := fs.Bool("json", false, "JSON output")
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

	// Collect all enabled controller node endpoints across the cluster so the invitee can enroll
	// via ANY reachable node even if one or more nodes are blocked/unreachable.
	caPEM, err := os.ReadFile(filepath.Join(*cfgDir, "ca.crt"))
	if err != nil {
		die("read ca.crt: %v", err)
	}
	caPubB64, _ := pki.ExtractCAPubKeyBase64(caPEM)
	preferredEP := prof.Endpoint
	if strings.TrimSpace(*endpoint) != "" {
		preferredEP = strings.TrimSpace(*endpoint)
	}
	clusterEPs := control.CollectClusterControlEndpoints(ctx, cc, preferredEP)
	chosenEP, serverFP, err := control.ProbeAnyServerCertFP(ctx, prof.NetworkID, clusterEPs, caPEM, nil)
	if err != nil {
		die("probe server fingerprint: %v", err)
	}
	orderedEPs := control.CollectClusterControlEndpoints(ctx, cc, chosenEP)

	reqID, _ := pki.GenerateRandomID("invreq")
	resp, err := pb.NewEnrollmentServiceClient(cc).CreateInvite(ctx, &pb.CreateInviteRequest{
		Header:       &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		TargetUserId: *userID,
		InviteKind:   *kind,
		TtlNs:        int64(*ttl),
	})
	if err != nil {
		die("CreateInvite: %v", err)
	}

	bundle := pki.InviteBundle{
		Version:           1,
		NetworkID:         prof.NetworkID,
		InviteID:          resp.GetInviteId(),
		InviteToken:       resp.GetInviteToken(),
		Kind:              *kind,
		TargetUserID:      *userID,
		Endpoint:          chosenEP,
		Endpoints:         orderedEPs,
		ServerFingerprint: serverFP,
		CAPubKey:          caPubB64,
		ExpiresAt:         time.Unix(0, resp.GetExpiresAtUnixNs()).UTC(),
	}
	uri, err := bundle.EncodeManual()
	if err != nil {
		die("encode invite bundle: %v", err)
	}
	if *outFile != "" {
		if err := os.WriteFile(*outFile, []byte(uri+"\n"), 0o600); err != nil {
			die("write invite file: %v", err)
		}
	}
	if *qrSVGOut != "" {
		svg, serr := qrcode.EncodeSVG(uri, 4)
		if serr != nil {
			die("encode QR SVG: %v", serr)
		}
		if err := os.WriteFile(*qrSVGOut, []byte(svg+"\n"), 0o600); err != nil {
			die("write QR SVG: %v", err)
		}
	}
	if *jsonOut {
		out := map[string]any{
			"invite_id":  bundle.InviteID,
			"expires_at": bundle.ExpiresAt,
			"kind":       bundle.Kind,
		}
		if *outFile == "" {
			out["invite_uri"] = uri
		} else {
			out["invite_file"] = *outFile
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)
		return
	}
	if *showQR {
		if termQR, qerr := qrcode.EncodeTerminalUTF8(uri); qerr == nil {
			fmt.Print(termQR)
		}
	}
	if *outFile != "" {
		fmt.Printf("Invite %s written to %s (expires %s)\n", bundle.InviteID, *outFile, bundle.ExpiresAt.Format(time.RFC3339))
	} else {
		fmt.Println(uri)
	}
}

func runJoin(args []string) {
	if len(args) > 0 && args[0] == "complete" {
		fs := flag.NewFlagSet("join complete", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
		jsonOut := fs.Bool("json", false, "JSON output")
		_ = fs.Parse(args[1:])
		if *cfgDir == "" {
			die("--config-dir is required")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		prof, statusStr, err := control.CompleteDeviceJoin(ctx, *cfgDir, nil)
		if err != nil {
			die("complete join: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": statusStr, "profile": prof})
			return
		}
		if statusStr != "approved" {
			fmt.Printf("Enrollment status: %s (waiting for owner approval)\n", statusStr)
			os.Exit(4)
		}
		fmt.Printf("Device %s activated for user=%s network=%s\n", prof.DeviceID, prof.UserID, prof.NetworkID)
		return
	}

	fs := flag.NewFlagSet("join", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	deviceID := fs.String("device", "", "device_id")
	bundleFile := fs.String("bundle-file", "", "file containing invite URI (defaults to stdin)")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)

	if *cfgDir == "" || *deviceID == "" {
		die("--config-dir and --device are required")
	}
	raw, err := readSecretInput(*bundleFile, "")
	if err != nil {
		die("read invite bundle: %v", err)
	}
	bundle, err := pki.DecodeInviteBundle(raw)
	if err != nil {
		die("decode invite bundle: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pending, err := control.JoinDeviceFlow(ctx, *cfgDir, bundle, *deviceID, nil)
	if err != nil {
		die("join failed: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(pending)
		return
	}
	fmt.Printf("Submitted CSR: enrollment_id=%s device=%s fingerprint=%s\n",
		pending.EnrollmentID, pending.DeviceID, pending.PublicKeyFingerprint)
}

func runPending(args []string) {
	fs := flag.NewFlagSet("pending", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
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
	resp, err := pb.NewEnrollmentServiceClient(cc).ListPending(ctx, &pb.ListPendingEnrollmentsRequest{})
	if err != nil {
		die("ListPending: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(resp.GetEnrollments())
		return
	}
	for _, e := range resp.GetEnrollments() {
		fmt.Printf("%s  kind=%s user=%s applicant=%s fp=%s\n",
			e.GetEnrollmentId(), e.GetInviteKind(), e.GetTargetUserId(), e.GetApplicantId(), e.GetPublicKeyFingerprint())
	}
}

func runApprove(args []string) {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	enrollmentID := fs.String("enrollment", "", "enrollment_id")
	fp := fs.String("fingerprint", "", "expected applicant public key SHA-256 fingerprint")
	ttl := fs.Duration("ttl", pki.DefaultDeviceLifetime, "issued certificate lifetime")
	_ = fs.Parse(args)

	if *cfgDir == "" || *enrollmentID == "" || *fp == "" {
		die("--config-dir, --enrollment, and --fingerprint are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := control.ApproveEnrollmentFlow(ctx, *cfgDir, *enrollmentID, *fp, *ttl, nil); err != nil {
		die("approve: %v", err)
	}
	fmt.Printf("Approved enrollment %s\n", *enrollmentID)
}

func runDevices(args []string) {
	fs := flag.NewFlagSet("devices", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	userID := fs.String("user", "", "optional user_id filter")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args)
	if *cfgDir == "" {
		die("--config-dir is required")
	}
	cc, _, err := control.DialClientDir(*cfgDir, nil)
	if err != nil {
		die("connect: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cli := pb.NewDevicesServiceClient(cc)
	var resp *pb.ListDevicesResponse
	if *userID != "" {
		resp, err = cli.ListByUser(ctx, &pb.ListDevicesRequest{UserId: *userID})
	} else {
		resp, err = cli.ListOwn(ctx, &pb.ListDevicesRequest{})
	}
	if err != nil {
		die("list devices: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(resp.GetDevices())
		return
	}
	for _, d := range resp.GetDevices() {
		fmt.Printf("%s  user=%s state=%s fp=%s expires=%s\n",
			d.GetDeviceId(), d.GetUserId(), d.GetState().String(), d.GetPublicIdentity(),
			time.Unix(0, d.GetExpiresAtUnixNs()).UTC().Format(time.RFC3339))
	}
}

func runDevice(args []string) {
	if len(args) == 0 {
		die("usage: wiretire device <revoke|reauthorize|renew> ...")
	}
	switch args[0] {
	case "reauthorize":
		runDeviceReauthorize(args[1:])
		return
	case "renew":
		runDeviceRenew(args[1:])
		return
	case "revoke":
	default:
		die("usage: wiretire device <revoke|reauthorize|renew> ...")
	}
	fs := flag.NewFlagSet("device revoke", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint")
	deviceID := fs.String("device", "", "device_id to revoke")
	reason := fs.String("reason", "revoked by owner", "audit reason")
	receiptOut := fs.String("receipt-out", "", "optional file path to write a CA-signed off-cluster revocation receipt (M10 T19)")
	_ = fs.Parse(args[1:])

	if *cfgDir == "" || *deviceID == "" {
		die("--config-dir and --device are required")
	}
	cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
	if err != nil {
		die("connect: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reqID, _ := pki.GenerateRandomID("revoke")
	resp, err := pb.NewDevicesServiceClient(cc).RevokeDevice(ctx, &pb.RevokeDeviceRequest{
		Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
		DeviceId: *deviceID,
		Reason:   *reason,
	})
	if err != nil {
		die("RevokeDevice: %v", err)
	}
	if *receiptOut != "" {
		ca, err := control.LoadLocalCA(*cfgDir)
		if err != nil {
			die("load local CA for revocation receipt: %v", err)
		}
		genID := "gen-1"
		if stResp, serr := pb.NewClusterInternalServiceClient(cc).ClusterStatus(ctx, &pb.ClusterStatusRequest{}); serr == nil && stResp.GetGenerationId() != "" {
			genID = stResp.GetGenerationId()
		}
		recBytes, err := recovery.SignRevocationReceipt(ca, recovery.RevocationReceipt{
			NetworkID:         prof.NetworkID,
			GenerationID:      genID,
			DeviceID:          *deviceID,
			CommittedRevision: resp.GetAck().GetCommittedRevision(),
			Reason:            *reason,
			RevokedAt:         time.Now().UTC(),
		})
		if err != nil {
			die("sign revocation receipt: %v", err)
		}
		if err := os.WriteFile(*receiptOut, recBytes, 0o600); err != nil {
			die("write revocation receipt: %v", err)
		}
	}
	fmt.Printf("Revoked device %s at revision %d\n", *deviceID, resp.GetAck().GetCommittedRevision())
}

func runNodes(args []string) {
	fs := flag.NewFlagSet("nodes", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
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
	resp, err := pb.NewNodesServiceClient(cc).ListNodes(ctx, &pb.ListNodesRequest{})
	if err != nil {
		die("ListNodes: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		return
	}
	for _, n := range resp.GetNodes() {
		var roles []string
		if n.GetCapabilities().GetController() {
			roles = append(roles, "controller")
		}
		if n.GetCapabilities().GetRelay() {
			roles = append(roles, "relay")
		}
		if n.GetCapabilities().GetExit() && n.GetAwgPublicKey() != "" {
			roles = append(roles, "exit")
		}
		extra := ""
		if n.GetExitTunnelCidr() != "" || n.GetExitDnsServer() != "" {
			extra = fmt.Sprintf(" exit_cidr=%s exit_dns=%s", n.GetExitTunnelCidr(), n.GetExitDnsServer())
		}
		fmt.Printf("%s  label=%q enabled=%v voter=%v roles=%s raft=%s endpoints=%v%s\n",
			n.GetNodeId(), n.GetLabel(), n.GetEnabled(), n.GetRaftVoter(), strings.Join(roles, ","), n.GetRaftAddr(), n.GetEndpoints(), extra)
	}
}

func runNode(args []string) {
	if len(args) == 0 {
		die("usage: wiretire node <set-label|set-endpoints|set-enabled|remove|rotate-cert> ...")
	}
	switch args[0] {
	case "set-endpoints":
		fs := flag.NewFlagSet("node set-endpoints", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
		nodeID := fs.String("node", "", "node_id")
		eps := fs.String("endpoints", "", "comma-separated advertised host:port endpoints (first is primary entry IP)")
		_ = fs.Parse(args[1:])
		if *cfgDir == "" || strings.TrimSpace(*nodeID) == "" || strings.TrimSpace(*eps) == "" {
			die("--config-dir, --node, and --endpoints are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		updated, rev, err := control.SetNodeEndpoints(ctx, cc, prof.NetworkID, *nodeID, strings.Split(*eps, ","))
		if err != nil {
			die("set-endpoints: %v", err)
		}
		fmt.Printf("Node %s endpoints=%v rev=%d\n", updated.GetNodeId(), updated.GetEndpoints(), rev)
	case "set-label", "rename":
		fs := flag.NewFlagSet("node set-label", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
		nodeID := fs.String("node", "", "node_id")
		label := fs.String("label", "", "new human-readable node label")
		name := fs.String("name", "", "alias for --label")
		_ = fs.Parse(args[1:])
		newLabel := strings.TrimSpace(*label)
		if newLabel == "" {
			newLabel = strings.TrimSpace(*name)
		}
		if *cfgDir == "" || strings.TrimSpace(*nodeID) == "" || newLabel == "" {
			die("--config-dir, --node, and --label are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		updated, rev, changed, err := control.SetNodeLabel(ctx, cc, prof.NetworkID, *nodeID, newLabel)
		if err != nil {
			die("set-label: %v", err)
		}
		if !changed {
			fmt.Printf("Node %s already has label=%q (rev=%d)\n", updated.GetNodeId(), updated.GetLabel(), rev)
			return
		}
		fmt.Printf("Node %s label=%q rev=%d\n", updated.GetNodeId(), updated.GetLabel(), rev)
	case "set-enabled":
		fs := flag.NewFlagSet("node set-enabled", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
		nodeID := fs.String("node", "", "node_id")
		enabled := fs.Bool("enabled", true, "enabled state")
		_ = fs.Parse(args[1:])
		if *cfgDir == "" || *nodeID == "" {
			die("--config-dir and --node are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("seten")
		resp, err := pb.NewNodesServiceClient(cc).SetEnabled(ctx, &pb.SetNodeEnabledRequest{
			Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			NodeId:  *nodeID,
			Enabled: *enabled,
		})
		if err != nil {
			die("SetEnabled: %v", err)
		}
		fmt.Printf("Node %s enabled=%v rev=%d impacted_routes=%v\n",
			*nodeID, *enabled, resp.GetAck().GetCommittedRevision(), resp.GetImpactedRouteIds())
	case "remove":
		fs := flag.NewFlagSet("node remove", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
		nodeID := fs.String("node", "", "node_id")
		confirm := fs.Bool("confirm-quorum-impact", false, "confirm removal of voter/impacted node")
		_ = fs.Parse(args[1:])
		if *cfgDir == "" || *nodeID == "" {
			die("--config-dir and --node are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("remnode")
		resp, err := pb.NewNodesServiceClient(cc).Remove(ctx, &pb.RemoveNodeRequest{
			Header:              &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			NodeId:              *nodeID,
			ConfirmQuorumImpact: *confirm,
		})
		if err != nil {
			die("Remove: %v", err)
		}
		fmt.Printf("Removed node %s rev=%d impacted_routes=%v\n",
			*nodeID, resp.GetAck().GetCommittedRevision(), resp.GetImpactedRouteIds())
	case "rotate-cert":
		runNodeRotateCert(args[1:])
	default:
		die("usage: wiretire node <set-label|set-enabled|remove|rotate-cert> ...")
	}
}

func runCluster(args []string) {
	if len(args) == 0 {
		die("usage: wiretire cluster <status|snapshot|recovery> ...")
	}
	switch args[0] {
	case "snapshot":
		runClusterSnapshot(args[1:])
		return
	case "recovery":
		runClusterRecovery(args[1:])
		return
	case "status":
	default:
		die("usage: wiretire cluster <status|snapshot|recovery> ...")
	}
	fs := flag.NewFlagSet("cluster status", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args[1:])
	if *cfgDir == "" {
		die("--config-dir is required")
	}
	cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
	if err != nil {
		die("connect: %v", err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := pb.NewClusterInternalServiceClient(cc).ClusterStatus(ctx, &pb.ClusterStatusRequest{})
	if err != nil {
		die("ClusterStatus: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		return
	}
	fmt.Printf("node=%s state=%s leader=%s (%s) quorum=%v gen=%s lockdown=%v commit=%d applied=%d rev=%d voters=%d non_voters=%d\n",
		resp.GetNodeId(), resp.GetRaftState(), resp.GetLeaderId(), resp.GetLeaderEndpoint(),
		resp.GetHasQuorum(), resp.GetGenerationId(), resp.GetRecoveryLockdown(),
		resp.GetCommitIndex(), resp.GetAppliedIndex(), resp.GetConfigRevision(),
		len(resp.GetVoters()), len(resp.GetNonVoters()))
}

func runRoutes(args []string) {
	fs := flag.NewFlagSet("routes", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
	endpoint := fs.String("endpoint", "", "optional override server endpoint host:port")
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
	resp, err := pb.NewRoutesServiceClient(cc).ListRoutes(ctx, &pb.ListRoutesRequest{})
	if err != nil {
		die("ListRoutes: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(resp)
		return
	}
	for _, r := range resp.GetRoutes() {
		chain := ""
		showRev := r.GetActiveRevision()
		if showRev == 0 {
			showRev = r.GetLatestRevision()
		}
		for _, rv := range r.GetRevisions() {
			if rv.GetRevision() == showRev {
				hops := append(append([]string(nil), rv.GetRelays()...), rv.GetExitId())
				chain = strings.Join(hops, " -> ")
				break
			}
		}
		fmt.Printf("%s  name=%q active=%d latest=%d revisions=%d path=%q\n",
			r.GetRouteId(), r.GetName(), r.GetActiveRevision(), r.GetLatestRevision(), len(r.GetRevisions()), chain)
	}
}

func parseCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runRoute(args []string) {
	if len(args) == 0 {
		die("usage: wiretire route <save|rename|delete|validate|prepare|publish|retire|grant|show|profile> ...")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "save", "create":
		fs := flag.NewFlagSet("route save", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		name := fs.String("name", "", "human-readable route name")
		via := fs.String("via", "", "comma-separated ordered relay node_ids (empty for direct)")
		exitID := fs.String("exit", "", "exit node_id")
		allowDirect := fs.Bool("allow-direct", false, "allow 0-relay direct route to Exit")
		expectedRev := fs.Uint64("expected-revision", 0, "optional optimistic concurrency config_revision")
		jsonOut := fs.Bool("json", false, "JSON output")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		if *cfgDir == "" || *routeID == "" || *exitID == "" {
			die("--config-dir, --id (or positional route_id), and --exit are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("saveroute")
		resp, err := pb.NewRoutesServiceClient(cc).Save(ctx, &pb.SaveRouteRequest{
			Header:      &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID, ExpectedRevision: *expectedRev},
			RouteId:     *routeID,
			Name:        *name,
			AllowDirect: *allowDirect,
			Revision: &pb.RouteRevision{
				Relays:   parseCSV(*via),
				ExitId:   *exitID,
				Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
			},
		})
		if err != nil {
			die("Save route: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(resp)
			return
		}
		fmt.Printf("Saved route %s revision=%d (config_rev=%d)\n", *routeID, resp.GetSavedRevision(), resp.GetAck().GetCommittedRevision())

	case "rename":
		fs := flag.NewFlagSet("route rename", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		newName := fs.String("name", "", "new route name")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		if *cfgDir == "" || *routeID == "" || *newName == "" {
			die("--config-dir, --id, and --name are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("renroute")
		resp, err := pb.NewRoutesServiceClient(cc).Rename(ctx, &pb.RenameRouteRequest{
			Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			RouteId: *routeID,
			NewName: *newName,
		})
		if err != nil {
			die("Rename route: %v", err)
		}
		fmt.Printf("Renamed route %s -> %q (config_rev=%d)\n", *routeID, *newName, resp.GetAck().GetCommittedRevision())

	case "delete":
		fs := flag.NewFlagSet("route delete", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		if *cfgDir == "" || *routeID == "" {
			die("--config-dir and --id are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("delroute")
		resp, err := pb.NewRoutesServiceClient(cc).Delete(ctx, &pb.DeleteRouteRequest{
			Header:  &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			RouteId: *routeID,
		})
		if err != nil {
			die("Delete route: %v", err)
		}
		fmt.Printf("Deleted route %s (config_rev=%d)\n", *routeID, resp.GetAck().GetCommittedRevision())

	case "validate":
		fs := flag.NewFlagSet("route validate", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		via := fs.String("via", "", "comma-separated relay node_ids")
		exitID := fs.String("exit", "", "exit node_id")
		allowDirect := fs.Bool("allow-direct", false, "allow 0-relay direct route")
		_ = fs.Parse(rest)
		cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := pb.NewRoutesServiceClient(cc).Validate(ctx, &pb.ValidateRouteRequest{
			AllowDirect: *allowDirect,
			Draft: &pb.RouteRevision{
				Relays:   parseCSV(*via),
				ExitId:   *exitID,
				Protocol: pb.Protocol_PROTOCOL_AMNEZIAWG,
			},
		})
		if err != nil {
			die("Validate route: %v", err)
		}
		if !resp.GetValid() {
			die("invalid route (%s): %s", resp.GetReason(), resp.GetDetail())
		}
		fmt.Println("Route valid")

	case "prepare":
		fs := flag.NewFlagSet("route prepare", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		rev := fs.Uint64("revision", 1, "route revision number")
		jsonOut := fs.Bool("json", false, "JSON output")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		if *cfgDir == "" || *routeID == "" {
			die("--config-dir and --id are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("preproute")
		resp, err := pb.NewRoutesServiceClient(cc).Prepare(ctx, &pb.PrepareRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			RouteId:  *routeID,
			Revision: *rev,
		})
		if err != nil {
			die("Prepare route: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(resp)
		} else {
			fmt.Printf("Prepare route %s rev=%d state=%s detail=%q\n",
				*routeID, *rev, resp.GetAck().GetApplyState(), resp.GetAck().GetDetail())
		}
		if resp.GetAck().GetApplyState() != pb.ApplyResultCode_APPLY_RESULT_CODE_APPLIED {
			os.Exit(1)
		}

	case "publish":
		fs := flag.NewFlagSet("route publish", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		rev := fs.Uint64("revision", 1, "route revision number")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		if *cfgDir == "" || *routeID == "" {
			die("--config-dir and --id are required")
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("pubroute")
		resp, err := pb.NewRoutesServiceClient(cc).Publish(ctx, &pb.PublishRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			RouteId:  *routeID,
			Revision: *rev,
		})
		if err != nil {
			die("Publish route: %v", err)
		}
		fmt.Printf("Published route %s rev=%d (config_rev=%d)\n", *routeID, *rev, resp.GetAck().GetCommittedRevision())

	case "retire":
		fs := flag.NewFlagSet("route retire", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		rev := fs.Uint64("revision", 1, "route revision number")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("retroute")
		resp, err := pb.NewRoutesServiceClient(cc).Retire(ctx, &pb.RetireRouteRequest{
			Header:   &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			RouteId:  *routeID,
			Revision: *rev,
		})
		if err != nil {
			die("Retire route: %v", err)
		}
		fmt.Printf("Retired route %s rev=%d (config_rev=%d)\n", *routeID, *rev, resp.GetAck().GetCommittedRevision())

	case "grant":
		fs := flag.NewFlagSet("route grant", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		userID := fs.String("user", "", "principal user_id")
		ttl := fs.Duration("ttl", time.Hour, "grant lifetime")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		cc, prof, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		reqID, _ := pki.GenerateRandomID("grantroute")
		resp, err := pb.NewRoutesServiceClient(cc).Grant(ctx, &pb.GrantRouteRequest{
			Header: &pb.WriteHeader{NetworkId: prof.NetworkID, RequestId: reqID},
			Grant: &pb.Grant{
				PrincipalId:     *userID,
				RouteId:         *routeID,
				Permissions:     []string{"use"},
				ExpiresAtUnixNs: time.Now().UTC().Add(*ttl).UnixNano(),
			},
		})
		if err != nil {
			die("Grant route: %v", err)
		}
		fmt.Printf("Granted route %s to %s (ttl=%s, config_rev=%d)\n", *routeID, *userID, *ttl, resp.GetAck().GetCommittedRevision())

	case "show":
		fs := flag.NewFlagSet("route show", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		rev := fs.Uint64("revision", 0, "optional revision (0 = active/latest)")
		jsonOut := fs.Bool("json", false, "JSON output")
		posID, flagRest := splitOptionalPositional(rest)
		_ = fs.Parse(flagRest)
		if *routeID == "" {
			*routeID = posID
		}
		cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := pb.NewRoutesServiceClient(cc).GetRevision(ctx, &pb.GetRevisionRequest{
			RouteId:  *routeID,
			Revision: *rev,
		})
		if err != nil {
			die("GetRevision: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(resp)
			return
		}
		r := resp.GetRevision()
		fmt.Printf("route=%s rev=%d state=%s relays=%v exit=%s links=%d\n",
			r.GetRouteId(), r.GetRevision(), r.GetState(), r.GetRelays(), r.GetExitId(), len(r.GetLinks()))

	case "profile":
		fs := flag.NewFlagSet("route profile", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "client profile directory")
		endpoint := fs.String("endpoint", "", "optional override server endpoint")
		routeID := fs.String("id", "", "route_id")
		rev := fs.Uint64("revision", 0, "optional revision (0 = active)")
		slot := fs.String("slot", "default", "session_slot identifier (unique per concurrent tunnel to same Exit)")
		pubKey := fs.String("public-key", "", "client public Curve25519 AWG key (base64)")
		jsonOut := fs.Bool("json", false, "JSON output")
		_ = fs.Parse(rest)
		if *cfgDir == "" || *routeID == "" || *pubKey == "" {
			die("--config-dir, --id, and --public-key are required")
		}
		cc, _, err := control.DialClientDirEndpoint(*cfgDir, *endpoint, nil)
		if err != nil {
			die("connect: %v", err)
		}
		defer cc.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		resp, err := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(ctx, &pb.GetPreparedProfileRequest{
			RouteId:            *routeID,
			Revision:           *rev,
			SessionSlot:        *slot,
			ClientPublicAwgKey: *pubKey,
		})
		if err != nil {
			die("GetPreparedProfile: %v", err)
		}
		if *jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(resp)
			return
		}
		fmt.Printf("route=%s rev=%d entry=%s exit_pub=%s tun=%s dns=%s valid_until=%s\n",
			resp.GetRouteId(), resp.GetRevision(), resp.GetEntryEndpoint(), resp.GetExitPublicAwgKey(),
			resp.GetTunnelAddress(), resp.GetDnsServer(), time.Unix(0, resp.GetValidUntilUnixNs()).UTC().Format(time.RFC3339))

	case "check":
		runRouteCheck(rest)

	default:
		die("unknown route subcommand %q", sub)
	}
}

func runCA(args []string) {
	if len(args) < 2 || args[0] != "backup" {
		die("usage: wiretire ca backup <export|restore> ...")
	}
	switch args[1] {
	case "export":
		fs := flag.NewFlagSet("ca backup export", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "owner client profile directory containing ca.key")
		outPath := fs.String("out", "", "output encrypted backup file path")
		passFile := fs.String("passphrase-file", "", "file containing backup passphrase (or WIRETIR_BACKUP_PASSPHRASE / stdin)")
		_ = fs.Parse(args[2:])
		if *cfgDir == "" || *outPath == "" {
			die("--config-dir and --out are required")
		}
		pass, err := readSecretInput(*passFile, "WIRETIR_BACKUP_PASSPHRASE")
		if err != nil {
			die("read passphrase: %v", err)
		}
		ca, err := control.LoadLocalCA(*cfgDir)
		if err != nil {
			die("load local CA: %v", err)
		}
		enc, err := pki.ExportEncryptedCA(ca, pass, time.Now().UTC())
		if err != nil {
			die("export encrypted CA: %v", err)
		}
		if err := os.WriteFile(*outPath, enc, 0o600); err != nil {
			die("write backup file: %v", err)
		}
		fmt.Printf("Encrypted CA backup written to %s (network=%s)\n", *outPath, ca.NetworkID)

	case "restore":
		fs := flag.NewFlagSet("ca backup restore", flag.ExitOnError)
		cfgDir := fs.String("config-dir", defaultConfigDir(), "target owner directory")
		inPath := fs.String("in", "", "encrypted backup file path")
		passFile := fs.String("passphrase-file", "", "file containing backup passphrase (or WIRETIR_BACKUP_PASSPHRASE / stdin)")
		_ = fs.Parse(args[2:])
		if *cfgDir == "" || *inPath == "" {
			die("--config-dir and --in are required")
		}
		pass, err := readSecretInput(*passFile, "WIRETIR_BACKUP_PASSPHRASE")
		if err != nil {
			die("read passphrase: %v", err)
		}
		raw, err := os.ReadFile(*inPath)
		if err != nil {
			die("read backup file: %v", err)
		}
		ca, err := pki.ImportEncryptedCA(raw, pass)
		if err != nil {
			die("restore CA backup: %v", err)
		}
		if err := os.MkdirAll(*cfgDir, 0o700); err != nil {
			die("create config-dir: %v", err)
		}
		keyPEM, err := pki.MarshalPrivateKeyPEM(ca.Key)
		if err != nil {
			die("marshal CA key: %v", err)
		}
		if err := os.WriteFile(filepath.Join(*cfgDir, "ca.key"), keyPEM, 0o600); err != nil {
			die("write ca.key: %v", err)
		}
		if err := os.WriteFile(filepath.Join(*cfgDir, "ca.crt"), ca.CertPEM, 0o644); err != nil {
			die("write ca.crt: %v", err)
		}
		fmt.Printf("Restored administrative CA into %s (network=%s)\n", *cfgDir, ca.NetworkID)
	default:
		die("usage: wiretire ca backup <export|restore> ...")
	}
}

func runOwner(args []string) {
	if len(args) == 0 || args[0] != "recover" {
		die("usage: wiretire owner recover --config-dir <dir> --endpoint <host:port> --owner <id> --device <new-device-id> [--revoke-device <id1,id2>]")
	}
	fs := flag.NewFlagSet("owner recover", flag.ExitOnError)
	cfgDir := fs.String("config-dir", defaultConfigDir(), "directory containing restored ca.crt and ca.key")
	endpoint := fs.String("endpoint", "", "control-plane server endpoint host:port")
	ownerID := fs.String("owner", "owner", "owner user_id")
	deviceID := fs.String("device", "", "new recovery device_id")
	revokeList := fs.String("revoke-device", "", "comma-separated lost device_ids to revoke atomically")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args[1:])

	if *cfgDir == "" || *endpoint == "" || *deviceID == "" {
		die("--config-dir, --endpoint, and --device are required")
	}
	var revokeIDs []string
	if *revokeList != "" {
		for _, p := range strings.Split(*revokeList, ",") {
			if p = strings.TrimSpace(p); p != "" {
				revokeIDs = append(revokeIDs, p)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	prof, revoked, err := control.RecoverOwnerFlow(ctx, control.RecoverOwnerOptions{
		ClientDir:       *cfgDir,
		Endpoint:        *endpoint,
		OwnerUserID:     *ownerID,
		NewDeviceID:     *deviceID,
		RevokeDeviceIDs: revokeIDs,
	})
	if err != nil {
		die("owner recover: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"profile": prof, "revoked": revoked})
		return
	}
	fmt.Printf("Recovered owner=%s on device=%s (network=%s, revoked=%v)\n",
		prof.UserID, prof.DeviceID, prof.NetworkID, revoked)
}

func runCert(args []string) {
	if len(args) == 0 || args[0] != "check" {
		die("usage: wiretire cert check --cert <path> [--warn-within 168h] [--json]")
	}
	fs := flag.NewFlagSet("cert check", flag.ExitOnError)
	certPath := fs.String("cert", "", "path to X.509 PEM certificate")
	warnWithin := fs.Duration("warn-within", 7*24*time.Hour, "expiry warning threshold")
	jsonOut := fs.Bool("json", false, "JSON output")
	_ = fs.Parse(args[1:])
	if *certPath == "" {
		die("--cert is required")
	}
	raw, err := os.ReadFile(*certPath)
	if err != nil {
		die("read cert: %v", err)
	}
	st, err := pki.InspectCertPEM(raw, time.Now().UTC(), *warnWithin)
	if err != nil {
		die("inspect cert: %v", err)
	}
	if *jsonOut {
		_ = json.NewEncoder(os.Stdout).Encode(st)
	} else {
		fmt.Printf("kind=%s network=%s user=%s device=%s node=%s not_after=%s remaining=%s expired=%v expiring_soon=%v\n",
			st.Kind, st.NetworkID, st.UserID, st.DeviceID, st.NodeID, st.NotAfter.Format(time.RFC3339),
			st.Remaining.Round(time.Second), st.Expired, st.ExpiringSoon)
	}
	if st.Expired || st.ExpiringSoon {
		os.Exit(3)
	}
}

func probeServerCertFP(ctx context.Context, endpoint string, caPEM []byte) (string, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", fmt.Errorf("invalid CA cert")
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: host,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return "", fmt.Errorf("expected TLS connection")
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("server presented no certificate")
	}
	return pki.FingerprintCert(certs[0]), nil
}
