//go:build linux

package sysvpn

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// HelperOptions configures the narrow privileged Linux system VPN helper.
// Security: paths, UIDs, table names, and fault hooks are set ONLY via startup CLI flags, NEVER via IPC!
type HelperOptions struct {
	SocketPath     string
	AllowedUID     uint32
	AllowedGroup   string  // optional Unix group name (e.g. "wiretire") whose members are authorized in addition to AllowedUID
	DNSMode        DNSMode // auto | systemd-resolved | resolvconf
	ResolvConfPath string
	StateFilePath  string
	StartupEntries []string // optional startup allowlist of entry IPs
	FWMark         uint32
	RouteTable     int
	RulePrio       int
	TUNName        string
	NFTTable       string
	CrashAfter     string // optional T18 test fault injection: "killswitch"|"tun"|"routes"|"dns"|"replace"
	Logger         *slog.Logger
}

type persistedHelperState struct {
	RunID                 string            `json:"run_id,omitempty"`
	Generation            uint64            `json:"generation,omitempty"`
	RouteID               string            `json:"route_id,omitempty"`
	Stage                 Stage             `json:"stage"`
	KillSwitchActive      bool              `json:"kill_switch_active"`
	TrafficBlocked        bool              `json:"traffic_blocked"`
	BlockReason           string            `json:"block_reason,omitempty"`
	TunnelCIDR            string            `json:"tunnel_cidr,omitempty"`
	DNSServer             string            `json:"dns_server,omitempty"`
	DNSBackend            string            `json:"dns_backend,omitempty"`
	DNSDetail             string            `json:"dns_detail,omitempty"`
	ControlPort           uint16            `json:"control_port,omitempty"`
	AllowedEntries        []string          `json:"allowed_entries,omitempty"`
	AllowedUDPPorts       []uint16          `json:"allowed_udp_ports,omitempty"`
	UnderlayInterface     string            `json:"underlay_interface,omitempty"`
	UnderlayGateway       string            `json:"underlay_gateway,omitempty"`
	LAN                   underlayLAN       `json:"lan,omitempty"`
	OrigResolvCaptured    bool              `json:"orig_resolv_captured,omitempty"`
	OrigResolvPresent     bool              `json:"orig_resolv_present,omitempty"`
	OrigResolvSHA256      string            `json:"orig_resolv_sha256,omitempty"`
	OrigResolvContent     string            `json:"orig_resolv_content,omitempty"`
	ManagedResolvSHA256   string            `json:"managed_resolv_sha256,omitempty"`
	DNSPreservedExternal  bool              `json:"dns_preserved_external,omitempty"`
	Events                []ProtectionEvent `json:"events,omitempty"`
}

// HelperServer implements the privileged Linux helper over a Unix socket with strict SO_PEERCRED checks.
type HelperServer struct {
	opts   HelperOptions
	logger *slog.Logger
	ln     *net.UnixListener

	mu     sync.Mutex
	st     persistedHelperState
	closed bool
}

func StartHelperServer(opts HelperOptions) (*HelperServer, error) {
	if opts.SocketPath == "" {
		return nil, errors.New("socket path is required")
	}
	if opts.ResolvConfPath == "" {
		opts.ResolvConfPath = "/etc/resolv.conf"
	}
	if opts.DNSMode == "" {
		opts.DNSMode = DNSModeAuto
	}
	if opts.StateFilePath == "" {
		opts.StateFilePath = opts.SocketPath + ".state.json"
	}
	if opts.FWMark == 0 {
		opts.FWMark = DefaultFWMark
	}
	if opts.RouteTable == 0 {
		opts.RouteTable = DefaultRouteTable
	}
	if opts.RulePrio == 0 {
		opts.RulePrio = DefaultRulePrio
	}
	if opts.TUNName == "" {
		opts.TUNName = DefaultTUNName
	}
	if opts.NFTTable == "" {
		opts.NFTTable = DefaultNFTTable
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	if err := os.MkdirAll(filepath.Dir(opts.SocketPath), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir socket dir: %w", err)
	}
	_ = os.Remove(opts.SocketPath)

	addr, err := net.ResolveUnixAddr("unix", opts.SocketPath)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", opts.SocketPath, err)
	}
	// Allow local non-root users to connect so SO_PEERCRED actively enforces AllowedUID and rejects foreign users!
	_ = os.Chmod(opts.SocketPath, 0o666)

	hs := &HelperServer{
		opts:   opts,
		logger: opts.Logger,
		ln:     ln,
		st: persistedHelperState{
			Stage: StageOff,
		},
	}
	hs.loadState()
	if iface, gw, derr := discoverUnderlay(opts.TUNName); derr == nil {
		hs.st.UnderlayInterface = iface
		hs.st.UnderlayGateway = gw
	}

	go hs.acceptLoop()
	return hs, nil
}

func (h *HelperServer) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.mu.Unlock()
	err := h.ln.Close()
	_ = os.Remove(h.opts.SocketPath)
	return err
}

func (h *HelperServer) loadState() {
	raw, err := os.ReadFile(h.opts.StateFilePath)
	if err != nil {
		return
	}
	var st persistedHelperState
	if json.Unmarshal(raw, &st) == nil {
		if st.Stage == "" {
			st.Stage = StageOff
		}
		h.st = st
	}
}

func (h *HelperServer) saveStateLocked() {
	_ = os.MkdirAll(filepath.Dir(h.opts.StateFilePath), 0o700)
	raw, err := json.MarshalIndent(h.st, "", "  ")
	if err != nil {
		return
	}
	tmp := h.opts.StateFilePath + ".tmp"
	if os.WriteFile(tmp, append(raw, '\n'), 0o600) == nil {
		_ = os.Rename(tmp, h.opts.StateFilePath)
	}
}

func (h *HelperServer) recordEventLocked(stage Stage, action, routeID, detail string) {
	h.st.Events = append(h.st.Events, ProtectionEvent{
		Timestamp: time.Now().UTC(),
		Stage:     stage,
		Action:    action,
		RouteID:   routeID,
		Detail:    detail,
	})
	if len(h.st.Events) > 64 {
		h.st.Events = h.st.Events[len(h.st.Events)-64:]
	}
}

func (h *HelperServer) buildStatusLocked() *HelperStatus {
	cpEvents := append([]ProtectionEvent(nil), h.st.Events...)
	cpEntries := append([]string(nil), h.st.AllowedEntries...)
	ctrlPort := h.st.ControlPort
	if ctrlPort == 0 {
		ctrlPort = 7443
	}
	exceptions := []string{
		"loopback:lo (local SOCKS5 127.0.0.1 & Unix IPC)",
	}
	if h.st.KillSwitchActive {
		exceptions = append(exceptions, "DHCPv4 broadcast (UDP 68 -> 67)")
		for _, subnet := range h.st.LAN.Subnets {
			exceptions = append(exceptions, fmt.Sprintf("LAN %s on %s (except TCP/UDP 53)", subnet, h.st.LAN.Interface))
		}
	}
	udpPortSpec := FormatAWGUDPPortSpec(h.st.AllowedUDPPorts)
	for _, ep := range cpEntries {
		exceptions = append(exceptions,
			fmt.Sprintf("fwmark=0x%x tcp %s:%d (WireTire control)", h.opts.FWMark, ep, ctrlPort),
			fmt.Sprintf("fwmark=0x%x udp %s:%s (WireTire AWG transport)", h.opts.FWMark, ep, udpPortSpec),
		)
	}
	dnsMech := h.st.DNSDetail
	if dnsMech == "" {
		if info, derr := DetectDNSBackend(h.opts.DNSMode, h.opts.ResolvConfPath); derr == nil {
			dnsMech = info.Detail
		} else {
			dnsMech = "unsupported:" + derr.Error()
		}
	}
	return &HelperStatus{
		OK:                         true,
		HelperPID:                  os.Getpid(),
		AllowedUID:                 h.opts.AllowedUID,
		RunID:                      h.st.RunID,
		Generation:                 h.st.Generation,
		RouteID:                    h.st.RouteID,
		Stage:                      h.st.Stage,
		KillSwitchActive:           h.st.KillSwitchActive,
		TrafficBlocked:             h.st.TrafficBlocked,
		BlockReason:                h.st.BlockReason,
		TUNName:                    h.opts.TUNName,
		TunnelCIDR:                 h.st.TunnelCIDR,
		DNSServer:                  h.st.DNSServer,
		DNSMechanism:               dnsMech,
		DNSPreservedExternalUpdate: h.st.DNSPreservedExternal,
		AllowedEntries:             cpEntries,
		UnderlayInterface:          h.st.UnderlayInterface,
		UnderlayGateway:            h.st.UnderlayGateway,
		FWMark:                     h.opts.FWMark,
		RouteTable:                 h.opts.RouteTable,
		NFTTable:                   h.opts.NFTTable,
		ServiceExceptions:          exceptions,
		Events:                     cpEvents,
	}
}

func (h *HelperServer) acceptLoop() {
	for {
		conn, err := h.ln.AcceptUnix()
		if err != nil {
			h.mu.Lock()
			closed := h.closed
			h.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		go h.handleConn(conn)
	}
}

func getPeerCred(conn *net.UnixConn) (*unix.Ucred, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, serr
}

func (h *HelperServer) isCallerAuthorized(cred *unix.Ucred) bool {
	if cred == nil {
		return false
	}
	if cred.Uid == h.opts.AllowedUID {
		return true
	}
	if h.opts.AllowedGroup == "" {
		return false
	}
	grp, err := user.LookupGroup(h.opts.AllowedGroup)
	if err != nil {
		return false
	}
	if strconv.FormatUint(uint64(cred.Gid), 10) == grp.Gid {
		return true
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	return slices.Contains(gids, grp.Gid)
}

func sendResponse(conn *net.UnixConn, resp HelperResponse, fd int) {
	payload, _ := json.Marshal(resp)
	payload = append(payload, '\n')
	if fd >= 0 {
		oob := unix.UnixRights(fd)
		_, _, _ = conn.WriteMsgUnix(payload, oob, nil)
		_ = unix.Close(fd)
		return
	}
	_, _ = conn.Write(payload)
}

func (h *HelperServer) handleConn(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	cred, err := getPeerCred(conn)
	if err != nil {
		sendResponse(conn, HelperResponse{OK: false, Code: "PERMISSION_DENIED", Error: fmt.Sprintf("read peer credentials: %v", err)}, -1)
		return
	}
	if !h.isCallerAuthorized(cred) {
		h.logger.Warn("syshelper rejected unauthorized local caller", "caller_uid", cred.Uid, "caller_gid", cred.Gid, "caller_pid", cred.Pid, "allowed_uid", h.opts.AllowedUID, "allowed_group", h.opts.AllowedGroup)
		sendResponse(conn, HelperResponse{
			OK:    false,
			Code:  "PERMISSION_DENIED",
			Error: fmt.Sprintf("caller uid=%d pid=%d is not authorized (allowed_uid=%d allowed_group=%q)", cred.Uid, cred.Pid, h.opts.AllowedUID, h.opts.AllowedGroup),
		}, -1)
		return
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	line, err := br.ReadBytes('\n')
	if err != nil {
		sendResponse(conn, HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: fmt.Sprintf("read request: %v", err)}, -1)
		return
	}
	var req HelperRequest
	if err := json.Unmarshal(line, &req); err != nil {
		sendResponse(conn, HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: fmt.Sprintf("invalid JSON request: %v", err)}, -1)
		return
	}
	if err := ValidateHelperRequest(req); err != nil {
		sendResponse(conn, HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: err.Error()}, -1)
		return
	}

	resp, fd, crashNow := h.dispatch(req)
	sendResponse(conn, resp, fd)
	if crashNow {
		h.logger.Warn("syshelper fault injection triggered exit", "crash_after", h.opts.CrashAfter)
		os.Exit(99)
	}
}

func (h *HelperServer) checkOwnershipLocked(req HelperRequest, allowTakeover bool) (string, string, bool) {
	if h.st.Stage == StageOff || h.st.RunID == "" {
		return "", "", true
	}
	if req.RunID != h.st.RunID {
		if allowTakeover && req.Takeover {
			return "", "", true
		}
		return "STALE_REQUEST", fmt.Sprintf("request run_id=%q does not match active run_id=%q (generation=%d)", req.RunID, h.st.RunID, h.st.Generation), false
	}
	if req.Generation > 0 && req.Generation < h.st.Generation {
		return "STALE_REQUEST", fmt.Sprintf("stale generation=%d < active generation=%d", req.Generation, h.st.Generation), false
	}
	return "", "", true
}

func (h *HelperServer) isEntryAllowedLocked(ipStr string) bool {
	if len(h.opts.StartupEntries) > 0 && slices.Contains(h.opts.StartupEntries, ipStr) {
		return true
	}
	if len(h.st.AllowedEntries) > 0 && slices.Contains(h.st.AllowedEntries, ipStr) {
		return true
	}
	return false
}

// Refresh physical exceptions without reopening a blocked tunnel or replacing
// the VPN default route. A failed refresh is retried on the next poll.
func (h *HelperServer) refreshLANLocked(lan underlayLAN) error {
	routesActive := h.st.Stage == StageRoutesApplied || h.st.Stage == StageDNSApplied || h.st.Stage == StageActive
	allowTUN := routesActive || h.st.Stage == StageTUNCreated
	if err := applyNFTKillSwitch(h.opts.NFTTable, h.opts.TUNName, h.opts.FWMark, h.st.AllowedEntries, h.st.ControlPort, h.st.AllowedUDPPorts, lan, allowTUN); err != nil {
		return err
	}
	if routesActive {
		if err := replaceLANRoutes(h.opts.RouteTable, lan); err != nil {
			return err
		}
	}
	h.st.LAN = lan
	return nil
}

func (h *HelperServer) dispatch(req HelperRequest) (HelperResponse, int, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	switch req.Action {
	case ActionHealth:
		if iface, gw, err := discoverUnderlay(h.opts.TUNName); err == nil {
			h.st.UnderlayInterface = iface
			h.st.UnderlayGateway = gw
		}
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, false

	case ActionPrepareKillSwitch:
		if code, msg, ok := h.checkOwnershipLocked(req, true); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		// If another system route is currently active and Replace is NOT set, refuse!
		if h.st.Stage != StageOff && h.st.RouteID != "" && h.st.RouteID != req.RouteID && !req.Replace {
			return HelperResponse{
				OK:     false,
				Code:   "ALREADY_ACTIVE",
				Error:  fmt.Sprintf("system VPN route %q is already active; explicit replace=true is required to switch to %q", h.st.RouteID, req.RouteID),
				Status: h.buildStatusLocked(),
			}, -1, false
		}
		entries, err := ValidateEntryIPs(req.AllowedEntries)
		if err != nil {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: err.Error()}, -1, false
		}
		udpPorts, err := ValidateUDPPorts(req.AllowedUDPPorts)
		if err != nil {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: err.Error()}, -1, false
		}
		if len(h.opts.StartupEntries) > 0 {
			for _, e := range entries {
				if !slices.Contains(h.opts.StartupEntries, e) {
					return HelperResponse{OK: false, Code: "PERMISSION_DENIED", Error: fmt.Sprintf("entry %s is not in helper startup allowlist", e)}, -1, false
				}
			}
		}
		// Preflight DNS backend BEFORE arming kill-switch or changing any network state!
		// On unknown/unmanaged DNS configurations we fail fast with a clear reason and leave the network untouched.
		dnsInfo, dnsDetectErr := DetectDNSBackend(h.opts.DNSMode, h.opts.ResolvConfPath)
		if dnsDetectErr != nil {
			return HelperResponse{
				OK:     false,
				Code:   "UNSUPPORTED_DNS_BACKEND",
				Error:  dnsDetectErr.Error(),
				Status: h.buildStatusLocked(),
			}, -1, false
		}
		iface, gw, _ := discoverUnderlay(h.opts.TUNName)
		lan := discoverUnderlayLAN(iface)
		ctrlPort := req.ControlPort
		if ctrlPort == 0 {
			ctrlPort = 7443
		}
		isReplacing := h.st.Stage != StageOff && h.st.RouteID != "" && h.st.RouteID != req.RouteID && req.Replace
		if err := applyNFTKillSwitch(h.opts.NFTTable, h.opts.TUNName, h.opts.FWMark, entries, ctrlPort, udpPorts, lan, false); err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		h.st.UnderlayInterface, h.st.UnderlayGateway, h.st.LAN = iface, gw, lan
		h.st.DNSBackend = dnsInfo.Backend
		h.st.DNSDetail = dnsInfo.Detail
		h.st.RunID = req.RunID
		h.st.Generation = req.Generation
		h.st.RouteID = req.RouteID
		h.st.AllowedEntries = entries
		h.st.AllowedUDPPorts = udpPorts
		h.st.ControlPort = ctrlPort
		h.st.Stage = StageKillSwitchArmed
		h.st.KillSwitchActive = true
		h.st.TrafficBlocked = true
		if isReplacing {
			h.st.BlockReason = "replacing"
		} else {
			h.st.BlockReason = "connecting"
		}
		h.st.DNSPreservedExternal = false
		h.recordEventLocked(StageKillSwitchArmed, string(ActionPrepareKillSwitch), req.RouteID,
			fmt.Sprintf("armed nft table inet %s (entries=%v, underlay=%s)", h.opts.NFTTable, entries, h.st.UnderlayInterface))
		h.saveStateLocked()
		crashNow := (h.opts.CrashAfter == "killswitch") || (isReplacing && h.opts.CrashAfter == "replace")
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, crashNow

	case ActionOpenTUN:
		if code, msg, ok := h.checkOwnershipLocked(req, false); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		if !h.st.KillSwitchActive {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: "kill-switch must be armed before opening TUN"}, -1, false
		}
		pfx, err := ValidateIPv4CIDR(req.TunnelCIDR)
		if err != nil {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: err.Error()}, -1, false
		}
		fd, err := openAndConfigureTUN(h.opts.TUNName, pfx, req.MTU)
		if err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		// Allow IPv4 packets through the newly created TUN while direct physical egress stays strictly blocked!
		if err := applyNFTKillSwitch(h.opts.NFTTable, h.opts.TUNName, h.opts.FWMark, h.st.AllowedEntries, h.st.ControlPort, h.st.AllowedUDPPorts, h.st.LAN, true); err != nil {
			_ = unix.Close(fd)
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		h.st.Generation = req.Generation
		h.st.RouteID = req.RouteID
		h.st.TunnelCIDR = pfx.String()
		h.st.Stage = StageTUNCreated
		h.recordEventLocked(StageTUNCreated, string(ActionOpenTUN), req.RouteID,
			fmt.Sprintf("opened TUN %s cidr=%s", h.opts.TUNName, pfx.String()))
		h.saveStateLocked()
		return HelperResponse{OK: true, HasFD: true, Status: h.buildStatusLocked()}, fd, h.opts.CrashAfter == "tun"

	case ActionApplyRoutes:
		if code, msg, ok := h.checkOwnershipLocked(req, false); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		if !h.st.KillSwitchActive {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: "kill-switch must be armed before applying routes"}, -1, false
		}
		if err := applyPolicyRoutes(h.opts.TUNName, h.opts.FWMark, h.opts.RouteTable, h.opts.RulePrio); err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		if err := replaceLANRoutes(h.opts.RouteTable, h.st.LAN); err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		h.st.Generation = req.Generation
		h.st.Stage = StageRoutesApplied
		h.recordEventLocked(StageRoutesApplied, string(ActionApplyRoutes), req.RouteID,
			fmt.Sprintf("applied ip rule prio=%d !fwmark 0x%x -> table %d dev %s (IPv6 unreachable)", h.opts.RulePrio, h.opts.FWMark, h.opts.RouteTable, h.opts.TUNName))
		h.saveStateLocked()
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, h.opts.CrashAfter == "routes"

	case ActionApplyDNS:
		if code, msg, ok := h.checkOwnershipLocked(req, false); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		if !h.st.KillSwitchActive {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: "kill-switch must be armed before applying DNS"}, -1, false
		}
		dnsIP, err := ValidateIPv4(req.DNSServer)
		if err != nil {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: err.Error()}, -1, false
		}
		// A LAN prefix may overlap the VPN's DNS address, now or after roaming.
		if _, err := runCmd("ip", "-4", "route", "replace", dnsIP.String()+"/32", "dev", h.opts.TUNName, "table", strconv.Itoa(h.opts.RouteTable)); err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		backend := h.st.DNSBackend
		if backend == "" {
			info, derr := DetectDNSBackend(h.opts.DNSMode, h.opts.ResolvConfPath)
			if derr != nil {
				return HelperResponse{OK: false, Code: "UNSUPPORTED_DNS_BACKEND", Error: derr.Error(), Status: h.buildStatusLocked()}, -1, false
			}
			backend = info.Backend
			h.st.DNSBackend = info.Backend
			h.st.DNSDetail = info.Detail
		}

		if backend == "systemd-resolved" {
			if err := applySystemdResolvedDNS(h.opts.TUNName, dnsIP.String()); err != nil {
				return HelperResponse{OK: false, Code: "INTERNAL", Error: fmt.Sprintf("apply systemd-resolved DNS: %v", err)}, -1, false
			}
			h.st.DNSServer = dnsIP.String()
			h.st.Generation = req.Generation
			h.st.Stage = StageDNSApplied
			h.recordEventLocked(StageDNSApplied, string(ActionApplyDNS), req.RouteID,
				fmt.Sprintf("configured systemd-resolved on %s -> nameserver %s (~.)", h.opts.TUNName, dnsIP.String()))
		} else {
			// Capture original resolv.conf ONLY once per active session so replacements/retries never overwrite it!
			if !h.st.OrigResolvCaptured {
				origBytes, rerr := os.ReadFile(h.opts.ResolvConfPath)
				if rerr == nil {
					if !strings.Contains(string(origBytes), wiretireDNSHeaderPrefix) {
						h.st.OrigResolvPresent = true
						h.st.OrigResolvContent = string(origBytes)
						h.st.OrigResolvSHA256 = sha256Hex(origBytes)
					}
				} else if errors.Is(rerr, os.ErrNotExist) {
					h.st.OrigResolvPresent = false
				}
				h.st.OrigResolvCaptured = true
			}
			managed := formatManagedResolvConf(req.RunID, req.RouteID, dnsIP.String())
			if err := writeFileSafeBindMount(h.opts.ResolvConfPath, managed); err != nil {
				return HelperResponse{OK: false, Code: "INTERNAL", Error: fmt.Sprintf("write managed resolv.conf: %v", err)}, -1, false
			}
			h.st.ManagedResolvSHA256 = sha256Hex(managed)
			h.st.DNSServer = dnsIP.String()
			h.st.Generation = req.Generation
			h.st.Stage = StageDNSApplied
			h.recordEventLocked(StageDNSApplied, string(ActionApplyDNS), req.RouteID,
				fmt.Sprintf("configured %s -> nameserver %s", h.opts.ResolvConfPath, dnsIP.String()))
		}
		h.saveStateLocked()
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, h.opts.CrashAfter == "dns"

	case ActionActivate:
		if code, msg, ok := h.checkOwnershipLocked(req, false); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		h.st.Generation = req.Generation
		h.st.Stage = StageActive
		h.st.TrafficBlocked = false
		h.st.BlockReason = ""
		h.recordEventLocked(StageActive, string(ActionActivate), req.RouteID, "end-to-end tunnel data & DNS verified")
		h.saveStateLocked()
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, false

	case ActionBlockTunnel:
		if code, msg, ok := h.checkOwnershipLocked(req, true); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		// Keep kill-switch strictly ARMED while closing TUN output rule so BOTH existing & new flows are cut!
		entries := h.st.AllowedEntries
		if len(entries) == 0 && len(h.opts.StartupEntries) > 0 {
			entries = h.opts.StartupEntries
		}
		if len(entries) > 0 {
			if err := applyNFTKillSwitch(h.opts.NFTTable, h.opts.TUNName, h.opts.FWMark, entries, h.st.ControlPort, h.st.AllowedUDPPorts, h.st.LAN, false); err != nil {
				return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
			}
		}
		deleteOwnedTUN(h.opts.TUNName)
		h.st.Generation = req.Generation
		h.st.Stage = StageBlocked
		h.st.KillSwitchActive = true
		h.st.TrafficBlocked = true
		h.st.BlockReason = req.BlockReason
		h.recordEventLocked(StageBlocked, string(ActionBlockTunnel), h.st.RouteID,
			fmt.Sprintf("tunnel blocked while kill-switch remains armed (reason=%s)", req.BlockReason))
		h.saveStateLocked()
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, false

	case ActionTeardown:
		if code, msg, ok := h.checkOwnershipLocked(req, true); !ok {
			return HelperResponse{OK: false, Code: code, Error: msg, Status: h.buildStatusLocked()}, -1, false
		}
		// Teardown ONLY WireTire-owned resources in safe reverse order:
		// 1. Restore DNS (systemd-resolved per-interface revert OR SHA-256-guarded resolv.conf restore)
		var preservedExt bool
		var dnsErr error
		if h.st.DNSBackend == "systemd-resolved" {
			dnsErr = revertSystemdResolvedDNS(h.opts.TUNName)
		} else {
			preservedExt, dnsErr = restoreResolvConf(h.opts.ResolvConfPath, h.st.OrigResolvPresent, []byte(h.st.OrigResolvContent), h.st.ManagedResolvSHA256)
		}
		// 2. Remove WireTire priority-1000 ip rules & table 51820 (never modifying main!)
		removePolicyRoutes(h.opts.FWMark, h.opts.RouteTable, h.opts.RulePrio)
		// 3. Delete WireTire TUN interface
		deleteOwnedTUN(h.opts.TUNName)
		// 4. Delete ONLY WireTire's own nftables table (never touching foreign firewall rules!)
		nftErr := removeNFTKillSwitch(h.opts.NFTTable)

		prevRoute := h.st.RouteID
		h.st.Stage = StageOff
		h.st.KillSwitchActive = false
		h.st.TrafficBlocked = false
		h.st.BlockReason = ""
		h.st.RouteID = ""
		h.st.AllowedUDPPorts = nil
		h.st.LAN = underlayLAN{}
		h.st.TunnelCIDR = ""
		h.st.DNSServer = ""
		h.st.DNSBackend = ""
		h.st.DNSDetail = ""
		h.st.OrigResolvCaptured = false
		h.st.OrigResolvPresent = false
		h.st.OrigResolvContent = ""
		h.st.OrigResolvSHA256 = ""
		h.st.ManagedResolvSHA256 = ""
		h.st.DNSPreservedExternal = preservedExt
		if req.ForceClearState {
			h.st.RunID = ""
			h.st.Generation = 0
		}
		h.recordEventLocked(StageOff, string(ActionTeardown), prevRoute,
			fmt.Sprintf("removed only WireTire objects (dns_preserved_external=%v)", preservedExt))
		h.saveStateLocked()

		if dnsErr != nil || nftErr != nil {
			return HelperResponse{
				OK:     false,
				Code:   "INTERNAL",
				Error:  fmt.Sprintf("teardown partial errors: dns=%v nft=%v", dnsErr, nftErr),
				Status: h.buildStatusLocked(),
			}, -1, false
		}
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, false

	case ActionRefreshUnderlay:
		iface, gw, _ := discoverUnderlay(h.opts.TUNName)
		changed := h.st.UnderlayInterface != iface || h.st.UnderlayGateway != gw
		if h.st.KillSwitchActive {
			lan := discoverUnderlayLAN(iface)
			if lan.Interface != h.st.LAN.Interface || !slices.Equal(lan.Subnets, h.st.LAN.Subnets) {
				if err := h.refreshLANLocked(lan); err != nil {
					return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
				}
				changed = true
			}
		}
		h.st.UnderlayInterface = iface
		h.st.UnderlayGateway = gw
		if changed {
			h.recordEventLocked(h.st.Stage, string(ActionRefreshUnderlay), h.st.RouteID,
				fmt.Sprintf("underlay switched to %s (gw=%s)", iface, gw))
			h.saveStateLocked()
		}
		return HelperResponse{OK: true, Status: h.buildStatusLocked()}, -1, false

	case ActionOpenMarkedUDP:
		if req.TargetIP != "" && !h.isEntryAllowedLocked(req.TargetIP) && len(h.opts.StartupEntries) > 0 {
			return HelperResponse{
				OK:    false,
				Code:  "PERMISSION_DENIED",
				Error: fmt.Sprintf("target_ip %s is not in allowed entries", req.TargetIP),
			}, -1, false
		}
		iface, gw, derr := discoverUnderlay(h.opts.TUNName)
		if derr == nil {
			h.st.UnderlayInterface = iface
			h.st.UnderlayGateway = gw
		} else {
			iface = h.st.UnderlayInterface
		}
		fd, err := openMarkedUDPSocket(h.opts.FWMark, iface)
		if err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		return HelperResponse{OK: true, HasFD: true, BoundIface: iface, Status: h.buildStatusLocked()}, fd, false

	case ActionDialMarkedTCP:
		ip, err := ValidateIPv4(req.TargetIP)
		if err != nil {
			return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: err.Error()}, -1, false
		}
		if len(h.opts.StartupEntries) > 0 && !slices.Contains(h.opts.StartupEntries, ip.String()) {
			return HelperResponse{
				OK:    false,
				Code:  "PERMISSION_DENIED",
				Error: fmt.Sprintf("target_ip %s is not in helper startup allowlist", ip.String()),
			}, -1, false
		}
		iface, gw, derr := discoverUnderlay(h.opts.TUNName)
		if derr == nil {
			h.st.UnderlayInterface = iface
			h.st.UnderlayGateway = gw
		} else {
			iface = h.st.UnderlayInterface
		}
		fd, err := dialMarkedTCPSocket(h.opts.FWMark, iface, ip, req.TargetPort, 4*time.Second)
		if err != nil {
			return HelperResponse{OK: false, Code: "INTERNAL", Error: err.Error()}, -1, false
		}
		return HelperResponse{OK: true, HasFD: true, BoundIface: iface, Status: h.buildStatusLocked()}, fd, false

	default:
		return HelperResponse{OK: false, Code: "INVALID_ARGUMENT", Error: fmt.Sprintf("unknown action %q", req.Action)}, -1, false
	}
}
