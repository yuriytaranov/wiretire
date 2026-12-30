package clientcore

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/awg"
	"wiretire/internal/model"
	"wiretire/internal/socks5"
	"wiretire/internal/sysvpn"
)

// systemAWGTunnel wraps an OS kernel TUN AmneziaWG tunnel (wt0) started unprivileged from an SCM_RIGHTS fd.
type systemAWGTunnel struct {
	tun        *awg.Tunnel
	markedBind *awg.MarkedUDPBind
	verifyDNS  string
	tunnelCIDR string
}

func (s *systemAWGTunnel) Dialer() socks5.TunnelDialer { return nil }

func (s *systemAWGTunnel) Verify(ctx context.Context, dnsServer, verifyURL string) (string, error) {
	// Always verify real OS-routed DNS resolution over the system TUN first!
	if dnsServer != "" {
		domain := s.verifyDNS
		if domain == "" {
			domain = "echo.lab.test"
		}
		if err := probeDNSOverOSWithSource(ctx, s.tunnelCIDR, dnsServer, domain); err != nil {
			return "", fmt.Errorf("system TUN DNS verification (%s via %s): %w", domain, dnsServer, err)
		}
	}
	if verifyURL != "" {
		ip, err := verifyHTTPOverOS(ctx, verifyURL)
		if err != nil {
			return "", fmt.Errorf("system TUN HTTP verification (%s): %w", verifyURL, err)
		}
		return ip, nil
	}
	return "", nil
}

func (s *systemAWGTunnel) Close() error {
	if s.tun != nil {
		return s.tun.Close()
	}
	return nil
}

func parseAssignedLocalTunnelIPv4(tunnelCIDR string) net.IP {
	raw := strings.TrimSpace(tunnelCIDR)
	if raw == "" {
		return nil
	}
	if idx := strings.IndexByte(raw, '/'); idx >= 0 {
		raw = raw[:idx]
	}
	ip := net.ParseIP(raw).To4()
	if ip == nil {
		return nil
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, nif := range ifs {
		addrs, _ := nif.Addrs()
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if v.IP != nil && v.IP.To4() != nil && v.IP.To4().Equal(ip) {
					return ip
				}
			case *net.IPAddr:
				if v.IP != nil && v.IP.To4() != nil && v.IP.To4().Equal(ip) {
					return ip
				}
			}
		}
	}
	return nil
}

func probeDNSOverOS(ctx context.Context, dnsServer, domain string) error {
	return probeDNSOverOSWithSource(ctx, "", dnsServer, domain)
}

func probeDNSOverOSWithSource(ctx context.Context, tunnelCIDR, dnsServer, domain string) error {
	if !strings.Contains(dnsServer, ":") {
		dnsServer = net.JoinHostPort(dnsServer, "53")
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	labels := strings.Split(strings.TrimSuffix(domain, "."), ".")
	q := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(q[0:2], txID)
	binary.BigEndian.PutUint16(q[2:4], 0x0100)
	binary.BigEndian.PutUint16(q[4:6], 1)
	for _, lbl := range labels {
		q = append(q, byte(len(lbl)))
		q = append(q, []byte(lbl)...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)

	overallDeadline := time.Now().Add(4 * time.Second)
	if dl, ok := ctx.Deadline(); ok {
		overallDeadline = dl
	}

	buf := make([]byte, 512)
	var lastErr error
	for attempt := 0; ; attempt++ {
		now := time.Now()
		if !now.Before(overallDeadline) {
			if lastErr != nil {
				return lastErr
			}
			return context.DeadlineExceeded
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		tryDeadline := now.Add(550 * time.Millisecond)
		if overallDeadline.Before(tryDeadline) {
			tryDeadline = overallDeadline
		}

		// Re-dial on each retry attempt and bind explicitly to the assigned TUN local IPv4 when present.
		// On Windows Wintun, an early dial at T=0ms before NDIS media-connect would otherwise pin the
		// UDP socket permanently to the physical NIC source IP instead of the tunnel address.
		d := net.Dialer{Timeout: 550 * time.Millisecond}
		if srcIP := parseAssignedLocalTunnelIPv4(tunnelCIDR); srcIP != nil {
			d.LocalAddr = &net.UDPAddr{IP: srcIP, Port: 0}
		}
		conn, derr := d.DialContext(ctx, "udp4", dnsServer)
		if derr != nil && d.LocalAddr != nil {
			d.LocalAddr = nil
			conn, derr = d.DialContext(ctx, "udp4", dnsServer)
		}
		if derr != nil {
			lastErr = derr
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
			continue
		}

		_ = conn.SetWriteDeadline(tryDeadline)
		if _, werr := conn.Write(q); werr != nil {
			_ = conn.Close()
			lastErr = werr
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
			continue
		}

		matched := false
		for {
			_ = conn.SetReadDeadline(tryDeadline)
			n, rerr := conn.Read(buf)
			if rerr != nil {
				lastErr = rerr
				break
			}
			if n >= 12 && binary.BigEndian.Uint16(buf[0:2]) == txID {
				matched = true
				break
			}
		}
		_ = conn.Close()
		if matched {
			return nil
		}
	}
}

func verifyHTTPOverOS(ctx context.Context, rawURL string) (string, error) {
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("verify URL returned HTTP %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var payload struct {
		RemoteIP string `json:"remote_ip"`
	}
	if json.Unmarshal(body, &payload) == nil && payload.RemoteIP != "" {
		return payload.RemoteIP, nil
	}
	return "", nil
}

// dialControlUnderlay returns a marked TCP connection through wiretire-syshelper when configured,
// guaranteeing WireTire's own control-plane channel stays reachable even while system VPN kill-switch
// blocks all unmarked direct traffic from ordinary apps (including to the entry IP!).
func (c *Core) dialControlUnderlay(ctx context.Context, addr string) (net.Conn, error) {
	if c.sysHelper != nil {
		conn, iface, err := c.sysHelper.DialMarkedTCP(ctx, c.runID, c.helperGen(), addr)
		if err == nil {
			c.mu.Lock()
			if iface != "" {
				c.underlayIface = iface
			}
			c.mu.Unlock()
			return conn, nil
		}
		// If kill-switch is active, NEVER fall back to unmarked direct socket!
		c.mu.RLock()
		ks := c.helperStatus.KillSwitchActive
		c.mu.RUnlock()
		if ks {
			return nil, fmt.Errorf("marked control dial failed while kill-switch active: %w", err)
		}
	}
	var d net.Dialer
	d.Timeout = 4 * time.Second
	return d.DialContext(ctx, "tcp", addr)
}

func (c *Core) newMarkedUDPBindForEntry(entryEndpoint string) *awg.MarkedUDPBind {
	if c.sysHelper == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(entryEndpoint)
	if err != nil {
		host = entryEndpoint
	}
	return awg.NewMarkedUDPBind(func() (*net.UDPConn, error) {
		ctx, cancel := context.WithTimeout(c.ctx, 4*time.Second)
		defer cancel()
		uc, iface, uerr := c.sysHelper.OpenMarkedUDP(ctx, c.runID, c.helperGen(), host, 0)
		if uerr != nil {
			return nil, uerr
		}
		if iface != "" {
			c.mu.Lock()
			c.underlayIface = iface
			c.mu.Unlock()
		}
		return uc, nil
	})
}

func (c *Core) helperGen() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.sysGen == 0 {
		return 1
	}
	return c.sysGen
}

func (c *Core) updateHelperStatus(st sysvpn.HelperStatus) {
	c.mu.Lock()
	c.helperStatus = st
	if st.UnderlayInterface != "" {
		c.underlayIface = st.UnderlayInterface
	}
	if st.UnderlayGateway != "" {
		c.underlayGateway = st.UnderlayGateway
	}
	c.mu.Unlock()
	c.broadcastSnapshot()
}

// underlayWatchLoop monitors physical underlay interface and gateway changes (e.g. eth0 -> eth1
// or Wi-Fi subnet/DHCP recovery after sleep) via the helper and rebinds all active WireTire marked
// UDP sockets (system VPN + all independent SOCKS5) plus resets the control-plane gRPC connection
// without altering any user route chain or revision.
func (c *Core) underlayWatchLoop() {
	defer c.wg.Done()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var lastIface, lastGw string

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-t.C:
			if c.sysHelper == nil {
				continue
			}
			rCtx, rCancel := context.WithTimeout(c.ctx, 2*time.Second)
			st, err := c.sysHelper.RefreshUnderlay(rCtx, c.runID, c.helperGen())
			rCancel()
			if err != nil {
				continue
			}

			c.mu.Lock()
			c.helperStatus = st
			newIface := st.UnderlayInterface
			newGw := st.UnderlayGateway
			prev := lastIface
			if prev == "" {
				prev = c.underlayIface
			}
			prevGw := lastGw
			if prevGw == "" {
				prevGw = c.underlayGateway
			}
			c.underlayIface = newIface
			if newGw != "" {
				c.underlayGateway = newGw
			}
			ifaceSwitched := newIface != "" && prev != "" && newIface != prev
			gwSwitched := newGw != "" && prevGw != "" && newGw != prevGw
			gwRecovered := newGw != "" && prevGw == "" && lastIface != ""
			networkChanged := ifaceSwitched || gwSwitched || gwRecovered
			var binds []*awg.MarkedUDPBind
			if networkChanged {
				for _, sess := range c.sessions {
					if sess.markedBind != nil {
						binds = append(binds, sess.markedBind)
					}
				}
			}
			c.mu.Unlock()

			if networkChanged {
				c.logger.Info("underlay network changed; rebinding WireTire transport sockets",
					"from_iface", prev, "to_iface", newIface, "from_gw", prevGw, "to_gw", newGw, "marked_binds", len(binds))
				c.mu.Lock()
				clear(c.entryIPHealth)
				clear(c.entryNodeHealth)
				c.signalRetryWakeLocked()
				c.mu.Unlock()
				c.resetConn()
				for _, mb := range binds {
					if rerr := mb.Rebind(); rerr != nil {
						c.logger.Warn("marked UDP rebind failed", "iface", newIface, "err", rerr)
					}
				}
				c.broadcastSnapshot()
			}
			if newIface != "" {
				lastIface = newIface
			}
			lastGw = newGw
		}
	}
}

func (c *Core) maybeInjectDaemonCrash(stage string) {
	if c.opts.CrashAfterStage != "" && c.opts.CrashAfterStage == stage {
		c.logger.Warn("client daemon fault injection triggered exit", "stage", stage)
		os.Exit(98)
	}
}

func (c *Core) allowedEntriesForHelper(extraEndpoints ...string) []string {
	c.mu.RLock()
	strictAllowed := append([]string(nil), c.localCfg.AllowedRemoteEntries...)
	ctrlEP := c.endpoint
	profEPs := append([]string(nil), c.prof.Endpoints...)
	var nodeEPs []string
	for _, n := range c.nodes {
		nodeEPs = append(nodeEPs, n.GetEndpoints()...)
	}
	c.mu.RUnlock()

	extractIPv4 := func(raw string) string {
		host := strings.TrimSpace(raw)
		if host == "" {
			return ""
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		ip, err := sysvpn.ValidateIPv4(host)
		if err != nil || ip.IsLoopback() {
			return ""
		}
		return ip.String()
	}

	seen := make(map[string]bool)
	var out []string
	addCandidate := func(raw string) {
		if len(out) >= 32 {
			return
		}
		ipStr := extractIPv4(raw)
		if ipStr != "" && !seen[ipStr] {
			seen[ipStr] = true
			out = append(out, ipStr)
		}
	}

	if len(strictAllowed) > 0 {
		for _, a := range strictAllowed {
			addCandidate(a)
		}
	} else {
		for _, extra := range extraEndpoints {
			addCandidate(extra)
		}
		addCandidate(ctrlEP)
		for _, ep := range profEPs {
			addCandidate(ep)
		}
		for _, ep := range nodeEPs {
			addCandidate(ep)
		}
		// Last-resort DNS resolution only when profile contained solely hostnames and zero IPv4 literals.
		if len(out) == 0 {
			allCands := append([]string(nil), extraEndpoints...)
			allCands = append(allCands, ctrlEP)
			allCands = append(allCands, profEPs...)
			for _, candidate := range allCands {
				host := strings.TrimSpace(candidate)
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				}
				if host == "" {
					continue
				}
				rctx, cancel := context.WithTimeout(c.ctx, 1500*time.Millisecond)
				ips, err := net.DefaultResolver.LookupIP(rctx, "ip4", host)
				cancel()
				if err == nil {
					for _, ip := range ips {
						addCandidate(ip.String())
					}
				}
				if len(out) > 0 {
					break
				}
			}
		}
	}

	validated, err := sysvpn.ValidateEntryIPs(out)
	if err != nil {
		return nil
	}
	return validated
}

// Keep existing SOCKS transports working when arming or replacing a system
// tunnel. Only non-standard ports need an explicit helper exception.
func (c *Core) allowedUDPPortsForHelper(extraEndpoints ...string) []uint16 {
	if _, native := c.sysHelper.(sysvpn.DirectTUNController); native {
		return nil
	}
	var ports []uint16
	add := func(raw string) {
		_, port, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		p, err := strconv.ParseUint(port, 10, 16)
		if err == nil && p != 0 && p != 51820 && (p < 20000 || p > 29999) {
			ports = append(ports, uint16(p))
		}
	}
	for _, ep := range extraEndpoints {
		add(ep)
	}
	c.mu.RLock()
	for _, sess := range c.sessions {
		if sess.desiredState == DesiredConnected && !sess.manualDisconnect {
			add(sess.entryEndpoint)
		}
	}
	c.mu.RUnlock()

	// Bound the helper payload by distinct ports, not by candidate IP count.
	slices.Sort(ports)
	return slices.Compact(ports)
}

// preflightSystemReplace validates that a replacement system route is authorized and ready
// BEFORE tearing down the currently active protected system VPN route (M09 §2.1).
func (c *Core) preflightSystemReplace(ctx context.Context, routeID string, revNum uint64) (*pb.GetPreparedProfileResponse, awg.Key, error) {
	privKey, err := loadOrCreateRouteAWGKey(c.opts.ConfigDir, routeID)
	if err != nil {
		return nil, awg.Key{}, err
	}
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cc, err := c.getConn()
	if err != nil {
		return nil, awg.Key{}, err
	}
	profResp, err := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(pCtx, &pb.GetPreparedProfileRequest{
		RouteId:            routeID,
		Revision:           revNum,
		SessionSlot:        "route:" + routeID,
		ClientPublicAwgKey: privKey.PublicKey().Base64(),
	})
	if err != nil {
		if ctx.Err() == nil && shouldResetControlConn(err) {
			c.resetConnIf(cc)
		}
		return nil, awg.Key{}, err
	}
	c.mu.RLock()
	allowed := append([]string(nil), c.localCfg.AllowedRemoteEntries...)
	c.mu.RUnlock()
	if !isAllowedRemoteEndpoint(profResp.GetEntryEndpoint(), allowed) {
		return nil, awg.Key{}, fmt.Errorf("entry endpoint %q is blocked by allowed_remote_entries %v", profResp.GetEntryEndpoint(), allowed)
	}
	return profResp, privKey, nil
}

// systemSessionSupervisor manages the full recoverable System VPN lifecycle:
// 1. Arm nftables kill-switch FIRST (before any TUN/route/DNS mutation)
// 2. Fetch prepared profile via marked control-plane socket
// 3. Open kernel TUN via helper SCM_RIGHTS + start unprivileged amneziawg-go with MarkedUDPBind
// 4. Apply policy routes (table 51820 + IPv6 unreachable)
// 5. Apply isolated resolv.conf
// 6. Verify real OS DNS + data transfer over wt0 BEFORE marking connected
// 7. Watch lease expiry, Exit liveness, and underlay changes — keeping direct egress closed while desired==connected!
func (c *Core) systemSessionSupervisor(
	ctx context.Context,
	routeID string,
	gen uint64,
	replaceMode bool,
	prefetchedProf *pb.GetPreparedProfileResponse,
	firstAttemptDone chan struct{},
) {
	var firstOnce sync.Once
	signalFirst := func() { firstOnce.Do(func() { close(firstAttemptDone) }) }
	defer signalFirst()

	delay := c.opts.BaseRetryDelay
	usedPrefetch := false

	for {
		if ctx.Err() != nil {
			return
		}

		c.mu.RLock()
		sess := c.sessions[routeID]
		if sess == nil || sess.generation != gen || sess.manualDisconnect {
			c.mu.RUnlock()
			return
		}
		pinnedRev := sess.pinnedRevision
		verifyURL := sess.verifyURL
		verifyDNS := sess.verifyDNSName
		allowedEntries := append([]string(nil), c.localCfg.AllowedRemoteEntries...)
		sysGen := c.sysGen
		c.mu.RUnlock()

		// Step 1: Arm kill-switch BEFORE changing TUN/routes/DNS (direct egress closed immediately!).
		helperEntries := c.allowedEntriesForHelper("")
		helperUDPPorts := c.allowedUDPPortsForHelper()
		ctrlPort := c.controlEndpointPort()
		ksCtx, ksCancel := context.WithTimeout(ctx, 5*time.Second)
		ksSt, ksErr := c.sysHelper.PrepareKillSwitch(ksCtx, sysvpn.HelperRequest{
			RunID:           c.runID,
			Generation:      sysGen,
			Takeover:        true,
			Replace:         replaceMode,
			RouteID:         routeID,
			AllowedEntries:  helperEntries,
			AllowedUDPPorts: helperUDPPorts,
			ControlPort:     ctrlPort,
		})
		ksCancel()
		if ksErr != nil {
			if strings.Contains(ksErr.Error(), "UNSUPPORTED_DNS_BACKEND") || strings.Contains(ksErr.Error(), "PERMISSION_DENIED") {
				// Refusal before altering network: do NOT claim kill-switch is active and do NOT loop forever!
				c.recordSystemFailure(routeID, gen, VPNError, model.ReasonHelperUnavailable, "unsupported_dns",
					fmt.Sprintf("system VPN refused before altering network: %v", ksErr), false, true)
				signalFirst()
				return
			}
			c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "helper_unavailable",
				fmt.Sprintf("prepare kill-switch failed: %v", ksErr), true, false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}
		c.updateHelperStatus(ksSt)
		c.maybeInjectDaemonCrash("killswitch")
		if replaceMode {
			c.maybeInjectDaemonCrash("replace")
		}

		// Step 2: Fetch prepared profile (using marked control-plane dialer!).
		privKey, err := loadOrCreateRouteAWGKey(c.opts.ConfigDir, routeID)
		if err != nil {
			c.recordSystemFailure(routeID, gen, VPNBlocked, model.ReasonNone, "key_error", fmt.Sprintf("route AWG key: %v", err), true, true)
			signalFirst()
			return
		}

		var profResp *pb.GetPreparedProfileResponse
		var profErr error
		var usedCC *grpc.ClientConn
		if prefetchedProf != nil && !usedPrefetch {
			profResp = prefetchedProf
			usedPrefetch = true
		} else {
			profCtx, profCancel := context.WithTimeout(ctx, 5*time.Second)
			cc, dialErr := c.getConn()
			usedCC = cc
			if dialErr != nil {
				profErr = dialErr
			} else {
				profResp, profErr = pb.NewConnectionsServiceClient(cc).GetPreparedProfile(profCtx, &pb.GetPreparedProfileRequest{
					RouteId:            routeID,
					Revision:           pinnedRev,
					SessionSlot:        "route:" + routeID,
					ClientPublicAwgKey: privKey.PublicKey().Base64(),
				})
			}
			profCancel()
		}

		if profErr != nil {
			if isTerminalAuthError(profErr) {
				reason := model.ReasonGrantExpired
				blockReason := "grant_expired"
				st := VPNBlocked
				if strings.Contains(profErr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(profErr) == codes.Unauthenticated {
					reason = model.ReasonDeviceRevoked
					blockReason = "device_revoked"
					st = VPNAuthRequired
				}
				bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
				if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
					RunID: c.runID, Generation: sysGen, Takeover: true, BlockReason: blockReason,
				}); berr == nil {
					c.updateHelperStatus(bst)
				}
				bCancel()
				c.recordSystemFailure(routeID, gen, st, reason, blockReason, profErr.Error(), true, true)
				signalFirst()
				return
			}
			if ctx.Err() == nil && usedCC != nil && shouldResetControlConn(profErr) {
				c.resetConnIf(usedCC)
			}
			c.recordSystemFailure(routeID, gen, VPNRetrying, classifyErrorReason(profErr), "connecting", profErr.Error(), true, false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}

		entryNodeID, entryCandidates := c.candidateEntryEndpoints(routeID, profResp.GetRevision(), profResp.GetEntryEndpoint(), allowedEntries)
		if !isAllowedRemoteEndpoint(profResp.GetEntryEndpoint(), allowedEntries) && (len(entryCandidates) == 0 || !isAllowedRemoteEndpoint(entryCandidates[0], allowedEntries)) {
			msg := fmt.Sprintf("entry endpoint %q is blocked by allowed_remote_entries %v", profResp.GetEntryEndpoint(), allowedEntries)
			c.recordSystemFailure(routeID, gen, VPNBlocked, model.ReasonInvalidRouteGraph, "entry_blocked", msg, true, true)
			signalFirst()
			return
		}
		if len(entryCandidates) > 0 {
			profResp.EntryEndpoint = entryCandidates[0]
		}

		// Ensure ALL candidate entry IPv4s and custom AWG UDP ports of the pinned entry node are permitted
		// before opening TUN / applying 0.0.0.0/1 TUN routes.
		endpoints := append([]string{profResp.GetEntryEndpoint()}, entryCandidates...)
		withRouteEntry := c.allowedEntriesForHelper(endpoints...)
		withRouteUDPPorts := c.allowedUDPPortsForHelper(endpoints...)
		if len(withRouteEntry) > 0 && (!slices.Equal(withRouteEntry, helperEntries) || !slices.Equal(withRouteUDPPorts, helperUDPPorts)) {
			ks2Ctx, ks2Cancel := context.WithTimeout(ctx, 4*time.Second)
			ks2St, ks2Err := c.sysHelper.PrepareKillSwitch(ks2Ctx, sysvpn.HelperRequest{
				RunID:           c.runID,
				Generation:      sysGen,
				Takeover:        true,
				Replace:         true,
				RouteID:         routeID,
				AllowedEntries:  withRouteEntry,
				AllowedUDPPorts: withRouteUDPPorts,
				ControlPort:     ctrlPort,
			})
			ks2Cancel()
			if ks2Err != nil {
				c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "helper_unavailable",
					fmt.Sprintf("update kill-switch for route entry: %v", ks2Err), true, false)
				signalFirst()
				if !c.sleepRetry(ctx, delay, true) {
					return
				}
				delay = c.nextRetryDelay(delay)
				continue
			}
			c.updateHelperStatus(ks2St)
		}

		// Step 3: Open kernel TUN (either via privileged direct controller on macOS/Windows or via
		// Linux helper SCM_RIGHTS) and start amneziawg-go with MarkedUDPBind.
		tunCfg, err := buildAWGConfigFromProfile(routeID, privKey, profResp)
		if err != nil {
			c.recordSystemFailure(routeID, gen, VPNBlocked, model.ReasonInvalidRouteGraph, "invalid_profile", err.Error(), true, true)
			signalFirst()
			return
		}
		exitPubKey := tunCfg.Peers[0].PublicKey
		markedBind := c.newMarkedUDPBindForEntry(profResp.GetEntryEndpoint())
		tunCfg.CustomBind = markedBind

		var awgTun *awg.Tunnel
		if directCtrl, ok := c.sysHelper.(sysvpn.DirectTUNController); ok && directCtrl.UsesDirectTUN() {
			tunCfg.InterfaceName = directCtrl.PreferredTUNName()
			awgTun, err = awg.StartTUN(tunCfg)
			if err != nil {
				c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "tun_open_failed",
					fmt.Sprintf("create direct system TUN failed: %v", err), true, false)
				signalFirst()
				if !c.sleepRetry(ctx, delay, true) {
					return
				}
				delay = c.nextRetryDelay(delay)
				continue
			}
			tunCtx, tunCancel := context.WithTimeout(ctx, 5*time.Second)
			tunSt, tunErr := directCtrl.ConfigureCreatedTUN(tunCtx, awgTun.InterfaceName(), sysvpn.HelperRequest{
				RunID:      c.runID,
				Generation: sysGen,
				RouteID:    routeID,
				TunnelCIDR: profResp.GetTunnelAddress(),
				MTU:        awg.DefaultMTU,
			})
			tunCancel()
			if tunErr != nil {
				_ = awgTun.Close()
				c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "tun_config_failed",
					fmt.Sprintf("configure direct system TUN failed: %v", tunErr), true, false)
				signalFirst()
				if !c.sleepRetry(ctx, delay, true) {
					return
				}
				delay = c.nextRetryDelay(delay)
				continue
			}
			c.updateHelperStatus(tunSt)
		} else {
			tunCtx, tunCancel := context.WithTimeout(ctx, 5*time.Second)
			tunFile, tunSt, tunErr := c.sysHelper.OpenTUN(tunCtx, sysvpn.HelperRequest{
				RunID:      c.runID,
				Generation: sysGen,
				RouteID:    routeID,
				TunnelCIDR: profResp.GetTunnelAddress(),
				MTU:        awg.DefaultMTU,
			})
			tunCancel()
			if tunErr != nil {
				c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "tun_open_failed",
					fmt.Sprintf("open system TUN failed: %v", tunErr), true, false)
				signalFirst()
				if !c.sleepRetry(ctx, delay, true) {
					return
				}
				delay = c.nextRetryDelay(delay)
				continue
			}
			c.updateHelperStatus(tunSt)
			awgTun, err = awg.StartTUNFromFile(tunCfg, tunFile)
			if err != nil {
				c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonExitUnreachable, "awg_start_failed",
					fmt.Sprintf("start system AWG TUN: %v", err), true, false)
				signalFirst()
				if !c.sleepRetry(ctx, delay, true) {
					return
				}
				delay = c.nextRetryDelay(delay)
				continue
			}
		}
		c.maybeInjectDaemonCrash("tun")

		sysHandle := &systemAWGTunnel{
			tun:        awgTun,
			markedBind: markedBind,
			verifyDNS:  verifyDNS,
			tunnelCIDR: profResp.GetTunnelAddress(),
		}

		// Step 4: Apply policy routing (table 51820 + IPv6 unreachable).
		rtCtx, rtCancel := context.WithTimeout(ctx, 5*time.Second)
		rtSt, rtErr := c.sysHelper.ApplyRoutes(rtCtx, sysvpn.HelperRequest{
			RunID:      c.runID,
			Generation: sysGen,
			RouteID:    routeID,
		})
		rtCancel()
		if rtErr != nil {
			_ = sysHandle.Close()
			c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "routes_failed",
				fmt.Sprintf("apply policy routes: %v", rtErr), true, false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}
		c.updateHelperStatus(rtSt)
		c.maybeInjectDaemonCrash("routes")

		// Step 5: Apply isolated DNS (resolv.conf -> Exit DNS).
		if profResp.GetDnsServer() != "" {
			dnsCtx, dnsCancel := context.WithTimeout(ctx, 5*time.Second)
			dnsSt, dnsErr := c.sysHelper.ApplyDNS(dnsCtx, sysvpn.HelperRequest{
				RunID:      c.runID,
				Generation: sysGen,
				RouteID:    routeID,
				DNSServer:  profResp.GetDnsServer(),
			})
			dnsCancel()
			if dnsErr != nil {
				_ = sysHandle.Close()
				c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonHelperUnavailable, "dns_failed",
					fmt.Sprintf("apply DNS: %v", dnsErr), true, false)
				signalFirst()
				if !c.sleepRetry(ctx, delay, true) {
					return
				}
				delay = c.nextRetryDelay(delay)
				continue
			}
			c.updateHelperStatus(dnsSt)
			c.maybeInjectDaemonCrash("dns")
		}

		// Generation-fenced transition to verifying.
		if !c.setSystemSessionVerifying(routeID, gen, profResp, sysHandle, markedBind, awgTun.InterfaceName()) {
			_ = sysHandle.Close()
			return
		}

		// Step 6: Verify BOTH real DNS and data transfer over wt0 BEFORE marking connected,
		// trying alternative registered IPs of the SAME entry node live in-place if one IP is UDP-blocked!
		var egressIP string
		var verErr error
		for candIdx, candEP := range entryCandidates {
			if candIdx > 0 {
				_ = sysHandle.UpdateEntryEndpoint(exitPubKey, candEP)
				profResp.EntryEndpoint = candEP
				c.mu.Lock()
				if cur := c.sessions[routeID]; cur != nil && cur.generation == gen {
					cur.entryEndpoint = candEP
				}
				c.mu.Unlock()
			}
			tryTimeout := 7 * time.Second
			if len(entryCandidates) > 1 && candIdx+1 < len(entryCandidates) {
				tryTimeout = 3200 * time.Millisecond
			}
			verCtx, verCancel := context.WithTimeout(ctx, tryTimeout)
			egressIP, verErr = sysHandle.Verify(verCtx, profResp.GetDnsServer(), verifyURL)
			verCancel()
			if verErr == nil {
				c.recordEntryCandidateSuccess(entryNodeID, candEP)
				break
			}
			c.recordEntryCandidateFailure(entryNodeID, candEP)
		}
		if verErr != nil {
			c.recordEntryNodeAllFailed(entryNodeID)
			_ = sysHandle.Close()
			c.clearSessionTunnel(routeID, gen, sysHandle)
			blockReason := "exit_unreachable"
			if replaceMode {
				blockReason = "replace_failed"
			}
			bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
			if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
				RunID: c.runID, Generation: sysGen, Takeover: true, BlockReason: blockReason,
			}); berr == nil {
				c.updateHelperStatus(bst)
			}
			bCancel()
			c.reportAWGStatusBestEffort(routeID, profResp.GetRevision(), "unreachable", pb.UIReason_UI_REASON_EXIT_UNREACHABLE)
			c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonExitUnreachable, blockReason,
				fmt.Sprintf("system AWG verification failed: %v", verErr), true, false)
			signalFirst()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
			continue
		}

		// Mark helper Active + promote session to VPNConnected!
		actCtx, actCancel := context.WithTimeout(ctx, 3*time.Second)
		if ast, aerr := c.sysHelper.Activate(actCtx, sysvpn.HelperRequest{
			RunID: c.runID, Generation: sysGen, RouteID: routeID,
		}); aerr == nil {
			c.updateHelperStatus(ast)
		}
		actCancel()

		if !c.promoteSessionConnected(routeID, gen, profResp, sysHandle, egressIP) {
			_ = sysHandle.Close()
			return
		}
		c.mu.Lock()
		if sess := c.sessions[routeID]; sess != nil && sess.generation == gen {
			sess.trafficBlocked = false
			sess.blockReason = ""
			sess.systemTUN = awgTun.InterfaceName()
			sess.markedBind = markedBind
			if sess.leaseIssuedAt.IsZero() {
				sess.leaseIssuedAt = c.nowFn().UTC()
			}
		}
		c.mu.Unlock()
		c.broadcastSnapshot()

		c.reportAWGStatusBestEffort(routeID, profResp.GetRevision(), "connected", pb.UIReason_UI_REASON_UNSPECIFIED)
		replaceMode = false
		delay = c.opts.BaseRetryDelay
		signalFirst()

		// Step 7: Active health & lease watchdog loop.
		outcome := c.watchActiveSystemTunnel(ctx, routeID, gen, sysHandle, privKey, profResp, verifyURL)
		_ = sysHandle.Close()
		c.clearSessionTunnel(routeID, gen, sysHandle)

		switch outcome {
		case systemWatchStop:
			return
		case systemWatchRetry:
			bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
			if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
				RunID: c.runID, Generation: sysGen, Takeover: true, BlockReason: "exit_unreachable",
			}); berr == nil {
				c.updateHelperStatus(bst)
			}
			bCancel()
			if !c.sleepRetry(ctx, delay, true) {
				return
			}
			delay = c.nextRetryDelay(delay)
		case systemWatchLeaseExpired:
			// Keep kill-switch STRICTLY ARMED with wt0 closed!
			// Wait for Control Plane to return; if authorized, re-establish same pinned path;
			// if revoked, transition permanently to VPNAuthRequired (blocked until manual disconnect).
			bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
			if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
				RunID: c.runID, Generation: sysGen, Takeover: true, BlockReason: "grant_expired",
			}); berr == nil {
				c.updateHelperStatus(bst)
			}
			bCancel()
			c.recordSystemFailure(routeID, gen, VPNBlocked, model.ReasonGrantExpired, "grant_expired",
				"access lease expired while control plane was unreachable; traffic blocked", true, false)

			if !c.waitControlRecoveryAfterLeaseExpiry(ctx, routeID, gen, pinnedRev, privKey, sysGen) {
				return
			}
			delay = c.opts.BaseRetryDelay
		}
	}
}

type systemWatchOutcome int

const (
	systemWatchStop systemWatchOutcome = iota
	systemWatchRetry
	systemWatchLeaseExpired
)

func (c *Core) watchActiveSystemTunnel(
	ctx context.Context,
	routeID string,
	gen uint64,
	tun TunnelHandle,
	privKey awg.Key,
	profResp *pb.GetPreparedProfileResponse,
	verifyURL string,
) systemWatchOutcome {
	validUntil := time.Unix(0, profResp.GetValidUntilUnixNs()).UTC()
	initialValidUntil := validUntil
	leaseDuration := validUntil.Sub(c.nowFn().UTC())
	if leaseDuration <= 0 {
		leaseDuration = time.Hour
	}

	c.mu.Lock()
	if sess := c.sessions[routeID]; sess != nil && sess.generation == gen {
		if sess.leaseIssuedAt.IsZero() {
			sess.leaseIssuedAt = c.nowFn().UTC()
		}
		sess.leaseValidUntil = validUntil
	}
	c.mu.Unlock()

	checkInterval := min(c.opts.HealthCheckInterval, 1*time.Second)
	if checkInterval < 300*time.Millisecond {
		checkInterval = 300 * time.Millisecond
	}
	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	lastVerifyAt := c.nowFn().UTC()
	for {
		select {
		case <-ctx.Done():
			return systemWatchStop
		case <-ticker.C:
			now := c.nowFn().UTC()

			// Track completely elapsed original lease periods separately from renewal count!
			if leaseDuration > 0 && !initialValidUntil.IsZero() {
				elapsed := now.Sub(initialValidUntil.Add(-leaseDuration))
				if elapsed > 0 {
					completed := int(elapsed / leaseDuration)
					c.mu.Lock()
					if sess := c.sessions[routeID]; sess != nil && sess.generation == gen && completed > sess.leaseCompletedPeriods {
						sess.leaseCompletedPeriods = completed
					}
					c.mu.Unlock()
				}
			}

			// Enforce strict local lease deadline (NEVER extend without Control Plane!).
			if !validUntil.IsZero() && !validUntil.After(now) {
				return systemWatchLeaseExpired
			}

			// Proactive renewal when < 50% lease remains.
			renewWindow := min(leaseDuration/2, 5*time.Minute)
			if renewWindow < 2*time.Second {
				renewWindow = 2 * time.Second
			}
			if !validUntil.IsZero() && validUntil.Sub(now) < renewWindow {
				if cc, err := c.getConn(); err == nil {
					rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
					renewed, rerr := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(rCtx, &pb.GetPreparedProfileRequest{
						RouteId:            routeID,
						Revision:           profResp.GetRevision(),
						SessionSlot:        "route:" + routeID,
						ClientPublicAwgKey: privKey.PublicKey().Base64(),
					})
					rCancel()
					if rerr == nil && renewed.GetValidUntilUnixNs() > 0 {
						newVU := time.Unix(0, renewed.GetValidUntilUnixNs()).UTC()
						if newVU.After(validUntil) {
							validUntil = newVU
							c.mu.Lock()
							if sess := c.sessions[routeID]; sess != nil && sess.generation == gen {
								sess.leaseValidUntil = validUntil
								sess.leaseRenewalCount++
								sess.observedAt = c.nowFn().UTC()
							}
							c.mu.Unlock()
							c.broadcastSnapshot()
						}
					} else if rerr != nil {
						if isTerminalAuthError(rerr) {
							reason := model.ReasonGrantExpired
							blockReason := "grant_expired"
							st := VPNBlocked
							if strings.Contains(rerr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(rerr) == codes.Unauthenticated {
								reason = model.ReasonDeviceRevoked
								blockReason = "device_revoked"
								st = VPNAuthRequired
							}
							bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
							if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
								RunID: c.runID, Generation: c.helperGen(), Takeover: true, BlockReason: blockReason,
							}); berr == nil {
								c.updateHelperStatus(bst)
							}
							bCancel()
							c.recordSystemFailure(routeID, gen, st, reason, blockReason, rerr.Error(), true, true)
							return systemWatchStop
						}
						if ctx.Err() == nil && shouldResetControlConn(rerr) {
							c.resetConnIf(cc)
						}
					}
				}
			}

			// Periodic end-to-end tunnel health verification (DNS + optional HTTP).
			if now.Sub(lastVerifyAt) >= c.opts.HealthCheckInterval {
				lastVerifyAt = now
				vCtx, vCancel := context.WithTimeout(ctx, 3*time.Second)
				egressIP, verr := tun.Verify(vCtx, profResp.GetDnsServer(), verifyURL)
				vCancel()
				if verr != nil && c.inPostWakeWindow(postWakeVerifyGrace) && (validUntil.IsZero() || validUntil.After(c.nowFn().UTC().Add(2*time.Second))) {
					c.rebindSessionSocket(routeID, gen)
					if sleepCtx(ctx, time.Second) {
						vCtx2, vCancel2 := context.WithTimeout(ctx, 3*time.Second)
						egressIP, verr = tun.Verify(vCtx2, profResp.GetDnsServer(), verifyURL)
						vCancel2()
					}
				}
				if verr != nil {
					c.reportAWGStatusBestEffort(routeID, profResp.GetRevision(), "unreachable", pb.UIReason_UI_REASON_EXIT_UNREACHABLE)
					c.recordSystemFailure(routeID, gen, VPNRetrying, model.ReasonExitUnreachable, "exit_unreachable",
						fmt.Sprintf("system tunnel health check failed: %v", verr), true, false)
					return systemWatchRetry
				}
				c.mu.Lock()
				if sess := c.sessions[routeID]; sess != nil && sess.generation == gen && sess.vpnState == VPNConnected {
					sess.observedAt = c.nowFn().UTC()
					if sess.verifiedExit != nil {
						sess.verifiedExit.VerifiedAt = sess.observedAt
						if egressIP != "" {
							sess.verifiedExit.EgressIP = egressIP
						}
					}
				}
				c.mu.Unlock()
			}
		}
	}
}

func (c *Core) waitControlRecoveryAfterLeaseExpiry(
	ctx context.Context,
	routeID string,
	gen uint64,
	pinnedRev uint64,
	privKey awg.Key,
	sysGen uint64,
) bool {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			c.mu.RLock()
			sess := c.sessions[routeID]
			alive := sess != nil && sess.generation == gen && !sess.manualDisconnect
			c.mu.RUnlock()
			if !alive {
				return false
			}
			cc, err := c.getConn()
			if err != nil {
				continue
			}
			pCtx, pCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			_, perr := pb.NewConnectionsServiceClient(cc).GetPreparedProfile(pCtx, &pb.GetPreparedProfileRequest{
				RouteId:            routeID,
				Revision:           pinnedRev,
				SessionSlot:        "route:" + routeID,
				ClientPublicAwgKey: privKey.PublicKey().Base64(),
			})
			pCancel()
			if perr == nil {
				// Control plane is back and device is authorized! Resume pinned path!
				return true
			}
			if ctx.Err() == nil && shouldResetControlConn(perr) {
				c.resetConnIf(cc)
			}
			if strings.Contains(perr.Error(), string(model.ReasonDeviceRevoked)) || status.Code(perr) == codes.Unauthenticated {
				bCtx, bCancel := context.WithTimeout(c.ctx, 3*time.Second)
				if bst, berr := c.sysHelper.BlockTunnel(bCtx, sysvpn.HelperRequest{
					RunID: c.runID, Generation: sysGen, Takeover: true, BlockReason: "device_revoked",
				}); berr == nil {
					c.updateHelperStatus(bst)
				}
				bCancel()
				c.recordSystemFailure(routeID, gen, VPNAuthRequired, model.ReasonDeviceRevoked, "device_revoked",
					perr.Error(), true, true)
				return false
			}
		}
	}
}

func (c *Core) setSystemSessionVerifying(
	routeID string,
	gen uint64,
	prof *pb.GetPreparedProfileResponse,
	tun TunnelHandle,
	mb *awg.MarkedUDPBind,
	tunName string,
) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sess := c.sessions[routeID]
	if sess == nil || sess.generation != gen || sess.manualDisconnect || c.closed {
		return false
	}
	sess.tun = tun
	sess.markedBind = mb
	sess.systemTUN = tunName
	sess.vpnState = VPNVerifying
	sess.trafficBlocked = true
	sess.blockReason = "connecting"
	sess.pinnedRevision = prof.GetRevision()
	sess.entryEndpoint = prof.GetEntryEndpoint()
	sess.tunnelAddress = prof.GetTunnelAddress()
	sess.dnsServer = prof.GetDnsServer()
	sess.exitPubKey = prof.GetExitPublicAwgKey()
	if prof.GetValidUntilUnixNs() > 0 {
		sess.leaseValidUntil = time.Unix(0, prof.GetValidUntilUnixNs()).UTC()
	}
	sess.observedAt = c.nowFn().UTC()
	go c.broadcastSnapshot()
	return true
}

func (c *Core) recordSystemFailure(
	routeID string,
	gen uint64,
	st VPNState,
	reason model.UIReason,
	blockReason string,
	detail string,
	trafficBlocked bool,
	terminal bool,
) {
	c.mu.Lock()
	sess := c.sessions[routeID]
	if sess == nil || sess.generation != gen || sess.manualDisconnect {
		c.mu.Unlock()
		return
	}
	sess.vpnState = st
	sess.lastErrReason = reason
	sess.lastErr = detail
	sess.trafficBlocked = trafficBlocked
	sess.blockReason = blockReason
	sess.observedAt = c.nowFn().UTC()
	if !terminal {
		sess.retryCount++
	} else if sess.tun != nil {
		_ = sess.tun.Close()
		sess.tun = nil
	}
	c.mu.Unlock()
	c.broadcastSnapshot()
}

func humanSummaryForSession(snap RouteSessionSnapshot, ctrlState ControlState) string {
	if snap.Mode == ModeOff || snap.VPNState == VPNOff {
		return "VPN выключен"
	}
	switch snap.VPNState {
	case VPNConnecting, VPNVerifying:
		if snap.Mode == ModeSystem || snap.TrafficBlocked {
			return "подключаемся, прямой выход закрыт"
		}
		return "подключаемся"
	case VPNConnected:
		if ctrlState == ControlUnreachable || ctrlState == ControlDegraded {
			return "туннель работает, управление недоступно"
		}
		return "туннель работает"
	case VPNBlocked:
		if snap.LastErrorReason == model.ReasonGrantExpired || snap.BlockReason == "grant_expired" {
			return "срок допуска истёк, трафик заблокирован"
		}
		if snap.BlockReason == "replace_failed" {
			return "замена не удалась, трафик заблокирован"
		}
		return "трафик заблокирован"
	case VPNAuthRequired:
		return "устройство отозвано, трафик заблокирован"
	case VPNRetrying:
		if snap.Mode == ModeSystem || snap.TrafficBlocked {
			return "туннель недоступен, прямой выход закрыт (повтор)"
		}
		return "повтор подключения к выбранному пути"
	case VPNError:
		if snap.LastErrorReason == model.ReasonGrantExpired {
			return "срок допуска истёк, трафик заблокирован"
		}
		if snap.TrafficBlocked {
			return "ошибка туннеля, трафик заблокирован"
		}
		return "ошибка подключения"
	default:
		return string(snap.VPNState)
	}
}
