package clientcore

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"wiretire/internal/awg"
)

const localEntryHealthTTL = 15 * time.Minute

type entryIPRecord struct {
	usable    bool
	checkedAt time.Time
}

type entryNodeRecord struct {
	unreachable bool
	checkedAt   time.Time
}

type peerEndpointUpdater interface {
	UpdateEntryEndpoint(exitPubKey awg.Key, newEndpoint string) error
}

func (r *realAWGTunnel) UpdateEntryEndpoint(exitPubKey awg.Key, newEndpoint string) error {
	if r == nil || r.tun == nil {
		return fmt.Errorf("tunnel not initialized")
	}
	return r.tun.UpdatePeer(awg.PeerConfig{
		PublicKey:           exitPubKey,
		Endpoint:            newEndpoint,
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		PersistentKeepalive: 5,
	})
}

func (s *systemAWGTunnel) UpdateEntryEndpoint(exitPubKey awg.Key, newEndpoint string) error {
	if s == nil || s.tun == nil {
		return fmt.Errorf("system tunnel not initialized")
	}
	return s.tun.UpdatePeer(awg.PeerConfig{
		PublicKey:           exitPubKey,
		Endpoint:            newEndpoint,
		AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		PersistentKeepalive: 5,
	})
}

// ResetLocalEntryHealth clears device-local entry IP & entry-node reachability observations
// (for example when the client device switches between Wi-Fi and cellular/Ethernet networks).
func (c *Core) ResetLocalEntryHealth() {
	c.mu.Lock()
	clear(c.entryIPHealth)
	clear(c.entryNodeHealth)
	c.mu.Unlock()
	c.broadcastSnapshot()
}

func (c *Core) resolveEntryNodeIDLocked(routeID string, pinnedRev uint64) string {
	r := c.routes[routeID]
	if r == nil {
		return ""
	}
	targetRev := pinnedRev
	if targetRev == 0 {
		targetRev = r.GetActiveRevision()
		if targetRev == 0 {
			targetRev = r.GetLatestRevision()
		}
	}
	for _, rv := range r.GetRevisions() {
		if rv.GetRevision() == targetRev {
			if len(rv.GetRelays()) > 0 {
				return rv.GetRelays()[0]
			}
			return rv.GetExitId()
		}
	}
	return ""
}

// candidateEntryEndpoints returns the pinned entryNodeID for (routeID, pinnedRev) and all literal
// IP:port entry candidates registered on that SAME entry node, ordered by this client's local
// reachability observations (known-working IP first, untested next, recently blocked last).
// It NEVER substitutes a different node or route chain.
func (c *Core) candidateEntryEndpoints(routeID string, pinnedRev uint64, primaryEntryEP string, allowedEntries []string) (string, []string) {
	primaryEntryEP = strings.TrimSpace(primaryEntryEP)
	primaryHost, portStr, err := net.SplitHostPort(primaryEntryEP)
	if err != nil || portStr == "" {
		return "", []string{primaryEntryEP}
	}

	now := c.nowFn().UTC()
	c.mu.RLock()
	entryNodeID := c.resolveEntryNodeIDLocked(routeID, pinnedRev)
	var nodeEPs []string
	if entryNodeID != "" {
		if n := c.nodes[entryNodeID]; n != nil {
			nodeEPs = append([]string(nil), n.GetEndpoints()...)
		}
	}
	ipHealthCopy := make(map[string]entryIPRecord, len(c.entryIPHealth))
	for k, v := range c.entryIPHealth {
		ipHealthCopy[k] = v
	}
	c.mu.RUnlock()

	extractLiteralIP := func(raw string) string {
		h := strings.TrimSpace(raw)
		if h == "" {
			return ""
		}
		if sh, _, serr := net.SplitHostPort(h); serr == nil {
			h = sh
		}
		h = strings.Trim(h, "[]")
		if addr, perr := netip.ParseAddr(h); perr == nil && addr.IsValid() && !addr.IsUnspecified() {
			return addr.Unmap().String()
		}
		return ""
	}

	var hosts []string
	seen := make(map[string]bool)
	addHost := func(ipStr string) {
		if ipStr == "" || seen[ipStr] {
			return
		}
		cand := net.JoinHostPort(ipStr, portStr)
		if !isAllowedRemoteEndpoint(cand, allowedEntries) {
			return
		}
		seen[ipStr] = true
		hosts = append(hosts, ipStr)
	}

	addHost(extractLiteralIP(primaryHost))
	for _, ep := range nodeEPs {
		addHost(extractLiteralIP(ep))
	}

	if len(hosts) == 0 {
		return entryNodeID, []string{primaryEntryEP}
	}

	var preferred, untested, failed []string
	for _, h := range hosts {
		rec, ok := ipHealthCopy[entryNodeID+"|"+h]
		if !ok || now.Sub(rec.checkedAt) > localEntryHealthTTL {
			untested = append(untested, net.JoinHostPort(h, portStr))
		} else if rec.usable {
			preferred = append(preferred, net.JoinHostPort(h, portStr))
		} else {
			failed = append(failed, net.JoinHostPort(h, portStr))
		}
	}

	ordered := make([]string, 0, len(hosts))
	ordered = append(ordered, preferred...)
	ordered = append(ordered, untested...)
	ordered = append(ordered, failed...)
	return entryNodeID, ordered
}

func extractEndpointHost(ep string) string {
	ep = strings.TrimSpace(ep)
	if h, _, err := net.SplitHostPort(ep); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(ep, "[]")
}

func (c *Core) isLocalKillSwitchBlocking() bool {
	c.mu.RLock()
	blocked := c.helperStatus.TrafficBlocked
	c.mu.RUnlock()
	return blocked
}

func (c *Core) recordEntryCandidateSuccess(entryNodeID, endpoint string) {
	if entryNodeID == "" {
		return
	}
	host := extractEndpointHost(endpoint)
	if host == "" {
		return
	}
	now := c.nowFn().UTC()
	c.mu.Lock()
	if c.entryIPHealth == nil {
		c.entryIPHealth = make(map[string]entryIPRecord)
	}
	if c.entryNodeHealth == nil {
		c.entryNodeHealth = make(map[string]entryNodeRecord)
	}
	c.entryIPHealth[entryNodeID+"|"+host] = entryIPRecord{usable: true, checkedAt: now}
	prev := c.entryNodeHealth[entryNodeID]
	c.entryNodeHealth[entryNodeID] = entryNodeRecord{unreachable: false, checkedAt: now}
	wasUnreachable := prev.unreachable
	c.mu.Unlock()
	if wasUnreachable {
		c.broadcastSnapshot()
	}
}

func (c *Core) recordEntryCandidateFailure(entryNodeID, endpoint string) {
	if entryNodeID == "" {
		return
	}
	host := extractEndpointHost(endpoint)
	if host == "" {
		return
	}
	now := c.nowFn().UTC()
	c.mu.Lock()
	if c.entryIPHealth == nil {
		c.entryIPHealth = make(map[string]entryIPRecord)
	}
	c.entryIPHealth[entryNodeID+"|"+host] = entryIPRecord{usable: false, checkedAt: now}
	c.mu.Unlock()
}

func (c *Core) recordEntryNodeAllFailed(entryNodeID string) {
	if entryNodeID == "" {
		return
	}
	now := c.nowFn().UTC()
	c.mu.Lock()
	if c.entryNodeHealth == nil {
		c.entryNodeHealth = make(map[string]entryNodeRecord)
	}
	prev := c.entryNodeHealth[entryNodeID]
	c.entryNodeHealth[entryNodeID] = entryNodeRecord{unreachable: true, checkedAt: now}
	changed := !prev.unreachable
	c.mu.Unlock()
	if changed {
		c.broadcastSnapshot()
	}
}

func (c *Core) buildLocalEntryHealthMapLocked() map[string]LocalEntryNodeHealth {
	if len(c.entryIPHealth) == 0 && len(c.entryNodeHealth) == 0 {
		return nil
	}
	now := c.nowFn().UTC()
	nodeIDs := make(map[string]struct{})
	for nid, rec := range c.entryNodeHealth {
		if now.Sub(rec.checkedAt) <= localEntryHealthTTL {
			nodeIDs[nid] = struct{}{}
		}
	}
	for key, rec := range c.entryIPHealth {
		if now.Sub(rec.checkedAt) <= localEntryHealthTTL {
			if idx := strings.IndexByte(key, '|'); idx > 0 {
				nodeIDs[key[:idx]] = struct{}{}
			}
		}
	}
	if len(nodeIDs) == 0 {
		return nil
	}

	out := make(map[string]LocalEntryNodeHealth, len(nodeIDs))
	for nid := range nodeIDs {
		var h LocalEntryNodeHealth
		if nrec, ok := c.entryNodeHealth[nid]; ok && now.Sub(nrec.checkedAt) <= localEntryHealthTTL {
			h.EntryUnreachable = nrec.unreachable
		}
		prefix := nid + "|"
		for key, irec := range c.entryIPHealth {
			if !strings.HasPrefix(key, prefix) || now.Sub(irec.checkedAt) > localEntryHealthTTL {
				continue
			}
			ip := strings.TrimPrefix(key, prefix)
			if irec.usable {
				if h.PreferredEntryIP == "" {
					h.PreferredEntryIP = ip
				}
			} else {
				h.BlockedEntryIPs = append(h.BlockedEntryIPs, ip)
			}
		}
		sort.Strings(h.BlockedEntryIPs)
		if h.EntryUnreachable || h.PreferredEntryIP != "" || len(h.BlockedEntryIPs) > 0 {
			out[nid] = h
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
