package control

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"

	pb "wiretire/api/v1"
	"wiretire/internal/pki"
)

// ClientProfile stores non-secret local client configuration in <client-dir>/profile.json.
type ClientProfile struct {
	NetworkID string   `json:"network_id"`
	UserID    string   `json:"user_id"`
	DeviceID  string   `json:"device_id"`
	Endpoint  string   `json:"endpoint"`
	Endpoints []string `json:"endpoints,omitempty"`
	HasCA     bool     `json:"has_ca"`
}

// CandidateEndpoints returns the ordered, deduplicated list of control-plane endpoints to try.
// When override is non-empty, only override is returned.
func (p ClientProfile) CandidateEndpoints(override string) []string {
	if strings.TrimSpace(override) != "" {
		return []string{strings.TrimSpace(override)}
	}
	seen := make(map[string]bool, len(p.Endpoints)+1)
	var out []string
	add := func(raw string) {
		ep := strings.TrimSpace(raw)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	add(p.Endpoint)
	for _, ep := range p.Endpoints {
		add(ep)
	}
	return out
}

// PendingEnrollmentState is stored locally while waiting for owner approval so retries reuse the same key.
type PendingEnrollmentState struct {
	NetworkID            string   `json:"network_id"`
	Endpoint             string   `json:"endpoint"`
	Endpoints            []string `json:"endpoints,omitempty"`
	ServerFingerprint    string   `json:"server_fingerprint"`
	CAPubKey             string   `json:"ca_pub,omitempty"`
	InviteID             string   `json:"invite_id"`
	EnrollmentID         string   `json:"enrollment_id"`
	UserID               string   `json:"user_id"`
	DeviceID             string   `json:"device_id"`
	PublicKeyFingerprint string   `json:"public_key_fingerprint"`
}

func (p PendingEnrollmentState) CandidateEndpoints() []string {
	seen := make(map[string]bool, len(p.Endpoints)+1)
	var out []string
	add := func(raw string) {
		ep := strings.TrimSpace(raw)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	add(p.Endpoint)
	for _, ep := range p.Endpoints {
		add(ep)
	}
	return out
}

// ProbePinnedServer performs a TLS 1.3 handshake to endpoint and verifies the leaf certificate
// SHA-256 fingerprint matches expectedCertFP in constant time, returning the verified leaf cert.
func ProbePinnedServer(ctx context.Context, endpoint, expectedCertFP string) (*x509.Certificate, error) {
	if expectedCertFP == "" {
		return nil, errors.New("expected server certificate fingerprint is required")
	}
	var verifiedLeaf *x509.Certificate
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Verification is strictly enforced by VerifyPeerCertificate below.
		NextProtos:         []string{"h2"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse server cert: %w", err)
			}
			gotFP := pki.FingerprintCert(cert)
			if subtle.ConstantTimeCompare([]byte(gotFP), []byte(expectedCertFP)) != 1 {
				return fmt.Errorf("server certificate fingerprint mismatch: got %s want %s", gotFP, expectedCertFP)
			}
			verifiedLeaf = cert
			return nil
		},
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    cfg,
	}
	conn, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	_ = conn.Close()
	if verifiedLeaf == nil {
		return nil, errors.New("failed to capture verified server certificate")
	}
	return verifiedLeaf, nil
}

// DialInviteEndpoints races all candidate cluster endpoints in an invite or pending enrollment
// using staggered Happy-Eyeballs TLS 1.3 probes, accepting either the pinned ServerFingerprint
// OR any valid KindNode leaf certificate signed by the network CA's Ed25519 public key (caPubBase64).
func DialInviteEndpoints(
	ctx context.Context,
	networkID string,
	endpoints []string,
	expectedCertFP, caPubBase64 string,
	now time.Time,
) (*grpc.ClientConn, string, *x509.Certificate, error) {
	ordered := OrderCandidateEndpoints(networkID, endpoints)
	if len(ordered) == 0 {
		return nil, "", nil, errors.New("no invite server endpoints provided")
	}
	if expectedCertFP == "" && caPubBase64 == "" {
		return nil, "", nil, errors.New("expected server fingerprint or CA public key is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	verifyPeer := func(rawCerts [][]byte) (*x509.Certificate, error) {
		if len(rawCerts) == 0 {
			return nil, errors.New("server presented no certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return nil, fmt.Errorf("parse server cert: %w", err)
		}
		if expectedCertFP != "" {
			gotFP := pki.FingerprintCert(cert)
			if subtle.ConstantTimeCompare([]byte(gotFP), []byte(expectedCertFP)) == 1 {
				return cert, nil
			}
		}
		if strings.TrimSpace(caPubBase64) != "" {
			if verr := pki.VerifyNodeCertWithCAPubKey(cert, caPubBase64, networkID, now); verr == nil {
				return cert, nil
			}
		}
		if expectedCertFP != "" {
			return nil, fmt.Errorf("server certificate fingerprint mismatch: got %s want %s", pki.FingerprintCert(cert), expectedCertFP)
		}
		return nil, errors.New("server certificate could not be verified against network CA")
	}

	probeOne := func(pctx context.Context, ep string, customDial func(context.Context, string) (net.Conn, error)) (*x509.Certificate, error) {
		var leaf *x509.Certificate
		host := ep
		if h, _, serr := net.SplitHostPort(ep); serr == nil {
			host = h
		}
		cfg := &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         host,
			InsecureSkipVerify: true, // Strictly verified by verifyPeer below.
			NextProtos:         []string{"h2"},
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				c, verr := verifyPeer(rawCerts)
				if verr != nil {
					return verr
				}
				leaf = c
				return nil
			},
		}
		var raw net.Conn
		var err error
		if customDial != nil {
			raw, err = customDial(pctx, ep)
		} else {
			d := &net.Dialer{Timeout: perEndpointDialTimeout}
			raw, err = d.DialContext(pctx, "tcp", ep)
		}
		if err != nil {
			return nil, err
		}
		tc := tls.Client(raw, cfg)
		if herr := tc.HandshakeContext(pctx); herr != nil {
			_ = raw.Close()
			return nil, herr
		}
		_ = tc.Close()
		if leaf == nil {
			return nil, errors.New("failed to capture verified server certificate")
		}
		return leaf, nil
	}

	runRace := func(rctx context.Context, targets []string, customDial func(context.Context, string) (net.Conn, error)) (string, *x509.Certificate, []string) {
		if len(targets) == 1 {
			leaf, err := probeOne(rctx, targets[0], customDial)
			if err != nil {
				return "", nil, []string{fmt.Sprintf("%s: %v", targets[0], err)}
			}
			return targets[0], leaf, nil
		}
		raceCtx, cancelRace := context.WithCancel(rctx)
		defer cancelRace()

		type probeRes struct {
			ep   string
			leaf *x509.Certificate
			err  error
		}
		resCh := make(chan probeRes, len(targets))
		launched := 0
		launchNext := func(ep string) {
			launched++
			go func(target string) {
				attemptCtx, cancelAttempt := context.WithTimeout(raceCtx, perEndpointDialTimeout)
				defer cancelAttempt()
				leaf, err := probeOne(attemptCtx, target, customDial)
				resCh <- probeRes{ep: target, leaf: leaf, err: err}
			}(ep)
		}

		launchNext(targets[0])
		nextIdx := 1
		completed := 0
		var errs []string
		timer := time.NewTimer(happyEyeballsStaggerDelay)
		defer timer.Stop()

		for completed < launched || nextIdx < len(targets) {
			select {
			case <-rctx.Done():
				return "", nil, append(errs, rctx.Err().Error())
			case r := <-resCh:
				completed++
				if r.err == nil && r.leaf != nil {
					cancelRace()
					return r.ep, r.leaf, nil
				}
				errs = append(errs, fmt.Sprintf("%s: %v", r.ep, r.err))
				if completed == launched && nextIdx < len(targets) {
					launchNext(targets[nextIdx])
					nextIdx++
					timer.Reset(happyEyeballsStaggerDelay)
				}
			case <-timer.C:
				if nextIdx < len(targets) {
					launchNext(targets[nextIdx])
					nextIdx++
					if nextIdx < len(targets) {
						timer.Reset(happyEyeballsStaggerDelay)
					}
				}
			}
		}
		return "", nil, errs
	}

	var winningEP string
	var winningLeaf *x509.Certificate
	var winningDialer func(context.Context, string) (net.Conn, error)

	ep, leaf, errs := runRace(ctx, ordered, nil)
	if leaf != nil {
		winningEP = ep
		winningLeaf = leaf
	} else if uDial := platformUnderlayDialer(); uDial != nil && ctx.Err() == nil {
		var ipTargets []string
		for _, cand := range ordered {
			if h, _, serr := net.SplitHostPort(cand); serr == nil {
				if ip := net.ParseIP(strings.TrimSpace(h)); ip != nil && ip.To4() != nil {
					ipTargets = append(ipTargets, cand)
				}
			}
		}
		if len(ipTargets) > 0 {
			ep2, leaf2, _ := runRace(ctx, ipTargets, uDial)
			if leaf2 != nil {
				winningEP = ep2
				winningLeaf = leaf2
				winningDialer = uDial
			}
		}
	}
	if winningLeaf == nil {
		return nil, "", nil, fmt.Errorf("all %d cluster nodes unreachable (%s)", len(ordered), strings.Join(errs, "; "))
	}

	RememberReachableEndpoint(networkID, winningEP)
	host := winningEP
	if h, _, serr := net.SplitHostPort(winningEP); serr == nil {
		host = h
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         host,
		InsecureSkipVerify: true, // Strictly verified by verifyPeer below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, verr := verifyPeer(rawCerts)
			return verr
		},
	}
	dialOpts := []grpc.DialOption{grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg))}
	if winningDialer != nil {
		dialOpts = append(dialOpts, grpc.WithContextDialer(winningDialer))
	}
	cc, err := grpc.NewClient(winningEP, dialOpts...)
	if err != nil {
		return nil, "", nil, err
	}
	return cc, winningEP, winningLeaf, nil
}

// DialPinnedFingerprint opens a gRPC connection over TLS 1.3 pinning the exact server certificate SHA-256 fingerprint.
func DialPinnedFingerprint(ctx context.Context, endpoint, expectedCertFP string) (*grpc.ClientConn, *x509.Certificate, error) {
	leaf, err := ProbePinnedServer(ctx, endpoint, expectedCertFP)
	if err != nil {
		return nil, nil, err
	}
	var mu sync.Mutex
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Strictly pinned by VerifyPeerCertificate below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			gotFP := pki.FingerprintCert(cert)
			if subtle.ConstantTimeCompare([]byte(gotFP), []byte(expectedCertFP)) != 1 {
				return fmt.Errorf("server certificate fingerprint mismatch: got %s want %s", gotFP, expectedCertFP)
			}
			mu.Lock()
			leaf = cert
			mu.Unlock()
			return nil
		},
	}
	cc, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, nil, err
	}
	return cc, leaf, nil
}

// dialBootstrapServer connects over TLS 1.3 accepting either the out-of-band bootstrap cert fingerprint
// OR (when resuming after an interrupted bootstrap where the server already switched to node.crt)
// a valid node certificate signed by the owner's own locally persisted CA.
func dialBootstrapServer(ctx context.Context, endpoint, expectedCertFP, networkID, nodeID string, localCA *pki.CA, now time.Time) (*grpc.ClientConn, *x509.Certificate, error) {
	if expectedCertFP == "" {
		return nil, nil, errors.New("expected server certificate fingerprint is required")
	}
	verify := func(rawCerts [][]byte) (*x509.Certificate, error) {
		if len(rawCerts) == 0 {
			return nil, errors.New("server presented no certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return nil, fmt.Errorf("parse server cert: %w", err)
		}
		gotFP := pki.FingerprintCert(cert)
		if subtle.ConstantTimeCompare([]byte(gotFP), []byte(expectedCertFP)) == 1 {
			return cert, nil
		}
		if localCA != nil {
			princ, verr := pki.VerifyCertificate(cert, []string{string(localCA.CertPEM)}, networkID, now)
			if verr == nil && princ.Kind == pki.KindNode && princ.NodeID == nodeID {
				return cert, nil
			}
		}
		return nil, fmt.Errorf("server certificate fingerprint mismatch: got %s want %s", gotFP, expectedCertFP)
	}

	var leaf *x509.Certificate
	probeCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Strictly enforced by VerifyPeerCertificate below.
		NextProtos:         []string{"h2"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			c, err := verify(rawCerts)
			if err != nil {
				return err
			}
			leaf = c
			return nil
		},
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    probeCfg,
	}
	conn, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.Close()
	if leaf == nil {
		return nil, nil, errors.New("failed to capture verified server certificate")
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Strictly enforced by VerifyPeerCertificate below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, err := verify(rawCerts)
			return err
		},
	}
	cc, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, nil, err
	}
	return cc, leaf, nil
}

// DialMTLS opens a mutual-TLS 1.3 gRPC connection authenticated with clientCertPEM/clientKeyPEM against trustRootPEM.
func DialMTLS(endpoint string, trustRootPEM, clientCertPEM, clientKeyPEM []byte, nowFn func() time.Time) (*grpc.ClientConn, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(trustRootPEM) {
		return nil, errors.New("invalid trust root PEM")
	}
	cert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client mTLS keypair: %w", err)
	}
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   host,
	}
	if nowFn != nil {
		tlsCfg.Time = nowFn
	}
	return grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
}

// DialClientDir opens an authenticated mTLS gRPC connection using credentials saved in clientDir,
// with automatic end-to-end mTLS leader proxying via LeaderChannel when connected to a follower.
func DialClientDir(clientDir string, nowFn func() time.Time) (*grpc.ClientConn, ClientProfile, error) {
	return DialClientDirEndpoint(clientDir, "", nowFn)
}

// DialClientDirEndpoint is like DialClientDir but allows targeting any cluster node endpoint.
func DialClientDirEndpoint(clientDir, overrideEndpoint string, nowFn func() time.Time) (*grpc.ClientConn, ClientProfile, error) {
	return DialClientDirEndpointWithDialer(clientDir, overrideEndpoint, nowFn, nil)
}

// DialClientDirEndpointWithDialer allows injecting a custom outer TCP dialer (e.g. marked underlay socket in M09).
// When overrideEndpoint is empty, it automatically fails over across all cluster endpoints in ClientProfile.
func DialClientDirEndpointWithDialer(
	clientDir, overrideEndpoint string,
	nowFn func() time.Time,
	outerDial func(context.Context, string) (net.Conn, error),
) (*grpc.ClientConn, ClientProfile, error) {
	return DialClientDirAllowedWithDialer(clientDir, overrideEndpoint, nil, nowFn, outerDial)
}

// DialClientDirAllowedWithDialer opens a cluster mTLS gRPC connection across all candidate endpoints
// in ClientProfile (filtered by allowedHosts when non-empty).
func DialClientDirAllowedWithDialer(
	clientDir, overrideEndpoint string,
	allowedEntries []string,
	nowFn func() time.Time,
	outerDial func(context.Context, string) (net.Conn, error),
) (*grpc.ClientConn, ClientProfile, error) {
	prof, err := LoadClientProfile(clientDir)
	if err != nil {
		return nil, ClientProfile{}, err
	}
	candidates := prof.CandidateEndpoints(overrideEndpoint)
	if overrideEndpoint != "" {
		prof.Endpoint = overrideEndpoint
	}
	if len(allowedEntries) > 0 {
		var filtered []string
		for _, ep := range candidates {
			if endpointMatchesAllowedList(ep, allowedEntries) {
				filtered = append(filtered, ep)
			}
		}
		if len(filtered) == 0 {
			return nil, ClientProfile{}, fmt.Errorf("control endpoints %v are blocked by allowed_remote_entries %v", candidates, allowedEntries)
		}
		candidates = filtered
	}
	caPEM, err := os.ReadFile(filepath.Join(clientDir, "ca.crt"))
	if err != nil {
		return nil, ClientProfile{}, fmt.Errorf("read ca.crt: %w", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(clientDir, "device.crt"))
	if err != nil {
		return nil, ClientProfile{}, fmt.Errorf("read device.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(clientDir, "device.key"))
	if err != nil {
		return nil, ClientProfile{}, fmt.Errorf("read device.key: %w", err)
	}
	cc, err := DialMTLSClusterWithLeaderProxyDialer(candidates, prof.NetworkID, caPEM, certPEM, keyPEM, nowFn, outerDial)
	if err != nil {
		return nil, ClientProfile{}, err
	}
	return cc, prof, nil
}

func endpointMatchesAllowedList(endpoint string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	ep := strings.TrimSpace(endpoint)
	host := ep
	if h, _, err := net.SplitHostPort(ep); err == nil {
		host = h
	}
	for _, a := range allowed {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		ah := a
		if h, _, err := net.SplitHostPort(a); err == nil {
			ah = h
		}
		if strings.EqualFold(ep, a) || strings.EqualFold(host, ah) {
			return true
		}
	}
	return false
}

// CollectClusterControlEndpoints queries NodesService.ListNodes and returns up to 8 diverse
// control endpoints interleaved round-robin across all enabled controller nodes (placing preferredEP first).
// Round-robin ordering ensures Happy-Eyeballs tries distinct physical nodes/countries within the first 500ms
// and keeps QR-encoded InviteBundles comfortably within ISO/IEC 18004 Version 18 capacity.
func CollectClusterControlEndpoints(ctx context.Context, cc *grpc.ClientConn, preferredEP string, extraFallbacks ...string) []string {
	const maxInviteEndpoints = 10
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		ep := strings.TrimSpace(raw)
		if ep != "" && !seen[ep] && len(out) < maxInviteEndpoints {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	add(preferredEP)
	if cc != nil {
		lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		resp, err := pb.NewNodesServiceClient(cc).ListNodes(lctx, &pb.ListNodesRequest{})
		cancel()
		if err == nil {
			var perNode [][]string
			for _, n := range resp.GetNodes() {
				if !n.GetEnabled() {
					continue
				}
				if n.GetCapabilities() != nil && !n.GetCapabilities().GetController() {
					continue
				}
				if len(n.GetEndpoints()) > 0 {
					perNode = append(perNode, n.GetEndpoints())
				}
			}
			for round := 0; len(out) < maxInviteEndpoints; round++ {
				progressed := false
				for _, eps := range perNode {
					if round < len(eps) {
						progressed = true
						add(eps[round])
					}
				}
				if !progressed {
					break
				}
			}
		}
	}
	for _, ep := range extraFallbacks {
		add(ep)
	}
	return out
}

// MaxInviteNodes caps the number of distinct cluster nodes embedded into an invite QR bundle
// so invites automatically reach any surviving node while keeping QR density compact and scannable.
const MaxInviteNodes = 10

// CollectInviteNodeEndpoints returns up to MaxInviteNodes (10) control-plane endpoints — one per
// enabled controller node in the cluster, starting with chosenEP — so any new device automatically
// tries every cluster node without bloating QR codes with duplicate alias ports.
func CollectInviteNodeEndpoints(ctx context.Context, cc *grpc.ClientConn, chosenEP string, extraFallbacks ...string) []string {
	seenEP := make(map[string]bool)
	var out []string
	add := func(raw string) {
		ep := strings.TrimSpace(raw)
		if ep != "" && !seenEP[ep] && len(out) < MaxInviteNodes {
			seenEP[ep] = true
			out = append(out, ep)
		}
	}
	chosenEP = strings.TrimSpace(chosenEP)
	add(chosenEP)

	if cc != nil {
		lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		resp, err := pb.NewNodesServiceClient(cc).ListNodes(lctx, &pb.ListNodesRequest{})
		cancel()
		if err == nil {
			for _, n := range resp.GetNodes() {
				if len(out) >= MaxInviteNodes {
					break
				}
				if !n.GetEnabled() {
					continue
				}
				if n.GetCapabilities() != nil && !n.GetCapabilities().GetController() {
					continue
				}
				eps := n.GetEndpoints()
				if len(eps) == 0 {
					continue
				}
				// Skip adding a second endpoint for the node already represented by chosenEP.
				alreadyCovered := false
				for _, ep := range eps {
					if strings.TrimSpace(ep) == chosenEP {
						alreadyCovered = true
						break
					}
				}
				if alreadyCovered {
					continue
				}
				add(eps[0])
			}
		}
	}
	if len(out) == 1 {
		for _, ep := range extraFallbacks {
			if len(out) >= 3 {
				break
			}
			add(ep)
		}
	}
	return out
}

// SyncProfileEndpoints reconciles <clientDir>/profile.json against the authoritative list of
// enabled controller nodes, adding newly joined controllers and pruning endpoints of removed
// or disabled nodes so clients do not retain stale bypass routes or dial decommissioned IPs.
func SyncProfileEndpoints(clientDir string, nodes []*pb.Node) bool {
	if strings.TrimSpace(clientDir) == "" || len(nodes) == 0 {
		return false
	}
	prof, err := LoadClientProfile(clientDir)
	if err != nil {
		return false
	}

	activeSet := make(map[string]bool)
	var activeList []string
	for _, n := range nodes {
		if !n.GetEnabled() {
			continue
		}
		if n.GetCapabilities() != nil && !n.GetCapabilities().GetController() {
			continue
		}
		for _, raw := range n.GetEndpoints() {
			ep := strings.TrimSpace(raw)
			if ep != "" && !activeSet[ep] {
				activeSet[ep] = true
				activeList = append(activeList, ep)
			}
		}
	}
	if len(activeList) == 0 {
		return false
	}

	newPrimary := strings.TrimSpace(prof.Endpoint)
	if !activeSet[newPrimary] {
		newPrimary = ""
		if v, ok := lastGoodEndpointByNetwork.Load(strings.TrimSpace(prof.NetworkID)); ok {
			if cached, _ := v.(string); activeSet[strings.TrimSpace(cached)] {
				newPrimary = strings.TrimSpace(cached)
			}
		}
		if newPrimary == "" {
			newPrimary = activeList[0]
		}
	}

	seen := make(map[string]bool, len(activeList))
	merged := make([]string, 0, len(activeList))
	add := func(ep string) {
		if ep != "" && activeSet[ep] && !seen[ep] {
			seen[ep] = true
			merged = append(merged, ep)
		}
	}
	add(newPrimary)
	for _, raw := range prof.Endpoints {
		add(strings.TrimSpace(raw))
	}
	for _, ep := range activeList {
		add(ep)
	}

	if newPrimary == prof.Endpoint && len(merged) == len(prof.Endpoints) {
		same := true
		for i := range merged {
			if merged[i] != prof.Endpoints[i] {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	prof.Endpoint = newPrimary
	prof.Endpoints = merged
	if v, ok := lastGoodEndpointByNetwork.Load(strings.TrimSpace(prof.NetworkID)); ok {
		if cached, _ := v.(string); !activeSet[strings.TrimSpace(cached)] {
			lastGoodEndpointByNetwork.Store(strings.TrimSpace(prof.NetworkID), newPrimary)
		}
	}
	_ = writeJSONAtomic(filepath.Join(clientDir, "profile.json"), prof, 0o600)
	return true
}

// ProbeAnyServerCertFP probes candidate endpoints in order (racing via Happy-Eyeballs) against caPEM
// and returns the first reachable (endpoint, serverFingerprint) pair.
func ProbeAnyServerCertFP(
	ctx context.Context,
	networkID string,
	candidates []string,
	caPEM []byte,
	outerDial func(context.Context, string) (net.Conn, error),
) (string, string, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return "", "", errors.New("invalid CA certificate PEM")
	}
	conn, chosenEP, err := raceDialControlEndpoints(ctx, networkID, candidates, outerDial)
	if err != nil {
		return "", "", err
	}
	defer conn.Close()

	tc := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Strictly verified against caPEM + networkID + KindNode below.
		NextProtos:         []string{"h2"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no server TLS certificate")
			}
			leaf, perr := x509.ParseCertificate(rawCerts[0])
			if perr != nil {
				return perr
			}
			princ, verr := pki.VerifyCertificate(leaf, []string{string(caPEM)}, networkID, time.Now().UTC())
			if verr != nil {
				return verr
			}
			if princ.Kind != pki.KindNode {
				return fmt.Errorf("expected KindNode server cert, got %s", princ.Kind)
			}
			return nil
		},
	})
	defer tc.Close()
	if err := tc.HandshakeContext(ctx); err != nil {
		return "", "", err
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", "", errors.New("no server TLS certificate")
	}
	return chosenEP, pki.FingerprintCert(certs[0]), nil
}

func LoadClientProfile(clientDir string) (ClientProfile, error) {
	raw, err := os.ReadFile(filepath.Join(clientDir, "profile.json"))
	if err != nil {
		return ClientProfile{}, err
	}
	var p ClientProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		return ClientProfile{}, err
	}
	return p, nil
}

func LoadLocalCA(clientDir string) (*pki.CA, error) {
	certPEM, err := os.ReadFile(filepath.Join(clientDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(clientDir, "ca.key"))
	if err != nil {
		return nil, fmt.Errorf("read ca.key: %w", err)
	}
	return pki.LoadCA(certPEM, keyPEM)
}

type BootstrapFlowOptions struct {
	ClientDir     string
	Bundle        pki.BootstrapBundle
	OwnerUserID   string
	DeviceID      string
	NodeEndpoints []string
	Now           func() time.Time
	// InterruptHook is an optional test hook invoked before each stage to simulate crashes mid-bootstrap.
	InterruptHook func(stage string) error
}

// BootstrapOwnerFlow executes a crash-resumable initial owner bootstrap against an initialized server.
// Re-running after interruption at any stage reuses persisted local keys and safely completes once.
func BootstrapOwnerFlow(ctx context.Context, opts BootstrapFlowOptions) (*ClientProfile, error) {
	if opts.ClientDir == "" || opts.OwnerUserID == "" || opts.DeviceID == "" {
		return nil, errors.New("client-dir, owner-user-id, and device-id are required")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	hook := func(stage string) error {
		if opts.InterruptHook != nil {
			return opts.InterruptHook(stage)
		}
		return nil
	}

	if err := os.MkdirAll(opts.ClientDir, 0o700); err != nil {
		return nil, err
	}

	// Stage 1: Verify server identity via pinned bootstrap fingerprint (or our own local CA if resuming after server commit).
	if err := hook("connect_pin"); err != nil {
		return nil, err
	}
	var existingCA *pki.CA
	if loaded, err := LoadLocalCA(opts.ClientDir); err == nil && loaded.NetworkID == opts.Bundle.NetworkID {
		existingCA = loaded
	}
	cc, serverLeaf, err := dialBootstrapServer(ctx, opts.Bundle.Endpoint, opts.Bundle.ServerFingerprint, opts.Bundle.NetworkID, opts.Bundle.NodeID, existingCA, now)
	if err != nil {
		return nil, fmt.Errorf("connect pinned server: %w", err)
	}
	defer cc.Close()

	// Stage 2: Load or create administrative CA locally on owner's machine.
	if err := hook("create_ca"); err != nil {
		return nil, err
	}
	ca, err := LoadLocalCA(opts.ClientDir)
	if err != nil {
		ca, err = pki.NewCA(opts.Bundle.NetworkID, now, pki.DefaultCALifetime)
		if err != nil {
			return nil, fmt.Errorf("create local CA: %w", err)
		}
		caKeyPEM, err := pki.MarshalPrivateKeyPEM(ca.Key)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(filepath.Join(opts.ClientDir, "ca.key"), caKeyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(filepath.Join(opts.ClientDir, "ca.crt"), ca.CertPEM, 0o644); err != nil {
			return nil, err
		}
	}

	// Stage 3: Load or create owner's first device keypair + CSR.
	if err := hook("create_device_key"); err != nil {
		return nil, err
	}
	devPriv, csrPEM, err := loadOrCreateDeviceKeyAndCSR(opts.ClientDir, opts.Bundle.NetworkID, opts.OwnerUserID, opts.DeviceID)
	if err != nil {
		return nil, err
	}
	_ = devPriv

	// Stage 4: Sign owner device cert and server node cert locally with the administrative CA.
	if err := hook("sign_certs"); err != nil {
		return nil, err
	}
	devCertPEM, err := os.ReadFile(filepath.Join(opts.ClientDir, "device.crt"))
	if err != nil {
		devCertPEM, _, err = ca.SignDeviceCSR(csrPEM, opts.OwnerUserID, opts.DeviceID, now, pki.DefaultDeviceLifetime)
		if err != nil {
			return nil, fmt.Errorf("sign owner device cert: %w", err)
		}
		if err := writeFileAtomic(filepath.Join(opts.ClientDir, "device.crt"), devCertPEM, 0o644); err != nil {
			return nil, err
		}
	}

	endpoints := opts.NodeEndpoints
	if len(endpoints) == 0 {
		endpoints = []string{opts.Bundle.Endpoint}
	}
	dnsNames, ips := pki.ParseEndpoints(endpoints)
	nodeCertPEM, _, err := ca.SignNodeKey(serverLeaf.PublicKey, opts.Bundle.NodeID, dnsNames, ips, now, pki.DefaultNodeLifetime)
	if err != nil {
		return nil, fmt.Errorf("sign node cert: %w", err)
	}

	// Stage 5: Commit BootstrapOwner RPC.
	if err := hook("submit_bootstrap"); err != nil {
		return nil, err
	}
	enrollCli := pb.NewEnrollmentServiceClient(cc)
	_, err = enrollCli.BootstrapOwner(ctx, &pb.BootstrapOwnerRequest{
		NetworkId:      opts.Bundle.NetworkID,
		BootstrapToken: opts.Bundle.BootstrapToken,
		OwnerUserId:    opts.OwnerUserID,
		DeviceId:       opts.DeviceID,
		DeviceCsrPem:   csrPEM,
		TrustRootPem:   ca.CertPEM,
		NodeCertPem:    nodeCertPEM,
		NodeId:         opts.Bundle.NodeID,
		DeviceCertPem:  devCertPEM,
	})
	if err != nil {
		return nil, fmt.Errorf("BootstrapOwner RPC: %w", err)
	}

	// Stage 6: Persist client profile.
	if err := hook("save_profile"); err != nil {
		return nil, err
	}
	prof := ClientProfile{
		NetworkID: opts.Bundle.NetworkID,
		UserID:    opts.OwnerUserID,
		DeviceID:  opts.DeviceID,
		Endpoint:  opts.Bundle.Endpoint,
		HasCA:     true,
	}
	if err := writeJSONAtomic(filepath.Join(opts.ClientDir, "profile.json"), prof, 0o600); err != nil {
		return nil, err
	}
	return &prof, nil
}

// JoinDeviceFlow generates (or reuses) a local device keypair, submits a CSR against a valid invite bundle,
// and saves pending enrollment metadata so the flow can safely resume after interruption.
func JoinDeviceFlow(ctx context.Context, clientDir string, bundle pki.InviteBundle, deviceID string, interruptHook func(stage string) error) (*PendingEnrollmentState, error) {
	if clientDir == "" || deviceID == "" {
		return nil, errors.New("client-dir and device-id are required")
	}
	if bundle.Kind != "device" {
		return nil, fmt.Errorf("expected device invite bundle, got kind=%q", bundle.Kind)
	}
	hook := func(stage string) error {
		if interruptHook != nil {
			return interruptHook(stage)
		}
		return nil
	}
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
		return nil, err
	}

	if err := hook("create_device_key"); err != nil {
		return nil, err
	}
	devPriv, csrPEM, err := loadOrCreateDeviceKeyAndCSR(clientDir, bundle.NetworkID, bundle.TargetUserID, deviceID)
	if err != nil {
		return nil, err
	}
	pubFP, err := pki.FingerprintPublicKey(devPriv.Public())
	if err != nil {
		return nil, err
	}

	if err := hook("connect_pin"); err != nil {
		return nil, err
	}
	cc, chosenEP, _, err := DialInviteEndpoints(ctx, bundle.NetworkID, bundle.AllEndpoints(), bundle.ServerFingerprint, bundle.CAPubKey, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("connect pinned server: %w", err)
	}
	defer cc.Close()

	if err := hook("submit_csr"); err != nil {
		return nil, err
	}
	enrollCli := pb.NewEnrollmentServiceClient(cc)
	resp, err := enrollCli.SubmitCSR(ctx, &pb.SubmitCSRRequest{
		NetworkId:   bundle.NetworkID,
		InviteId:    bundle.InviteID,
		InviteToken: bundle.InviteToken,
		ApplicantId: deviceID,
		CsrPem:      csrPEM,
	})
	if err != nil {
		return nil, fmt.Errorf("SubmitCSR RPC: %w", err)
	}

	if err := hook("save_pending"); err != nil {
		return nil, err
	}
	pending := PendingEnrollmentState{
		NetworkID:            bundle.NetworkID,
		Endpoint:             chosenEP,
		Endpoints:            bundle.AllEndpoints(),
		ServerFingerprint:    bundle.ServerFingerprint,
		CAPubKey:             bundle.CAPubKey,
		InviteID:             bundle.InviteID,
		EnrollmentID:         resp.GetEnrollmentId(),
		UserID:               bundle.TargetUserID,
		DeviceID:             deviceID,
		PublicKeyFingerprint: pubFP,
	}
	if err := writeJSONAtomic(filepath.Join(clientDir, "pending_enrollment.json"), pending, 0o600); err != nil {
		return nil, err
	}
	return &pending, nil
}

// CompleteDeviceJoin fetches the signed certificate after owner approval, verifies it against the local private key
// and received trust root, and activates mTLS credentials in clientDir.
func CompleteDeviceJoin(ctx context.Context, clientDir string, nowFn func() time.Time) (*ClientProfile, string, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	raw, err := os.ReadFile(filepath.Join(clientDir, "pending_enrollment.json"))
	if err != nil {
		return nil, "", fmt.Errorf("read pending_enrollment.json: %w", err)
	}
	var pending PendingEnrollmentState
	if err := json.Unmarshal(raw, &pending); err != nil {
		return nil, "", err
	}

	cc, chosenEP, _, err := DialInviteEndpoints(ctx, pending.NetworkID, pending.CandidateEndpoints(), pending.ServerFingerprint, pending.CAPubKey, nowFn().UTC())
	if err != nil {
		return nil, "", fmt.Errorf("connect pinned server: %w", err)
	}
	defer cc.Close()

	enrollCli := pb.NewEnrollmentServiceClient(cc)
	resp, err := enrollCli.GetResult(ctx, &pb.GetEnrollmentResultRequest{
		NetworkId:            pending.NetworkID,
		EnrollmentId:         pending.EnrollmentID,
		ApplicantPublicKeyFp: pending.PublicKeyFingerprint,
	})
	if err != nil {
		return nil, "", fmt.Errorf("GetResult RPC: %w", err)
	}
	if resp.GetStatus() != "approved" {
		return nil, resp.GetStatus(), nil
	}

	keyPEM, err := os.ReadFile(filepath.Join(clientDir, "device.key"))
	if err != nil {
		return nil, "", err
	}
	priv, err := pki.ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, "", err
	}
	cert, err := pki.ParseCertificatePEM(resp.GetSignedCertPem())
	if err != nil {
		return nil, "", fmt.Errorf("parse signed cert: %w", err)
	}
	if !certMatchesKey(cert, priv) {
		return nil, "", errors.New("received signed certificate does not match local device private key")
	}
	if _, err := pki.VerifyCertificate(cert, []string{string(resp.GetTrustRootPem())}, pending.NetworkID, nowFn().UTC()); err != nil {
		return nil, "", fmt.Errorf("verify received certificate against trust root: %w", err)
	}

	if err := writeFileAtomic(filepath.Join(clientDir, "ca.crt"), resp.GetTrustRootPem(), 0o644); err != nil {
		return nil, "", err
	}
	if err := writeFileAtomic(filepath.Join(clientDir, "device.crt"), resp.GetSignedCertPem(), 0o644); err != nil {
		return nil, "", err
	}
	prof := ClientProfile{
		NetworkID: pending.NetworkID,
		UserID:    pending.UserID,
		DeviceID:  pending.DeviceID,
		Endpoint:  chosenEP,
		Endpoints: pending.CandidateEndpoints(),
		HasCA:     false,
	}
	if err := writeJSONAtomic(filepath.Join(clientDir, "profile.json"), prof, 0o600); err != nil {
		return nil, "", err
	}
	_ = os.Remove(filepath.Join(clientDir, "pending_enrollment.json"))
	return &prof, "approved", nil
}

// ApproveEnrollmentFlow authenticates as the owner over mTLS, verifies expectedFingerprint against
// the pending CSR on the server, signs the CSR with the local administrative CA, and submits Approve.
func ApproveEnrollmentFlow(ctx context.Context, ownerDir, enrollmentID, expectedFingerprint string, certTTL time.Duration, nowFn func() time.Time) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	ca, err := LoadLocalCA(ownerDir)
	if err != nil {
		return fmt.Errorf("load owner CA: %w", err)
	}
	cc, _, err := DialClientDir(ownerDir, nowFn)
	if err != nil {
		return err
	}
	defer cc.Close()

	enrollCli := pb.NewEnrollmentServiceClient(cc)
	listResp, err := enrollCli.ListPending(ctx, &pb.ListPendingEnrollmentsRequest{})
	if err != nil {
		return fmt.Errorf("ListPending: %w", err)
	}
	var target *pb.PendingEnrollment
	for _, e := range listResp.GetEnrollments() {
		if e.GetEnrollmentId() == enrollmentID {
			target = e
			break
		}
	}
	if target == nil {
		return fmt.Errorf("pending enrollment %q not found", enrollmentID)
	}
	if target.GetPublicKeyFingerprint() != expectedFingerprint {
		return fmt.Errorf("fingerprint mismatch: server has %s, expected %s", target.GetPublicKeyFingerprint(), expectedFingerprint)
	}

	var signedPEM []byte
	switch target.GetInviteKind() {
	case "device":
		if certTTL <= 0 {
			certTTL = pki.DefaultDeviceLifetime
		}
		signedPEM, _, err = ca.SignDeviceCSR(target.GetCsrPem(), target.GetTargetUserId(), target.GetApplicantId(), nowFn().UTC(), certTTL)
	case "node":
		if certTTL <= 0 {
			certTTL = pki.DefaultNodeLifetime
		}
		dnsNames, ips := pki.ParseEndpoints(target.GetEndpoints())
		signedPEM, _, err = ca.SignNodeCSR(target.GetCsrPem(), target.GetApplicantId(), dnsNames, ips, nowFn().UTC(), certTTL)
	default:
		return fmt.Errorf("unsupported invite kind %q", target.GetInviteKind())
	}
	if err != nil {
		return fmt.Errorf("sign CSR: %w", err)
	}

	reqID, _ := pki.GenerateRandomID("approve")
	_, err = enrollCli.Approve(ctx, &pb.ApproveEnrollmentRequest{
		Header: &pb.WriteHeader{
			NetworkId: target.GetNetworkId(),
			RequestId: reqID,
		},
		EnrollmentId:        enrollmentID,
		ExpectedFingerprint: expectedFingerprint,
		SignedCertPem:       signedPEM,
	})
	return err
}

// RecoverOwnerOptions configures offline-CA-backed owner access recovery on a fresh device.
type RecoverOwnerOptions struct {
	ClientDir       string
	Endpoint        string
	OwnerUserID     string
	NewDeviceID     string
	RevokeDeviceIDs []string
	CertTTL         time.Duration
	Now             func() time.Time
}

// RecoverOwnerFlow uses a locally restored administrative CA (ca.crt + ca.key in ClientDir)
// to generate and sign a brand-new owner device certificate, sign a short-lived CA recovery proof,
// register the new owner device on the cluster, and optionally revoke lost devices.
func RecoverOwnerFlow(ctx context.Context, opts RecoverOwnerOptions) (*ClientProfile, []string, error) {
	if opts.ClientDir == "" || opts.Endpoint == "" || opts.OwnerUserID == "" || opts.NewDeviceID == "" {
		return nil, nil, errors.New("client-dir, endpoint, owner-user-id, and new-device-id are required")
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	ca, err := LoadLocalCA(opts.ClientDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load restored local CA: %w", err)
	}

	devPriv, csrPEM, err := loadOrCreateDeviceKeyAndCSR(opts.ClientDir, ca.NetworkID, opts.OwnerUserID, opts.NewDeviceID)
	if err != nil {
		return nil, nil, err
	}
	pubFP, err := pki.FingerprintPublicKey(devPriv.Public())
	if err != nil {
		return nil, nil, err
	}

	ttl := opts.CertTTL
	if ttl <= 0 {
		ttl = pki.DefaultDeviceLifetime
	}
	devCertPEM, _, err := ca.SignDeviceCSR(csrPEM, opts.OwnerUserID, opts.NewDeviceID, now, ttl)
	if err != nil {
		return nil, nil, fmt.Errorf("sign recovery device cert: %w", err)
	}

	reqID, err := pki.GenerateRandomID("recover")
	if err != nil {
		return nil, nil, err
	}
	stmt := pki.RecoveryStatement{
		NetworkID:         ca.NetworkID,
		RequestID:         reqID,
		OwnerUserID:       opts.OwnerUserID,
		NewDeviceID:       opts.NewDeviceID,
		NewDevicePubKeyFP: pubFP,
		IssuedAtUnixNs:    now.UnixNano(),
		ExpiresAtUnixNs:   now.Add(5 * time.Minute).UnixNano(),
		RevokeDeviceIDs:   append([]string(nil), opts.RevokeDeviceIDs...),
	}
	sig, err := pki.SignRecoveryStatement(ca, stmt)
	if err != nil {
		return nil, nil, fmt.Errorf("sign recovery statement: %w", err)
	}

	// Connect over TLS 1.3 verifying the server certificate against our restored CA (no client cert yet).
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		return nil, nil, errors.New("invalid CA cert")
	}
	host, _, err := net.SplitHostPort(opts.Endpoint)
	if err != nil {
		host = opts.Endpoint
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: host,
		Time:       nowFn,
	}
	cc, err := grpc.NewClient(opts.Endpoint, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, nil, err
	}
	defer cc.Close()

	resp, err := pb.NewEnrollmentServiceClient(cc).RecoverOwner(ctx, &pb.RecoverOwnerRequest{
		NetworkId:        ca.NetworkID,
		RequestId:        reqID,
		OwnerUserId:      opts.OwnerUserID,
		NewDeviceId:      opts.NewDeviceID,
		NewDeviceCsrPem:  csrPEM,
		NewDeviceCertPem: devCertPEM,
		IssuedAtUnixNs:   stmt.IssuedAtUnixNs,
		ExpiresAtUnixNs:  stmt.ExpiresAtUnixNs,
		RevokeDeviceIds:  stmt.RevokeDeviceIDs,
		CaSignature:      sig,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("RecoverOwner RPC: %w", err)
	}

	if err := writeFileAtomic(filepath.Join(opts.ClientDir, "device.crt"), devCertPEM, 0o644); err != nil {
		return nil, nil, err
	}
	prof := ClientProfile{
		NetworkID: ca.NetworkID,
		UserID:    opts.OwnerUserID,
		DeviceID:  opts.NewDeviceID,
		Endpoint:  opts.Endpoint,
		HasCA:     true,
	}
	if err := writeJSONAtomic(filepath.Join(opts.ClientDir, "profile.json"), prof, 0o600); err != nil {
		return nil, nil, err
	}
	return &prof, resp.GetRevokedDeviceIds(), nil
}

func loadOrCreateDeviceKeyAndCSR(clientDir, networkID, userID, deviceID string) (ed25519.PrivateKey, []byte, error) {
	keyPath := filepath.Join(clientDir, "device.key")
	csrPath := filepath.Join(clientDir, "device.csr")

	if keyPEM, err := os.ReadFile(keyPath); err == nil {
		priv, err := pki.ParsePrivateKeyPEM(keyPEM)
		if err != nil {
			return nil, nil, err
		}
		if csrPEM, err := os.ReadFile(csrPath); err == nil {
			if parsed, err := pki.VerifyCSR(csrPEM); err == nil &&
				parsed.NetworkID == networkID && parsed.UserID == userID && parsed.DeviceID == deviceID {
				return priv, csrPEM, nil
			}
		}
		csrPEM, err := pki.CreateDeviceCSR(priv, networkID, userID, deviceID)
		if err != nil {
			return nil, nil, err
		}
		if err := writeFileAtomic(csrPath, csrPEM, 0o644); err != nil {
			return nil, nil, err
		}
		return priv, csrPEM, nil
	}

	_, priv, err := pki.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := pki.MarshalPrivateKeyPEM(priv)
	if err != nil {
		return nil, nil, err
	}
	csrPEM, err := pki.CreateDeviceCSR(priv, networkID, userID, deviceID)
	if err != nil {
		return nil, nil, err
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, err
	}
	if err := writeFileAtomic(csrPath, csrPEM, 0o644); err != nil {
		return nil, nil, err
	}
	return priv, csrPEM, nil
}

// SetNodeLabel updates a node's human-readable label in Raft using the existing NodesService
// GetNode + Join (CmdUpsertNode) RPCs with optimistic concurrency (ExpectedRevision).
// It preserves node_id and all other node fields without requiring server upgrades or node re-join.
func SetNodeLabel(ctx context.Context, cc *grpc.ClientConn, networkID, nodeID, newLabel string) (*pb.Node, uint64, bool, error) {
	nodeID = strings.TrimSpace(nodeID)
	newLabel = strings.TrimSpace(newLabel)
	if nodeID == "" {
		return nil, 0, false, errors.New("node_id is required")
	}
	if newLabel == "" {
		return nil, 0, false, errors.New("label must not be empty")
	}

	nCli := pb.NewNodesServiceClient(cc)
	getResp, err := nCli.GetNode(ctx, &pb.GetNodeRequest{NodeId: nodeID})
	if err != nil {
		return nil, 0, false, fmt.Errorf("GetNode(%s): %w", nodeID, err)
	}
	cur := getResp.GetNode()
	if cur == nil {
		return nil, 0, false, fmt.Errorf("GetNode(%s): empty node response", nodeID)
	}
	if getResp.GetMeta().GetStale() {
		return nil, 0, false, fmt.Errorf("refusing to update node %q from a stale replica (retry against Raft leader)", nodeID)
	}
	if cur.GetLabel() == newLabel {
		return cur, getResp.GetMeta().GetConfigRevision(), false, nil
	}

	updated := proto.Clone(cur).(*pb.Node)
	updated.Label = newLabel

	reqID, err := pki.GenerateRandomID("setlbl")
	if err != nil {
		return nil, 0, false, err
	}
	joinResp, err := nCli.Join(ctx, &pb.JoinNodeRequest{
		Header: &pb.WriteHeader{
			NetworkId:        networkID,
			RequestId:        reqID,
			ExpectedRevision: getResp.GetMeta().GetConfigRevision(),
		},
		Node: updated,
	})
	if err != nil {
		return nil, 0, false, fmt.Errorf("Join(upsert %s): %w", nodeID, err)
	}
	return updated, joinResp.GetAck().GetCommittedRevision(), true, nil
}

// SetNodeEndpoints updates a node's advertised control/entry endpoints in Raft using NodesService
// GetNode + Join (CmdUpsertNode) with optimistic concurrency (ExpectedRevision).
func SetNodeEndpoints(ctx context.Context, cc *grpc.ClientConn, networkID, nodeID string, endpoints []string) (*pb.Node, uint64, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return nil, 0, errors.New("node_id is required")
	}
	var cleaned []string
	for _, ep := range endpoints {
		ep = strings.TrimSpace(ep)
		if ep != "" {
			cleaned = append(cleaned, ep)
		}
	}
	if len(cleaned) == 0 {
		return nil, 0, errors.New("at least one endpoint host:port is required")
	}

	nCli := pb.NewNodesServiceClient(cc)
	getResp, err := nCli.GetNode(ctx, &pb.GetNodeRequest{NodeId: nodeID})
	if err != nil {
		return nil, 0, fmt.Errorf("GetNode(%s): %w", nodeID, err)
	}
	cur := getResp.GetNode()
	if cur == nil {
		return nil, 0, fmt.Errorf("GetNode(%s): empty node response", nodeID)
	}
	if getResp.GetMeta().GetStale() {
		return nil, 0, fmt.Errorf("refusing to update node %q from a stale replica (retry against Raft leader)", nodeID)
	}

	updated := proto.Clone(cur).(*pb.Node)
	updated.Endpoints = cleaned

	reqID, err := pki.GenerateRandomID("seteps")
	if err != nil {
		return nil, 0, err
	}
	joinResp, err := nCli.Join(ctx, &pb.JoinNodeRequest{
		Header: &pb.WriteHeader{
			NetworkId:        networkID,
			RequestId:        reqID,
			ExpectedRevision: getResp.GetMeta().GetConfigRevision(),
		},
		Node: updated,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("Join(upsert %s): %w", nodeID, err)
	}
	return updated, joinResp.GetAck().GetCommittedRevision(), nil
}
