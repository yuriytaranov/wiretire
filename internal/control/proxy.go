package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
)

const (
	leaderHopMetadataKey      = "x-wiretire-leader-hop"
	maxLeaderTransitHops      = 2
	happyEyeballsStaggerDelay = 250 * time.Millisecond
	perEndpointDialTimeout    = 4 * time.Second
)

var lastGoodEndpointByNetwork sync.Map // map[networkID string]string

// RememberReachableEndpoint caches the most recently reachable control endpoint for networkID
// so subsequent RPCs try the healthy node first with zero delay before racing fallbacks.
func RememberReachableEndpoint(networkID, endpoint string) {
	networkID = strings.TrimSpace(networkID)
	endpoint = strings.TrimSpace(endpoint)
	if networkID != "" && endpoint != "" {
		lastGoodEndpointByNetwork.Store(networkID, endpoint)
	}
}

// OrderCandidateEndpoints deduplicates endpoints, promoting any cached reachable endpoint for networkID to index 0.
func OrderCandidateEndpoints(networkID string, endpoints []string) []string {
	seen := make(map[string]bool, len(endpoints)+1)
	var clean []string
	for _, raw := range endpoints {
		ep := strings.TrimSpace(raw)
		if ep != "" && !seen[ep] {
			seen[ep] = true
			clean = append(clean, ep)
		}
	}
	if len(clean) <= 1 || strings.TrimSpace(networkID) == "" {
		return clean
	}
	if v, ok := lastGoodEndpointByNetwork.Load(strings.TrimSpace(networkID)); ok {
		cached, _ := v.(string)
		if cached != "" && seen[cached] && clean[0] != cached {
			reordered := make([]string, 0, len(clean))
			reordered = append(reordered, cached)
			for _, ep := range clean {
				if ep != cached {
					reordered = append(reordered, ep)
				}
			}
			return reordered
		}
	}
	return clean
}

func raceDialControlEndpoints(
	ctx context.Context,
	networkID string,
	endpoints []string,
	outerDial func(context.Context, string) (net.Conn, error),
) (net.Conn, string, error) {
	ordered := OrderCandidateEndpoints(networkID, endpoints)
	if len(ordered) == 0 {
		return nil, "", errors.New("no control-plane endpoints configured")
	}
	dialOne := func(dctx context.Context, addr string) (net.Conn, error) {
		if outerDial != nil {
			return outerDial(dctx, addr)
		}
		var d net.Dialer
		d.Timeout = perEndpointDialTimeout
		return d.DialContext(dctx, "tcp", addr)
	}
	if len(ordered) == 1 {
		conn, err := dialOne(ctx, ordered[0])
		if err == nil {
			RememberReachableEndpoint(networkID, ordered[0])
		}
		return conn, ordered[0], err
	}

	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	type dialRes struct {
		conn net.Conn
		ep   string
		err  error
	}
	resCh := make(chan dialRes, len(ordered))
	launched := 0

	launchNext := func(ep string) {
		launched++
		go func(target string) {
			attemptCtx, cancelAttempt := context.WithTimeout(raceCtx, perEndpointDialTimeout)
			defer cancelAttempt()
			c, err := dialOne(attemptCtx, target)
			resCh <- dialRes{conn: c, ep: target, err: err}
		}(ep)
	}

	launchNext(ordered[0])
	nextIdx := 1
	var errs []string
	completed := 0

	staggerTimer := time.NewTimer(happyEyeballsStaggerDelay)
	defer staggerTimer.Stop()

	for completed < launched || nextIdx < len(ordered) {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case r := <-resCh:
			completed++
			if r.err == nil && r.conn != nil {
				cancelRace()
				RememberReachableEndpoint(networkID, r.ep)
				// Drain any late background winners asynchronously so no FD leaks.
				remaining := launched - completed
				if remaining > 0 {
					go func(n int) {
						for i := 0; i < n; i++ {
							lr := <-resCh
							if lr.conn != nil {
								_ = lr.conn.Close()
							}
						}
					}(remaining)
				}
				return r.conn, r.ep, nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", r.ep, r.err))
			if completed == launched && nextIdx < len(ordered) {
				launchNext(ordered[nextIdx])
				nextIdx++
				staggerTimer.Reset(happyEyeballsStaggerDelay)
			}
		case <-staggerTimer.C:
			if nextIdx < len(ordered) {
				launchNext(ordered[nextIdx])
				nextIdx++
				if nextIdx < len(ordered) {
					staggerTimer.Reset(happyEyeballsStaggerDelay)
				}
			}
		}
	}

	return nil, "", fmt.Errorf("all %d cluster nodes unreachable (%s)", len(ordered), strings.Join(errs, "; "))
}

func parseLeaderHopCount(ctx context.Context) int {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return 0
	}
	vals := md.Get(leaderHopMetadataKey)
	if len(vals) == 0 {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(vals[0]))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// openUpstreamLeaderConn dials the current Raft leader directly over TCP, or (when direct TCP is
// blocked/unreachable on an asymmetric WAN and hop < maxLeaderTransitHops) transits through an
// authenticated intermediate cluster peer's LeaderChannel while keeping the client's inner TLS 1.3
// mTLS handshake strictly end-to-end with the Raft leader.
func (s *Server) openUpstreamLeaderConn(ctx context.Context, leaderID, leaderEP string, hop int) (net.Conn, func(), error) {
	if leaderID == s.meta.NodeID && s.Addr() != "" {
		leaderEP = s.Addr()
	}

	candidates := s.transitLeaderCandidates(leaderID)
	directTimeout := 5 * time.Second
	if len(candidates) > 0 && hop < maxLeaderTransitHops {
		directTimeout = 2500 * time.Millisecond
	}

	var tcpConn net.Conn
	var directErr error
	if s.leaderTCPDial != nil {
		tcpConn, directErr = s.leaderTCPDial(ctx, leaderEP, directTimeout)
	} else {
		dialer := &net.Dialer{Timeout: directTimeout}
		tcpConn, directErr = dialer.DialContext(ctx, "tcp", leaderEP)
	}
	if directErr == nil {
		return tcpConn, func() { _ = tcpConn.Close() }, nil
	}

	if hop >= maxLeaderTransitHops || len(candidates) == 0 {
		return nil, nil, directErr
	}

	for _, candEP := range candidates {
		ccPeer, err := s.dialNodeMTLS(candEP)
		if err != nil {
			continue
		}
		streamCtx, cancelStream := context.WithCancel(ctx)
		outCtx := metadata.NewOutgoingContext(streamCtx, metadata.Pairs(leaderHopMetadataKey, strconv.Itoa(hop+1)))
		peerStream, err := pb.NewClusterInternalServiceClient(ccPeer).LeaderChannel(outCtx)
		if err != nil {
			cancelStream()
			_ = ccPeer.Close()
			continue
		}
		conn := &leaderChannelConn{
			stream: peerStream,
			cancel: func() {
				cancelStream()
				_ = ccPeer.Close()
			},
		}
		return conn, func() { _ = conn.Close() }, nil
	}

	return nil, nil, directErr
}

// transitLeaderCandidates returns control endpoints of intermediate cluster nodes (excluding self and leader),
// ordered with nodes observed reachable over ChannelControl first.
func (s *Server) transitLeaderCandidates(leaderID string) []string {
	if s.store == nil {
		return nil
	}
	st := s.store.State()
	avail := make(map[string]bool)
	unreach := make(map[string]bool)
	if s.topoStore != nil {
		obsList, _ := s.topoStore.Snapshot(s.meta.NodeID, st.Nodes)
		for _, o := range obsList {
			if o.Source == s.meta.NodeID && o.Channel == model.ChannelControl {
				switch o.Result {
				case model.ObsAvailable:
					avail[o.Destination] = true
				case model.ObsUnreachable:
					unreach[o.Destination] = true
				}
			}
		}
	}

	type cand struct {
		id    string
		ep    string
		score int
	}
	var list []cand
	for _, n := range st.Nodes {
		if n.NodeID == s.meta.NodeID || n.NodeID == leaderID || len(n.Endpoints) == 0 {
			continue
		}
		score := 1
		if avail[n.NodeID] {
			score = 0
		} else if unreach[n.NodeID] {
			score = 2
		}
		list = append(list, cand{id: n.NodeID, ep: n.Endpoints[0], score: score})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score < list[j].score
		}
		return list[i].id < list[j].id
	})
	out := make([]string, 0, len(list))
	for _, c := range list {
		out = append(out, c.ep)
	}
	return out
}

// LeaderChannel implements a strictly restricted raw byte tunnel from ANY authenticated client/node
// through this entry node ONLY to the current Raft leader's control-plane TCP port.
//
// Security guarantees (docs/trust.md, M04.3):
// - The client CANNOT specify a target IP/host/port (forbidden_target_override is explicitly rejected).
// - The client runs its own end-to-end TLS 1.3 mTLS handshake directly with the Leader inside the stream.
// - Intermediate nodes NEVER terminate or re-sign the inner mTLS session and cannot spoof roles/headers.
// - If Raft leadership changes to another node mid-stream, this entry node closes the stale upstream socket.
func (s *Server) LeaderChannel(stream pb.ClusterInternalService_LeaderChannelServer) error {
	ctx := stream.Context()
	if _, ok := callerFromContext(ctx); !ok {
		return status.Error(codes.Unauthenticated, "mTLS authentication required for LeaderChannel")
	}
	hop := parseLeaderHopCount(ctx)
	if hop > maxLeaderTransitHops {
		return status.Errorf(codes.Unavailable, "%s: leader transit hop limit exceeded", model.ReasonQuorumUnavailable)
	}

	leaderID, leaderEP, err := s.leaderControlEndpoint()
	if err != nil {
		return err
	}

	// Read first frame before dialing to immediately reject forbidden destination override probes.
	firstFrame, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if firstFrame.GetForbiddenTargetOverride() != "" {
		return status.Error(codes.PermissionDenied, "arbitrary destination routing through LeaderChannel is forbidden")
	}

	// Re-check leader in case it changed.
	leaderID, leaderEP, err = s.leaderControlEndpoint()
	if err != nil {
		return err
	}

	upstreamConn, closeUpstream, err := s.openUpstreamLeaderConn(ctx, leaderID, leaderEP, hop)
	if err != nil {
		return status.Errorf(codes.Unavailable, "%s: failed to reach current Raft leader %q: %v", model.ReasonQuorumUnavailable, leaderID, err)
	}
	defer closeUpstream()

	// Monitor leadership changes: close immediately if a DIFFERENT leader is elected, or if leaderless > 3s.
	// Ignore sub-second empty-leader blips from WAN heartbeat jitter so in-flight RPCs are not dropped.
	watchStop := make(chan struct{})
	defer close(watchStop)
	if cs, ok := s.clusterStore(); ok {
		go func() {
			t := time.NewTicker(150 * time.Millisecond)
			defer t.Stop()
			emptyTicks := 0
			for {
				select {
				case <-watchStop:
					return
				case <-ctx.Done():
					closeUpstream()
					return
				case <-t.C:
					info := cs.ClusterInfo()
					if info.LeaderID == leaderID {
						emptyTicks = 0
						continue
					}
					if info.LeaderID != "" {
						closeUpstream()
						return
					}
					emptyTicks++
					if emptyTicks >= 20 {
						closeUpstream()
						return
					}
				}
			}
		}()
	}

	// Forward first frame bytes if present.
	if len(firstFrame.GetData()) > 0 {
		if _, err := upstreamConn.Write(firstFrame.GetData()); err != nil {
			return status.Errorf(codes.Unavailable, "leader channel write error: %v", err)
		}
	}

	errCh := make(chan error, 2)

	// Upstream (Leader -> gRPC stream)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := upstreamConn.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if serr := stream.Send(&pb.LeaderChannelFrame{Data: chunk}); serr != nil {
					errCh <- serr
					return
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) || errors.Is(rerr, net.ErrClosed) {
					errCh <- nil
				} else {
					errCh <- rerr
				}
				return
			}
		}
	}()

	// Downstream (gRPC stream -> Leader)
	go func() {
		for {
			frame, rerr := stream.Recv()
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					if tc, ok := upstreamConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					errCh <- nil
				} else {
					errCh <- rerr
				}
				return
			}
			if frame.GetForbiddenTargetOverride() != "" {
				closeUpstream()
				errCh <- status.Error(codes.PermissionDenied, "arbitrary destination routing through LeaderChannel is forbidden")
				return
			}
			if len(frame.GetData()) > 0 {
				if _, werr := upstreamConn.Write(frame.GetData()); werr != nil {
					errCh <- werr
					return
				}
			}
		}
	}()

	firstErr := <-errCh
	closeUpstream()
	<-errCh
	if firstErr != nil {
		if _, ok := status.FromError(firstErr); ok {
			return firstErr
		}
		return status.Errorf(codes.Unavailable, "leader channel closed: %v", firstErr)
	}
	return nil
}

// --- Client-side net.Conn wrapper over LeaderChannel stream ---

type leaderChannelConn struct {
	stream pb.ClusterInternalService_LeaderChannelClient
	cancel context.CancelFunc

	readMu  sync.Mutex
	readBuf []byte

	writeMu sync.Mutex
	closed  bool
}

func newLeaderChannelConn(_ context.Context, outer *grpc.ClientConn) (*leaderChannelConn, error) {
	// NOTE: gRPC cancels the dialer's context once dialing completes, so the underlying
	// LeaderChannel stream MUST be bound to a background context cancelled by Close().
	streamCtx, cancel := context.WithCancel(context.Background())
	cli := pb.NewClusterInternalServiceClient(outer)
	stream, err := cli.LeaderChannel(streamCtx)
	if err != nil {
		cancel()
		return nil, err
	}
	return &leaderChannelConn{
		stream: stream,
		cancel: cancel,
	}, nil
}

func (c *leaderChannelConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	frame, err := c.stream.Recv()
	if err != nil {
		return 0, err
	}
	data := frame.GetData()
	n := copy(p, data)
	if n < len(data) {
		c.readBuf = append(c.readBuf[:0], data[n:]...)
	}
	return n, nil
}

func (c *leaderChannelConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	chunk := make([]byte, len(p))
	copy(chunk, p)
	if err := c.stream.Send(&pb.LeaderChannelFrame{Data: chunk}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *leaderChannelConn) Close() error {
	c.writeMu.Lock()
	if !c.closed {
		c.closed = true
		_ = c.stream.CloseSend()
	}
	c.writeMu.Unlock()
	c.cancel()
	return nil
}

type dummyAddr string

func (d dummyAddr) Network() string { return "leader-channel" }
func (d dummyAddr) String() string  { return string(d) }

func (c *leaderChannelConn) LocalAddr() net.Addr                { return dummyAddr("client") }
func (c *leaderChannelConn) RemoteAddr() net.Addr               { return dummyAddr("raft-leader") }
func (c *leaderChannelConn) SetDeadline(time.Time) error        { return nil }
func (c *leaderChannelConn) SetReadDeadline(time.Time) error    { return nil }
func (c *leaderChannelConn) SetWriteDeadline(time.Time) error   { return nil }

func isNotLeaderErr(err error) bool {
	if err == nil {
		return false
	}
	st, ok := status.FromError(err)
	if !ok {
		return false
	}
	if st.Code() == codes.FailedPrecondition && strings.Contains(st.Message(), "NOT_LEADER") {
		return true
	}
	return false
}

// DialMTLSWithLeaderProxy opens a mutual-TLS 1.3 gRPC connection ONLY to endpoint (entry node),
// with a transparent unary interceptor that establishes an end-to-end mTLS gRPC connection to the
// current Raft leader via endpoint's LeaderChannel whenever endpoint is a follower or leadership rotates.
// The client NEVER opens a network socket to any address other than endpoint.
func DialMTLSWithLeaderProxy(endpoint, networkID string, trustRootPEM, clientCertPEM, clientKeyPEM []byte, nowFn func() time.Time) (*grpc.ClientConn, error) {
	return DialMTLSWithLeaderProxyDialer(endpoint, networkID, trustRootPEM, clientCertPEM, clientKeyPEM, nowFn, nil)
}

// DialMTLSWithLeaderProxyDialer is like DialMTLSWithLeaderProxy but accepts an optional custom
// outer TCP dialer (e.g. SO_MARK-protected underlay socket from wiretire-syshelper in M09).
func DialMTLSWithLeaderProxyDialer(
	endpoint, networkID string,
	trustRootPEM, clientCertPEM, clientKeyPEM []byte,
	nowFn func() time.Time,
	outerDial func(context.Context, string) (net.Conn, error),
) (*grpc.ClientConn, error) {
	return DialMTLSClusterWithLeaderProxyDialer([]string{endpoint}, networkID, trustRootPEM, clientCertPEM, clientKeyPEM, nowFn, outerDial)
}

// DialMTLSClusterWithLeaderProxyDialer opens a mutual-TLS 1.3 gRPC connection to WHICHEVER
// candidate cluster controller endpoint is reachable (via Happy-Eyeballs staggered failover),
// verifying the node certificate against trustRootPEM + networkID + KindNode, and transparently
// tunneling leader-only write RPCs over LeaderChannel when connected via a Raft follower.
func DialMTLSClusterWithLeaderProxyDialer(
	endpoints []string,
	networkID string,
	trustRootPEM, clientCertPEM, clientKeyPEM []byte,
	nowFn func() time.Time,
	outerDial func(context.Context, string) (net.Conn, error),
) (*grpc.ClientConn, error) {
	candidates := OrderCandidateEndpoints(networkID, endpoints)
	if len(candidates) == 0 {
		return nil, errors.New("at least one control endpoint is required")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(trustRootPEM) {
		return nil, errors.New("invalid trust root PEM")
	}
	cert, err := tls.X509KeyPair(clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load client mTLS keypair: %w", err)
	}

	verifyNodePeer := func(rawCerts [][]byte) error {
		if len(rawCerts) == 0 {
			return errors.New("server presented no certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if nowFn != nil {
			now = nowFn().UTC()
		}
		princ, err := pki.VerifyCertificate(leaf, []string{string(trustRootPEM)}, networkID, now)
		if err != nil {
			return err
		}
		if princ.Kind != pki.KindNode {
			return fmt.Errorf("server cert must be KindNode, got %s", princ.Kind)
		}
		return nil
	}

	var outerTLS *tls.Config
	if len(candidates) == 1 {
		host, _, serr := net.SplitHostPort(candidates[0])
		if serr != nil {
			host = candidates[0]
		}
		outerTLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      pool,
			Certificates: []tls.Certificate{cert},
			ServerName:   host,
		}
	} else {
		outerTLS = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{cert},
			InsecureSkipVerify: true, // Strictly verified against trustRootPEM + networkID + KindNode below.
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				return verifyNodePeer(rawCerts)
			},
		}
	}
	if nowFn != nil {
		outerTLS.Time = nowFn
	}

	innerTLS := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // Strictly verified against trustRootPEM + KindNode below (client need not know leader IP).
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyNodePeer(rawCerts)
		},
	}

	var outerRef *grpc.ClientConn
	interceptor := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		err := invoker(ctx, method, req, reply, cc, opts...)
		if !isNotLeaderErr(err) {
			return err
		}
		// Entry node is a follower: tunnel end-to-end mTLS to the current Raft leader via LeaderChannel!
		var lastErr error = err
		for attempt := 0; attempt < 4; attempt++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			tunnelCC, derr := grpc.NewClient("passthrough:///raft-leader",
				grpc.WithTransportCredentials(credentials.NewTLS(innerTLS)),
				grpc.WithContextDialer(func(dctx context.Context, _ string) (net.Conn, error) {
					return newLeaderChannelConn(dctx, outerRef)
				}),
			)
			if derr != nil {
				lastErr = derr
				time.Sleep(150 * time.Millisecond)
				continue
			}
			callErr := tunnelCC.Invoke(ctx, method, req, reply, opts...)
			_ = tunnelCC.Close()
			if callErr == nil {
				return nil
			}
			lastErr = callErr
			if isNotLeaderErr(callErr) || status.Code(callErr) == codes.Unavailable {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(250 * time.Millisecond):
					continue
				}
			}
			return callErr
		}
		return lastErr
	}

	clientKeepalive := grpc.WithKeepaliveParams(keepalive.ClientParameters{
		Time:                5 * time.Minute,
		Timeout:             15 * time.Second,
		PermitWithoutStream: false,
	})

	if len(candidates) == 1 {
		dialOpts := []grpc.DialOption{
			grpc.WithTransportCredentials(credentials.NewTLS(outerTLS)),
			grpc.WithChainUnaryInterceptor(interceptor),
			clientKeepalive,
		}
		if outerDial != nil {
			dialOpts = append(dialOpts, grpc.WithContextDialer(outerDial))
		}
		cc, err := grpc.NewClient(candidates[0], dialOpts...)
		if err != nil {
			return nil, err
		}
		outerRef = cc
		return cc, nil
	}

	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(newPreHandshakedTLSCreds()),
		grpc.WithChainUnaryInterceptor(interceptor),
		clientKeepalive,
		grpc.WithContextDialer(func(dctx context.Context, _ string) (net.Conn, error) {
			conn, _, derr := raceDialTLSControlEndpoints(dctx, networkID, candidates, outerTLS, outerDial)
			return conn, derr
		}),
	}
	cc, err := grpc.NewClient("passthrough:///wiretire-cluster", dialOpts...)
	if err != nil {
		return nil, err
	}
	outerRef = cc
	return cc, nil
}

type preHandshakedTLSCreds struct {
	info credentials.ProtocolInfo
}

func newPreHandshakedTLSCreds() credentials.TransportCredentials {
	return &preHandshakedTLSCreds{
		info: credentials.ProtocolInfo{
			SecurityProtocol: "tls",
			SecurityVersion:  "1.3",
		},
	}
}

func (p *preHandshakedTLSCreds) ClientHandshake(_ context.Context, _ string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	tc, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return nil, nil, errors.New("expected pre-handshaked *tls.Conn")
	}
	return tc, credentials.TLSInfo{
		State:          tc.ConnectionState(),
		CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
	}, nil
}

func (p *preHandshakedTLSCreds) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("client-only credentials")
}

func (p *preHandshakedTLSCreds) Info() credentials.ProtocolInfo { return p.info }
func (p *preHandshakedTLSCreds) Clone() credentials.TransportCredentials {
	cp := *p
	return &cp
}
func (p *preHandshakedTLSCreds) OverrideServerName(string) error { return nil }

func raceDialTLSControlEndpoints(
	ctx context.Context,
	networkID string,
	endpoints []string,
	baseTLS *tls.Config,
	outerDial func(context.Context, string) (net.Conn, error),
) (net.Conn, string, error) {
	ordered := OrderCandidateEndpoints(networkID, endpoints)
	if len(ordered) == 0 {
		return nil, "", errors.New("no control-plane endpoints configured")
	}
	dialAndHandshake := func(dctx context.Context, addr string) (*tls.Conn, error) {
		var raw net.Conn
		var err error
		if outerDial != nil {
			raw, err = outerDial(dctx, addr)
		} else {
			var d net.Dialer
			d.Timeout = perEndpointDialTimeout
			raw, err = d.DialContext(dctx, "tcp", addr)
		}
		if err != nil {
			return nil, err
		}
		cfg := baseTLS.Clone()
		cfg.NextProtos = []string{"h2"}
		if cfg.ServerName == "" {
			host := addr
			if h, _, serr := net.SplitHostPort(addr); serr == nil {
				host = h
			}
			cfg.ServerName = host
		}
		tc := tls.Client(raw, cfg)
		if herr := tc.HandshakeContext(dctx); herr != nil {
			_ = raw.Close()
			return nil, herr
		}
		return tc, nil
	}

	if len(ordered) == 1 {
		tc, err := dialAndHandshake(ctx, ordered[0])
		if err == nil {
			RememberReachableEndpoint(networkID, ordered[0])
		}
		return tc, ordered[0], err
	}

	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	type dialRes struct {
		conn *tls.Conn
		ep   string
		err  error
	}
	resCh := make(chan dialRes, len(ordered))
	launched := 0

	launchNext := func(ep string) {
		launched++
		go func(target string) {
			attemptCtx, cancelAttempt := context.WithTimeout(raceCtx, perEndpointDialTimeout)
			defer cancelAttempt()
			c, err := dialAndHandshake(attemptCtx, target)
			resCh <- dialRes{conn: c, ep: target, err: err}
		}(ep)
	}

	launchNext(ordered[0])
	nextIdx := 1
	var errs []string
	completed := 0

	staggerTimer := time.NewTimer(happyEyeballsStaggerDelay)
	defer staggerTimer.Stop()

	for completed < launched || nextIdx < len(ordered) {
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case r := <-resCh:
			completed++
			if r.err == nil && r.conn != nil {
				cancelRace()
				RememberReachableEndpoint(networkID, r.ep)
				remaining := launched - completed
				if remaining > 0 {
					go func(n int) {
						for i := 0; i < n; i++ {
							lr := <-resCh
							if lr.conn != nil {
								_ = lr.conn.Close()
							}
						}
					}(remaining)
				}
				return r.conn, r.ep, nil
			}
			errs = append(errs, fmt.Sprintf("%s: %v", r.ep, r.err))
			if completed == launched && nextIdx < len(ordered) {
				launchNext(ordered[nextIdx])
				nextIdx++
				staggerTimer.Reset(happyEyeballsStaggerDelay)
			}
		case <-staggerTimer.C:
			if nextIdx < len(ordered) {
				launchNext(ordered[nextIdx])
				nextIdx++
				if nextIdx < len(ordered) {
					staggerTimer.Reset(happyEyeballsStaggerDelay)
				}
			}
		}
	}

	// If default OS routing failed on all nodes and no custom dialer was supplied, try binding
	// directly to the physical Windows IPv4 underlay NIC (bypasses dead/split-tunnel TUN default routes).
	if outerDial == nil && ctx.Err() == nil {
		if uDial := platformUnderlayDialer(); uDial != nil {
			var ipTargets []string
			for _, cand := range ordered {
				if h, _, serr := net.SplitHostPort(cand); serr == nil {
					if ip := net.ParseIP(strings.TrimSpace(h)); ip != nil && ip.To4() != nil {
						ipTargets = append(ipTargets, cand)
					}
				}
			}
			if len(ipTargets) > 0 {
				if tc, ep, uerr := raceDialTLSControlEndpoints(ctx, networkID, ipTargets, baseTLS, uDial); uerr == nil && tc != nil {
					return tc, ep, nil
				}
			}
		}
	}

	return nil, "", fmt.Errorf("all %d cluster nodes unreachable (%s)", len(ordered), strings.Join(errs, "; "))
}
