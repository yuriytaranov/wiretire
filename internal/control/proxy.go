package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "wiretire/api/v1"
	"wiretire/internal/model"
	"wiretire/internal/pki"
)

// LeaderChannel implements a strictly restricted raw byte tunnel from ANY authenticated client/node
// through this entry node ONLY to the current Raft leader's control-plane TCP port.
//
// Security guarantees (docs/trust.md, M04.3):
// - The client CANNOT specify a target IP/host/port (forbidden_target_override is explicitly rejected).
// - The client runs its own end-to-end TLS 1.3 mTLS handshake directly with the Leader inside the stream.
// - The entry node NEVER terminates or re-signs the inner mTLS session and cannot spoof roles/headers.
// - If Raft leadership changes mid-stream, this entry node immediately closes the stale upstream TCP socket.
func (s *Server) LeaderChannel(stream pb.ClusterInternalService_LeaderChannelServer) error {
	ctx := stream.Context()
	if _, ok := callerFromContext(ctx); !ok {
		return status.Error(codes.Unauthenticated, "mTLS authentication required for LeaderChannel")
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

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tcpConn, err := dialer.DialContext(ctx, "tcp", leaderEP)
	if err != nil {
		return status.Errorf(codes.Unavailable, "%s: failed to reach current Raft leader %q: %v", model.ReasonQuorumUnavailable, leaderID, err)
	}
	defer tcpConn.Close()

	// Monitor leadership changes: if leader changes away from leaderID, close tcpConn promptly.
	watchStop := make(chan struct{})
	defer close(watchStop)
	if cs, ok := s.clusterStore(); ok {
		go func() {
			t := time.NewTicker(150 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-watchStop:
					return
				case <-ctx.Done():
					_ = tcpConn.Close()
					return
				case <-t.C:
					info := cs.ClusterInfo()
					if info.LeaderID != leaderID {
						_ = tcpConn.Close()
						return
					}
				}
			}
		}()
	}

	// Forward first frame bytes if present.
	if len(firstFrame.GetData()) > 0 {
		if _, err := tcpConn.Write(firstFrame.GetData()); err != nil {
			return status.Errorf(codes.Unavailable, "leader channel write error: %v", err)
		}
	}

	errCh := make(chan error, 2)

	// Upstream (Leader TCP -> gRPC stream)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := tcpConn.Read(buf)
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

	// Downstream (gRPC stream -> Leader TCP)
	go func() {
		for {
			frame, rerr := stream.Recv()
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					if tc, ok := tcpConn.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
					errCh <- nil
				} else {
					errCh <- rerr
				}
				return
			}
			if frame.GetForbiddenTargetOverride() != "" {
				_ = tcpConn.Close()
				errCh <- status.Error(codes.PermissionDenied, "arbitrary destination routing through LeaderChannel is forbidden")
				return
			}
			if len(frame.GetData()) > 0 {
				if _, werr := tcpConn.Write(frame.GetData()); werr != nil {
					errCh <- werr
					return
				}
			}
		}
	}()

	firstErr := <-errCh
	_ = tcpConn.Close()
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
	outerTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		ServerName:   host,
	}
	if nowFn != nil {
		outerTLS.Time = nowFn
	}

	innerTLS := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // Strictly verified against trustRootPEM + KindNode below (client need not know leader IP).
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("leader presented no certificate")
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
				return fmt.Errorf("leader cert must be KindNode, got %s", princ.Kind)
			}
			return nil
		},
	}

	var outerRef *grpc.ClientConn
	interceptor := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		err := invoker(ctx, method, req, reply, cc, opts...)
		if !isNotLeaderErr(err) {
			return err
		}
		// Entry node is a follower: tunnel end-to-end mTLS to the current Raft leader via LeaderChannel!
		// Retry up to 4 times across rapid leader elections with the exact same request (same request_id).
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

	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(outerTLS)),
		grpc.WithChainUnaryInterceptor(interceptor),
	}
	if outerDial != nil {
		dialOpts = append(dialOpts, grpc.WithContextDialer(outerDial))
	}
	cc, err := grpc.NewClient(endpoint, dialOpts...)
	if err != nil {
		return nil, err
	}
	outerRef = cc
	return cc, nil
}
