package store

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/hashicorp/raft"

	"wiretire/internal/model"
	"wiretire/internal/pki"
)

// RaftTLSProvider supplies current node TLS material and cluster trust roots dynamically
// so Raft StreamLayer activates mTLS immediately once node.crt and TrustRoots exist.
type RaftTLSProvider interface {
	NetworkID() string
	NodeID() string
	NodeTLSKeyPair() (tls.Certificate, bool)
	TrustRootsPEM() []string
	AllowedNodes() (nodes map[string]model.Node, bootstrapped bool)
	Now() time.Time
}

// MTLSStreamLayer implements raft.StreamLayer over mutual-TLS 1.3 TCP,
// strictly validating NetworkID, KindNode certificate profile, and registered NodeID + IdentityRef.
type MTLSStreamLayer struct {
	listener  net.Listener
	advertise net.Addr
	provider  RaftTLSProvider
}

func NewMTLSStreamLayer(listenAddr, advertiseAddr string, provider RaftTLSProvider) (*MTLSStreamLayer, error) {
	if listenAddr == "" {
		return nil, errors.New("raft listen address is required")
	}
	if provider == nil {
		return nil, errors.New("RaftTLSProvider is required")
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen raft %s: %w", listenAddr, err)
	}
	adv := ln.Addr()
	if advertiseAddr != "" {
		resolved, err := net.ResolveTCPAddr("tcp", advertiseAddr)
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("resolve raft advertise addr %s: %w", advertiseAddr, err)
		}
		adv = resolved
	}
	return &MTLSStreamLayer{
		listener:  ln,
		advertise: adv,
		provider:  provider,
	}, nil
}

func (l *MTLSStreamLayer) Addr() net.Addr {
	return l.advertise
}

func (l *MTLSStreamLayer) Close() error {
	return l.listener.Close()
}

func (l *MTLSStreamLayer) verifyPeer(rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return errors.New("raft peer presented no certificate")
	}
	roots := l.provider.TrustRootsPEM()
	if len(roots) == 0 {
		return errors.New("raft trust roots not initialized")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse raft peer cert: %w", err)
	}
	princ, err := pki.VerifyCertificate(leaf, roots, l.provider.NetworkID(), l.provider.Now())
	if err != nil {
		return fmt.Errorf("verify raft peer cert: %w", err)
	}
	if princ.Kind != pki.KindNode {
		return fmt.Errorf("raft peer cert must be KindNode, got %q", princ.Kind)
	}

	// Cross-check registered NodeID and public key fingerprint once local state has synced.
	nodes, bootstrapped := l.provider.AllowedNodes()
	if bootstrapped && len(nodes) > 0 {
		node, ok := nodes[princ.NodeID]
		if !ok {
			return fmt.Errorf("raft peer node %q is not a registered cluster member", princ.NodeID)
		}
		if node.IdentityRef != "" && node.IdentityRef != princ.PublicKeyFingerprint {
			return fmt.Errorf("raft peer node %q identity fingerprint mismatch", princ.NodeID)
		}
	}
	return nil
}

func (l *MTLSStreamLayer) serverTLSConfig() (*tls.Config, error) {
	cert, ok := l.provider.NodeTLSKeyPair()
	if !ok {
		return nil, errors.New("node TLS certificate not available for Raft")
	}
	roots := l.provider.TrustRootsPEM()
	if len(roots) == 0 {
		return nil, errors.New("trust roots not available for Raft")
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AppendCertsFromPEM([]byte(r))
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		Time:         l.provider.Now,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return l.verifyPeer(rawCerts)
		},
	}, nil
}

func (l *MTLSStreamLayer) clientTLSConfig() (*tls.Config, error) {
	cert, ok := l.provider.NodeTLSKeyPair()
	if !ok {
		return nil, errors.New("node TLS certificate not available for Raft")
	}
	roots := l.provider.TrustRootsPEM()
	if len(roots) == 0 {
		return nil, errors.New("trust roots not available for Raft")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // Strictly enforced by VerifyPeerCertificate (checks CA, NetworkID, KindNode, NodeID).
		Time:               l.provider.Now,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return l.verifyPeer(rawCerts)
		},
	}, nil
}

func (l *MTLSStreamLayer) Accept() (net.Conn, error) {
	for {
		rawConn, err := l.listener.Accept()
		if err != nil {
			return nil, err
		}
		cfg, err := l.serverTLSConfig()
		if err != nil {
			_ = rawConn.Close()
			continue
		}
		tlsConn := tls.Server(rawConn, cfg)
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			_ = tlsConn.Close()
			continue
		}
		_ = tlsConn.SetDeadline(time.Time{})
		return tlsConn, nil
	}
}

func (l *MTLSStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cfg, err := l.clientTLSConfig()
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: timeout}
	rawConn, err := d.Dial("tcp", string(address))
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(rawConn, cfg)
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}
