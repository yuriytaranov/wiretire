package control

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"wiretire/internal/model"
	"wiretire/internal/pki"
)

type CallerKind string

const (
	CallerDevice CallerKind = "device"
	CallerNode   CallerKind = "node"
)

// Caller is the verified identity derived exclusively from the mTLS peer certificate
// cross-checked against the current replicated registry. Client-supplied metadata headers
// (such as x-role or user_id) are NEVER trusted.
type Caller struct {
	Kind        CallerKind
	UserID      string
	DeviceID    string
	NodeID      string
	Role        model.UserRole
	PublicKeyFP string
}

func (c Caller) IsOwner() bool {
	return c.Kind == CallerDevice && c.Role == model.RoleOwner
}

func (c Caller) IsUser() bool {
	return c.Kind == CallerDevice && c.Role == model.RoleUser
}

func (c Caller) IsNode() bool {
	return c.Kind == CallerNode
}

func (c Caller) ActorID() string {
	if c.Kind == CallerNode {
		return c.NodeID
	}
	return c.UserID
}

type callerCtxKey struct{}

func callerFromContext(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerCtxKey{}).(Caller)
	return c, ok
}

// isNarrowEnrollmentMethod returns true ONLY for the strictly limited pre-mTLS enrollment operations.
func isNarrowEnrollmentMethod(fullMethod string) bool {
	switch fullMethod {
	case "/wiretire.v1.EnrollmentService/BootstrapOwner",
		"/wiretire.v1.EnrollmentService/SubmitCSR",
		"/wiretire.v1.EnrollmentService/GetResult",
		"/wiretire.v1.EnrollmentService/RecoverOwner":
		return true
	default:
		return false
	}
}

func (s *Server) authenticateContext(ctx context.Context) (Caller, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return Caller{}, status.Error(codes.Unauthenticated, "mTLS client certificate is required")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return Caller{}, status.Error(codes.Unauthenticated, "TLS transport is required")
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		return Caller{}, status.Error(codes.Unauthenticated, "client certificate was not presented")
	}

	leaf := tlsInfo.State.PeerCertificates[0]
	return s.verifyPeerCert(leaf)
}

func (s *Server) verifyPeerCert(leaf *x509.Certificate) (Caller, error) {
	st := s.store.State()
	if !st.Network.BootstrapCompleted || len(st.Network.TrustRoots) == 0 {
		return Caller{}, status.Error(codes.FailedPrecondition, "network bootstrap is not yet completed")
	}

	now := s.now()
	princ, err := pki.VerifyCertificate(leaf, st.Network.TrustRoots, st.Network.NetworkID, now)
	if err != nil {
		return Caller{}, status.Errorf(codes.Unauthenticated, "invalid client certificate: %v", err)
	}

	switch princ.Kind {
	case pki.KindDevice:
		dev, exists := st.Devices[princ.DeviceID]
		if !exists {
			return Caller{}, status.Error(codes.Unauthenticated, "device is not registered")
		}
		if dev.UserID != princ.UserID {
			return Caller{}, status.Error(codes.Unauthenticated, "device owner mismatch")
		}
		if dev.PublicIdentity != princ.PublicKeyFingerprint {
			return Caller{}, status.Error(codes.Unauthenticated, "device public key fingerprint mismatch")
		}
		if dev.State == model.DeviceRevoked {
			return Caller{}, status.Errorf(codes.Unauthenticated, "%s: device %q has been revoked", model.ReasonDeviceRevoked, dev.DeviceID)
		}
		if dev.State != model.DeviceActive {
			return Caller{}, status.Errorf(codes.Unauthenticated, "device %q is not active (state=%s)", dev.DeviceID, dev.State)
		}
		if !dev.ExpiresAt.IsZero() && now.After(dev.ExpiresAt) {
			return Caller{}, status.Errorf(codes.Unauthenticated, "device %q registration has expired", dev.DeviceID)
		}
		user, uExists := st.Users[dev.UserID]
		if !uExists || !user.Enabled {
			return Caller{}, status.Error(codes.Unauthenticated, "user account is disabled or missing")
		}
		return Caller{
			Kind:        CallerDevice,
			UserID:      user.UserID,
			DeviceID:    dev.DeviceID,
			Role:        user.Role,
			PublicKeyFP: princ.PublicKeyFingerprint,
		}, nil

	case pki.KindNode:
		node, exists := st.Nodes[princ.NodeID]
		if !exists {
			return Caller{}, status.Error(codes.Unauthenticated, "node is not registered")
		}
		if node.IdentityRef != princ.PublicKeyFingerprint {
			return Caller{}, status.Error(codes.Unauthenticated, "node public key fingerprint mismatch")
		}
		return Caller{
			Kind:        CallerNode,
			NodeID:      node.NodeID,
			PublicKeyFP: princ.PublicKeyFingerprint,
		}, nil

	default:
		return Caller{}, status.Error(codes.Unauthenticated, "unsupported certificate identity kind")
	}
}

func (s *Server) unaryAuthInterceptor(
	ctx context.Context,
	req any,
	info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler,
) (any, error) {
	if isNarrowEnrollmentMethod(info.FullMethod) {
		return handler(ctx, req)
	}
	caller, err := s.authenticateContext(ctx)
	if err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, callerCtxKey{}, caller)
	return handler(ctx, req)
}

type authServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *authServerStream) Context() context.Context { return w.ctx }

func (s *Server) streamAuthInterceptor(
	srv any,
	ss grpc.ServerStream,
	info *grpc.StreamServerInfo,
	handler grpc.StreamHandler,
) error {
	caller, err := s.authenticateContext(ss.Context())
	if err != nil {
		return err
	}
	ctx := context.WithValue(ss.Context(), callerCtxKey{}, caller)
	return handler(srv, &authServerStream{ServerStream: ss, ctx: ctx})
}

func mapDomainErr(err error) error {
	if err == nil {
		return nil
	}
	var de *model.DomainError
	if errors.As(err, &de) {
		if de.Reason != "" {
			return status.Errorf(de.Code, "%s: %s", de.Reason, de.Message)
		}
		return status.Error(de.Code, de.Message)
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Error(codes.Internal, fmt.Sprintf("internal error: %v", err))
}
