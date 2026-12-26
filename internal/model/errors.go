package model

import (
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
)

// UIReason is a machine-readable reason code surfaced to CLI and native UIs.
type UIReason string

const (
	ReasonNone                UIReason = ""
	ReasonEdgeTimeout         UIReason = "EDGE_TIMEOUT"
	ReasonExitUnreachable     UIReason = "EXIT_UNREACHABLE"
	ReasonStaleObservation    UIReason = "STALE_OBSERVATION"
	ReasonLocalPortInUse      UIReason = "LOCAL_PORT_IN_USE"
	ReasonRouteNotReady       UIReason = "ROUTE_NOT_READY"
	ReasonGrantExpired        UIReason = "GRANT_EXPIRED"
	ReasonRevisionConflict    UIReason = "REVISION_CONFLICT"
	ReasonDeviceRevoked       UIReason = "DEVICE_REVOKED"
	ReasonUnsupportedProtocol    UIReason = "UNSUPPORTED_PROTOCOL"
	ReasonInvalidRouteGraph      UIReason = "INVALID_ROUTE_GRAPH"
	ReasonQuorumUnavailable      UIReason = "QUORUM_UNAVAILABLE"
	ReasonSystemVPNAlreadyActive UIReason = "SYSTEM_VPN_ALREADY_ACTIVE"
	ReasonHelperUnavailable      UIReason = "HELPER_UNAVAILABLE"
)

// DomainError carries a canonical gRPC status code, UI reason, and safe human explanation.
type DomainError struct {
	Code    codes.Code
	Reason  UIReason
	Message string
	Err     error
}

func (e *DomainError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Reason, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *DomainError) Unwrap() error { return e.Err }

// Sentinel errors for deterministic matching in tests and handlers.
var (
	ErrUnauthenticated          = errors.New("unauthenticated")
	ErrPermissionDenied         = errors.New("permission denied")
	ErrInvalidArgument          = errors.New("invalid argument")
	ErrNotFound                 = errors.New("not found")
	ErrRevisionConflict         = errors.New("revision conflict")
	ErrRequestIDConflict        = errors.New("request_id reused with different payload")
	ErrUnsupportedProtocol      = errors.New("unsupported protocol: only amneziawg is allowed")
	ErrMissingExit              = errors.New("route exit_id is required")
	ErrCycleOrDuplicateNode     = errors.New("route contains duplicate node or cycle")
	ErrNodeNotFound             = errors.New("referenced node not found")
	ErrNodeCapability           = errors.New("node lacks required capability")
	ErrRouteNotReady            = errors.New("route revision is not ready")
	ErrUnsupportedSchemaVersion = errors.New("unsupported schema version")
	ErrLocalBindingConflict     = errors.New("local binding conflict")
	ErrBootstrapAlreadyDone     = errors.New("network bootstrap already completed")
	ErrInviteInvalid            = errors.New("invite is invalid or not found")
	ErrInviteExpired            = errors.New("invite has expired")
	ErrInviteKeyMismatch        = errors.New("invite already claimed or fingerprint mismatch")
	ErrDeviceRevoked            = errors.New("device has been revoked")
)

func NewDomainError(code codes.Code, reason UIReason, sentinel error, msg string) *DomainError {
	return &DomainError{
		Code:    code,
		Reason:  reason,
		Message: msg,
		Err:     sentinel,
	}
}
