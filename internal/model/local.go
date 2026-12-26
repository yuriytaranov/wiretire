package model

import (
	"fmt"
	"google.golang.org/grpc/codes"
)

type LocalMode string

const (
	ModeOff    LocalMode = "off"
	ModeSystem LocalMode = "system"
	ModeSOCKS5 LocalMode = "socks5"
)

// LocalBinding stores device-local run settings for a shared route.
// Kept strictly outside Raft/shared state so each device controls its own mode, port, and autostart.
type LocalBinding struct {
	DeviceID       string    `json:"device_id" yaml:"device_id"`
	RouteID        string    `json:"route_id" yaml:"route_id"`
	Mode           LocalMode `json:"mode" yaml:"mode"`
	SocksPort      uint16    `json:"socks_port" yaml:"socks_port"` // preserved even when mode == "off"
	Autostart      bool      `json:"autostart" yaml:"autostart"`
	PinnedRevision uint64    `json:"pinned_revision" yaml:"pinned_revision"`
}

type AndroidPolicyMode string

const (
	AndroidAll     AndroidPolicyMode = "all"
	AndroidInclude AndroidPolicyMode = "include"
	AndroidExclude AndroidPolicyMode = "exclude"
)

// AndroidPolicy is shared per device across ALL routes (no route_id field by design).
type AndroidPolicy struct {
	DeviceID string            `json:"device_id" yaml:"device_id"`
	Mode     AndroidPolicyMode `json:"mode" yaml:"mode"`
	Packages []string          `json:"packages" yaml:"packages"`
}

// LocalDeviceConfig groups all device-local settings (never replicated via Raft).
type LocalDeviceConfig struct {
	DeviceID             string         `json:"device_id" yaml:"id"`
	Platform             string         `json:"platform" yaml:"platform"`
	ControlEntry         string         `json:"control_entry" yaml:"control_entry"`
	AllowedRemoteEntries []string       `json:"allowed_remote_entries" yaml:"allowed_remote_entries"`
	Bindings             []LocalBinding `json:"bindings,omitempty" yaml:"bindings,omitempty"`
	AndroidPolicy        *AndroidPolicy `json:"android_policy,omitempty" yaml:"android_policy,omitempty"`
}

// Validate checks device-local invariants:
// - at most one active system VPN binding per device,
// - no duplicate SOCKS5 ports among active socks5 bindings,
// - valid AndroidPolicy mode when present.
func (c LocalDeviceConfig) Validate() error {
	if c.DeviceID == "" {
		return NewDomainError(codes.InvalidArgument, ReasonNone, ErrInvalidArgument, "device_id is required")
	}
	systemCount := 0
	seenRoutes := make(map[string]struct{}, len(c.Bindings))
	usedPorts := make(map[uint16]string)
	for _, b := range c.Bindings {
		if b.RouteID == "" {
			return NewDomainError(codes.InvalidArgument, ReasonNone, ErrInvalidArgument, "binding route_id is required")
		}
		if _, dup := seenRoutes[b.RouteID]; dup {
			return NewDomainError(codes.InvalidArgument, ReasonNone, ErrLocalBindingConflict,
				fmt.Sprintf("duplicate local binding for route %q", b.RouteID))
		}
		seenRoutes[b.RouteID] = struct{}{}

		switch b.Mode {
		case ModeOff:
			// SocksPort is intentionally allowed to remain stored while off.
		case ModeSystem:
			systemCount++
			if systemCount > 1 {
				return NewDomainError(codes.FailedPrecondition, ReasonNone, ErrLocalBindingConflict,
					"at most one system VPN binding is allowed per device")
			}
		case ModeSOCKS5:
			if b.SocksPort == 0 {
				return NewDomainError(codes.InvalidArgument, ReasonLocalPortInUse, ErrInvalidArgument,
					fmt.Sprintf("socks5 binding for route %q requires a non-zero socks_port", b.RouteID))
			}
			if prev, conflict := usedPorts[b.SocksPort]; conflict {
				return NewDomainError(codes.FailedPrecondition, ReasonLocalPortInUse, ErrLocalBindingConflict,
					fmt.Sprintf("socks_port %d conflicts between routes %q and %q", b.SocksPort, prev, b.RouteID))
			}
			usedPorts[b.SocksPort] = b.RouteID
		default:
			return NewDomainError(codes.InvalidArgument, ReasonNone, ErrInvalidArgument,
				fmt.Sprintf("invalid local binding mode %q", b.Mode))
		}
	}

	if c.AndroidPolicy != nil {
		switch c.AndroidPolicy.Mode {
		case AndroidAll, AndroidInclude, AndroidExclude:
		default:
			return NewDomainError(codes.InvalidArgument, ReasonNone, ErrInvalidArgument,
				fmt.Sprintf("invalid android policy mode %q", c.AndroidPolicy.Mode))
		}
	}
	return nil
}
