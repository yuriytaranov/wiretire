//go:build !linux

package sysvpn

import (
	"errors"
	"log/slog"
)

type DNSMode string

const (
	DNSModeAuto            DNSMode = "auto"
	DNSModeSystemdResolved DNSMode = "systemd-resolved"
	DNSModeResolvConf      DNSMode = "resolvconf"
)

type HelperOptions struct {
	SocketPath     string
	AllowedUID     uint32
	AllowedGroup   string
	DNSMode        DNSMode
	ResolvConfPath string
	StateFilePath  string
	StartupEntries []string
	FWMark         uint32
	RouteTable     int
	RulePrio       int
	TUNName        string
	NFTTable       string
	CrashAfter     string
	Logger         *slog.Logger
}

type HelperServer struct{}

func StartHelperServer(_ HelperOptions) (*HelperServer, error) {
	return nil, errors.New("wiretire-syshelper is only supported on Linux")
}

func (h *HelperServer) Close() error { return nil }
