//go:build !linux && !android

package androidbridge

import (
	"context"
	"errors"
	"net"
	"time"

	"wiretire/internal/awg"
)

func newProtectedDialer(_ func(fd int) bool) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		d.Timeout = 6 * time.Second
		return d.DialContext(ctx, "tcp", addr)
	}
}

func newProtectedUDPBind(_ func(fd int) bool) *awg.MarkedUDPBind {
	return nil
}

func startAndroidAWGTunnel(_ awg.DeviceConfig, _ int) (*awg.Tunnel, error) {
	return nil, errors.New("Android TUN start is only supported on Linux/Android")
}
