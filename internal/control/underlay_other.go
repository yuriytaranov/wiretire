//go:build !windows

package control

import (
	"context"
	"net"
)

func platformUnderlayDialer() func(context.Context, string) (net.Conn, error) {
	return nil
}
