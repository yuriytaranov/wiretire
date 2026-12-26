//go:build !linux

package sysvpn

import (
	"context"
	"errors"
	"os"
)

func (c *Client) call(_ context.Context, _ HelperRequest) (HelperResponse, *os.File, error) {
	return HelperResponse{}, nil, errors.New("Linux syshelper IPC is only supported on Linux")
}
