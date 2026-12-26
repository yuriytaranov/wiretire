package sysvpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"
)

// HelperError carries a typed error code returned by wiretire-syshelper.
type HelperError struct {
	Code    string
	Message string
}

func (e *HelperError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("syshelper [%s]: %s", e.Code, e.Message)
	}
	return "syshelper: " + e.Message
}

// Client talks to the narrow privileged wiretire-syshelper over a local Unix socket.
type Client struct {
	sockPath string
	timeout  time.Duration
}

func NewClient(sockPath string) *Client {
	return &Client{
		sockPath: sockPath,
		timeout:  8 * time.Second,
	}
}

func (c *Client) SocketPath() string { return c.sockPath }

func (c *Client) Ping(ctx context.Context) bool {
	_, err := c.Health(ctx)
	return err == nil
}

func (c *Client) Health(ctx context.Context) (HelperStatus, error) {
	resp, fd, err := c.call(ctx, HelperRequest{Action: ActionHealth})
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	if resp.Status == nil {
		return HelperStatus{}, errors.New("syshelper returned empty status")
	}
	return *resp.Status, nil
}

func (c *Client) PrepareKillSwitch(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionPrepareKillSwitch
	resp, fd, err := c.call(ctx, req)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	if resp.Status == nil {
		return HelperStatus{}, errors.New("syshelper returned empty status")
	}
	return *resp.Status, nil
}

func (c *Client) OpenTUN(ctx context.Context, req HelperRequest) (*os.File, HelperStatus, error) {
	req.Action = ActionOpenTUN
	resp, fd, err := c.call(ctx, req)
	if err != nil {
		if fd != nil {
			_ = fd.Close()
		}
		return nil, HelperStatus{}, err
	}
	if fd == nil {
		return nil, HelperStatus{}, errors.New("syshelper did not pass TUN file descriptor")
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return fd, st, nil
}

func (c *Client) ApplyRoutes(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionApplyRoutes
	resp, fd, err := c.call(ctx, req)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return st, nil
}

func (c *Client) ApplyDNS(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionApplyDNS
	resp, fd, err := c.call(ctx, req)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return st, nil
}

func (c *Client) Activate(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionActivate
	resp, fd, err := c.call(ctx, req)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return st, nil
}

func (c *Client) BlockTunnel(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionBlockTunnel
	resp, fd, err := c.call(ctx, req)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return st, nil
}

func (c *Client) Teardown(ctx context.Context, req HelperRequest) (HelperStatus, error) {
	req.Action = ActionTeardown
	resp, fd, err := c.call(ctx, req)
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return st, nil
}

func (c *Client) RefreshUnderlay(ctx context.Context, runID string, gen uint64) (HelperStatus, error) {
	resp, fd, err := c.call(ctx, HelperRequest{
		Action:     ActionRefreshUnderlay,
		RunID:      runID,
		Generation: gen,
	})
	if fd != nil {
		_ = fd.Close()
	}
	if err != nil {
		return HelperStatus{}, err
	}
	var st HelperStatus
	if resp.Status != nil {
		st = *resp.Status
	}
	return st, nil
}

func (c *Client) OpenMarkedUDP(ctx context.Context, runID string, gen uint64, targetIP string, targetPort uint16) (*net.UDPConn, string, error) {
	resp, f, err := c.call(ctx, HelperRequest{
		Action:     ActionOpenMarkedUDP,
		RunID:      runID,
		Generation: gen,
		TargetIP:   targetIP,
		TargetPort: targetPort,
	})
	if err != nil {
		if f != nil {
			_ = f.Close()
		}
		return nil, "", err
	}
	if f == nil {
		return nil, "", errors.New("syshelper did not pass marked UDP fd")
	}
	defer f.Close() // net.FilePacketConn dups the fd!
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, "", fmt.Errorf("wrap marked UDP fd: %w", err)
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, "", fmt.Errorf("expected *net.UDPConn from marked fd, got %T", pc)
	}
	return uc, resp.BoundIface, nil
}

func (c *Client) DialMarkedTCP(ctx context.Context, runID string, gen uint64, addr string) (net.Conn, string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", fmt.Errorf("parse target addr %q: %w", addr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, "", fmt.Errorf("invalid target port %q", portStr)
	}
	resp, f, err := c.call(ctx, HelperRequest{
		Action:     ActionDialMarkedTCP,
		RunID:      runID,
		Generation: gen,
		TargetIP:   host,
		TargetPort: uint16(portNum),
	})
	if err != nil {
		if f != nil {
			_ = f.Close()
		}
		return nil, "", err
	}
	if f == nil {
		return nil, "", errors.New("syshelper did not pass marked TCP fd")
	}
	defer f.Close() // net.FileConn dups the fd!
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, "", fmt.Errorf("wrap marked TCP fd: %w", err)
	}
	return conn, resp.BoundIface, nil
}
