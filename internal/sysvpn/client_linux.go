//go:build linux

package sysvpn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func (c *Client) call(ctx context.Context, req HelperRequest) (HelperResponse, *os.File, error) {
	if c.sockPath == "" {
		return HelperResponse{}, nil, fmt.Errorf("syshelper socket path is empty")
	}
	timeout := c.timeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		return HelperResponse{}, nil, context.DeadlineExceeded
	}

	d := net.Dialer{Timeout: timeout}
	rawConn, err := d.DialContext(ctx, "unix", c.sockPath)
	if err != nil {
		return HelperResponse{}, nil, fmt.Errorf("dial syshelper %s: %w", c.sockPath, err)
	}
	defer rawConn.Close()
	uconn, ok := rawConn.(*net.UnixConn)
	if !ok {
		return HelperResponse{}, nil, fmt.Errorf("unexpected conn type %T", rawConn)
	}
	_ = uconn.SetDeadline(time.Now().Add(timeout))

	payload, err := json.Marshal(req)
	if err != nil {
		return HelperResponse{}, nil, err
	}
	payload = append(payload, '\n')
	if _, err := uconn.Write(payload); err != nil {
		return HelperResponse{}, nil, fmt.Errorf("write syshelper request: %w", err)
	}

	// Read JSON response + optional SCM_RIGHTS file descriptor in a single ReadMsgUnix (or loop until newline).
	buf := make([]byte, 64*1024)
	oob := make([]byte, unix.CmsgSpace(4))
	var acc []byte
	var receivedFD *os.File

	for {
		n, oobn, _, _, rerr := uconn.ReadMsgUnix(buf, oob)
		if oobn > 0 && receivedFD == nil {
			scms, perr := unix.ParseSocketControlMessage(oob[:oobn])
			if perr == nil {
				for _, scm := range scms {
					fds, ferr := unix.ParseUnixRights(&scm)
					if ferr == nil && len(fds) > 0 {
						unix.CloseOnExec(fds[0])
						receivedFD = os.NewFile(uintptr(fds[0]), "syshelper-fd")
						for _, extra := range fds[1:] {
							_ = unix.Close(extra)
						}
						break
					}
				}
			}
		}
		if n > 0 {
			acc = append(acc, buf[:n]...)
			if idx := indexNewline(acc); idx >= 0 {
				acc = acc[:idx]
				break
			}
		}
		if rerr != nil {
			if len(acc) > 0 {
				break
			}
			if receivedFD != nil {
				_ = receivedFD.Close()
			}
			return HelperResponse{}, nil, fmt.Errorf("read syshelper response: %w", rerr)
		}
	}

	var resp HelperResponse
	if err := json.Unmarshal(acc, &resp); err != nil {
		if receivedFD != nil {
			_ = receivedFD.Close()
		}
		return HelperResponse{}, nil, fmt.Errorf("decode syshelper response: %w", err)
	}
	if !resp.OK {
		if receivedFD != nil {
			_ = receivedFD.Close()
		}
		return resp, nil, &HelperError{Code: resp.Code, Message: resp.Error}
	}
	return resp, receivedFD, nil
}

func indexNewline(b []byte) int {
	for i, c := range b {
		if c == '\n' {
			return i
		}
	}
	return -1
}
