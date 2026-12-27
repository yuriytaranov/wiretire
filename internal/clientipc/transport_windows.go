//go:build windows

package clientipc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeRejectRemoteClients = 0x00000008
	// System service SDDL: Full access to LocalSystem (SY), Builtin Administrators (BA),
	// Interactive Users (IU), and local Authenticated Users (AU, e.g. RDP sessions),
	// while PIPE_REJECT_REMOTE_CLIENTS blocks all remote network pipe connections at kernel level.
	systemPipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)(A;;GA;;;AU)"
)

// SystemEndpoint returns the Windows Named Pipe path for the WireTire system service (services.msc).
func SystemEndpoint() string {
	return `\\.\pipe\WireTireDaemon`
}

// UserEndpoint returns a deterministic per-user Windows Named Pipe path for configDir.
func UserEndpoint(configDir string) string {
	if strings.HasPrefix(configDir, `\\.\pipe\`) {
		return configDir
	}
	abs, err := filepath.Abs(configDir)
	if err != nil {
		abs = configDir
	}
	sum := sha256.Sum256([]byte(strings.ToLower(abs)))
	return `\\.\pipe\WireTireDaemon-` + hex.EncodeToString(sum[:6])
}

type pipeAddr string

func (p pipeAddr) Network() string { return "pipe" }
func (p pipeAddr) String() string  { return string(p) }

type winPipeListener struct {
	path       string
	systemMode bool
	mu         sync.Mutex
	nextHandle windows.Handle
	closed     bool
	closeCh    chan struct{}
}

func listenIPC(endpoint string, systemMode bool, _ string) (net.Listener, func(), error) {
	if !strings.HasPrefix(endpoint, `\\.\pipe\`) {
		endpoint = UserEndpoint(endpoint)
	}
	l := &winPipeListener{
		path:       endpoint,
		systemMode: systemMode,
		nextHandle: windows.InvalidHandle,
		closeCh:    make(chan struct{}),
	}
	// Keep the first listening pipe instance open so clients never encounter a 0-instance gap!
	h, err := l.createInstance(true)
	if err != nil {
		return nil, nil, err
	}
	l.nextHandle = h
	return l, func() {}, nil
}

func (l *winPipeListener) createInstance(first bool) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(l.path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	var sa *windows.SecurityAttributes
	if l.systemMode {
		sd, serr := windows.SecurityDescriptorFromString(systemPipeSDDL)
		if serr == nil {
			sa = &windows.SecurityAttributes{
				Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
				SecurityDescriptor: sd,
			}
		}
	}
	openMode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		openMode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	pipeMode := uint32(windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | pipeRejectRemoteClients)
	h, err := windows.CreateNamedPipe(
		p16,
		openMode,
		pipeMode,
		windows.PIPE_UNLIMITED_INSTANCES,
		65536,
		65536,
		0,
		sa,
	)
	if err != nil {
		if first {
			openMode &^= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
			h, err = windows.CreateNamedPipe(p16, openMode, pipeMode, windows.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, sa)
		}
		if err != nil {
			return windows.InvalidHandle, fmt.Errorf("CreateNamedPipe %s: %w", l.path, err)
		}
	}
	return h, nil
}

func (l *winPipeListener) takeOrCreateInstance() (windows.Handle, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return windows.InvalidHandle, net.ErrClosed
	}
	h := l.nextHandle
	l.nextHandle = windows.InvalidHandle
	l.mu.Unlock()
	if h != windows.InvalidHandle {
		return h, nil
	}
	return l.createInstance(false)
}

func (l *winPipeListener) precreateNextInstance() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.nextHandle != windows.InvalidHandle {
		return
	}
	if nh, err := l.createInstance(false); err == nil {
		l.nextHandle = nh
	}
}

func (l *winPipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closeCh:
		return nil, net.ErrClosed
	default:
	}

	h, err := l.takeOrCreateInstance()
	if err != nil {
		return nil, err
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	cerr := windows.ConnectNamedPipe(h, &ov)
	switch {
	case cerr == nil || errors.Is(cerr, windows.ERROR_PIPE_CONNECTED):
		// Pre-create next waiting pipe instance BEFORE returning so concurrent callers never miss the pipe!
		l.precreateNextInstance()
		return newWinPipeConn(h, l.path, true), nil
	case errors.Is(cerr, windows.ERROR_IO_PENDING):
		for {
			select {
			case <-l.closeCh:
				_ = windows.CancelIoEx(h, &ov)
				_ = windows.CloseHandle(h)
				return nil, net.ErrClosed
			default:
			}
			res, werr := windows.WaitForSingleObject(ev, 200)
			if res == windows.WAIT_OBJECT_0 {
				var transferred uint32
				if gerr := windows.GetOverlappedResult(h, &ov, &transferred, false); gerr != nil {
					_ = windows.CloseHandle(h)
					return nil, gerr
				}
				l.precreateNextInstance()
				return newWinPipeConn(h, l.path, true), nil
			}
			if res != uint32(windows.WAIT_TIMEOUT) && werr != nil {
				_ = windows.CloseHandle(h)
				return nil, werr
			}
		}
	default:
		_ = windows.CloseHandle(h)
		return nil, cerr
	}
}

func (l *winPipeListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.closeCh)
		if l.nextHandle != windows.InvalidHandle {
			_ = windows.CloseHandle(l.nextHandle)
			l.nextHandle = windows.InvalidHandle
		}
	}
	l.mu.Unlock()
	return nil
}

func (l *winPipeListener) Addr() net.Addr { return pipeAddr(l.path) }

func dialIPC(ctx context.Context, endpoint string) (net.Conn, error) {
	if !strings.HasPrefix(endpoint, `\\.\pipe\`) {
		endpoint = UserEndpoint(endpoint)
	}
	p16, err := windows.UTF16PtrFromString(endpoint)
	if err != nil {
		return nil, err
	}
	retries := 0
	for {
		h, cerr := windows.CreateFile(
			p16,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED,
			0,
		)
		if cerr == nil {
			return newWinPipeConn(h, endpoint, false), nil
		}
		retries++
		if !errors.Is(cerr, windows.ERROR_PIPE_BUSY) && !(errors.Is(cerr, windows.ERROR_FILE_NOT_FOUND) && retries <= 3) {
			return nil, fmt.Errorf("dial named pipe %s: %w", endpoint, cerr)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(40 * time.Millisecond):
		}
	}
}

type winPipeConn struct {
	mu            sync.Mutex
	h             windows.Handle
	path          string
	isServer      bool
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time
}

func newWinPipeConn(h windows.Handle, path string, isServer bool) *winPipeConn {
	return &winPipeConn{h: h, path: path, isServer: isServer}
}

func (c *winPipeConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	h := c.h
	dl := c.readDeadline
	c.mu.Unlock()

	return c.overlappedIO(h, b, dl, true)
}

func (c *winPipeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	h := c.h
	dl := c.writeDeadline
	c.mu.Unlock()

	total := 0
	for total < len(b) {
		n, err := c.overlappedIO(h, b[total:], dl, false)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (c *winPipeConn) overlappedIO(h windows.Handle, b []byte, deadline time.Time, isRead bool) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)

	var ov windows.Overlapped
	ov.HEvent = ev
	var done uint32
	if isRead {
		err = windows.ReadFile(h, b, &done, &ov)
	} else {
		err = windows.WriteFile(h, b, &done, &ov)
	}
	if err == nil {
		return int(done), nil
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return 0, io.EOF
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return int(done), err
	}

	waitMs := uint32(windows.INFINITE)
	if !deadline.IsZero() {
		rem := time.Until(deadline)
		if rem <= 0 {
			_ = windows.CancelIoEx(h, &ov)
			return 0, os.ErrDeadlineExceeded
		}
		waitMs = uint32(rem.Milliseconds())
		if waitMs == 0 {
			waitMs = 1
		}
	}

	res, werr := windows.WaitForSingleObject(ev, waitMs)
	if res == uint32(windows.WAIT_TIMEOUT) {
		_ = windows.CancelIoEx(h, &ov)
		return 0, os.ErrDeadlineExceeded
	}
	if res != windows.WAIT_OBJECT_0 && werr != nil {
		return 0, werr
	}
	gerr := windows.GetOverlappedResult(h, &ov, &done, false)
	if gerr != nil {
		if errors.Is(gerr, windows.ERROR_BROKEN_PIPE) || errors.Is(gerr, windows.ERROR_PIPE_NOT_CONNECTED) {
			return int(done), io.EOF
		}
		return int(done), gerr
	}
	return int(done), nil
}

func (c *winPipeConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	h := c.h
	isServer := c.isServer
	c.mu.Unlock()

	if isServer {
		// On Windows Named Pipes, DisconnectNamedPipe immediately discards unread bytes
		// still sitting in the kernel buffer. FlushFileBuffers waits until the client
		// drains the response; bound with a short timeout so a hung client cannot block teardown.
		flushed := make(chan struct{})
		go func() {
			_ = windows.FlushFileBuffers(h)
			close(flushed)
		}()
		select {
		case <-flushed:
		case <-time.After(350 * time.Millisecond):
		}
		_ = windows.DisconnectNamedPipe(h)
	}
	return windows.CloseHandle(h)
}

func (c *winPipeConn) LocalAddr() net.Addr  { return pipeAddr(c.path) }
func (c *winPipeConn) RemoteAddr() net.Addr { return pipeAddr(c.path) }

func (c *winPipeConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *winPipeConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

func (c *winPipeConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}
