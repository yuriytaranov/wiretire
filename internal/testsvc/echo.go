package testsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// EchoResponse is returned by the controlled HTTP echo service behind Exit.
type EchoResponse struct {
	ServiceID    string `json:"service_id"`
	RemoteIP     string `json:"remote_ip"`
	RemotePort   string `json:"remote_port"`
	Marker       string `json:"marker"`
	Host         string `json:"host"`
	TimestampUTC string `json:"timestamp_utc"`
}

// EchoServer is a self-contained HTTP echo server returning client source IP and request marker.
type EchoServer struct {
	ServiceID string
	ln        net.Listener
	srv       *http.Server
	logMu     sync.Mutex
	logFile   *os.File
}

// StartEchoServer starts an HTTP echo server on the given listener address.
func StartEchoServer(listenAddr, serviceID string) (*EchoServer, error) {
	return StartEchoServerWithLog(listenAddr, serviceID, "")
}

// StartEchoServerWithLog starts an HTTP echo server with optional JSONL request logging.
func StartEchoServerWithLog(listenAddr, serviceID, requestLogPath string) (*EchoServer, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen echo server on %s: %w", listenAddr, err)
	}
	es := StartEchoServerOnListener(ln, serviceID)
	if requestLogPath != "" {
		f, err := os.OpenFile(requestLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			_ = es.Close()
			return nil, fmt.Errorf("open echo request log %s: %w", requestLogPath, err)
		}
		es.logFile = f
	}
	return es, nil
}

// StartEchoServerOnListener starts an HTTP echo server on an existing net.Listener (including netstack listeners).
func StartEchoServerOnListener(ln net.Listener, serviceID string) *EchoServer {
	if serviceID == "" {
		serviceID = "echo.lab.test"
	}
	mux := http.NewServeMux()
	es := &EchoServer{
		ServiceID: serviceID,
		ln:        ln,
	}
	mux.HandleFunc("/echo", es.handleEcho)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	es.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = es.srv.Serve(ln)
	}()
	return es
}

func (e *EchoServer) handleEcho(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
		port = ""
	}
	resp := EchoResponse{
		ServiceID:    e.ServiceID,
		RemoteIP:     host,
		RemotePort:   port,
		Marker:       r.URL.Query().Get("marker"),
		Host:         r.Host,
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}
	w.Header().Set("Content-Type", "application/json")
	raw, _ := json.Marshal(resp)
	_, _ = w.Write(append(raw, '\n'))
	if e.logFile != nil {
		e.logMu.Lock()
		_, _ = e.logFile.Write(append(raw, '\n'))
		e.logMu.Unlock()
	}
}

// Addr returns the bound listener address.
func (e *EchoServer) Addr() string {
	return e.ln.Addr().String()
}

// Close gracefully stops the HTTP server.
func (e *EchoServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := e.srv.Shutdown(ctx)
	if e.logFile != nil {
		_ = e.logFile.Close()
	}
	return err
}
