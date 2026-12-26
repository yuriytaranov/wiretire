package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"wiretire/internal/awg"
	"wiretire/internal/relay"
	"wiretire/internal/testsvc"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	switch sub {
	case "genkey":
		cmdGenKey()
	case "echo":
		cmdEcho(args)
	case "dns":
		cmdDNS(args)
	case "relay":
		cmdRelay(args)
	case "awg-tun":
		cmdAWGTUN(args)
	case "bench":
		cmdBench(args)
	case "perf-server":
		cmdPerfServer(args)
	case "perf-client":
		cmdPerfClient(args)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wiretire-lab-tool <genkey|echo|dns|relay|awg-tun|bench|perf-server|perf-client> [flags]")
}

func cmdGenKey() {
	priv, err := awg.GeneratePrivateKey()
	if err != nil {
		fatalf("genkey: %v", err)
	}
	pub := priv.PublicKey()
	out := map[string]string{
		"private_key": priv.Base64(),
		"public_key":  pub.Base64(),
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func cmdEcho(args []string) {
	fs := flag.NewFlagSet("echo", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8080", "listen address")
	id := fs.String("id", "echo.lab.test", "service identifier")
	reqLog := fs.String("request-log", "", "optional JSONL file logging every handled /echo request")
	_ = fs.Parse(args)

	srv, err := testsvc.StartEchoServerWithLog(*listen, *id, *reqLog)
	if err != nil {
		fatalf("start echo: %v", err)
	}
	fmt.Fprintf(os.Stderr, "echo listening on %s (id=%s)\n", srv.Addr(), *id)
	waitSignal()
	_ = srv.Close()
}

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func cmdDNS(args []string) {
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:5353", "listen UDP/TCP address")
	enableTCP := fs.Bool("tcp", true, "also listen on TCP port for DNS over TCP")
	queryLog := fs.String("query-log", "", "optional JSONL file logging every DNS query")
	var recs stringSlice
	fs.Var(&recs, "record", "DNS record host=ip (repeatable; supports *.domain wildcards)")
	_ = fs.Parse(args)

	m := make(map[string][]netip.Addr)
	for _, r := range recs {
		parts := strings.SplitN(r, "=", 2)
		if len(parts) != 2 {
			fatalf("invalid --record %q, expected host=ip", r)
		}
		ip, err := netip.ParseAddr(parts[1])
		if err != nil {
			fatalf("invalid IP in record %q: %v", r, err)
		}
		m[parts[0]] = append(m[parts[0]], ip)
	}
	srv, err := testsvc.StartDNSServerWithOptions(testsvc.DNSOptions{
		ListenAddr: *listen,
		EnableTCP:  *enableTCP,
		Records:    m,
		QueryLog:   *queryLog,
	})
	if err != nil {
		fatalf("start dns: %v", err)
	}
	fmt.Fprintf(os.Stderr, "dns listening on %s (tcp=%v, %d records)\n", srv.Addr(), *enableTCP, len(m))
	waitSignal()
	_ = srv.Close()
}

func cmdRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", "", "listen UDP addr:port")
	next := fs.String("next", "", "next-hop UDP addr:port")
	maxMap := fs.Int("max-mappings", relay.DefaultMaxMappings, "max mappings")
	rate := fs.Float64("rate", relay.DefaultNewMappingRate, "new mappings/sec")
	burst := fs.Int("burst", relay.DefaultNewMappingBurst, "new mappings burst")
	idle := fs.Duration("idle-timeout", relay.DefaultIdleTimeout, "idle timeout")
	maxPkt := fs.Int("max-packet", relay.DefaultMaxPacketSize, "max packet size")
	statsFile := fs.String("stats-file", "", "optional JSON path updated periodically and on exit")
	_ = fs.Parse(args)

	r, err := relay.Start(relay.Config{
		ListenAddr:           *listen,
		NextAddr:             *next,
		MaxMappings:          *maxMap,
		NewMappingRatePerSec: *rate,
		NewMappingBurst:      *burst,
		IdleTimeout:          *idle,
		MaxPacketSize:        *maxPkt,
	})
	if err != nil {
		fatalf("start relay: %v", err)
	}
	fmt.Fprintf(os.Stderr, "relay listening on %s -> %s\n", r.ListenAddr(), r.NextAddr())

	writeStats := func() {
		if *statsFile == "" {
			return
		}
		b, err := json.MarshalIndent(r.Stats(), "", "  ")
		if err != nil {
			return
		}
		tmp := *statsFile + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err == nil {
			_ = os.Rename(tmp, *statsFile)
		}
	}

	stopTick := make(chan struct{})
	if *statsFile != "" {
		writeStats()
		go func() {
			t := time.NewTicker(200 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-stopTick:
					return
				case <-t.C:
					writeStats()
				}
			}
		}()
	}

	waitSignal()
	close(stopTick)
	writeStats()
	_ = r.Close()
}

type tunPeerFile struct {
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive uint16   `json:"persistent_keepalive,omitempty"`
}

type tunConfigFile struct {
	InterfaceName string        `json:"interface_name"`
	MTU           int           `json:"mtu"`
	PrivateKey    string        `json:"private_key"`
	ListenPort    uint16        `json:"listen_port,omitempty"`
	Profile       awg.Profile   `json:"profile"`
	Peers         []tunPeerFile `json:"peers"`
	Verbose       bool          `json:"verbose,omitempty"`
}

func cmdAWGTUN(args []string) {
	fs := flag.NewFlagSet("awg-tun", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to AWG TUN JSON config")
	readyFile := fs.String("ready-file", "", "optional file created once TUN interface is up")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		fatalf("--config is required")
	}
	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		fatalf("read config: %v", err)
	}
	var cf tunConfigFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		fatalf("parse config: %v", err)
	}
	priv, err := awg.ParseKeyBase64(cf.PrivateKey)
	if err != nil {
		fatalf("parse private_key: %v", err)
	}
	defer priv.Zero()

	peers := make([]awg.PeerConfig, 0, len(cf.Peers))
	for _, p := range cf.Peers {
		pub, err := awg.ParseKeyBase64(p.PublicKey)
		if err != nil {
			fatalf("parse peer public_key: %v", err)
		}
		var allowed []netip.Prefix
		for _, s := range p.AllowedIPs {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				fatalf("parse allowed_ip %q: %v", s, err)
			}
			allowed = append(allowed, pfx)
		}
		peers = append(peers, awg.PeerConfig{
			PublicKey:           pub,
			Endpoint:            p.Endpoint,
			AllowedIPs:          allowed,
			PersistentKeepalive: p.PersistentKeepalive,
		})
	}

	logLevel := device.LogLevelError
	if cf.Verbose {
		logLevel = device.LogLevelVerbose
	}
	tun, err := awg.StartTUN(awg.DeviceConfig{
		InterfaceName: cf.InterfaceName,
		MTU:           cf.MTU,
		PrivateKey:    priv,
		ListenPort:    cf.ListenPort,
		Profile:       cf.Profile,
		Peers:         peers,
		LogLevel:      logLevel,
	})
	if err != nil {
		fatalf("start awg tun: %v", err)
	}
	if *readyFile != "" {
		_ = os.WriteFile(*readyFile, []byte(tun.InterfaceName()+"\n"), 0o644)
	}
	fmt.Fprintf(os.Stderr, "awg-tun %s is up (listen_port=%d, peers=%d)\n", tun.InterfaceName(), cf.ListenPort, len(peers))
	waitSignal()
	_ = tun.Close()
}

type benchSummary struct {
	Count            int     `json:"count"`
	Success          int     `json:"success"`
	Failed           int     `json:"failed"`
	MismatchedMarker int     `json:"mismatched_marker"`
	MismatchedIP     int     `json:"mismatched_ip"`
	ObservedIPs      []string `json:"observed_ips"`
	DurationMs       float64 `json:"duration_ms"`
	ThroughputRPS    float64 `json:"throughput_rps"`
	RTTMedianMs      float64 `json:"rtt_median_ms"`
	RTTP95Ms         float64 `json:"rtt_p95_ms"`
	RTTMaxMs         float64 `json:"rtt_max_ms"`
}

func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	baseURL := fs.String("url", "", "base echo URL, e.g. http://203.0.113.10:8080/echo")
	count := fs.Int("count", 100, "number of requests")
	prefix := fs.String("prefix", "m", "marker prefix")
	expectIP := fs.String("expected-remote-ip", "", "expected remote_ip returned by echo server")
	timeout := fs.Duration("timeout", 3*time.Second, "per-request timeout")
	keepAlive := fs.Bool("keepalive", false, "reuse TCP connections")
	_ = fs.Parse(args)

	if *baseURL == "" {
		fatalf("--url is required")
	}

	client := &http.Client{
		Timeout: *timeout,
		Transport: &http.Transport{
			DisableKeepAlives: !*keepAlive,
		},
	}

	rtts := make([]float64, 0, *count)
	ips := make(map[string]struct{})
	var summary benchSummary
	summary.Count = *count

	startAll := time.Now()
	for i := 0; i < *count; i++ {
		marker := fmt.Sprintf("%s-%04d-%d", *prefix, i, time.Now().UnixNano())
		t0 := time.Now()
		resp, err := client.Get(*baseURL + "?marker=" + marker)
		if err != nil {
			summary.Failed++
			continue
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		elapsedMs := float64(time.Since(t0).Microseconds()) / 1000.0
		if readErr != nil || resp.StatusCode != http.StatusOK {
			summary.Failed++
			continue
		}
		var er testsvc.EchoResponse
		if err := json.Unmarshal(body, &er); err != nil {
			summary.Failed++
			continue
		}
		ips[er.RemoteIP] = struct{}{}
		if er.Marker != marker {
			summary.MismatchedMarker++
			continue
		}
		if *expectIP != "" && er.RemoteIP != *expectIP {
			summary.MismatchedIP++
			continue
		}
		summary.Success++
		rtts = append(rtts, elapsedMs)
	}
	totalDur := time.Since(startAll)
	summary.DurationMs = float64(totalDur.Microseconds()) / 1000.0
	if totalDur.Seconds() > 0 {
		summary.ThroughputRPS = float64(summary.Success) / totalDur.Seconds()
	}
	for ip := range ips {
		summary.ObservedIPs = append(summary.ObservedIPs, ip)
	}
	sort.Strings(summary.ObservedIPs)
	if len(rtts) > 0 {
		sort.Float64s(rtts)
		summary.RTTMedianMs = percentile(rtts, 50)
		summary.RTTP95Ms = percentile(rtts, 95)
		summary.RTTMaxMs = rtts[len(rtts)-1]
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(summary)

	if summary.Failed > 0 || summary.MismatchedMarker > 0 || summary.MismatchedIP > 0 {
		os.Exit(1)
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * (p / 100.0))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func waitSignal() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
