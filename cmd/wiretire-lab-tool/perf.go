package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpPerfMagic    uint32 = 0x57545031 // "WTP1" (legacy bidir echo)
	udpPerfV2Magic  uint32 = 0x57545032 // "WTP2" (tx/rx unidirectional + stats)
	udpHeaderLen           = 20         // magic(4) + seq(8) + send_ns(8)
	udpV2HeaderLen         = 29         // magic(4) + op(1) + session(4) + seq(8) + arg1(8) + arg2(4)
)

func cmdPerfServer(args []string) {
	fs := flag.NewFlagSet("perf-server", flag.ExitOnError)
	tcpListen := fs.String("tcp-listen", "203.0.113.10:9001", "TCP listen address")
	udpListen := fs.String("udp-listen", "203.0.113.10:9002", "UDP listen address")
	_ = fs.Parse(args)

	tcpLn, err := net.Listen("tcp", *tcpListen)
	if err != nil {
		fatalf("listen tcp %s: %v", *tcpListen, err)
	}
	defer tcpLn.Close()

	udpAddr, err := net.ResolveUDPAddr("udp", *udpListen)
	if err != nil {
		fatalf("resolve udp %s: %v", *udpListen, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fatalf("listen udp %s: %v", *udpListen, err)
	}
	defer udpConn.Close()
	_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)

	fmt.Fprintf(os.Stderr, "perf-server listening tcp=%s udp=%s\n", tcpLn.Addr(), udpConn.LocalAddr())

	// TCP accept loop
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go handlePerfTCP(conn)
		}
	}()

	// UDP loop: handles both legacy WTP1 bidir echo and WTP2 unidirectional TX/RX sessions.
	go func() {
		type txSession struct {
			recvPkts  uint64
			recvBytes uint64
			lastSeen  time.Time
		}
		var txMu sync.Mutex
		txSessions := make(map[uint32]*txSession)

		buf := make([]byte, 65535)
		for {
			n, addr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < udpHeaderLen {
				continue
			}
			magic := binary.BigEndian.Uint32(buf[0:4])
			if magic == udpPerfMagic {
				_, _ = udpConn.WriteToUDP(buf[:n], addr)
				continue
			}
			if magic != udpPerfV2Magic || n < udpV2HeaderLen {
				continue
			}
			op := buf[4]
			sessID := binary.BigEndian.Uint32(buf[5:9])
			seq := binary.BigEndian.Uint64(buf[9:17])
			arg1 := binary.BigEndian.Uint64(buf[17:25])
			arg2 := binary.BigEndian.Uint32(buf[25:29])

			switch op {
			case 'T': // Unidirectional TX data packet from client
				txMu.Lock()
				st, ok := txSessions[sessID]
				if !ok {
					st = &txSession{}
					txSessions[sessID] = st
				}
				st.recvPkts++
				st.recvBytes += uint64(n)
				st.lastSeen = time.Now()
				txMu.Unlock()
				// Light RTT echo on 1 of every 64 packets (tiny 29B reply)
				if seq%64 == 0 {
					var rep [udpV2HeaderLen]byte
					copy(rep[:], buf[:udpV2HeaderLen])
					rep[4] = 'P'
					_, _ = udpConn.WriteToUDP(rep[:], addr)
				}
			case 'F': // TX finish query -> reply with server received counts
				txMu.Lock()
				st := txSessions[sessID]
				var pkts, bytesCnt uint64
				if st != nil {
					pkts = st.recvPkts
					bytesCnt = st.recvBytes
				}
				txMu.Unlock()
				var rep [udpV2HeaderLen]byte
				binary.BigEndian.PutUint32(rep[0:4], udpPerfV2Magic)
				rep[4] = 'A'
				binary.BigEndian.PutUint32(rep[5:9], sessID)
				binary.BigEndian.PutUint64(rep[9:17], pkts)
				binary.BigEndian.PutUint64(rep[17:25], bytesCnt)
				_, _ = udpConn.WriteToUDP(rep[:], addr)
			case 'R': // Unidirectional RX request: arg1=durMs, arg2=(mbps*100)<<16 | pktBytes
				durMs := arg1
				mbpsX100 := float64(arg2>>16) / 100.0
				pktBytes := int(arg2 & 0xFFFF)
				clientAddr := *addr
				go func(sid uint32, dst *net.UDPAddr, d time.Duration, mbps float64, pbytes int) {
					if pbytes < udpV2HeaderLen {
						pbytes = udpV2HeaderLen
					}
					pkt := make([]byte, pbytes)
					binary.BigEndian.PutUint32(pkt[0:4], udpPerfV2Magic)
					pkt[4] = 'D'
					binary.BigEndian.PutUint32(pkt[5:9], sid)
					bytesPerSec := (mbps * 1e6) / 8.0
					intervalNs := float64(pbytes) / bytesPerSec * 1e9
					if intervalNs < 1000 {
						intervalNs = 1000
					}
					start := time.Now()
					end := start.Add(d)
					var sentPkts, sentBytes uint64
					nextSend := start
					for {
						now := time.Now()
						if now.After(end) {
							break
						}
						if nextSend.After(now) {
							wait := nextSend.Sub(now)
							if wait > 200*time.Microsecond {
								time.Sleep(wait - 100*time.Microsecond)
							}
							for time.Now().Before(nextSend) {
							}
						}
						sentPkts++
						binary.BigEndian.PutUint64(pkt[9:17], sentPkts)
						binary.BigEndian.PutUint64(pkt[17:25], uint64(time.Now().UnixNano()))
						if wn, werr := udpConn.WriteToUDP(pkt, dst); werr == nil {
							sentBytes += uint64(wn)
						}
						nextSend = start.Add(time.Duration(float64(sentPkts) * intervalNs))
					}
					// Send summary 5 times for reliability
					var sum [udpV2HeaderLen]byte
					binary.BigEndian.PutUint32(sum[0:4], udpPerfV2Magic)
					sum[4] = 'S'
					binary.BigEndian.PutUint32(sum[5:9], sid)
					binary.BigEndian.PutUint64(sum[9:17], sentPkts)
					binary.BigEndian.PutUint64(sum[17:25], sentBytes)
					for i := 0; i < 5; i++ {
						_, _ = udpConn.WriteToUDP(sum[:], dst)
						time.Sleep(20 * time.Millisecond)
					}
				}(sessID, &clientAddr, time.Duration(durMs)*time.Millisecond, mbpsX100, pktBytes)
			}
		}
	}()

	waitSignal()
}

func handlePerfTCP(conn net.Conn) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	var hdr [9]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	mode := hdr[0]
	durMs := binary.BigEndian.Uint64(hdr[1:9])
	buf := make([]byte, 32*1024)
	for i := range buf {
		buf[i] = byte(i)
	}

	switch mode {
	case 'U': // Client uploads to server; server counts bytes until client closes write side
		var total uint64
		for {
			n, err := conn.Read(buf)
			total += uint64(n)
			if err != nil {
				break
			}
		}
		var resp [8]byte
		binary.BigEndian.PutUint64(resp[:], total)
		_, _ = conn.Write(resp[:])
	case 'D': // Server downloads to client for durMs (unpaced)
		deadline := time.Now().Add(time.Duration(durMs) * time.Millisecond)
		for time.Now().Before(deadline) {
			_ = conn.SetWriteDeadline(deadline.Add(2 * time.Second))
			if _, err := conn.Write(buf); err != nil {
				return
			}
		}
	case 'P': // Server downloads to client for durMs paced at rateKbps (next 8 bytes)
		var rateBuf [8]byte
		if _, err := io.ReadFull(conn, rateBuf[:]); err != nil {
			return
		}
		rateBps := float64(binary.BigEndian.Uint64(rateBuf[:])) * 1000.0 / 8.0
		start := time.Now()
		deadline := start.Add(time.Duration(durMs) * time.Millisecond)
		var sent uint64
		for time.Now().Before(deadline) {
			_ = conn.SetWriteDeadline(deadline.Add(2 * time.Second))
			n, err := conn.Write(buf)
			if err != nil {
				return
			}
			sent += uint64(n)
			if rateBps > 0 {
				targetElapsed := time.Duration(float64(sent) / rateBps * float64(time.Second))
				if wait := targetElapsed - time.Since(start); wait > 0 {
					time.Sleep(wait)
				}
			}
		}
	}
}

type tcpPerfResult struct {
	Mode        string  `json:"mode"`
	Direction   string  `json:"direction"`
	DurationSec float64 `json:"duration_sec"`
	TargetMbps  float64 `json:"target_mbps,omitempty"`
	TXBytes     uint64  `json:"tx_bytes"`
	RXBytes     uint64  `json:"rx_bytes"`
	TXMbps      float64 `json:"tx_mbps"`
	RXMbps      float64 `json:"rx_mbps"`
	TotalMbps   float64 `json:"total_mbps"`
	Errors      int     `json:"errors"`
}

type udpPerfResult struct {
	Mode            string  `json:"mode"`
	Direction       string  `json:"direction"`
	DurationSec     float64 `json:"duration_sec"`
	PacketBytes     int     `json:"packet_bytes"`
	TargetMbps      float64 `json:"target_mbps"`
	SentPackets     uint64  `json:"sent_packets"`
	RecvPackets     uint64  `json:"recv_packets"`
	LostPackets     uint64  `json:"lost_packets"`
	LossPct         float64 `json:"loss_pct"`
	TXBytes         uint64  `json:"tx_bytes"`
	RXBytes         uint64  `json:"rx_bytes"`
	OfferedTXMbps   float64 `json:"offered_tx_mbps"`
	ReceivedTXMbps  float64 `json:"received_tx_mbps"`
	OfferedRXMbps   float64 `json:"offered_rx_mbps"`
	ReceivedRXMbps  float64 `json:"received_rx_mbps"`
	TXMbps          float64 `json:"tx_mbps"`
	RXMbps          float64 `json:"rx_mbps"`
	TotalMbps       float64 `json:"total_mbps"`
	RTTMedianMs     float64 `json:"rtt_median_ms"`
	RTTP95Ms        float64 `json:"rtt_p95_ms"`
}

func cmdPerfClient(args []string) {
	fs := flag.NewFlagSet("perf-client", flag.ExitOnError)
	mode := fs.String("mode", "tcp", "benchmark mode: tcp|udp")
	direction := fs.String("direction", "bidir", "traffic direction: tx|rx|bidir")
	target := fs.String("target", "", "target host:port")
	duration := fs.Duration("duration", 10*time.Second, "test duration")
	tcpMbps := fs.Float64("tcp-mbps", 0, "optional TCP pacing rate in Mbps per active direction (0 = unpaced)")
	udpMbps := fs.Float64("udp-mbps", 40.0, "target UDP send rate in Mbps per active direction")
	udpPktBytes := fs.Int("udp-pkt-bytes", 1160, "UDP payload size in bytes (fits under AWG MTU 1280)")
	_ = fs.Parse(args)

	if *target == "" {
		fatalf("--target is required")
	}

	switch *mode {
	case "tcp":
		res := runTCP(*target, *duration, *direction, *tcpMbps)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if res.Errors > 0 || (*direction != "rx" && res.TXBytes == 0) || (*direction != "tx" && res.RXBytes == 0) {
			os.Exit(1)
		}
	case "udp":
		var res udpPerfResult
		switch *direction {
		case "bidir":
			res = runUDPBidir(*target, *duration, *udpMbps, *udpPktBytes)
		case "tx":
			res = runUDPUniTX(*target, *duration, *udpMbps, *udpPktBytes)
		case "rx":
			res = runUDPUniRX(*target, *duration, *udpMbps, *udpPktBytes)
		default:
			fatalf("unknown --direction %q (expected tx|rx|bidir)", *direction)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if res.RecvPackets == 0 {
			os.Exit(1)
		}
	default:
		fatalf("unknown --mode %q (expected tcp|udp)", *mode)
	}
}

func runTCP(target string, dur time.Duration, direction string, paceMbps float64) tcpPerfResult {
	var txBytes, rxBytes atomic.Uint64
	var errCount atomic.Int32
	var wg sync.WaitGroup
	doTX := direction == "tx" || direction == "bidir"
	doRX := direction == "rx" || direction == "bidir"

	start := time.Now()
	if doTX {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				errCount.Add(1)
				return
			}
			defer conn.Close()
			tc := conn.(*net.TCPConn)
			_ = tc.SetNoDelay(true)

			var hdr [9]byte
			hdr[0] = 'U'
			binary.BigEndian.PutUint64(hdr[1:9], uint64(dur.Milliseconds()))
			if _, err := tc.Write(hdr[:]); err != nil {
				errCount.Add(1)
				return
			}
			buf := make([]byte, 32*1024)
			for i := range buf {
				buf[i] = byte(i)
			}
			rateBps := (paceMbps * 1e6) / 8.0
			txStart := time.Now()
			deadline := txStart.Add(dur)
			var localSent uint64
			for time.Now().Before(deadline) {
				_ = tc.SetWriteDeadline(deadline.Add(2 * time.Second))
				n, err := tc.Write(buf)
				if n > 0 {
					localSent += uint64(n)
					txBytes.Add(uint64(n))
				}
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						break
					}
					errCount.Add(1)
					return
				}
				if rateBps > 0 {
					targetElapsed := time.Duration(float64(localSent) / rateBps * float64(time.Second))
					if wait := targetElapsed - time.Since(txStart); wait > 0 {
						time.Sleep(wait)
					}
				}
			}
			_ = tc.CloseWrite()
			_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
			var ack [8]byte
			if _, err := io.ReadFull(tc, ack[:]); err == nil {
				serverCounted := binary.BigEndian.Uint64(ack[:])
				if serverCounted > 0 {
					txBytes.Store(serverCounted)
				}
			}
		}()
	}

	if doRX {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				errCount.Add(1)
				return
			}
			defer conn.Close()
			tc := conn.(*net.TCPConn)
			_ = tc.SetNoDelay(true)

			if paceMbps > 0 {
				var hdr [17]byte
				hdr[0] = 'P'
				binary.BigEndian.PutUint64(hdr[1:9], uint64(dur.Milliseconds()))
				binary.BigEndian.PutUint64(hdr[9:17], uint64(paceMbps*1000.0))
				if _, err := tc.Write(hdr[:]); err != nil {
					errCount.Add(1)
					return
				}
			} else {
				var hdr [9]byte
				hdr[0] = 'D'
				binary.BigEndian.PutUint64(hdr[1:9], uint64(dur.Milliseconds()))
				if _, err := tc.Write(hdr[:]); err != nil {
					errCount.Add(1)
					return
				}
			}
			buf := make([]byte, 32*1024)
			_ = tc.SetReadDeadline(time.Now().Add(dur + 5*time.Second))
			for {
				n, err := tc.Read(buf)
				if n > 0 {
					rxBytes.Add(uint64(n))
				}
				if err != nil {
					if err != io.EOF {
						errCount.Add(1)
					}
					return
				}
			}
		}()
	}

	wg.Wait()
	elapsed := time.Since(start).Seconds()
	tx := txBytes.Load()
	rx := rxBytes.Load()
	txMbps := float64(tx*8) / (elapsed * 1e6)
	rxMbps := float64(rx*8) / (elapsed * 1e6)
	return tcpPerfResult{
		Mode:        "tcp-" + direction,
		Direction:   direction,
		DurationSec: elapsed,
		TargetMbps:  paceMbps,
		TXBytes:     tx,
		RXBytes:     rx,
		TXMbps:      txMbps,
		RXMbps:      rxMbps,
		TotalMbps:   txMbps + rxMbps,
		Errors:      int(errCount.Load()),
	}
}

func runUDPBidir(target string, dur time.Duration, targetMbps float64, pktBytes int) udpPerfResult {
	if pktBytes < udpHeaderLen {
		pktBytes = udpHeaderLen
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		fatalf("resolve udp target: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)

	var sentPkts, recvPkts, txBytes, rxBytes atomic.Uint64
	var rttMu sync.Mutex
	rtts := make([]float64, 0, 10000)

	doneSending := make(chan struct{})
	var rxWg sync.WaitGroup
	rxWg.Add(1)
	go func() {
		defer rxWg.Done()
		buf := make([]byte, 65535)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				select {
				case <-doneSending:
					return
				default:
					continue
				}
			}
			if n < udpHeaderLen || binary.BigEndian.Uint32(buf[0:4]) != udpPerfMagic {
				continue
			}
			sendNs := int64(binary.BigEndian.Uint64(buf[12:20]))
			rttMs := float64(time.Now().UnixNano()-sendNs) / 1e6
			seq := binary.BigEndian.Uint64(buf[4:12])
			recvPkts.Add(1)
			rxBytes.Add(uint64(n))
			// Sample RTTs cleanly (every 4th packet to avoid unbounded slice memory on long runs).
			if seq%4 == 0 && rttMs >= 0 {
				rttMu.Lock()
				rtts = append(rtts, rttMs)
				rttMu.Unlock()
			}
		}
	}()

	// Paced sender
	pkt := make([]byte, pktBytes)
	binary.BigEndian.PutUint32(pkt[0:4], udpPerfMagic)
	for i := udpHeaderLen; i < pktBytes; i++ {
		pkt[i] = byte(i)
	}

	bytesPerSec := (targetMbps * 1e6) / 8.0
	intervalNs := float64(pktBytes) / bytesPerSec * 1e9
	if intervalNs < 1000 {
		intervalNs = 1000
	}

	start := time.Now()
	endTime := start.Add(dur)
	var seq uint64
	nextSend := start
	for {
		now := time.Now()
		if now.After(endTime) {
			break
		}
		if nextSend.After(now) {
			wait := nextSend.Sub(now)
			if wait > 200*time.Microsecond {
				time.Sleep(wait - 100*time.Microsecond)
			}
			for time.Now().Before(nextSend) {
			}
		}
		seq++
		binary.BigEndian.PutUint64(pkt[4:12], seq)
		binary.BigEndian.PutUint64(pkt[12:20], uint64(time.Now().UnixNano()))
		n, err := conn.Write(pkt)
		if err == nil {
			sentPkts.Add(1)
			txBytes.Add(uint64(n))
		}
		nextSend = start.Add(time.Duration(float64(seq) * intervalNs))
	}
	sendElapsed := time.Since(start).Seconds()

	// Brief drain window for in-flight echoes
	time.Sleep(300 * time.Millisecond)
	close(doneSending)
	rxWg.Wait()

	sent := sentPkts.Load()
	recv := recvPkts.Load()
	var lost uint64
	if sent > recv {
		lost = sent - recv
	}
	var lossPct float64
	if sent > 0 {
		lossPct = float64(lost) * 100.0 / float64(sent)
	}
	tx := txBytes.Load()
	rx := rxBytes.Load()
	txMbps := float64(tx*8) / (sendElapsed * 1e6)
	rxMbps := float64(rx*8) / (sendElapsed * 1e6)

	sort.Float64s(rtts)
	return udpPerfResult{
		Mode:           "udp-bidir",
		Direction:      "bidir",
		DurationSec:    sendElapsed,
		PacketBytes:    pktBytes,
		TargetMbps:     targetMbps,
		SentPackets:    sent,
		RecvPackets:    recv,
		LostPackets:    lost,
		LossPct:        lossPct,
		TXBytes:        tx,
		RXBytes:        rx,
		OfferedTXMbps:  txMbps,
		ReceivedTXMbps: rxMbps,
		OfferedRXMbps:  rxMbps,
		ReceivedRXMbps: rxMbps,
		TXMbps:         txMbps,
		RXMbps:         rxMbps,
		TotalMbps:      txMbps + rxMbps,
		RTTMedianMs:    percentile(rtts, 50),
		RTTP95Ms:       percentile(rtts, 95),
	}
}

func runUDPUniTX(target string, dur time.Duration, targetMbps float64, pktBytes int) udpPerfResult {
	if pktBytes < udpV2HeaderLen {
		pktBytes = udpV2HeaderLen
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		fatalf("resolve udp target: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)

	sessID := uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	var rttMu sync.Mutex
	rtts := make([]float64, 0, 2000)
	var serverRecvPkts, serverRecvBytes atomic.Uint64
	gotAck := make(chan struct{}, 1)
	stopRx := make(chan struct{})

	go func() {
		buf := make([]byte, 2048)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, err := conn.Read(buf)
			if err != nil {
				select {
				case <-stopRx:
					return
				default:
					continue
				}
			}
			if n < udpV2HeaderLen || binary.BigEndian.Uint32(buf[0:4]) != udpPerfV2Magic {
				continue
			}
			if binary.BigEndian.Uint32(buf[5:9]) != sessID {
				continue
			}
			switch buf[4] {
			case 'P':
				sendNs := int64(binary.BigEndian.Uint64(buf[17:25]))
				if rttMs := float64(time.Now().UnixNano()-sendNs) / 1e6; rttMs >= 0 {
					rttMu.Lock()
					rtts = append(rtts, rttMs)
					rttMu.Unlock()
				}
			case 'A':
				serverRecvPkts.Store(binary.BigEndian.Uint64(buf[9:17]))
				serverRecvBytes.Store(binary.BigEndian.Uint64(buf[17:25]))
				select {
				case gotAck <- struct{}{}:
				default:
				}
			}
		}
	}()

	pkt := make([]byte, pktBytes)
	binary.BigEndian.PutUint32(pkt[0:4], udpPerfV2Magic)
	pkt[4] = 'T'
	binary.BigEndian.PutUint32(pkt[5:9], sessID)
	bytesPerSec := (targetMbps * 1e6) / 8.0
	intervalNs := float64(pktBytes) / bytesPerSec * 1e9
	if intervalNs < 1000 {
		intervalNs = 1000
	}

	start := time.Now()
	endTime := start.Add(dur)
	var sentPkts, sentBytes uint64
	nextSend := start
	for {
		now := time.Now()
		if now.After(endTime) {
			break
		}
		if nextSend.After(now) {
			wait := nextSend.Sub(now)
			if wait > 200*time.Microsecond {
				time.Sleep(wait - 100*time.Microsecond)
			}
			for time.Now().Before(nextSend) {
			}
		}
		sentPkts++
		binary.BigEndian.PutUint64(pkt[9:17], sentPkts)
		binary.BigEndian.PutUint64(pkt[17:25], uint64(time.Now().UnixNano()))
		if wn, err := conn.Write(pkt); err == nil {
			sentBytes += uint64(wn)
		}
		nextSend = start.Add(time.Duration(float64(sentPkts) * intervalNs))
	}
	elapsed := time.Since(start).Seconds()
	time.Sleep(150 * time.Millisecond)

	// Query server final received count
	var fin [udpV2HeaderLen]byte
	binary.BigEndian.PutUint32(fin[0:4], udpPerfV2Magic)
	fin[4] = 'F'
	binary.BigEndian.PutUint32(fin[5:9], sessID)
	for i := 0; i < 8; i++ {
		_, _ = conn.Write(fin[:])
		select {
		case <-gotAck:
			i = 8
		case <-time.After(100 * time.Millisecond):
		}
	}
	close(stopRx)

	recvPkts := serverRecvPkts.Load()
	recvBytes := serverRecvBytes.Load()
	var lost uint64
	if sentPkts > recvPkts {
		lost = sentPkts - recvPkts
	}
	lossPct := 0.0
	if sentPkts > 0 {
		lossPct = float64(lost) * 100.0 / float64(sentPkts)
	}
	offeredTX := float64(sentBytes*8) / (elapsed * 1e6)
	receivedTX := float64(recvBytes*8) / (elapsed * 1e6)
	rttMu.Lock()
	sort.Float64s(rtts)
	med := percentile(rtts, 50)
	p95 := percentile(rtts, 95)
	rttMu.Unlock()

	return udpPerfResult{
		Mode:           "udp-tx",
		Direction:      "tx",
		DurationSec:    elapsed,
		PacketBytes:    pktBytes,
		TargetMbps:     targetMbps,
		SentPackets:    sentPkts,
		RecvPackets:    recvPkts,
		LostPackets:    lost,
		LossPct:        lossPct,
		TXBytes:        recvBytes,
		OfferedTXMbps:  offeredTX,
		ReceivedTXMbps: receivedTX,
		TXMbps:         receivedTX,
		TotalMbps:      receivedTX,
		RTTMedianMs:    med,
		RTTP95Ms:       p95,
	}
}

func runUDPUniRX(target string, dur time.Duration, targetMbps float64, pktBytes int) udpPerfResult {
	if pktBytes < udpV2HeaderLen {
		pktBytes = udpV2HeaderLen
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		fatalf("resolve udp target: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		fatalf("dial udp: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)

	sessID := uint32(time.Now().UnixNano() & 0xFFFFFFFF)
	var trigger [udpV2HeaderLen]byte
	binary.BigEndian.PutUint32(trigger[0:4], udpPerfV2Magic)
	trigger[4] = 'R'
	binary.BigEndian.PutUint32(trigger[5:9], sessID)
	binary.BigEndian.PutUint64(trigger[17:25], uint64(dur.Milliseconds()))
	arg2 := (uint32(targetMbps*100) << 16) | uint32(pktBytes&0xFFFF)
	binary.BigEndian.PutUint32(trigger[25:29], arg2)

	// Also measure baseline RTT with 20 lightweight WTP1 pings during RX window using a separate socket.
	var rtts []float64
	var rttWg sync.WaitGroup
	rttStop := make(chan struct{})
	rttWg.Add(1)
	go func() {
		defer rttWg.Done()
		pc, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return
		}
		defer pc.Close()
		var p [udpHeaderLen]byte
		binary.BigEndian.PutUint32(p[0:4], udpPerfMagic)
		rb := make([]byte, 128)
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		var s uint64
		for {
			select {
			case <-rttStop:
				return
			case <-t.C:
				s++
				ts := time.Now().UnixNano()
				binary.BigEndian.PutUint64(p[4:12], s)
				binary.BigEndian.PutUint64(p[12:20], uint64(ts))
				_, _ = pc.Write(p[:])
				_ = pc.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
				if n, err := pc.Read(rb); err == nil && n >= udpHeaderLen {
					rttMs := float64(time.Now().UnixNano()-ts) / 1e6
					if rttMs >= 0 {
						rtts = append(rtts, rttMs)
					}
				}
			}
		}
	}()

	start := time.Now()
	_, _ = conn.Write(trigger[:])

	var recvPkts, recvBytes, srvSentPkts, srvSentBytes uint64
	buf := make([]byte, 65535)
	deadline := start.Add(dur + 2*time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := conn.Read(buf)
		if err != nil {
			if srvSentPkts > 0 {
				break
			}
			continue
		}
		if n < udpV2HeaderLen || binary.BigEndian.Uint32(buf[0:4]) != udpPerfV2Magic {
			continue
		}
		if binary.BigEndian.Uint32(buf[5:9]) != sessID {
			continue
		}
		switch buf[4] {
		case 'D':
			recvPkts++
			recvBytes += uint64(n)
		case 'S':
			srvSentPkts = binary.BigEndian.Uint64(buf[9:17])
			srvSentBytes = binary.BigEndian.Uint64(buf[17:25])
			deadline = time.Now() // done
		}
	}
	close(rttStop)
	rttWg.Wait()

	elapsed := dur.Seconds()
	if srvSentPkts < recvPkts {
		srvSentPkts = recvPkts
	}
	lost := srvSentPkts - recvPkts
	lossPct := 0.0
	if srvSentPkts > 0 {
		lossPct = float64(lost) * 100.0 / float64(srvSentPkts)
	}
	offeredRX := float64(srvSentBytes*8) / (elapsed * 1e6)
	receivedRX := float64(recvBytes*8) / (elapsed * 1e6)
	sort.Float64s(rtts)
	return udpPerfResult{
		Mode:           "udp-rx",
		Direction:      "rx",
		DurationSec:    elapsed,
		PacketBytes:    pktBytes,
		TargetMbps:     targetMbps,
		SentPackets:    srvSentPkts,
		RecvPackets:    recvPkts,
		LostPackets:    lost,
		LossPct:        lossPct,
		RXBytes:        recvBytes,
		OfferedRXMbps:  offeredRX,
		ReceivedRXMbps: receivedRX,
		RXMbps:         receivedRX,
		TotalMbps:      receivedRX,
		RTTMedianMs:    percentile(rtts, 50),
		RTTP95Ms:       percentile(rtts, 95),
	}
}
