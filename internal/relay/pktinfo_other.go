//go:build !linux

package relay

import (
	"net"
	"net/netip"
)

const pktinfoOOBSize = 0

type pktinfoSticky struct {
	addr    netip.Addr
	ifIndex uint32
}

func enableUDPPktInfo(_ *net.UDPConn) bool {
	return false
}

func readUDPWithPktInfo(conn *net.UDPConn, _ bool, buf, _ []byte) (int, netip.AddrPort, pktinfoSticky, error) {
	n, src, err := conn.ReadFromUDPAddrPort(buf)
	return n, src, pktinfoSticky{}, err
}

func writeUDPWithPktInfo(conn *net.UDPConn, _ bool, payload []byte, dst netip.AddrPort, _ pktinfoSticky, _ []byte) (int, error) {
	return conn.WriteToUDPAddrPort(payload, dst)
}
