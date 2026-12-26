package awg

import (
	"net/netip"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// ProbeInterceptor inspects an incoming UDP datagram on the AWG listen port.
// Returning true indicates the datagram was consumed as an authenticated WireTire probe
// and MUST be filtered out before AmneziaWG processes it.
type ProbeInterceptor func(localPort uint16, pkt []byte, srcAddr string) bool

type probeAwareBind struct {
	inner     conn.Bind
	intercept ProbeInterceptor
	port      uint16
}

func newProbeAwareBind(inner conn.Bind, intercept ProbeInterceptor) conn.Bind {
	if intercept == nil {
		return inner
	}
	return &probeAwareBind{inner: inner, intercept: intercept}
}

func (b *probeAwareBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.port = actualPort
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rerr := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				sz := sizes[j]
				if sz == 36 && packets[j][0] == 'W' && packets[j][1] == 'T' && packets[j][2] == 'P' && packets[j][3] == 'B' {
					src := ""
					if eps[j] != nil {
						src = eps[j].DstToString()
					}
					if b.intercept(actualPort, packets[j][:sz], src) {
						sizes[j] = 0 // ignored by amneziawg-go per conn.ReceiveFunc contract
					}
				}
			}
			return n, rerr
		}
	}
	return wrapped, actualPort, nil
}

func (b *probeAwareBind) Close() error                                { return b.inner.Close() }
func (b *probeAwareBind) SetMark(mark uint32) error                   { return b.inner.SetMark(mark) }
func (b *probeAwareBind) Send(bufs [][]byte, ep conn.Endpoint) error  { return b.inner.Send(bufs, ep) }
func (b *probeAwareBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }
func (b *probeAwareBind) BatchSize() int                              { return b.inner.BatchSize() }

// Ensure netip import isn't unused if extended later.
var _ = netip.Addr{}
