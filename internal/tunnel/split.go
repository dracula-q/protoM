package tunnel

import (
	"context"
	"net"
	"net/netip"
	"time"

	"protom/core"
)

// SplitMode selects how split tunneling routes traffic in the TUN stack.
type SplitMode = core.SplitTunnelMode

const (
	SplitDisabled = core.SplitTunnelDisabled
	SplitExclude  = core.SplitTunnelExclude
	SplitInclude  = core.SplitTunnelInclude
)

// SplitConfig configures domain, CIDR, and per-app split tunneling.
type SplitConfig = core.SplitTunnelConfig

// SplitMatcher evaluates thread-safe split-tunnel domain, CIDR, and DNS-learned IP rules.
type SplitMatcher = core.SplitMatcher

// NewSplitMatcher validates cfg and builds a thread-safe SplitMatcher.
var NewSplitMatcher = core.NewSplitMatcher

const defaultDirectDialTimeout = 10 * time.Second

func (st *Stack) shouldDirect(dst netip.Addr) bool {
	if st.split == nil || !st.split.Active() {
		return false
	}
	return st.split.ShouldDirect("", dst)
}

// isDNSBypassed reports whether a port-53 destination IP is explicitly excluded
// from DNS hijacking and should be sent directly without interception.
// Virtual DNSAddr is never bypassed because it only exists inside the TUN stack.
func (st *Stack) isDNSBypassed(dst netip.Addr) bool {
	if st.split == nil || !st.split.Active() {
		return false
	}
	uip := dst.Unmap()
	if st.dns.virtualIP.IsValid() && uip == st.dns.virtualIP {
		return false
	}
	if st.split.Mode() == SplitExclude {
		return st.split.ShouldDirect("", uip)
	}
	return false
}

func (st *Stack) dialDirectTCP(ctx context.Context, addr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, defaultDirectDialTimeout)
	defer cancel()
	if st.cfg.DirectDial != nil {
		return st.cfg.DirectDial(dctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(dctx, "tcp", addr)
}

func (st *Stack) listenDirectUDP(ctx context.Context, isV6 bool) (*net.UDPConn, error) {
	network := "udp4"
	if isV6 {
		network = "udp6"
	}
	if st.cfg.DirectUDP != nil {
		return st.cfg.DirectUDP(ctx, network, "")
	}
	return net.ListenUDP(network, nil)
}

func (st *Stack) inspectDNSResponse(msg []byte) {
	if st.split == nil || !st.split.Active() || len(msg) < 12 {
		return
	}
	qname, ips, ttl, ok := parseDNSResponse(msg)
	if !ok || qname == "" || len(ips) == 0 {
		return
	}
	st.split.RecordDNS(qname, ips, ttl)
}
