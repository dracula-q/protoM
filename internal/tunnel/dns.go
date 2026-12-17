package tunnel

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"protom/internal/mux"
)

// dnsInterceptor maps traffic targeting a configured virtual tunnel DNS IP
// (e.g. 198.18.0.2:53) to an upstream DNS server reachable through the protoM
// tunnel over both UDP and TCP.
type dnsInterceptor struct {
	virtualIP    netip.Addr
	upstream     mux.Addr
	upstreamAddr netip.AddrPort // valid when upstream is an IP literal
}

func newDNSInterceptor(virtualIP netip.Addr, upstream string) (dnsInterceptor, error) {
	if !virtualIP.IsValid() && strings.TrimSpace(upstream) == "" {
		return dnsInterceptor{}, nil
	}
	if !virtualIP.IsValid() {
		return dnsInterceptor{}, fmt.Errorf("tunnel: UpstreamDNS %q requires DNSAddr to be set", upstream)
	}
	upstream = strings.TrimSpace(upstream)
	if upstream == "" {
		upstream = "1.1.1.1:53"
	}
	upAddr, upIPPort, err := parseMuxTarget(upstream)
	if err != nil {
		return dnsInterceptor{}, fmt.Errorf("tunnel: invalid UpstreamDNS %q: %w", upstream, err)
	}
	return dnsInterceptor{
		virtualIP:    virtualIP.Unmap(),
		upstream:     upAddr,
		upstreamAddr: upIPPort,
	}, nil
}

func (d dnsInterceptor) active() bool {
	return d.virtualIP.IsValid() && d.upstream.Port != 0
}

func (d dnsInterceptor) match(dst netip.AddrPort) (mux.Addr, bool) {
	if !d.active() {
		return mux.Addr{}, false
	}
	if dst.Port() != 53 {
		return mux.Addr{}, false
	}
	if dst.Addr().Unmap() != d.virtualIP {
		return mux.Addr{}, false
	}
	return d.upstream, true
}

func (d dnsInterceptor) matchesUpstream(from mux.Addr) bool {
	if !d.active() {
		return false
	}
	if from.Port != d.upstream.Port {
		return false
	}
	if d.upstreamAddr.IsValid() {
		if ip, err := netip.ParseAddr(strings.TrimSpace(from.Host)); err == nil {
			return ip.Unmap() == d.upstreamAddr.Addr()
		}
	}
	return strings.EqualFold(strings.TrimSpace(from.Host), strings.TrimSpace(d.upstream.Host))
}

func parseMuxTarget(hostPort string) (mux.Addr, netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return mux.Addr{}, netip.AddrPort{}, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return mux.Addr{}, netip.AddrPort{}, fmt.Errorf("bad port %q", portStr)
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ip = ip.Unmap()
		atyp := byte(1)
		if ip.Is6() {
			atyp = 4
		}
		return mux.Addr{ATYP: atyp, Host: ip.String(), Port: uint16(p)}, netip.AddrPortFrom(ip, uint16(p)), nil
	}
	if host == "" {
		return mux.Addr{}, netip.AddrPort{}, fmt.Errorf("empty host")
	}
	return mux.Addr{ATYP: 3, Host: host, Port: uint16(p)}, netip.AddrPort{}, nil
}

func addrPortToMux(ap netip.AddrPort) (mux.Addr, error) {
	ip := ap.Addr().Unmap()
	if !ip.IsValid() {
		return mux.Addr{}, mux.ErrBadAddr
	}
	atyp := byte(1)
	if ip.Is6() {
		atyp = 4
	}
	return mux.Addr{
		ATYP: atyp,
		Host: ip.String(),
		Port: ap.Port(),
	}, nil
}

func muxToAddrPort(a mux.Addr) (netip.AddrPort, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(a.Host))
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap(), a.Port), true
}
