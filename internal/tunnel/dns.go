package tunnel

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"protom/internal/mux"
)

// dnsInterceptor maps port-53 DNS traffic entering the TUN stack (either a
// configured virtual tunnel DNS IP like 198.18.0.2:53, or ALL port-53
// destinations when hijackAll is enabled) to an upstream DNS server reachable
// through the protoM tunnel over both UDP and TCP.
type dnsInterceptor struct {
	virtualIP    netip.Addr
	hijackAll    bool
	upstream     mux.Addr
	upstreamAddr netip.AddrPort // valid when upstream is an IP literal
}

func newDNSInterceptor(virtualIP netip.Addr, upstream string, hijack bool, disableHijack bool) (dnsInterceptor, error) {
	hijackAll := hijack || (virtualIP.IsValid() && !disableHijack)
	upstream = strings.TrimSpace(upstream)

	if !virtualIP.IsValid() && !hijackAll && upstream == "" {
		return dnsInterceptor{}, nil
	}
	if !virtualIP.IsValid() && !hijackAll {
		return dnsInterceptor{}, fmt.Errorf("tunnel: UpstreamDNS %q requires DNSAddr or HijackDNS to be set", upstream)
	}
	if upstream == "" {
		upstream = "1.1.1.1:53"
	}
	upAddr, upIPPort, err := parseMuxTarget(upstream)
	if err != nil {
		return dnsInterceptor{}, fmt.Errorf("tunnel: invalid UpstreamDNS %q: %w", upstream, err)
	}
	var vip netip.Addr
	if virtualIP.IsValid() {
		vip = virtualIP.Unmap()
	}
	return dnsInterceptor{
		virtualIP:    vip,
		hijackAll:    hijackAll,
		upstream:     upAddr,
		upstreamAddr: upIPPort,
	}, nil
}

func (d dnsInterceptor) active() bool {
	return (d.virtualIP.IsValid() || d.hijackAll) && d.upstream.Port != 0
}

func (d dnsInterceptor) match(dst netip.AddrPort) (mux.Addr, bool) {
	if !d.active() {
		return mux.Addr{}, false
	}
	if dst.Port() != 53 {
		return mux.Addr{}, false
	}
	if d.hijackAll {
		return d.upstream, true
	}
	if d.virtualIP.IsValid() && dst.Addr().Unmap() == d.virtualIP {
		return d.upstream, true
	}
	return mux.Addr{}, false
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

// parseDNSResponse extracts the queried domain name, any A/AAAA answer IP
// addresses, and the minimum answer TTL from a wire-format RFC 1035 DNS
// response message. Malformed or non-response packets return ok=false safely.
func parseDNSResponse(msg []byte) (qname string, ips []netip.Addr, minTTL time.Duration, ok bool) {
	if len(msg) < 12 {
		return "", nil, 0, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 { // not a response (QR == 0)
		return "", nil, 0, false
	}
	if flags&0x000F != 0 { // non-zero RCODE (NXDOMAIN, SERVFAIL, etc.)
		return "", nil, 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount == 0 || anCount == 0 {
		return "", nil, 0, false
	}

	off := 12
	for i := 0; i < qdCount; i++ {
		name, next, err := readDNSName(msg, off)
		if err != nil {
			return "", nil, 0, false
		}
		if i == 0 {
			qname = name
		}
		off = next + 4 // QTYPE + QCLASS
		if off > len(msg) {
			return "", nil, 0, false
		}
	}
	if qname == "" {
		return "", nil, 0, false
	}

	haveTTL := false
	for i := 0; i < anCount; i++ {
		_, next, err := readDNSName(msg, off)
		if err != nil {
			break
		}
		off = next
		if off+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rrClass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		rrTTL := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			break
		}
		if rrClass == 1 { // IN
			switch {
			case rrType == 1 && rdLen == 4:
				var b [4]byte
				copy(b[:], msg[off:off+4])
				ips = append(ips, netip.AddrFrom4(b))
				ttl := time.Duration(rrTTL) * time.Second
				if !haveTTL || ttl < minTTL {
					minTTL = ttl
					haveTTL = true
				}
			case rrType == 28 && rdLen == 16:
				var b [16]byte
				copy(b[:], msg[off:off+16])
				ips = append(ips, netip.AddrFrom16(b))
				ttl := time.Duration(rrTTL) * time.Second
				if !haveTTL || ttl < minTTL {
					minTTL = ttl
					haveTTL = true
				}
			}
		}
		off += rdLen
	}
	return qname, ips, minTTL, len(ips) > 0
}

func readDNSName(msg []byte, off int) (string, int, error) {
	if off < 0 || off >= len(msg) {
		return "", 0, fmt.Errorf("dns offset out of range")
	}
	var b strings.Builder
	cur := off
	nextOff := -1
	jumps := 0
	for {
		if cur >= len(msg) {
			return "", 0, fmt.Errorf("truncated dns name")
		}
		l := int(msg[cur])
		if l == 0 {
			if nextOff < 0 {
				nextOff = cur + 1
			}
			break
		}
		if l&0xC0 == 0xC0 { // compression pointer
			if cur+1 >= len(msg) {
				return "", 0, fmt.Errorf("truncated dns pointer")
			}
			ptr := int(l&0x3F)<<8 | int(msg[cur+1])
			if ptr >= len(msg) {
				return "", 0, fmt.Errorf("invalid dns pointer")
			}
			if nextOff < 0 {
				nextOff = cur + 2
			}
			jumps++
			if jumps > 16 {
				return "", 0, fmt.Errorf("dns pointer loop")
			}
			cur = ptr
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, fmt.Errorf("unsupported dns label type")
		}
		cur++
		if cur+l > len(msg) {
			return "", 0, fmt.Errorf("truncated dns label")
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		if b.Len()+l > 255 {
			return "", 0, fmt.Errorf("dns name too long")
		}
		b.Write(msg[cur : cur+l])
		cur += l
	}
	return strings.ToLower(b.String()), nextOff, nil
}

// tcpDNSSniffer parses RFC 1035 §4.2.2 2-byte length-prefixed DNS messages from
// a TCP stream and invokes onMsg on each complete message.
type tcpDNSSniffer struct {
	buf   []byte
	onMsg func([]byte)
}

func (s *tcpDNSSniffer) Feed(p []byte) {
	if s.onMsg == nil || len(p) == 0 {
		return
	}
	const maxTCPDNSBuf = 65535 + 2
	if len(s.buf)+len(p) > maxTCPDNSBuf*2 {
		// Prevent unbounded growth on malformed non-DNS streams on port 53.
		s.buf = nil
		return
	}
	s.buf = append(s.buf, p...)
	for len(s.buf) >= 2 {
		msgLen := int(binary.BigEndian.Uint16(s.buf[:2]))
		if msgLen == 0 {
			s.buf = s.buf[2:]
			continue
		}
		if len(s.buf) < 2+msgLen {
			return
		}
		s.onMsg(s.buf[2 : 2+msgLen])
		s.buf = s.buf[2+msgLen:]
	}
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
