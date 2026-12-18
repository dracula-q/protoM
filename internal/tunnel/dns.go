package tunnel

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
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

type dnsQuestion struct {
	id, typ uint16
	name    string
}

func parseQuestion(msg []byte, response bool) (dnsQuestion, int, bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return dnsQuestion{}, 0, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if (flags&0x8000 != 0) != response || flags&0x7a0f != 0 { // standard, complete, successful
		return dnsQuestion{}, 0, false
	}
	name, off, err := readDNSName(msg, 12)
	if err != nil || name == "" || off+4 > len(msg) || binary.BigEndian.Uint16(msg[off+2:]) != 1 {
		return dnsQuestion{}, 0, false
	}
	q := dnsQuestion{binary.BigEndian.Uint16(msg), binary.BigEndian.Uint16(msg[off:]), name}
	return q, off + 4, q.typ == 1 || q.typ == 28
}

// Track only bounded, short-lived questions on the actual flow. Delivering
// a response to an application is separate from trusting it for routing.
type dnsQueries struct {
	mu      sync.Mutex
	pending map[dnsQuestion]time.Time
}

func (d *dnsQueries) sent(msg []byte) {
	q, _, ok := parseQuestion(msg, false)
	if !ok {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending == nil {
		d.pending = make(map[dnsQuestion]time.Time)
	}
	if len(d.pending) >= maxPendingDNSPerAssoc {
		clear(d.pending)
	}
	d.pending[q] = time.Now().Add(30 * time.Second)
}

func (d *dnsQueries) receive(st *Stack, msg []byte) {
	q, _, ok := parseQuestion(msg, true)
	if !ok {
		return
	}
	d.mu.Lock()
	until := d.pending[q]
	delete(d.pending, q)
	d.mu.Unlock()
	if time.Now().Before(until) {
		st.inspectDNSResponse(msg)
	}
}

// Only cache addresses owned by the question or its CNAME chain, independent
// of record order. Reject malformed answers instead of caching a partial set.
func parseDNSResponse(msg []byte) (string, []netip.Addr, time.Duration, bool) {
	q, off, ok := parseQuestion(msg, true)
	if !ok {
		return "", nil, 0, false
	}
	type records struct {
		alias string
		ips   []netip.Addr
		ttl   time.Duration
	}
	answers := make(map[string]*records)
	for range int(binary.BigEndian.Uint16(msg[6:8])) {
		owner, next, err := readDNSName(msg, off)
		if err != nil || next+10 > len(msg) {
			return "", nil, 0, false
		}
		typ := binary.BigEndian.Uint16(msg[next:])
		class := binary.BigEndian.Uint16(msg[next+2:])
		ttl := time.Duration(binary.BigEndian.Uint32(msg[next+4:])) * time.Second
		size := int(binary.BigEndian.Uint16(msg[next+8:]))
		start := next + 10
		off = start + size
		if off > len(msg) {
			return "", nil, 0, false
		}
		if class != 1 || (typ != q.typ && typ != 5) {
			continue
		}
		r := answers[owner]
		if r == nil {
			r = &records{ttl: ttl}
			answers[owner] = r
		}
		r.ttl = min(r.ttl, ttl)
		if typ == 5 {
			alias, end, err := readDNSName(msg, start)
			if err != nil || end != off || alias == "" || r.alias != "" {
				return "", nil, 0, false
			}
			r.alias = alias
		} else {
			ip, valid := netip.AddrFromSlice(msg[start:off])
			if !valid || ip.Is4() != (typ == 1) {
				return "", nil, 0, false
			}
			r.ips = append(r.ips, ip)
		}
	}
	ttl := time.Duration(1<<63 - 1)
	name := q.name
	for range 17 {
		r := answers[name]
		if r == nil {
			break
		}
		ttl = min(ttl, r.ttl)
		if r.alias == "" {
			return q.name, r.ips, ttl, len(r.ips) > 0
		}
		if len(r.ips) > 0 {
			break
		}
		name = r.alias
	}
	return "", nil, 0, false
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
		if cur+l > len(msg) || strings.ContainsAny(string(msg[cur:cur+l]), ".\x00") {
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
