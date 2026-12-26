package routeinfo

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Question struct {
	ID, Type uint16
	Name     string
}

func ParseQuestion(msg []byte, response bool) (Question, int, bool) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return Question{}, 0, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if (flags&0x8000 != 0) != response || flags&0x7a0f != 0 { // standard, complete, successful
		return Question{}, 0, false
	}
	name, off, err := ReadDNSName(msg, 12)
	if err != nil || name == "" || off+4 > len(msg) || binary.BigEndian.Uint16(msg[off+2:]) != 1 {
		return Question{}, 0, false
	}
	q := Question{binary.BigEndian.Uint16(msg), binary.BigEndian.Uint16(msg[off:]), name}
	return q, off + 4, q.Type == 1 || q.Type == 28
}

// DNSQueries correlates answers with a recent query on the same flow and peer.
// A zero peer is appropriate for a connected TCP flow or a fixed resolver.
type DNSQueries struct {
	mu      sync.Mutex
	pending map[queryKey]time.Time
}

type queryKey struct {
	peer netip.AddrPort
	q    Question
}

func (d *DNSQueries) Sent(peer netip.AddrPort, msg []byte) {
	q, _, ok := ParseQuestion(msg, false)
	if !ok {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending == nil {
		d.pending = make(map[queryKey]time.Time)
	}
	if len(d.pending) >= 256 {
		clear(d.pending)
	}
	d.pending[queryKey{peer, q}] = time.Now().Add(30 * time.Second)
}

func (d *DNSQueries) Accept(peer netip.AddrPort, msg []byte) bool {
	q, _, ok := ParseQuestion(msg, true)
	if !ok {
		return false
	}
	key := queryKey{peer, q}
	d.mu.Lock()
	until := d.pending[key]
	delete(d.pending, key)
	d.mu.Unlock()
	return time.Now().Before(until)
}

// Only cache addresses owned by the question or its CNAME chain, independent
// of record order. Reject malformed answers instead of caching a partial set.
func ParseDNSResponse(msg []byte) (string, []netip.Addr, time.Duration, bool) {
	q, off, ok := ParseQuestion(msg, true)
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
		owner, next, err := ReadDNSName(msg, off)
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
		if class != 1 || (typ != q.Type && typ != 5) {
			continue
		}
		r := answers[owner]
		if r == nil {
			r = &records{ttl: ttl}
			answers[owner] = r
		}
		r.ttl = min(r.ttl, ttl)
		if typ == 5 {
			alias, end, err := ReadDNSName(msg, start)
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
	name := q.Name
	for range 17 {
		r := answers[name]
		if r == nil {
			break
		}
		ttl = min(ttl, r.ttl)
		if r.alias == "" {
			return q.Name, r.ips, ttl, len(r.ips) > 0
		}
		if len(r.ips) > 0 {
			break
		}
		name = r.alias
	}
	return "", nil, 0, false
}

func ReadDNSName(msg []byte, off int) (string, int, error) {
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

// DNSStream parses RFC 1035 §4.2.2 2-byte length-prefixed DNS messages from
// a TCP stream and invokes OnMsg on each complete message.
type DNSStream struct {
	buf   []byte
	OnMsg func([]byte)
}

func (s *DNSStream) Feed(p []byte) {
	if s.OnMsg == nil || len(p) == 0 {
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
		s.OnMsg(s.buf[2 : 2+msgLen])
		s.buf = s.buf[2+msgLen:]
	}
}
