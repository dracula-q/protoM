package udp

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
)

const (
	maxProxyDNS     = 32 // concurrent DNS exchanges per client association
	proxyDNSTimeout = 5 * time.Second
)

// forwardDNS carries a UDP query over DNS-over-TCP through the selected SOCKS5
// endpoint without changing the resolver or blocking the shared UDP reader.
func (p *proxyPool) forwardDNS(ep *netx.SOCKS5Endpoint, resolver *net.UDPAddr, msg []byte, reply func(*net.UDPAddr, []byte)) bool {
	q, limit, ok := udpDNSQuery(msg)
	if !ok {
		return false // preserve ordinary UDP on port 53
	}
	p.mu.Lock()
	if p.ctx.Err() != nil || p.dnsActive >= maxProxyDNS {
		p.mu.Unlock()
		return true
	}
	p.dnsActive++
	p.wg.Add(1)
	p.mu.Unlock()

	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame, uint16(len(msg)))
	copy(frame[2:], msg)
	go func() {
		defer p.wg.Done()
		defer func() {
			p.mu.Lock()
			p.dnsActive--
			p.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(p.ctx, proxyDNSTimeout)
		defer cancel()
		dst := addrOfUDP(resolver)
		answer, err := exchangeDNS(ctx, ep, dst, frame)
		if p.ctx.Err() != nil {
			return
		}
		if err != nil {
			// A UDP-capable resolver may decline TCP. Retry only through
			// the same SOCKS5 proxy, never via the direct socket.
			p.send(ep, dst, frame[2:])
			return
		}
		if data := dnsUDPReply(answer, binary.BigEndian.Uint16(frame[2:]), q, limit); data != nil {
			reply(resolver, data)
		}
	}()
	return true
}

// Only convert standard single-question Internet queries. Preserve EDNS and
// unfamiliar record types (including HTTPS) by sending the original bytes.
func udpDNSQuery(msg []byte) (dnsmessage.Question, int, bool) {
	var parser dnsmessage.Parser
	h, err := parser.Start(msg)
	if err != nil || h.Response || h.Truncated || h.OpCode != 0 || len(msg) > 65535 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return dnsmessage.Question{}, 0, false
	}
	q, err := parser.Question()
	const ixfr = 251
	if err != nil || q.Class != dnsmessage.ClassINET || q.Type == dnsmessage.TypeAXFR || q.Type == ixfr {
		return dnsmessage.Question{}, 0, false
	}
	if parser.SkipAllQuestions() != nil || parser.SkipAllAnswers() != nil || parser.SkipAllAuthorities() != nil {
		return dnsmessage.Question{}, 0, false
	}
	limit := 512
	for {
		r, err := parser.AdditionalHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || parser.SkipAdditional() != nil {
			return dnsmessage.Question{}, 0, false
		}
		if r.Type == dnsmessage.TypeOPT {
			// Leave room for the tunnel headers and avoid IP fragmentation.
			limit = min(1232, max(512, int(r.Class)))
		}
	}
	return q, limit, true
}

func exchangeDNS(ctx context.Context, ep *netx.SOCKS5Endpoint, dst mux.Addr, frame []byte) ([]byte, error) {
	conn, err := ep.DialContext(ctx, dst.ATYP, dst.Host, dst.Port, proxyDNSTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err = io.ReadFull(conn, resp)
	return resp, err
}

func dnsUDPReply(msg []byte, id uint16, q dnsmessage.Question, limit int) []byte {
	var parser dnsmessage.Parser
	h, err := parser.Start(msg)
	if err != nil || !h.Response || h.ID != id || h.OpCode != 0 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return nil
	}
	got, err := parser.Question()
	if err != nil || got.Type != q.Type || got.Class != q.Class || !strings.EqualFold(got.Name.String(), q.Name.String()) {
		return nil
	}
	if len(msg) <= limit {
		return msg
	}
	// The stub can retry over TCP using the existing TCP route. Do not
	// truncate the wire bytes in the middle of a resource record.
	h.Truncated = true
	h.AuthenticData = false
	short := dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{q}}
	data, err := short.Pack()
	if err != nil {
		return nil
	}
	return data
}
