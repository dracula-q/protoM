package udp

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
	"github.com/dracula-q/protoM/internal/routeinfo"
)

// Resolver turns host:port into an address. It may be slow.
type Resolver func(hostport string) (*net.UDPAddr, error)

func defaultResolver(hostport string) (*net.UDPAddr, error) {
	return net.ResolveUDPAddr("udp", hostport)
}

const (
	resolveTTL  = time.Minute // how long a resolved domain is reused
	maxResolved = 1024        // cached domains per association
	maxLookups  = 16          // lookups in progress per association
	maxWaiting  = 8           // datagrams held per lookup
	maxPeers    = 4096        // contacted destinations tracked per association
)

// exit sends an association's datagrams directly or via SOCKS5 and passes
// replies back. Routing uses the original destination before DNS resolution.
//
// Lock order: mu -> peersMu (peersMu is a leaf lock).
type exit struct {
	conn        *net.UDPConn
	globalProxy *netx.SOCKS5Endpoint
	routes      *egress.Router
	queries     routeinfo.DNSQueries
	proxies     *proxyPool
	policy      *exitpolicy.Policy
	resolve     Resolver
	toClient    func(src mux.Addr, payload []byte)
	active      atomic.Int64 // Unix nanoseconds of the last activity

	mu       sync.Mutex
	resolved map[string]resolvedAddr
	waiting  map[string][][]byte // datagrams waiting for a name lookup in progress

	peersMu   sync.Mutex
	peers     map[netip.AddrPort]struct{}
	flows     map[netip.AddrPort]flowRoute
	nextSweep time.Time

	done chan struct{}
}

type resolvedAddr struct {
	addr *net.UDPAddr
	at   time.Time
}

func newRoutedExit(policy *exitpolicy.Policy, resolve Resolver, routes *egress.Router, toClient func(mux.Addr, []byte)) (*exit, error) {
	return openExit(policy, resolve, routes.GlobalProxy(), routes, toClient)
}

func newExit(policy *exitpolicy.Policy, resolve Resolver, outboundSOCKS5 *netx.SOCKS5Endpoint, toClient func(mux.Addr, []byte)) (*exit, error) {
	return openExit(policy, resolve, outboundSOCKS5, nil, toClient)
}

func openExit(policy *exitpolicy.Policy, resolve Resolver, outboundSOCKS5 *netx.SOCKS5Endpoint, routes *egress.Router, toClient func(mux.Addr, []byte)) (*exit, error) {
	e := &exit{
		policy: policy, resolve: resolve, toClient: toClient, done: make(chan struct{}),
		resolved: make(map[string]resolvedAddr),
		waiting:  make(map[string][][]byte),
		peers:    make(map[netip.AddrPort]struct{}),
	}
	e.routes = routes
	e.globalProxy = outboundSOCKS5
	if outboundSOCKS5 == nil {
		conn, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, err
		}
		e.conn = conn
	}
	if routes != nil || outboundSOCKS5 != nil {
		// Defer UDP ASSOCIATE until needed. DNS must work even when
		// the proxy only accepts TCP CONNECT.
		e.proxies = newProxyPool(e.readSOCKS)
	}
	e.touch()
	if e.conn != nil {
		go e.readLoop()
	}
	return e, nil
}

func (e *exit) touch() { e.active.Store(time.Now().UnixNano()) }

func (e *exit) idleFor() time.Duration {
	return time.Since(time.Unix(0, e.active.Load()))
}

func addrPortOfUDP(u *net.UDPAddr) (netip.AddrPort, bool) {
	if u == nil || u.Port < 0 || u.Port > 65535 {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(u.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ip.Unmap().WithZone(""), uint16(u.Port)), true
}

func (e *exit) rememberPeer(u *net.UDPAddr) {
	ap, ok := addrPortOfUDP(u)
	if !ok {
		return
	}
	e.peersMu.Lock()
	if len(e.peers) >= maxPeers {
		clear(e.peers)
	}
	e.peers[ap] = struct{}{}
	e.peersMu.Unlock()
}

func (e *exit) isKnownPeer(u *net.UDPAddr) bool {
	ap, ok := addrPortOfUDP(u)
	if !ok {
		return false
	}
	e.peersMu.Lock()
	_, known := e.peers[ap]
	e.peersMu.Unlock()
	return known
}

func isLocalUDPHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".localdomain") ||
		h == "ip6-localhost" ||
		h == "ip6-loopback"
}

func (e *exit) deliverReply(src *net.UDPAddr, payload []byte) {
	if src.Port == 53 && e.routes.TracksDomains() {
		if peer, ok := addrPortOfUDP(src); ok && e.queries.Accept(peer, payload) {
			e.routes.LearnDNS(payload)
		}
	}
	e.toClient(addrOfUDP(src), payload)
}

func (e *exit) readLoop() {
	defer close(e.done)
	buf := make([]byte, maxDatagram)
	for {
		n, src, err := e.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if e.policy != nil && !e.policy.AllowedIP(src.IP) {
			continue
		}
		if e.isKnownPeer(src) {
			e.touch()
		}
		e.deliverReply(src, buf[:n])
	}
}

func (e *exit) readSOCKS(assoc *netx.SOCKS5UDPAssoc) {
	// Allow headroom for the RFC 1928 UDP framing header (up to 262 bytes).
	buf := make([]byte, maxDatagram+300)
	for {
		atyp, host, ip, port, payload, err := assoc.ReadFrom(buf)
		if err != nil {
			return
		}
		if ip.IsValid() {
			if e.policy != nil && !e.policy.Allowed(ip) {
				continue
			}
			srcUDP := &net.UDPAddr{IP: net.IP(ip.Unmap().AsSlice()), Port: int(port)}
			if e.isKnownPeer(srcUDP) {
				e.touch()
			}
			e.deliverReply(srcUDP, payload)
			continue
		}
		if atyp == netx.SOCKS5ATYPDomain {
			if e.policy != nil && !e.policy.Allowed(netip.AddrFrom4([4]byte{127, 0, 0, 1})) && isLocalUDPHostname(host) {
				continue
			}
			e.touch()
			e.toClient(mux.Addr{ATYP: 3, Host: host, Port: port}, payload)
		}
	}
}

type flowRoute struct {
	proxy  *netx.SOCKS5Endpoint
	reject bool
	last   time.Time
}

// A busy UDP flow must not change its source address or bypass a proxy
// when a DNS record expires. Re-evaluate the route after a minute of silence.
func (e *exit) route(a mux.Addr) (*netx.SOCKS5Endpoint, bool) {
	if e.globalProxy != nil {
		return e.globalProxy, false
	}
	if a.ATYP == 3 || !e.routes.TracksDomains() || a.Port == 53 {
		return e.routes.Match(a.Host)
	}
	ip, err := netip.ParseAddr(a.Host)
	if err != nil {
		return nil, true
	}
	key := netip.AddrPortFrom(ip.Unmap(), a.Port)
	now := time.Now()
	e.peersMu.Lock()
	defer e.peersMu.Unlock()
	if flow, ok := e.flows[key]; ok && now.Sub(flow.last) < time.Minute {
		flow.last = now
		e.flows[key] = flow
		return flow.proxy, flow.reject
	}
	if e.flows == nil {
		e.flows = make(map[netip.AddrPort]flowRoute)
	}
	if len(e.flows) >= maxPeers {
		if now.Before(e.nextSweep) {
			return nil, true
		}
		e.nextSweep = now.Add(time.Second)
		for peer, flow := range e.flows {
			if now.Sub(flow.last) >= time.Minute {
				delete(e.flows, peer)
			}
		}
		if len(e.flows) >= maxPeers {
			return nil, true
		}
	}
	proxy, reject := e.routes.Match(a.Host)
	e.flows[key] = flowRoute{proxy, reject, now}
	return proxy, reject
}

// send delivers one datagram to its target. It never blocks on a name lookup,
// because its caller may be the read loop of the port shared by all users. The
// worst case for a datagram is being lost, which is the usual fate of one.
func (e *exit) send(a mux.Addr, payload []byte) {
	e.touch()
	proxy, reject := e.route(a)
	if reject {
		return
	}
	if a.ATYP != 3 {
		e.write(proxy, &net.UDPAddr{IP: net.ParseIP(a.Host), Port: int(a.Port)}, payload)
		return
	}
	key := a.String()
	e.mu.Lock()
	defer e.mu.Unlock()
	if r, ok := e.resolved[key]; ok && time.Since(r.at) < resolveTTL {
		e.write(proxy, r.addr, payload)
		return
	}
	queue, inFlight := e.waiting[key]
	if !inFlight && len(e.waiting) >= maxLookups {
		return
	}
	if len(queue) < maxWaiting {
		e.waiting[key] = append(queue, append([]byte(nil), payload...))
	}
	if !inFlight {
		go e.lookup(key, a, proxy)
	}
}

func (e *exit) lookup(key string, a mux.Addr, proxy *netx.SOCKS5Endpoint) {
	u, err := e.resolve(key)
	e.mu.Lock()
	defer e.mu.Unlock()
	queue := e.waiting[key]
	delete(e.waiting, key)
	if err != nil {
		// When forwarding through an upstream SOCKS5 proxy, fall back to
		// remote domain resolution (ATYP 0x03) unless the name is local.
		if proxy == nil || a.Port == 0 {
			return
		}
		if e.policy != nil && !e.policy.Allowed(netip.MustParseAddr("127.0.0.1")) && isLocalUDPHostname(a.Host) {
			return
		}
		for _, p := range queue {
			e.proxies.send(proxy, a, p)
		}
		return
	}
	if len(e.resolved) >= maxResolved {
		clear(e.resolved)
	}
	e.resolved[key] = resolvedAddr{u, time.Now()}
	for _, p := range queue {
		e.write(proxy, u, p)
	}
}

func (e *exit) write(proxy *netx.SOCKS5Endpoint, u *net.UDPAddr, payload []byte) {
	if u == nil || (e.policy != nil && !e.policy.AllowedIP(u.IP)) {
		return
	}
	e.rememberPeer(u)
	if u.Port == 53 && e.routes.TracksDomains() {
		if peer, ok := addrPortOfUDP(u); ok {
			e.queries.Sent(peer, payload)
		}
	}
	if proxy != nil {
		if _, ok := addrPortOfUDP(u); !ok {
			return
		}
		if u.Port == 53 && e.proxies.forwardDNS(proxy, u, payload, e.deliverReply) {
			return
		}
		e.proxies.send(proxy, addrOfUDP(u), payload)
		return
	}
	e.conn.WriteToUDP(payload, u)
}

func (e *exit) close() {
	if e.proxies != nil {
		e.proxies.close()
	}
	if e.conn != nil {
		e.conn.Close()
		<-e.done
	}
}

// ---- datagrams inside a TCP tunnel stream ----

// Tunnel framing: length (2, big endian), then address and application bytes.

func writeTunnelFrame(w io.Writer, a mux.Addr, payload []byte) error {
	b := make([]byte, 2, 2+24+len(payload))
	b, err := appendAddr(b, a)
	if err != nil {
		return err
	}
	b = append(b, payload...)
	if len(b)-2 > 0xFFFF {
		return ErrBadPacket
	}
	binary.BigEndian.PutUint16(b, uint16(len(b)-2))
	_, err = w.Write(b)
	return err
}

func readTunnelFrame(r io.Reader, buf []byte) (mux.Addr, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return mux.Addr{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return mux.Addr{}, nil, err
	}
	return splitAddr(buf[:n])
}

// tunnelMagic is the stream target asking for the datagram tunnel. The name is
// reserved by RFC 2606 and never resolves, so it cannot shadow a real target.
const tunnelMagic = "udp-tunnel.protom.invalid"

// TunnelAddr returns the stream address of the datagram tunnel.
func TunnelAddr() mux.Addr { return mux.Addr{ATYP: 3, Host: tunnelMagic, Port: 9} }

// IsTunnelAddr reports whether a stream asks for the datagram tunnel.
func IsTunnelAddr(a mux.Addr) bool { return a.ATYP == 3 && a.Host == tunnelMagic }

type tunnelPipeConn struct {
	net.Conn
}

// CloseWrite tears down the datagram tunnel when the client half-closes the
// stream (FIN), preventing leaked exit sockets and goroutines.
func (c *tunnelPipeConn) CloseWrite() error { return c.Close() }

// ServeTunnel returns the exit side of a datagram tunnel stream. The mux pumps
// the returned end; datagrams go out from their own socket.
func ServeTunnel(policy *exitpolicy.Policy) (io.ReadWriteCloser, error) {
	return ServeTunnelWithOutbound(policy, "")
}

// ServeTunnelWithOutbound returns the exit side of a datagram tunnel stream,
// optionally forwarding outbound UDP datagrams through an upstream SOCKS5 proxy
// using CONNECT for DNS and UDP ASSOCIATE for other datagrams.
func ServeTunnelWithOutbound(policy *exitpolicy.Policy, outboundSOCKS5 string) (io.ReadWriteCloser, error) {
	routes, err := egress.Compile(nil, outboundSOCKS5)
	if err != nil {
		return nil, fmt.Errorf("udp: %w", err)
	}
	return ServeTunnelWithRoutes(policy, routes)
}

// ServeTunnelWithRoutes routes each datagram independently inside one stream.
func ServeTunnelWithRoutes(policy *exitpolicy.Policy, routes *egress.Router) (io.ReadWriteCloser, error) {
	inner, outer := net.Pipe()
	var wmu sync.Mutex
	e, err := newRoutedExit(policy, defaultResolver, routes, func(src mux.Addr, payload []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		writeTunnelFrame(inner, src, payload)
	})
	if err != nil {
		inner.Close()
		outer.Close()
		return nil, err
	}
	go func() {
		defer e.close()
		defer inner.Close()
		buf := make([]byte, 0x10000)
		for {
			a, payload, err := readTunnelFrame(inner, buf)
			if err == ErrBadPacket {
				continue
			}
			if err != nil {
				return
			}
			e.send(a, payload)
		}
	}()
	return &tunnelPipeConn{Conn: outer}, nil
}
