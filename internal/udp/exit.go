package udp

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"protom/internal/exitpolicy"
	"protom/internal/mux"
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

// exit sends an association's datagrams to their targets from one socket and
// passes replies back. Domains are resolved here, at the exit.
//
// Lock order: mu -> peersMu (peersMu is a leaf lock).
type exit struct {
	conn     *net.UDPConn
	policy   *exitpolicy.Policy
	resolve  Resolver
	toClient func(src mux.Addr, payload []byte)
	active   atomic.Int64 // Unix nanoseconds of the last activity

	mu       sync.Mutex
	resolved map[string]resolvedAddr
	waiting  map[string][][]byte // datagrams waiting for a name lookup in progress

	peersMu sync.Mutex
	peers   map[netip.AddrPort]struct{}

	done chan struct{}
}

type resolvedAddr struct {
	addr *net.UDPAddr
	at   time.Time
}

func newExit(policy *exitpolicy.Policy, resolve Resolver, toClient func(mux.Addr, []byte)) (*exit, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	e := &exit{
		conn: conn, policy: policy, resolve: resolve, toClient: toClient, done: make(chan struct{}),
		resolved: make(map[string]resolvedAddr),
		waiting:  make(map[string][][]byte),
		peers:    make(map[netip.AddrPort]struct{}),
	}
	e.touch()
	go e.readLoop()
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
		e.toClient(addrOfUDP(src), buf[:n])
	}
}

// send delivers one datagram to its target. It never blocks on a name lookup,
// because its caller may be the read loop of the port shared by all users. The
// worst case for a datagram is being lost, which is the usual fate of one.
func (e *exit) send(a mux.Addr, payload []byte) {
	e.touch()
	if a.ATYP != 3 {
		e.write(&net.UDPAddr{IP: net.ParseIP(a.Host), Port: int(a.Port)}, payload)
		return
	}
	key := a.String()
	e.mu.Lock()
	defer e.mu.Unlock()
	if r, ok := e.resolved[key]; ok && time.Since(r.at) < resolveTTL {
		e.write(r.addr, payload)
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
		go e.lookup(key)
	}
}

func (e *exit) lookup(key string) {
	u, err := e.resolve(key)
	e.mu.Lock()
	defer e.mu.Unlock()
	queue := e.waiting[key]
	delete(e.waiting, key)
	if err != nil {
		return
	}
	if len(e.resolved) >= maxResolved {
		clear(e.resolved)
	}
	e.resolved[key] = resolvedAddr{u, time.Now()}
	for _, p := range queue {
		e.write(u, p)
	}
}

func (e *exit) write(u *net.UDPAddr, payload []byte) {
	if u == nil || (e.policy != nil && !e.policy.AllowedIP(u.IP)) {
		return
	}
	e.rememberPeer(u)
	e.conn.WriteToUDP(payload, u)
}

func (e *exit) close() {
	e.conn.Close()
	<-e.done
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
	inner, outer := net.Pipe()
	var wmu sync.Mutex
	e, err := newExit(policy, defaultResolver, func(src mux.Addr, payload []byte) {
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
