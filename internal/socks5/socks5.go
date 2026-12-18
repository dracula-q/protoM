// Package socks5 is protoM's local entry point: a minimal, local-only
// SOCKS5 server (RFC 1928) that bridges application connections into
// protoM streams.
//
// Scope, deliberately narrow:
//
//   - CONNECT and UDP ASSOCIATE; BIND is refused (0x07). Fragmented UDP
//     requests (FRAG != 0) are dropped, as RFC 1928 allows.
//   - No authentication by default (binds to localhost), or optional RFC 1929
//     username/password authentication when Username and Password are set.
//   - Domain names are sent through the tunnel and resolved at the
//     exit (remote DNS), which is the whole point of ATYP 0x03.
package socks5

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protom/internal/mux"
	"protom/internal/netx"
)

// Config configures the local SOCKS5 entry.
type Config struct {
	Listen string
	// Dial opens a protoM stream to the given address, carrying first, the
	// application's first data (empty unless FirstDataWait is set).
	Dial func(a mux.Addr, first []byte) (*mux.Stream, error)
	// FirstDataWait, if set, makes CONNECT optimistic: success is reported at
	// once, the application's first data is awaited this long and handed to
	// Dial, and the dial's outcome is not waited for. A failed dial then closes
	// the connection instead of returning a SOCKS5 error code. Zero waits for
	// the dial first and reports its error code.
	FirstDataWait time.Duration
	// UDP starts a datagram association for UDP ASSOCIATE. A nil UDP refuses
	// the command.
	UDP func(recv func(src mux.Addr, payload []byte)) (Association, error)
	// DropUDP filters outgoing datagrams, for example QUIC.
	DropUDP func(dst mux.Addr) bool
	// HandshakeTimeout bounds the SOCKS5 greeting and request
	// (default 30 s).
	HandshakeTimeout time.Duration
	// Username and Password, when both non-empty, enable RFC 1929
	// username/password authentication instead of no-auth.
	Username string
	Password string
	// OnTraffic, if set, receives application payload byte deltas (tx, rx)
	// forwarded through this SOCKS5 server.
	OnTraffic func(tx, rx int64)
	// ShouldBypass, if set, reports whether traffic to host (domain or IP
	// literal) should bypass the protoM tunnel and dial directly.
	ShouldBypass func(host string) bool
	// DirectDial, if set, dials bypassed TCP connections directly without the
	// protoM tunnel. If nil when ShouldBypass returns true, net.Dialer is used.
	DirectDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// DirectUDP, if set, opens direct UDP sockets for bypassed UDP ASSOCIATE
	// datagrams. If nil when ShouldBypass returns true, net.ListenUDP is used.
	DirectUDP func(ctx context.Context, network, addr string) (*net.UDPConn, error)
}

// Association is one datagram association.
type Association interface {
	Send(dst mux.Addr, payload []byte) error
	Close() error
}

// Server is the local SOCKS5 listener.
type Server struct {
	cfg     Config
	ln      net.Listener
	closeCh chan struct{}

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// New creates the server (call Listen before Serve).
func New(cfg Config) *Server {
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 30 * time.Second
	}
	return &Server{
		cfg:     cfg,
		closeCh: make(chan struct{}),
		conns:   make(map[net.Conn]struct{}),
	}
}

// Listen binds the configured address.
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

// Addr returns the bound address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts local connections until Close.
func (s *Server) Serve() error {
	for {
		conn, err := netx.Accept(s.ln)
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			conn.Close()
			return nil
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		go func() {
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				conn.Close()
			}()
			s.serveConn(conn)
		}()
	}
}

// Close stops the listener and the live local connections.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.closeCh)
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	if s.ln != nil {
		s.ln.Close()
	}
	for _, c := range conns {
		c.Close()
	}
	return nil
}

// serveConn runs one local connection through the SOCKS5 exchange.
func (s *Server) serveConn(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	// Greeting: VER NMETHODS METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	if hdr[0] != 5 || hdr[1] == 0 {
		return // not SOCKS5: close without a word
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	wantMethod := byte(0x00)
	if s.cfg.Username != "" {
		wantMethod = 0x02
	}
	offered := false
	for _, m := range methods {
		if m == wantMethod {
			offered = true
			break
		}
	}
	if !offered {
		conn.Write([]byte{5, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{5, wantMethod}); err != nil {
		return
	}
	if wantMethod == 0x02 && !s.authUserPass(conn) {
		return
	}

	// Request: VER CMD RSV ATYP ADDR PORT.
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if req[0] != 5 {
		return
	}
	var addr mux.Addr
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		addr = mux.Addr{ATYP: 1, Host: net.IP(b).String()}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		if l[0] == 0 {
			s.reply(conn, 0x01)
			return
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		addr = mux.Addr{ATYP: 3, Host: string(b)}
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		addr = mux.Addr{ATYP: 4, Host: net.IP(b).String()}
	default:
		s.reply(conn, 0x08) // address type not supported
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return
	}
	addr.Port = uint16(port[0])<<8 | uint16(port[1])

	if req[1] == 0x03 && s.cfg.UDP != nil {
		s.serveAssociate(conn, addr.Port)
		return
	}
	if req[1] != 0x01 { // CONNECT and, if configured, UDP ASSOCIATE
		s.reply(conn, 0x07)
		return
	}

	if s.shouldBypass(addr.Host) {
		s.connectDirect(conn, addr)
		return
	}

	if s.cfg.FirstDataWait > 0 {
		s.connectOptimistic(conn, addr)
		return
	}
	st, err := s.cfg.Dial(addr, nil)
	if err != nil {
		s.reply(conn, 0x01)
		return
	}
	if code := waitForConnect(st); code != 0 {
		s.reply(conn, code)
		return
	}
	if err := s.reply(conn, 0x00); err != nil {
		st.Reset()
		return
	}

	// Bridge established: no deadlines from here; the stream and the
	// local connection manage their own lifetimes.
	conn.SetDeadline(time.Time{})
	netx.Bridge(conn, nil, s.wrapStream(st), nil)
}

// maxFirstData bounds the first data gathered for an optimistic CONNECT.
const maxFirstData = 16 << 10

// connectOptimistic reports success before dialing, so the application's first
// data (a TLS ClientHello, typically) travels with the stream's OPEN instead of
// one round trip later. Protocols where the server speaks first just wait
// FirstDataWait longer.
func (s *Server) connectOptimistic(conn net.Conn, addr mux.Addr) {
	if err := s.reply(conn, 0x00); err != nil {
		return
	}
	buf := make([]byte, maxFirstData)
	conn.SetReadDeadline(time.Now().Add(s.cfg.FirstDataWait))
	n, err := conn.Read(buf)
	if err != nil && n == 0 {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			return // the application left
		}
	}
	conn.SetDeadline(time.Time{})
	st, err := s.cfg.Dial(addr, buf[:n])
	if err != nil {
		return
	}
	if waitForConnect(st) != 0 {
		return
	}
	if n > 0 && s.cfg.OnTraffic != nil {
		s.cfg.OnTraffic(int64(n), 0)
	}
	netx.Bridge(conn, nil, s.wrapStream(st), nil)
}

func (s *Server) wrapStream(st *mux.Stream) netx.TunnelStream {
	if s.cfg.OnTraffic == nil {
		return st
	}
	return &netx.CountingStream{TunnelStream: st, OnTraffic: s.cfg.OnTraffic}
}

func (s *Server) shouldBypass(host string) bool {
	return s.cfg.ShouldBypass != nil && host != "" && s.cfg.ShouldBypass(host)
}

func (s *Server) dialDirectTCP(addr mux.Addr) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.HandshakeTimeout)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-s.closeCh:
			cancel()
		case <-done:
		}
	}()
	target := net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port)))
	if s.cfg.DirectDial != nil {
		return s.cfg.DirectDial(ctx, "tcp", target)
	}
	d := net.Dialer{Timeout: s.cfg.HandshakeTimeout}
	return d.DialContext(ctx, "tcp", target)
}

func (s *Server) connectDirect(conn net.Conn, addr mux.Addr) {
	direct, err := s.dialDirectTCP(addr)
	if err != nil {
		s.reply(conn, directReplyCode(err))
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		direct.Close()
		return
	}
	s.conns[direct] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, direct)
		s.mu.Unlock()
		direct.Close()
	}()

	if err := s.reply(conn, 0x00); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})

	var st netx.TunnelStream = &directStream{conn: direct, dying: s.closeCh}
	if s.cfg.OnTraffic != nil {
		st = &netx.CountingStream{TunnelStream: st, OnTraffic: s.cfg.OnTraffic}
	}
	netx.Bridge(conn, nil, st, nil)
}

func directReplyCode(err error) byte {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return 0x04 // host unreachable
	}
	return 0x05 // connection refused / failed
}

type directStream struct {
	conn  net.Conn
	dying <-chan struct{}
}

func (d *directStream) Read(p []byte) (int, error)  { return d.conn.Read(p) }
func (d *directStream) Write(p []byte) (int, error) { return d.conn.Write(p) }
func (d *directStream) Close() error {
	if cw, ok := d.conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return d.conn.Close()
}
func (d *directStream) Reset()                     { _ = d.conn.Close() }
func (d *directStream) ConnDying() <-chan struct{} { return d.dying }

// authUserPass performs RFC 1929 username/password subnegotiation.
func (s *Server) authUserPass(conn net.Conn) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x01 {
		return false
	}
	user := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, user); err != nil {
		return false
	}
	var plen [1]byte
	if _, err := io.ReadFull(conn, plen[:]); err != nil {
		return false
	}
	pass := make([]byte, plen[0])
	if _, err := io.ReadFull(conn, pass); err != nil {
		return false
	}
	uOK := subtle.ConstantTimeCompare(user, []byte(s.cfg.Username)) == 1
	pOK := subtle.ConstantTimeCompare(pass, []byte(s.cfg.Password)) == 1
	if !uOK || !pOK {
		conn.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := conn.Write([]byte{0x01, 0x00})
	return err == nil
}

// reply sends a SOCKS5 response with a zero bound address.
func (s *Server) reply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

// waitForConnect reports a fixed category so target addresses never enter the log.
func waitForConnect(st *mux.Stream) byte {
	err := st.WaitReady()
	if err == nil {
		return 0
	}
	st.Reset()
	switch {
	case errors.Is(err, mux.ErrRefused):
		log.Print("SOCKS5 CONNECT: connection refused")
		return 0x05
	case errors.Is(err, mux.ErrUnreachable):
		log.Print("SOCKS5 CONNECT: host unreachable")
		return 0x04
	default:
		log.Print("SOCKS5 CONNECT: connection failed")
		return 0x01
	}
}

// serveAssociate runs UDP ASSOCIATE: a local UDP relay that lives as long as
// the TCP control connection.
func (s *Server) serveAssociate(conn net.Conn, requestedPort uint16) {
	localIP := conn.LocalAddr().(*net.TCPAddr).IP
	clientIP := conn.RemoteAddr().(*net.TCPAddr).IP
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		s.reply(conn, 0x01)
		return
	}
	defer relay.Close()

	var client atomic.Pointer[net.UDPAddr]
	assoc, err := s.cfg.UDP(func(src mux.Addr, payload []byte) {
		to := client.Load()
		if to == nil {
			return
		}
		if b, err := packUDP(src, payload); err == nil {
			relay.WriteToUDP(b, to)
		}
	})
	if err != nil {
		s.reply(conn, 0x01)
		return
	}
	defer assoc.Close()

	bound := relay.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1}
	if ip4 := bound.IP.To4(); ip4 != nil {
		reply = append(reply, ip4...)
	} else {
		reply[3] = 4
		reply = append(reply, bound.IP.To16()...)
	}
	reply = append(reply, byte(bound.Port>>8), byte(bound.Port))
	if _, err := conn.Write(reply); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})

	var (
		directMu    sync.Mutex
		directSock4 *net.UDPConn
		directSock6 *net.UDPConn
		directDone  bool
	)
	defer func() {
		directMu.Lock()
		directDone = true
		s4, s6 := directSock4, directSock6
		directSock4, directSock6 = nil, nil
		directMu.Unlock()
		if s4 != nil {
			_ = s4.Close()
		}
		if s6 != nil {
			_ = s6.Close()
		}
	}()
	getDirectUDP := func(is6 bool) (*net.UDPConn, error) {
		directMu.Lock()
		defer directMu.Unlock()
		if directDone {
			return nil, net.ErrClosed
		}
		if is6 {
			if directSock6 != nil {
				return directSock6, nil
			}
		} else {
			if directSock4 != nil {
				return directSock4, nil
			}
		}
		netName := "udp4"
		if is6 {
			netName = "udp6"
		}
		var (
			sock *net.UDPConn
			uerr error
		)
		if s.cfg.DirectUDP != nil {
			sock, uerr = s.cfg.DirectUDP(context.Background(), netName, "")
		} else {
			sock, uerr = net.ListenUDP(netName, nil)
		}
		if uerr != nil {
			return nil, uerr
		}
		if is6 {
			directSock6 = sock
		} else {
			directSock4 = sock
		}
		go func(u *net.UDPConn) {
			rbuf := make([]byte, 65535)
			for {
				rn, rfrom, rerr := u.ReadFromUDP(rbuf)
				if rerr != nil {
					return
				}
				to := client.Load()
				if to == nil {
					continue
				}
				if s.cfg.OnTraffic != nil && rn > 0 {
					s.cfg.OnTraffic(0, int64(rn))
				}
				srcAddr := udpAddrToMux(rfrom)
				if b, perr := packUDP(srcAddr, rbuf[:rn]); perr == nil {
					_, _ = relay.WriteToUDP(b, to)
				}
			}
		}(sock)
		return sock, nil
	}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !from.IP.Equal(clientIP) || (requestedPort != 0 && from.Port != int(requestedPort)) {
				continue
			}
			if pinned := client.Load(); pinned != nil && pinned.Port != from.Port {
				continue
			}
			dst, body, err := unpackUDP(buf[:n])
			if err != nil || dst.Port == 0 {
				continue
			}
			if s.cfg.DropUDP != nil && s.cfg.DropUDP(dst) {
				continue
			}
			// Only the first accepted packet may bind an unspecified client port.
			if client.Load() == nil {
				client.Store(from)
			}
			if s.shouldBypass(dst.Host) {
				target, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(dst.Host, strconv.Itoa(int(dst.Port))))
				if rerr != nil {
					continue
				}
				is6 := target.IP.To4() == nil
				sock, uerr := getDirectUDP(is6)
				if uerr != nil {
					continue
				}
				if wn, werr := sock.WriteToUDP(body, target); werr == nil && wn > 0 && s.cfg.OnTraffic != nil {
					s.cfg.OnTraffic(int64(wn), 0)
				}
				continue
			}
			assoc.Send(dst, body)
		}
	}()

	// RFC 1928: the association ends with its TCP connection.
	io.Copy(io.Discard, conn)
}

func udpAddrToMux(a *net.UDPAddr) mux.Addr {
	if ip4 := a.IP.To4(); ip4 != nil {
		return mux.Addr{ATYP: 1, Host: ip4.String(), Port: uint16(a.Port)}
	}
	return mux.Addr{ATYP: 4, Host: a.IP.To16().String(), Port: uint16(a.Port)}
}

// packUDP builds the RFC 1928 UDP request header around a datagram.
func packUDP(a mux.Addr, payload []byte) ([]byte, error) {
	b := make([]byte, 0, 22+len(payload))
	b = append(b, 0, 0, 0, a.ATYP)
	switch a.ATYP {
	case 1:
		ip := net.ParseIP(a.Host).To4()
		if ip == nil {
			return nil, mux.ErrBadAddr
		}
		b = append(b, ip...)
	case 3:
		if len(a.Host) == 0 || len(a.Host) > 255 {
			return nil, mux.ErrBadAddr
		}
		b = append(append(b, byte(len(a.Host))), a.Host...)
	case 4:
		ip := net.ParseIP(a.Host).To16()
		if ip == nil {
			return nil, mux.ErrBadAddr
		}
		b = append(b, ip...)
	default:
		return nil, mux.ErrBadAddr
	}
	b = append(b, byte(a.Port>>8), byte(a.Port))
	return append(b, payload...), nil
}

// unpackUDP parses a UDP request. Fragments are not supported.
func unpackUDP(b []byte) (mux.Addr, []byte, error) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return mux.Addr{}, nil, mux.ErrBadAddr
	}
	a := mux.Addr{ATYP: b[3]}
	b = b[4:]
	switch a.ATYP {
	case 1:
		if len(b) < 4 {
			return a, nil, mux.ErrBadAddr
		}
		a.Host = net.IP(b[:4]).String()
		b = b[4:]
	case 3:
		if len(b) < 1 || b[0] == 0 || len(b) < 1+int(b[0]) {
			return a, nil, mux.ErrBadAddr
		}
		a.Host = string(b[1 : 1+int(b[0])])
		b = b[1+int(b[0]):]
	case 4:
		if len(b) < 16 {
			return a, nil, mux.ErrBadAddr
		}
		a.Host = net.IP(b[:16]).String()
		b = b[16:]
	default:
		return a, nil, mux.ErrBadAddr
	}
	if len(b) < 2 {
		return a, nil, mux.ErrBadAddr
	}
	a.Port = uint16(b[0])<<8 | uint16(b[1])
	return a, b[2:], nil
}
