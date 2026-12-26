package udp

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
)

const (
	defaultMaxSessions        = 256
	defaultMaxSessionsPerUser = 32
	defaultIdle               = 3 * time.Minute
)

// ErrTooManySessions is returned by Bind at the session limit.
var ErrTooManySessions = errors.New("udp: too many sessions")

// ServerConfig configures the UDP port.
type ServerConfig struct {
	Listen             string             // host:port or host:low-high
	Policy             *exitpolicy.Policy // required: which targets the exit may reach
	OutboundSOCKS5     string             // optional upstream SOCKS5 proxy for UDP ASSOCIATE egress
	Routes             *egress.Router     // compiled egress rules shared with TCP
	Resolve            Resolver           // default: the system resolver
	MaxSessions        int                // default 256
	MaxSessionsPerUser int                // default 32 (capped at MaxSessions)
	Idle               time.Duration      // a session is dropped after this silence, default 3 min
	// OnTraffic, if set, is called on authenticated UDP packets with wire byte
	// and data-packet deltas. Returning false immediately drops the session.
	OnTraffic func(owner [8]byte, uploadBytes, downloadBytes, rxPackets, txPackets int64) bool
}

// Server is the UDP port of a protoM server. It answers only packets that
// authenticate, so without keys the port looks closed.
//
// Lock order: Server.mu -> table.mu (via newReceiver). Never hold Server.mu
// across exit.close() or blocking socket I/O.
type Server struct {
	cfg     ServerConfig
	conns   []*net.UDPConn // one per port of the range
	low, hi uint16
	t       *table

	mu       sync.Mutex
	sessions map[[8]byte]*session
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup
}

type session struct {
	owner     [8]byte
	probePeer probePeer
	id        [8]byte
	send      *sender
	recv      *receiver
	exit      *exit
	peer      atomic.Pointer[peer] // where the client's last valid packet came from
}

// peer is a client address and the server socket it talks to.
type peer struct {
	addr *net.UDPAddr
	conn *net.UDPConn
}

// NewServer binds the UDP port and starts serving.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = defaultMaxSessions
	}
	if cfg.MaxSessionsPerUser <= 0 {
		cfg.MaxSessionsPerUser = defaultMaxSessionsPerUser
	}
	if cfg.MaxSessionsPerUser > cfg.MaxSessions {
		cfg.MaxSessionsPerUser = cfg.MaxSessions
	}
	if cfg.Idle <= 0 {
		cfg.Idle = defaultIdle
	}
	if cfg.Resolve == nil {
		cfg.Resolve = defaultResolver
	}
	if strings.TrimSpace(cfg.OutboundSOCKS5) != "" {
		if cfg.Routes != nil {
			return nil, errors.New("udp: outbound_socks5 already configured through routes")
		}
		routes, err := egress.Compile(nil, cfg.OutboundSOCKS5)
		if err != nil {
			return nil, fmt.Errorf("udp: %w", err)
		}
		cfg.Routes = routes
	}
	host, lo, hi, err := netx.SplitPortRange(cfg.Listen)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, t: newTable(), sessions: make(map[[8]byte]*session), done: make(chan struct{})}
	for port := lo; port <= hi; port++ {
		addr, err := net.ResolveUDPAddr("udp", netx.JoinPortRange(host, port, port))
		if err == nil {
			var conn *net.UDPConn
			if conn, err = net.ListenUDP("udp", addr); err == nil {
				s.conns = append(s.conns, conn)
				continue
			}
		}
		for _, c := range s.conns {
			c.Close()
		}
		return nil, err
	}
	first := s.conns[0].LocalAddr().(*net.UDPAddr).Port
	s.low, s.hi = uint16(first), uint16(first+hi-lo)
	s.wg.Add(len(s.conns) + 1)
	for _, c := range s.conns {
		go s.readLoop(c)
	}
	go s.janitor()
	return s, nil
}

// Ports returns the bound port range, which the client learns over TCP.
func (s *Server) Ports() (low, high uint16) { return s.low, s.hi }

// Sessions reports the live session count (diagnostics).
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func (s *Server) ownerSessionsLocked(owner [8]byte) int {
	n := 0
	for _, sess := range s.sessions {
		if sess.owner == owner {
			n++
		}
	}
	return n
}

// Bind registers a session whose keys were agreed over TCP.
func (s *Server) Bind(owner, id [8]byte, d *dialect.Dialect, keys handshake.UDPKeys) error {
	return s.BindWithRoutes(owner, id, d, keys, s.cfg.Routes)
}

// BindWithRoutes links an association to the authenticated user's DNS cache.
func (s *Server) BindWithRoutes(owner, id [8]byte, d *dialect.Dialect, keys handshake.UDPKeys, routes *egress.Router) error {
	s.mu.Lock()
	if s.closed || len(s.sessions) >= s.cfg.MaxSessions || s.ownerSessionsLocked(owner) >= s.cfg.MaxSessionsPerUser {
		s.mu.Unlock()
		return ErrTooManySessions
	}
	if _, dup := s.sessions[id]; dup {
		s.mu.Unlock()
		return ErrBadPacket
	}
	s.mu.Unlock()

	sess := &session{id: id, owner: owner}
	var err error
	if sess.send, err = newSender(d, keys.S2C); err != nil {
		return err
	}
	if sess.exit, err = newRoutedExit(s.cfg.Policy, s.cfg.Resolve, routes, func(src mux.Addr, payload []byte) { s.deliver(sess, src, payload) }); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.sessions) >= s.cfg.MaxSessions || s.ownerSessionsLocked(owner) >= s.cfg.MaxSessionsPerUser {
		go sess.exit.close()
		return ErrTooManySessions
	}
	if _, dup := s.sessions[id]; dup {
		go sess.exit.close()
		return ErrBadPacket
	}
	if sess.recv, err = newReceiver(s.t, keys.C2S, sess); err != nil {
		go sess.exit.close()
		return err
	}
	s.sessions[id] = sess
	return nil
}

// Unbind removes a single session by ID if still registered.
func (s *Server) Unbind(id [8]byte) {
	s.mu.Lock()
	sess := s.sessions[id]
	s.mu.Unlock()
	if sess != nil {
		s.remove(sess)
	}
}

// deliver sends a target's reply to the client's current address.
func (s *Server) deliver(sess *session, src mux.Addr, payload []byte) {
	p := sess.peer.Load()
	if p == nil {
		return
	}
	b, err := appendAddr(make([]byte, 0, 24+len(payload)), src)
	if err != nil {
		return
	}
	pkt := sess.send.seal(typeData, append(b, payload...))
	if s.cfg.OnTraffic != nil && !s.cfg.OnTraffic(sess.owner, 0, int64(len(pkt)), 0, 1) {
		go s.remove(sess)
		return
	}
	p.conn.WriteToUDP(pkt, p.addr)
}

func (s *Server) readLoop(conn *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, maxDatagram)
	maxPrefix := dialect.MaxUDPPrefix // sessions may have different dialects
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r, typ, payload := s.t.open(buf[:n], maxPrefix)
		if r == nil {
			continue // stranger, garbage or replay: silence
		}
		sess := r.owner.(*session)
		if s.cfg.OnTraffic != nil {
			var rxPkts int64
			if typ == typeData {
				rxPkts = 1
			}
			if !s.cfg.OnTraffic(sess.owner, int64(n), 0, rxPkts, 0) {
				s.remove(sess)
				continue
			}
		}
		// An authenticated packet moves the session to its source address and
		// to this port, which is what lets the client change ports on both
		// ends without a reconnect.
		sess.peer.Store(&peer{from, conn})
		sess.exit.touch()
		switch typ {
		case typeData:
			if a, body, err := splitAddr(payload); err == nil {
				sess.exit.send(a, body)
			}
		case typeSizeProbe:
			if reply := sess.sizeReply(payload, from.AddrPort()); reply != nil {
				if s.cfg.OnTraffic != nil && !s.cfg.OnTraffic(sess.owner, 0, int64(len(reply)), 0, 0) {
					s.remove(sess)
					continue
				}
				conn.WriteToUDP(reply, from)
			}
		case typePing:
			pong := sess.send.seal(typePong, nil)
			if s.cfg.OnTraffic != nil && !s.cfg.OnTraffic(sess.owner, 0, int64(len(pong)), 0, 0) {
				s.remove(sess)
				continue
			}
			conn.WriteToUDP(pong, from)
		case typeClose:
			s.remove(sess)
		}
	}
}

func (s *Server) remove(sess *session) {
	s.mu.Lock()
	cur, ok := s.sessions[sess.id]
	if ok && cur == sess {
		delete(s.sessions, sess.id)
	}
	s.mu.Unlock()
	if ok && cur == sess {
		sess.recv.remove()
		go sess.exit.close()
	}
}

// RevokeUser drops all direct associations registered by this user, including
// associations whose original TCP connection has rotated away.
func (s *Server) RevokeUser(owner [8]byte) {
	s.mu.Lock()
	var revoked []*session
	for _, sess := range s.sessions {
		if sess.owner == owner {
			revoked = append(revoked, sess)
		}
	}
	s.mu.Unlock()
	for _, sess := range revoked {
		s.remove(sess)
	}
}

func (s *Server) janitor() {
	defer s.wg.Done()
	tick := time.NewTicker(max(s.cfg.Idle/4, time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tick.C:
		}
		s.mu.Lock()
		var stale []*session
		for _, sess := range s.sessions {
			if sess.exit.idleFor() > s.cfg.Idle {
				stale = append(stale, sess)
			}
		}
		s.mu.Unlock()
		for _, sess := range stale {
			s.remove(sess)
		}
	}
}

// Close stops the port and drops every session.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	sessions := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()
	close(s.done)
	for _, c := range s.conns {
		c.Close()
	}
	s.wg.Wait()
	for _, sess := range sessions {
		s.remove(sess)
	}
	return nil
}
