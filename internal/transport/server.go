// Package transport drives protoM over TCP: the server side (accept,
// handshake, stranger handling, stream serving) and the client side (a
// small connection pool that spreads streams across connections and
// rotates them).
//
// Stranger handling is uniform by construction: any connection whose
// first flight does not authenticate (garbage, wrong PSK, replay, stale
// timestamp, version mismatch) gets the same treatment, identically for
// every failure cause. The server sends nothing and keeps reading and
// discarding, with no byte limit, until the peer closes or until a timeout
// sampled per connection, and then closes with a FIN. A prober therefore
// measures neither a byte threshold nor a constant time.
package transport

import (
	"container/list"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"protom/internal/dialect"
	"protom/internal/exitpolicy"
	"protom/internal/handshake"
	"protom/internal/mux"
	"protom/internal/netx"
	"protom/internal/udp"
)

const (
	// readChunk is the size of the server's read buffer per connection.
	readChunk = 4096

	// defaultMaxPending caps unauthenticated connections.
	defaultMaxPending = 1024

	// closeGraceMin/Max bound how long the server keeps discarding input
	// after its FIN, so that closing with unread data does not send a RST.
	closeGraceMin = time.Second
	closeGraceMax = 3 * time.Second

	flightWriteTimeout = 15 * time.Second
)

// Version is the protoM release.
const Version = "1.0"

// ServerConfig configures a protoM TCP server.
type ServerConfig struct {
	Users          []handshake.User
	DialectSecret  [32]byte
	Epoch          string
	Listen         string // host:port or host:low-high
	MaxConns       int    // concurrent authenticated connections, default 256
	MaxPending     int    // concurrent unauthenticated connections, default 1024
	ReplayFile     string // replay cache file; empty keeps it in memory only
	UDPListen      string // UDP host:port or host:low-high; empty disables it
	EpochDays      int    // change the dialect by itself every this many days; 0 = never
	NoShield       bool   // open connections with plain noise, see dialect.WithoutShield
	AllowPrivate   bool   // let users reach this server's loopback and private networks
	DialTimeout    time.Duration
	RotBytes       int // rotation overrides; 0 = dialect-derived
	RotSec         int
	RotStreams     int
	IdleJunkSec    int
	GoAwayGraceSec int

	// StrangerMin and StrangerMax override the dialect's bounds on how long
	// an unauthenticated connection is kept open; zero = dialect-derived.
	StrangerMin time.Duration
	StrangerMax time.Duration
}

type serverState uint8

const (
	stateRunning serverState = iota
	stateDraining
	stateClosed
)

// Server accepts protoM connections.
//
// Lock order: Server.mu must not be held while calling into mux.Conn,
// replayCache, udp.Server, or blocking socket I/O (collect targets under mu,
// release mu, then close/revoke).
type Server struct {
	cfg    ServerConfig
	d      *dialect.Dialect // the dialect in force at start
	src    *dialectSource
	policy *exitpolicy.Policy
	lns    []net.Listener // one per port of the range
	replay *replayCache
	udp    *udp.Server

	mu       sync.Mutex
	state    serverState
	closedCh chan struct{}
	conns    map[*serverConn]struct{}
	pending  *list.List // unauthenticated connections, oldest first
	nConns   int        // authenticated connections
	accepts  atomic.Int64
}

type serverConn struct {
	c        net.Conn
	sess     *mux.Conn
	pendEl   *list.Element // nil once authenticated or evicted
	admitted bool
	user     handshake.User
	revoked  bool
}

// NewServer derives the dialect and prepares the listener state.
func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.Users) == 0 {
		return nil, errors.New("transport: no users configured")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = defaultMaxPending
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	replay, err := newReplayCache(replayMaxEntries, cfg.ReplayFile)
	if err != nil {
		return nil, err
	}
	src := newDialectSource(cfg.DialectSecret, cfg.Epoch, cfg.EpochDays, cfg.NoShield)
	cfg.Users = slices.Clone(cfg.Users)
	return &Server{
		cfg:      cfg,
		d:        src.current(time.Now()),
		src:      src,
		policy:   exitpolicy.New(cfg.AllowPrivate),
		replay:   replay,
		closedCh: make(chan struct{}),
		conns:    make(map[*serverConn]struct{}),
		pending:  list.New(),
	}, nil
}

// Listen binds the configured address or port range. Close stops the server.
func (s *Server) Listen() error {
	host, lo, hi, err := netx.SplitPortRange(s.cfg.Listen)
	if err != nil {
		s.replay.Close()
		return err
	}
	closeAll := func() {
		for _, ln := range s.lns {
			ln.Close()
		}
		s.lns = nil
		s.replay.Close()
	}
	for port := lo; port <= hi; port++ {
		ln, err := net.Listen("tcp", netx.JoinPortRange(host, port, port))
		if err != nil {
			closeAll()
			return err
		}
		s.lns = append(s.lns, ln)
	}
	if s.cfg.UDPListen != "" {
		s.udp, err = udp.NewServer(udp.ServerConfig{Listen: s.cfg.UDPListen, Policy: s.policy})
		if err != nil {
			closeAll()
			return err
		}
	}
	return nil
}

// UDPPorts returns the bound UDP port range, or zeros if UDP is off.
func (s *Server) UDPPorts() (low, high uint16) {
	if s.udp == nil {
		return 0, 0
	}
	return s.udp.Ports()
}

// Addr returns the first bound address (after Listen).
func (s *Server) Addr() net.Addr { return s.lns[0].Addr() }

// Accepts reports how many TCP connections were accepted (diagnostics).
func (s *Server) Accepts() int64 { return s.accepts.Load() }

// ServerStatus is a snapshot of runtime counters for diagnostics.
type ServerStatus struct {
	Conns       int
	Pending     int
	UDPSessions int
	Users       int
	Accepts     int64
}

// Status returns a snapshot of the server's runtime counters.
func (s *Server) Status() ServerStatus {
	s.mu.Lock()
	st := ServerStatus{
		Conns:   s.nConns,
		Pending: s.pending.Len(),
		Users:   len(s.cfg.Users),
		Accepts: s.accepts.Load(),
	}
	udpSrv := s.udp
	s.mu.Unlock()
	if udpSrv != nil {
		st.UDPSessions = udpSrv.Sessions()
	}
	return st
}

// Serve accepts connections on every port until Close. Each connection is
// handled in its own goroutine.
func (s *Server) Serve() error {
	errs := make(chan error, len(s.lns))
	for _, ln := range s.lns {
		go func() { errs <- s.serveListener(ln) }()
	}
	var first error
	for range s.lns {
		if err := <-errs; err != nil && first == nil {
			first = err
			s.Close()
		}
	}
	return first
}

func (s *Server) serveListener(ln net.Listener) error {
	for {
		conn, err := netx.Accept(ln)
		if err != nil {
			s.mu.Lock()
			stopping := s.state != stateRunning
			s.mu.Unlock()
			if stopping {
				return nil
			}
			return err
		}
		s.accepts.Add(1)
		sc := &serverConn{c: conn}
		// The deadline is set before the connection can be evicted, so an
		// eviction's earlier deadline is never overwritten.
		conn.SetReadDeadline(time.Now().Add(s.strangerWait()))
		s.mu.Lock()
		if s.state != stateRunning {
			s.mu.Unlock()
			conn.Close()
			return nil
		}
		s.conns[sc] = struct{}{}
		s.addPendingLocked(sc)
		s.mu.Unlock()

		go func() {
			defer s.forget(sc)
			s.serveConn(sc)
		}()
	}
}

// Shutdown stops accepting new connections, sends GOAWAY to active sessions,
// waits up to grace for them to drain, and then force-closes anything left.
// A concurrent Close aborts the wait immediately.
func (s *Server) Shutdown(grace time.Duration) error {
	if grace <= 0 {
		return s.Close()
	}
	s.mu.Lock()
	if s.state != stateRunning {
		s.mu.Unlock()
		<-s.closedCh
		return nil
	}
	s.state = stateDraining
	var sessions []*mux.Conn
	var pending []net.Conn
	for sc := range s.conns {
		if sc.sess != nil {
			sessions = append(sessions, sc.sess)
		} else {
			pending = append(pending, sc.c)
		}
	}
	s.mu.Unlock()

	for _, ln := range s.lns {
		ln.Close()
	}
	for _, c := range pending {
		c.Close()
	}
	for _, mc := range sessions {
		mc.GoAway(mux.GoAwayIdle)
	}
	deadline := time.NewTimer(grace)
	defer deadline.Stop()
	for _, mc := range sessions {
		select {
		case <-mc.Dying():
		case <-s.closedCh:
			return nil
		case <-deadline.C:
			return s.Close()
		}
	}
	return s.Close()
}

// Close stops accepting and tears down live connections.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		return nil
	}
	s.state = stateClosed
	close(s.closedCh)
	defer s.replay.Close()
	if s.udp != nil {
		defer s.udp.Close()
	}
	closers := make([]io.Closer, 0, len(s.conns))
	for sc := range s.conns {
		if sc.sess != nil {
			closers = append(closers, sc.sess)
		} else {
			closers = append(closers, sc.c)
		}
	}
	s.mu.Unlock()
	for _, ln := range s.lns {
		ln.Close()
	}
	for _, c := range closers {
		c.Close()
	}
	return nil
}

// ReplaceUsers applies a fully validated list. UDP associations can outlive the
// TCP connection that registered them, so revoke them by user as well.
func (s *Server) ReplaceUsers(users []handshake.User) {
	active := make(map[handshake.User]bool, len(users))
	for _, u := range users {
		active[u] = true
	}
	s.mu.Lock()
	if s.udp != nil {
		for _, u := range s.cfg.Users {
			if !active[u] {
				s.udp.RevokeUser(u.ID)
			}
		}
	}
	s.cfg.Users = slices.Clone(users)
	var revoked []net.Conn
	for sc := range s.conns {
		if sc.admitted && !active[sc.user] {
			sc.revoked = true
			revoked = append(revoked, sc.c)
		}
	}
	s.mu.Unlock()
	for _, c := range revoked {
		c.Close()
	}
}

// addPendingLocked tracks an unauthenticated connection. At the limit, the
// oldest one is evicted: it times out now, through the same quiet path as
// any other stranger. New connections always get in, so a flood of silent
// connections cannot lock out a client whose handshake takes one round trip.
func (s *Server) addPendingLocked(sc *serverConn) {
	for s.pending.Len() >= s.cfg.MaxPending {
		oldest := s.pending.Remove(s.pending.Front()).(*serverConn)
		oldest.pendEl = nil
		oldest.c.SetReadDeadline(time.Now())
	}
	sc.pendEl = s.pending.PushBack(sc)
}

// admit moves an authenticated connection out of the pending set. It reports
// false at MaxConns; the connection then stays a stranger, because any answer
// would distinguish a full server from an idle one.
func (s *Server) admit(sc *serverConn, user handshake.User) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateRunning || s.nConns >= s.cfg.MaxConns || !slices.Contains(s.cfg.Users, user) {
		return false
	}
	s.nConns++
	sc.admitted = true
	sc.user = user
	if sc.pendEl != nil {
		s.pending.Remove(sc.pendEl)
		sc.pendEl = nil
	}
	return true
}

func (s *Server) forget(sc *serverConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, sc)
	if sc.pendEl != nil {
		s.pending.Remove(sc.pendEl)
		sc.pendEl = nil
	}
	if sc.admitted {
		s.nConns--
	}
}

// strangerWait samples how long a connection may stay unauthenticated.
func (s *Server) strangerWait() time.Duration {
	lo, hi := s.cfg.StrangerMin, s.cfg.StrangerMax
	if lo <= 0 || hi < lo {
		d := s.src.current(time.Now())
		lo = time.Duration(d.StrangerSec.Lo) * time.Second
		hi = time.Duration(d.StrangerSec.Hi) * time.Second
	}
	return randDuration(lo, hi)
}

// randDuration returns a uniform duration in [lo, hi].
func randDuration(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)+1))
	if err != nil {
		return hi
	}
	return lo + time.Duration(n.Int64())
}

// serveConn runs one connection: read the first flight until it
// authenticates, then serve streams. Whatever fails, and whenever, the peer
// sees the same thing: silence while the server reads, then a FIN.
func (s *Server) serveConn(sc *serverConn) {
	conn := sc.c
	defer conn.Close()

	// Near an automatic epoch change two dialects are valid, so a client whose
	// clock is on the other side of the boundary still gets in.
	type attempt struct {
		d *dialect.Dialect
		f *handshake.ServerFlight
	}
	s.mu.Lock()
	users := s.cfg.Users
	s.mu.Unlock()
	var attempts []attempt
	for _, d := range s.src.acceptable(time.Now()) {
		attempts = append(attempts, attempt{d, handshake.NewServerFlight(d, users, s.replay.isReplay, rand.Reader)})
	}
	var d *dialect.Dialect
	buf := make([]byte, readChunk)
	var result *handshake.ServerResult

	for result == nil {
		n, err := conn.Read(buf)
		if n > 0 {
			live := attempts[:0]
			for _, a := range attempts {
				r, ferr := a.f.Feed(buf[:n])
				switch {
				case ferr == nil:
					// At the limit the connection stays a stranger.
					if s.admit(sc, r.User) {
						result, d = r, a.d
					}
				case errors.Is(ferr, handshake.ErrIncomplete):
					live = append(live, a)
				}
				if ferr == nil {
					live = live[:0]
					break
				}
			}
			attempts = live
		}
		if result != nil {
			break
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				closeQuietly(conn)
			}
			return
		}
	}

	// The session takes over the connection.
	conn.SetReadDeadline(time.Time{})

	// A peer that does not read its flight must not hold this slot forever.
	conn.SetWriteDeadline(time.Now().Add(flightWriteTimeout))
	if _, err := conn.Write(result.Wire); err != nil {
		return
	}
	conn.SetWriteDeadline(time.Time{})

	w, err := result.Session.WriterS2C(d)
	if err != nil {
		return
	}
	r, err := result.Session.ReaderC2S(d)
	if err != nil {
		return
	}
	p := muxParams(result.Session.ConnParams)
	opt := mux.Options{
		DialContext: s.exitDialContext,
		UDPBind: func(id [8]byte) (uint16, uint16, error) {
			if s.udp == nil {
				return 0, 0, errors.New("transport: UDP is off")
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if sc.revoked || s.state != stateRunning {
				return 0, 0, net.ErrClosed
			}
			if err := s.udp.Bind(sc.user.ID, id, d, result.Session.UDPKeys(id)); err != nil {
				return 0, 0, err
			}
			lo, hi := s.udp.Ports()
			return lo, hi, nil
		},
		RotBytes:       s.cfg.RotBytes,
		RotSec:         s.cfg.RotSec,
		RotStreams:     s.cfg.RotStreams,
		IdleJunkSec:    s.cfg.IdleJunkSec,
		GoAwayGraceSec: s.cfg.GoAwayGraceSec,
		DialTimeout:    s.cfg.DialTimeout,
	}
	mc := mux.New(mux.Server, withLeftover(conn, result.Leftover), w, r, p, opt)
	// Publish and start together: Close must never see a session that has
	// not started, and no session may start after Close.
	s.mu.Lock()
	if s.state != stateRunning || sc.revoked {
		s.mu.Unlock()
		return
	}
	sc.sess = mc
	mc.Start()
	s.mu.Unlock()
	<-mc.Dying()
}

// exitDialContext connects a stream target, canceling promptly with ctx.
func (s *Server) exitDialContext(ctx context.Context, a mux.Addr) (io.ReadWriteCloser, error) {
	if udp.IsTunnelAddr(a) {
		return udp.ServeTunnel(s.policy)
	}
	if IsCheckAddr(a) {
		return serveCheck(), nil
	}
	dialer := net.Dialer{Timeout: s.cfg.DialTimeout, Control: s.policy.Control}
	conn, err := dialer.DialContext(ctx, "tcp", a.String())
	if err == nil {
		return conn, nil
	}
	if errors.Is(err, exitpolicy.ErrBlocked) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, &dialError{reason: mux.FailRefused, err: err}
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return nil, &dialError{reason: mux.FailUnreachable, err: err}
	}
	return nil, err
}

type dialError struct {
	reason byte
	err    error
}

func (e *dialError) Error() string    { return e.err.Error() }
func (e *dialError) Unwrap() error    { return e.err }
func (e *dialError) FailReason() byte { return e.reason }

// muxParams converts per-connection dialect parameters for the mux.
func muxParams(cp *dialect.ConnParams) mux.Params {
	return mux.Params{
		RotBytes:    cp.RotBytes,
		RotSec:      cp.RotSec,
		RotStreams:  cp.RotStreams,
		HoldMs:      cp.HoldMs,
		IdleJunkSec: cp.IdleJunkSec,
		Window:      cp.Window,
		CreditBatch: cp.CreditBatch,
		BulkFlush:   cp.BulkFlush,
		WriteBatch:  [2]int{cp.WriteBatchLo, cp.WriteBatchHi},
	}
}

// closeQuietly sends a FIN and keeps discarding input for a moment. Closing a
// socket with unread data would send a RST, which a prober could use to
// detect how much the server has read.
func closeQuietly(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	tc.CloseWrite()
	conn.SetReadDeadline(time.Now().Add(randDuration(closeGraceMin, closeGraceMax)))
	io.Copy(io.Discard, conn)
}

// leftoverConn serves bytes that arrived with the handshake flight before
// reading from the socket: they already belong to the session.
type leftoverConn struct {
	net.Conn
	pending []byte
}

func (c *leftoverConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite keeps half-close available through the wrapper, for the session's
// graceful close.
func (c *leftoverConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func withLeftover(conn net.Conn, leftover []byte) net.Conn {
	if len(leftover) == 0 {
		return conn
	}
	return &leftoverConn{Conn: conn, pending: leftover}
}
