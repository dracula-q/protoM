// Package relay is the entry node: a blind forwarder to one exit server.
//
// It holds no keys and parses nothing. It sees only ciphertext and the exit's
// address, and it adds no reaction of its own: a prober gets exactly what the
// exit would answer. The exit is fixed by the operator, so a relay cannot be used
// as an open proxy.
package relay

import (
	"container/list"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dracula-q/protoM/internal/netx"
)

const (
	defaultMaxConns    = 1024
	defaultDialTimeout = 10 * time.Second
	// defaultIdleTimeout must exceed the longest silent wait of the exit for an
	// unauthenticated connection (dialect StrangerSec, at most 900 s), so that a
	// prober always sees the exit's own randomized close, never the relay's.
	defaultIdleTimeout = 30 * time.Minute
	// defaultEvictIdleAfter is the minimum silence before a connection that has
	// moved at least 1 byte becomes eligible for LRU eviction when MaxConns is
	// full. Active transfers stay protected while 1-byte flooders are evicted.
	defaultEvictIdleAfter = 15 * time.Second
	defaultUDPIdle        = 3 * time.Minute
	defaultMaxUDPSessions = 1024
	udpBufSize            = 65507
)

// Config configures a relay.
type Config struct {
	Listen         string
	To             string        // exit server, host:port
	MaxConns       int           // concurrent forwarded TCP sessions, default 1024
	MaxConnsPerIP  int           // optional per-source-IP TCP session limit (0 disables)
	DialTimeout    time.Duration // default 10 s
	IdleTimeout    time.Duration // drop silent TCP connections after this, default 30 m
	EvictIdleAfter time.Duration // idle grace before LRU eviction at MaxConns, default 15 s

	// Optional blind UDP forwarding to the exit's UDP address.
	UDPListen      string        // UDP host:port (empty disables UDP forwarding)
	UDPTo          string        // exit UDP host:port (required when UDPListen is set)
	UDPIdle        time.Duration // default 3 m
	MaxUDPSessions int           // default 1024
}

// Relay forwards connections.
//
// Lock order: mu (TCP sessions) and udpMu (UDP sessions) are independent and
// must never be held simultaneously.
type Relay struct {
	cfg       Config
	ln        net.Listener
	udpConn   *net.UDPConn
	udpTo     *net.UDPAddr
	startedAt time.Time
	ctx       context.Context
	cancel    context.CancelFunc

	mu       sync.Mutex
	closed   bool
	done     chan struct{}
	sessions map[*tcpSession]struct{}
	perIP    map[netip.Addr]int
	order    *list.List // oldest sessions first, for evicting silent floods

	udpMu       sync.Mutex
	udpSessions map[netip.AddrPort]*udpSession
	udpWG       sync.WaitGroup

	// dialContext connects to the configured exit; tests may replace it before
	// Serve starts.
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	connsOK           atomic.Int64
	connsRejected     atomic.Int64
	connsError        atomic.Int64
	bytesClientToExit atomic.Int64
	bytesExitToClient atomic.Int64
	udpPacketsTX      atomic.Int64
	udpPacketsRX      atomic.Int64
}

// Stats is a point-in-time snapshot of relay counters for metrics/diagnostics.
type Stats struct {
	UptimeSeconds     float64
	ActiveConns       int64
	ActiveUDPSessions int64
	ConnsOK           int64
	ConnsRejected     int64
	ConnsError        int64
	BytesClientToExit int64
	BytesExitToClient int64
	UDPPacketsTX      int64
	UDPPacketsRX      int64
}

type tcpSession struct {
	client     net.Conn
	clientIP   netip.Addr
	hasIP      bool
	dialCtx    context.Context
	dialCancel context.CancelFunc
	upstream   atomic.Pointer[net.Conn]
	el         *list.Element
	lastActive atomic.Int64 // Unix nanoseconds
	movedBytes atomic.Int64
}

func (s *tcpSession) closeBoth() {
	if s.dialCancel != nil {
		s.dialCancel()
	}
	s.client.Close()
	if u := s.upstream.Load(); u != nil {
		(*u).Close()
	}
}

type udpSession struct {
	client     *net.UDPAddr
	upstream   *net.UDPConn
	lastActive atomic.Int64
}

// New binds the listener (and optional UDP socket).
func New(cfg Config) (*Relay, error) {
	if cfg.To == "" {
		return nil, errors.New("relay: no exit server")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = defaultMaxConns
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.EvictIdleAfter <= 0 {
		cfg.EvictIdleAfter = defaultEvictIdleAfter
	}
	if cfg.UDPIdle <= 0 {
		cfg.UDPIdle = defaultUDPIdle
	}
	if cfg.MaxUDPSessions <= 0 {
		cfg.MaxUDPSessions = defaultMaxUDPSessions
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Relay{
		cfg:         cfg,
		ln:          ln,
		startedAt:   time.Now(),
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		sessions:    make(map[*tcpSession]struct{}),
		perIP:       make(map[netip.Addr]int),
		order:       list.New(),
		udpSessions: make(map[netip.AddrPort]*udpSession),
	}
	dialer := &net.Dialer{Timeout: cfg.DialTimeout}
	r.dialContext = dialer.DialContext
	if cfg.UDPListen != "" {
		if cfg.UDPTo == "" {
			ln.Close()
			return nil, errors.New("relay: udp-to is required when udp-listen is set")
		}
		laddr, err := net.ResolveUDPAddr("udp", cfg.UDPListen)
		if err != nil {
			ln.Close()
			return nil, err
		}
		raddr, err := net.ResolveUDPAddr("udp", cfg.UDPTo)
		if err != nil {
			ln.Close()
			return nil, err
		}
		uc, err := net.ListenUDP("udp", laddr)
		if err != nil {
			ln.Close()
			return nil, err
		}
		r.udpConn = uc
		r.udpTo = raddr
	}
	return r, nil
}

// Addr returns the bound TCP address.
func (r *Relay) Addr() net.Addr { return r.ln.Addr() }

// UDPAddr returns the bound UDP address, or nil if UDP forwarding is disabled.
func (r *Relay) UDPAddr() net.Addr {
	if r.udpConn == nil {
		return nil
	}
	return r.udpConn.LocalAddr()
}

// Stats returns a snapshot of the relay's runtime metrics.
//
// Counters account for completed operations only: they are monotonic and are
// published after the corresponding network call returns, so bytes or packets
// that were never delivered are not counted. TCP byte counters add the exact
// number of bytes written, including a partial write that reports an error.
// Stats holds no lock across network I/O, so a slow or stuck peer can never
// delay scrapes; fields are read independently and may reflect slightly
// different instants.
func (r *Relay) Stats() Stats {
	r.mu.Lock()
	activeConns := int64(len(r.sessions))
	r.mu.Unlock()

	r.udpMu.Lock()
	activeUDP := int64(len(r.udpSessions))
	r.udpMu.Unlock()

	return Stats{
		UptimeSeconds:     time.Since(r.startedAt).Seconds(),
		ActiveConns:       activeConns,
		ActiveUDPSessions: activeUDP,
		ConnsOK:           r.connsOK.Load(),
		ConnsRejected:     r.connsRejected.Load(),
		ConnsError:        r.connsError.Load(),
		BytesClientToExit: r.bytesClientToExit.Load(),
		BytesExitToClient: r.bytesExitToClient.Load(),
		UDPPacketsTX:      r.udpPacketsTX.Load(),
		UDPPacketsRX:      r.udpPacketsRX.Load(),
	}
}

// Serve forwards connections until Close.
func (r *Relay) Serve() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	go r.reapIdleTCP()
	if r.udpConn != nil {
		r.udpWG.Add(2)
		go r.serveUDP()
		go r.reapIdleUDP()
	}
	r.mu.Unlock()
	for {
		c, err := netx.Accept(r.ln)
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return nil
			}
			_ = r.Close()
			return err
		}
		s := r.track(c)
		if s == nil {
			c.Close()
			continue
		}
		go r.forward(s)
	}
}

func remoteIP(a net.Addr) (netip.Addr, bool) {
	if ta, ok := a.(*net.TCPAddr); ok {
		if ip, ok := netip.AddrFromSlice(ta.IP); ok {
			return ip.Unmap().WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// pickVictimLocked chooses a session to evict. If onlyIP is valid, only
// sessions belonging to that source IP are considered. Zero-byte sessions are
// evicted first (oldest first); otherwise the least-recently-active session
// idle for at least EvictIdleAfter is chosen.
func (r *Relay) pickVictimLocked(now int64, onlyIP netip.Addr, filterIP bool) *tcpSession {
	for el := r.order.Front(); el != nil; el = el.Next() {
		cand := el.Value.(*tcpSession)
		if filterIP && (!cand.hasIP || cand.clientIP != onlyIP) {
			continue
		}
		if cand.movedBytes.Load() == 0 {
			return cand
		}
	}
	cutoff := now - r.cfg.EvictIdleAfter.Nanoseconds()
	var oldest *tcpSession
	var oldestTS int64
	for el := r.order.Front(); el != nil; el = el.Next() {
		cand := el.Value.(*tcpSession)
		if filterIP && (!cand.hasIP || cand.clientIP != onlyIP) {
			continue
		}
		ts := cand.lastActive.Load()
		if ts <= cutoff && (oldest == nil || ts < oldestTS) {
			oldest, oldestTS = cand, ts
		}
	}
	return oldest
}

// track admits one forwarded TCP session. When a per-IP cap or global MaxConns
// is reached, it evicts the oldest zero-byte session or, failing that, the
// least-recently-active session idle past EvictIdleAfter.
func (r *Relay) track(c net.Conn) *tcpSession {
	ip, hasIP := remoteIP(c.RemoteAddr())
	now := time.Now().UnixNano()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	if r.cfg.MaxConnsPerIP > 0 && hasIP && r.perIP[ip] >= r.cfg.MaxConnsPerIP {
		victim := r.pickVictimLocked(now, ip, true)
		if victim == nil {
			r.connsRejected.Add(1)
			return nil
		}
		r.removeLocked(victim)
		go victim.closeBoth()
	}
	if len(r.sessions) >= r.cfg.MaxConns {
		victim := r.pickVictimLocked(now, netip.Addr{}, false)
		if victim == nil {
			r.connsRejected.Add(1)
			return nil
		}
		r.removeLocked(victim)
		go victim.closeBoth()
	}
	dialCtx, dialCancel := context.WithCancel(r.ctx)
	s := &tcpSession{
		client:     c,
		clientIP:   ip,
		hasIP:      hasIP,
		dialCtx:    dialCtx,
		dialCancel: dialCancel,
	}
	s.lastActive.Store(now)
	s.el = r.order.PushBack(s)
	r.sessions[s] = struct{}{}
	if hasIP {
		r.perIP[ip]++
	}
	return s
}

func (r *Relay) removeLocked(s *tcpSession) {
	if _, ok := r.sessions[s]; !ok {
		return
	}
	delete(r.sessions, s)
	if s.hasIP {
		if n := r.perIP[s.clientIP] - 1; n <= 0 {
			delete(r.perIP, s.clientIP)
		} else {
			r.perIP[s.clientIP] = n
		}
	}
	if s.el != nil {
		r.order.Remove(s.el)
		s.el = nil
	}
}

func (r *Relay) untrack(s *tcpSession) {
	r.mu.Lock()
	r.removeLocked(s)
	r.mu.Unlock()
}

func (r *Relay) reapIdleTCP() {
	interval := min(max(r.cfg.IdleTimeout/4, 100*time.Millisecond), 30*time.Second)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-tick.C:
		}
		cutoff := time.Now().Add(-r.cfg.IdleTimeout).UnixNano()
		r.mu.Lock()
		var stale []*tcpSession
		for s := range r.sessions {
			if s.lastActive.Load() < cutoff {
				stale = append(stale, s)
			}
		}
		for _, s := range stale {
			r.removeLocked(s)
		}
		r.mu.Unlock()
		for _, s := range stale {
			s.closeBoth()
		}
	}
}

func (r *Relay) forward(s *tcpSession) {
	defer r.untrack(s)
	defer s.closeBoth()

	u, err := r.dialContext(s.dialCtx, "tcp", r.cfg.To)
	if err != nil {
		r.connsError.Add(1)
		return
	}
	s.upstream.Store(&u)
	r.mu.Lock()
	_, alive := r.sessions[s]
	r.mu.Unlock()
	if !alive {
		return
	}
	r.connsOK.Add(1)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pipeStream(s, u, s.client, &r.bytesClientToExit)
	}()
	go func() {
		defer wg.Done()
		pipeStream(s, s.client, u, &r.bytesExitToClient)
	}()
	wg.Wait()
}

// pipeStream copies src to dst and accounts for the exact number of bytes
// accepted by dst after each Write returns, including a partial write that
// reports an error. Accounting never holds a lock across network I/O and
// publishes a completed write only after it returns.
func pipeStream(s *tcpSession, dst, src net.Conn, counter *atomic.Int64) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			s.lastActive.Store(time.Now().UnixNano())
			s.movedBytes.Add(int64(n))
			nw, werr := dst.Write(buf[:n])
			if nw > 0 {
				counter.Add(int64(nw))
			}
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	// Half-close travels through, which the session's graceful close needs.
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		dst.Close()
	}
}

// ---- blind UDP forwarding ----

func (r *Relay) serveUDP() {
	defer r.udpWG.Done()
	buf := make([]byte, udpBufSize)
	for {
		n, from, err := r.udpConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-r.done:
				return
			case <-time.After(10 * time.Millisecond):
				continue
			}
		}
		r.udpPacketsRX.Add(1)
		key := from.AddrPort()
		us := r.udpSessionFor(from)
		if us == nil {
			continue
		}
		us.lastActive.Store(time.Now().UnixNano())
		if _, err := us.upstream.Write(buf[:n]); err != nil {
			r.removeUDPSession(key, us)
			if us = r.udpSessionFor(from); us != nil {
				us.lastActive.Store(time.Now().UnixNano())
				if _, err := us.upstream.Write(buf[:n]); err != nil {
					r.removeUDPSession(key, us)
				}
			}
		}
	}
}

func (r *Relay) removeUDPSession(key netip.AddrPort, us *udpSession) {
	r.udpMu.Lock()
	if cur, ok := r.udpSessions[key]; ok && cur == us {
		delete(r.udpSessions, key)
	}
	r.udpMu.Unlock()
	us.upstream.Close()
}

func (r *Relay) udpSessionFor(from *net.UDPAddr) *udpSession {
	key := from.AddrPort()
	r.udpMu.Lock()
	if us, ok := r.udpSessions[key]; ok {
		r.udpMu.Unlock()
		return us
	}
	if len(r.udpSessions) >= r.cfg.MaxUDPSessions {
		var oldestKey netip.AddrPort
		var oldest *udpSession
		for k, cand := range r.udpSessions {
			if oldest == nil || cand.lastActive.Load() < oldest.lastActive.Load() {
				oldestKey, oldest = k, cand
			}
		}
		if oldest != nil {
			delete(r.udpSessions, oldestKey)
			oldest.upstream.Close()
		}
	}
	r.udpMu.Unlock()

	up, err := net.DialUDP("udp", nil, r.udpTo)
	if err != nil {
		return nil
	}
	us := &udpSession{client: from, upstream: up}
	us.lastActive.Store(time.Now().UnixNano())

	r.udpMu.Lock()
	select {
	case <-r.done:
		r.udpMu.Unlock()
		up.Close()
		return nil
	default:
	}
	if existing, ok := r.udpSessions[key]; ok {
		r.udpMu.Unlock()
		up.Close()
		return existing
	}
	r.udpSessions[key] = us
	r.udpWG.Add(1)
	r.udpMu.Unlock()

	go func() {
		defer r.udpWG.Done()
		defer r.removeUDPSession(key, us)
		buf := make([]byte, udpBufSize)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			us.lastActive.Store(time.Now().UnixNano())
			// Publish the packet counter only after a fully successful send,
			// without holding a lock across WriteToUDP so a slow client cannot
			// delay scrapes or other sessions.
			nw, werr := r.udpConn.WriteToUDP(buf[:n], us.client)
			if werr == nil && nw == n {
				r.udpPacketsTX.Add(1)
			}
			if werr != nil {
				return
			}
		}
	}()
	return us
}

func (r *Relay) reapIdleUDP() {
	defer r.udpWG.Done()
	interval := min(max(r.cfg.UDPIdle/4, 100*time.Millisecond), 30*time.Second)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-tick.C:
		}
		cutoff := time.Now().Add(-r.cfg.UDPIdle).UnixNano()
		r.udpMu.Lock()
		var stale []*udpSession
		for k, us := range r.udpSessions {
			if us.lastActive.Load() < cutoff {
				delete(r.udpSessions, k)
				stale = append(stale, us)
			}
		}
		r.udpMu.Unlock()
		for _, us := range stale {
			us.upstream.Close()
		}
	}
}

// Close stops the relay and drops live connections.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	r.cancel()
	close(r.done)
	sessions := make([]*tcpSession, 0, len(r.sessions))
	for s := range r.sessions {
		sessions = append(sessions, s)
	}
	r.sessions = nil
	r.perIP = nil
	r.order.Init()
	r.mu.Unlock()

	r.ln.Close()
	for _, s := range sessions {
		s.closeBoth()
	}
	if r.udpConn != nil {
		r.udpConn.Close()
		r.udpMu.Lock()
		for k, us := range r.udpSessions {
			delete(r.udpSessions, k)
			us.upstream.Close()
		}
		r.udpMu.Unlock()
		r.udpWG.Wait()
	}
	return nil
}
