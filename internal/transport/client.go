package transport

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/udp"
)

// ClientConfig configures a protoM client.
type ClientConfig struct {
	Server string // host:port of the protoM server
	// PortLow and PortHigh, if set, spread connections over a port range of
	// Server's host: each connection picks a random port.
	PortLow, PortHigh int
	User              handshake.User
	DialectSecret     [32]byte
	Epoch             string

	// Rotation and shaping overrides; 0 = dialect-derived.
	RotBytes       int
	RotSec         int
	RotStreams     int
	HoldMs         int
	IdleJunkSec    int
	GoAwayGraceSec int

	// IdleReapSec: an idle connection with zero streams is retired
	// after this long (default 120 s).
	IdleReapSec int

	// ConnectTimeout for TCP dials and handshakes (default 10 s).
	ConnectTimeout time.Duration

	// EpochDays and NoShield must match the server.
	EpochDays int
	NoShield  bool

	// StallProbe overrides how fast a silently cut connection is detected.
	StallProbe time.Duration

	// Notice receives occasional human-readable events, such as a detected
	// traffic cutoff. It never receives targets.
	Notice func(string)

	// Entries are relays to reach Server through, chosen per connection. An
	// entry that fails is skipped for this connection. UDP does not use them.
	Entries []string

	// DisableUDP sends datagrams only through the TCP tunnel.
	DisableUDP bool
	// UDPHost overrides the host of the UDP port (default: the host of Server).
	UDPHost string

	// Optional socket/resolver hooks used in TUN and Android VpnService modes to
	// bypass TUN routes or call VpnService.protect(fd) on every outbound socket.
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	ListenUDP        func(ctx context.Context, network, addr string) (*net.UDPConn, error)
	ResolveIP        func(ctx context.Context, host string) (net.IP, error)
	ResolveIPs       func(ctx context.Context, host string) ([]net.IP, error)
	OnServerUDPPorts func(host string, lo, hi uint16)
}

// Client is a pool of protoM connections. Dial opens a stream on the
// best available connection, creating a new one when the pool is
// exhausted or draining, and spreads streams so that no connection
// multiplexes more than the rotation cap.
//
// Lock order: Client.mu must not be held across network dials or mux.Conn.Open
// / Close calls (snapshot or remove pool entries under mu, then operate outside).
type Client struct {
	cfg    ClientConfig
	src    *dialectSource
	cutoff cutoffTracker

	closeCtx    context.Context
	closeCancel context.CancelFunc

	mu          sync.Mutex
	closed      bool
	gen         uint64
	dialCtx     context.Context
	dialCancel  context.CancelFunc
	pool        []*poolEntry
	flights     []*dialFlight // connections being opened
	peerCap     int           // the server's stream cap, once a connection revealed it
	retiredSent int64         // monotonic transport bytes from closed/dropped pool connections
	retiredRecv int64
}

// dialFlight is one connection being opened. Waiters share it only up to the
// number of streams a fresh connection is guaranteed to carry, so a burst
// larger than that opens further connections in parallel instead of failing
// on the stream cap.
type dialFlight struct {
	done  chan struct{}
	entry *poolEntry
	err   error
	slots int // waiters this flight can still take
}

// streamsPerConn is the least number of streams a new connection carries: the
// configured cap, or the dialect's lower bound for it, lowered to the server's
// own cap once a connection revealed it (server.json may override it). The
// caller holds c.mu.
func (c *Client) streamsPerConn() int {
	n := c.cfg.RotStreams
	if n <= 0 {
		n = c.src.current(time.Now()).RotStreams.Lo
	}
	for _, e := range c.pool {
		c.peerCap = max(c.peerCap, e.conn.PeerStreamCap())
	}
	if c.peerCap > 0 {
		n = min(n, c.peerCap)
	}
	return max(1, n)
}

type poolEntry struct {
	conn     *mux.Conn
	d        *dialect.Dialect
	session  *handshake.Session
	remoteIP string
	lastUsed time.Time
}

// ClientStatus is a snapshot of a client's pool state for runtime diagnostics.
type ClientStatus struct {
	PoolConns     int
	ActiveStreams int
	CutoffLimit   int
	BytesSent     int64 // monotonic transport bytes sent across the client lifetime
	BytesRecv     int64 // monotonic transport bytes received across the client lifetime
}

// Status returns a snapshot of the client's connection pool.
func (c *Client) Status() ClientStatus {
	c.mu.Lock()
	st := ClientStatus{
		BytesSent: c.retiredSent,
		BytesRecv: c.retiredRecv,
	}
	for _, e := range c.pool {
		ms := e.conn.Stats()
		st.BytesSent += ms.BytesSent
		st.BytesRecv += ms.BytesRecv
		if !isDead(e.conn) {
			st.PoolConns++
			st.ActiveStreams += ms.Streams
		}
	}
	c.mu.Unlock()
	st.CutoffLimit = c.CutoffLimit()
	return st
}

// NewClient derives the dialect and prepares the pool.
func NewClient(cfg ClientConfig) *Client {
	if cfg.IdleReapSec <= 0 {
		cfg.IdleReapSec = 120
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	closeCtx, closeCancel := context.WithCancel(context.Background())
	dialCtx, dialCancel := context.WithCancel(closeCtx)
	c := &Client{
		cfg:         cfg,
		src:         newDialectSource(cfg.DialectSecret, cfg.Epoch, cfg.EpochDays, cfg.NoShield),
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
		dialCtx:     dialCtx,
		dialCancel:  dialCancel,
	}
	go c.maintain()
	return c
}

// ResetConnections proactively closes and discards all pooled transport
// connections, cancels any in-flight dials from before the reset, and clears
// learned cutoff backoff state so the next request dials fresh immediately
// (for example, after system sleep/wake or a network interface switch).
func (c *Client) ResetConnections() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.gen++
	oldCancel := c.dialCancel
	c.dialCtx, c.dialCancel = context.WithCancel(c.closeCtx)
	pool := c.pool
	c.pool = nil
	c.flights = nil
	for _, e := range pool {
		ms := e.conn.Stats()
		c.retiredSent += ms.BytesSent
		c.retiredRecv += ms.BytesRecv
	}
	c.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	for _, e := range pool {
		e.conn.Close()
	}
	c.cutoff.reset()
}

// ResolvedRemoteIPs returns the unique remote IP addresses currently reached by
// pooled transport connections.
func (c *Client) ResolvedRemoteIPs() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := make(map[netip.Addr]struct{}, len(c.pool))
	out := make([]netip.Addr, 0, len(c.pool))
	for _, e := range c.pool {
		if e.remoteIP == "" {
			continue
		}
		if ip, err := netip.ParseAddr(e.remoteIP); err == nil {
			ip = ip.Unmap()
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				out = append(out, ip)
			}
		}
	}
	return out
}

// Close tears down every connection; Dial fails afterwards.
func (c *Client) Close() {
	c.closeCancel()
	c.mu.Lock()
	c.closed = true
	oldCancel := c.dialCancel
	c.dialCancel = nil
	pool := c.pool
	c.pool = nil
	c.flights = nil
	for _, e := range pool {
		ms := e.conn.Stats()
		c.retiredSent += ms.BytesSent
		c.retiredRecv += ms.BytesRecv
	}
	c.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	for _, e := range pool {
		e.conn.Close()
	}
}

// maxDialAttempts bounds how many connections Dial tries before reporting failure.
const maxDialAttempts = 4

// Dial opens a stream to addr through the pool.
func (c *Client) Dial(a mux.Addr) (*mux.Stream, error) { return c.DialWith(a, nil) }

// DialWith opens a stream that carries first in the same write as its OPEN (see
// mux.Conn.OpenWith).
func (c *Client) DialWith(a mux.Addr, first []byte) (*mux.Stream, error) {
	return c.DialWithContext(context.Background(), a, first)
}

// DialWithContext is DialWith bound to ctx.
func (c *Client) DialWithContext(ctx context.Context, a mux.Addr, first []byte) (*mux.Stream, error) {
	var last error
	for i := 0; i < maxDialAttempts; i++ {
		e, err := c.entry(ctx)
		if err != nil {
			if errors.Is(err, errPoolReset) {
				last = err
				continue
			}
			return nil, err
		}
		st, err := e.conn.OpenWith(a, first)
		switch {
		case err == nil:
			return st, nil
		case errors.Is(err, mux.ErrTooManyStreams):
			// Full: rotate it out. Its live streams go on, and Close still
			// reaches it, because it stays in the pool until it dies.
			e.conn.GoAway(mux.GoAwayRotation)
		case errors.Is(err, mux.ErrGoingAway), errors.Is(err, mux.ErrClosed):
			// Lost a race with rotation or death: another connection will do.
		default:
			return nil, err
		}
		last = err
	}
	return nil, last
}

func isDead(c *mux.Conn) bool {
	select {
	case <-c.Dying():
		return true
	default:
		return false
	}
}

// watchDeath feeds the cutoff tracker with connections that died under load.
func (c *Client) watchDeath(mc *mux.Conn) {
	<-mc.Dying()
	st := mc.Stats()
	if st.Streams == 0 || errors.Is(mc.Err(), mux.ErrClosed) {
		return
	}
	limit, changed := c.cutoff.add(st.BytesSent+st.BytesRecv, time.Now())
	if changed && c.cfg.Notice != nil {
		c.cfg.Notice(fmt.Sprintf("%s: connections keep dying at about the same volume; rotating every %d KiB", c.cfg.Server, limit>>10))
	}
}

// CutoffLimit returns the rotation limit learned from repeated cuts, or 0.
func (c *Client) CutoffLimit() int { return c.cutoff.current(time.Now()) }

// maxOpenAttempts bounds how often Open retries after a connection died under
// it; maxGoAwayRetries how often after a server refused a stream as "going
// away" (rotation, shutdown, or a server cap lower than ours). Every such round
// still places streams, so it converges.
const (
	maxOpenAttempts  = 3
	maxGoAwayRetries = 8
)

// Open opens a stream carrying first, which may be empty, and waits for the
// server's answer. If the connection dies before the answer, nothing has come
// back from the target yet, so it is safe to retry on another connection: a new
// dial gets first again as a fresh connection would. An error means the server
// could not be used. A target's own refusal is not an error here: the stream is
// returned and its WaitReady reports the refusal.
func (c *Client) Open(a mux.Addr, first []byte) (*mux.Stream, error) {
	return c.OpenContext(context.Background(), a, first)
}

// OpenContext is Open bound to ctx: canceling ctx stops waiting and resets any
// stream whose OPEN is still in flight.
func (c *Client) OpenContext(ctx context.Context, a mux.Addr, first []byte) (*mux.Stream, error) {
	var last error
	for deaths, refusals := 0, 0; deaths < maxOpenAttempts && refusals < maxGoAwayRetries; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		st, err := c.DialWithContext(ctx, a, first)
		if err != nil {
			return nil, err
		}
		err = waitReadyContext(ctx, st)
		if err == nil {
			return st, nil
		}
		if ctx.Err() != nil {
			st.Reset()
			return nil, ctx.Err()
		}
		dying := false
		select {
		case <-st.ConnDying():
			dying = true
		default:
		}
		switch {
		case dying:
			deaths++
		case errors.Is(err, mux.ErrGoingAway):
			refusals++
		default:
			return st, nil
		}
		st.Reset()
		last = err
	}
	return nil, last
}

func waitReadyContext(ctx context.Context, st *mux.Stream) error {
	if ctx.Done() == nil {
		return st.WaitReady()
	}
	done := make(chan error, 1)
	go func() { done <- st.WaitReady() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		st.Reset()
		return ctx.Err()
	}
}

// entry returns the least loaded live connection, coalescing concurrent dials
// when the pool has no usable connection so a burst of requests does not open
// a storm of parallel handshakes.
func (c *Client) entry(ctx context.Context) (*poolEntry, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	var best *poolEntry
	bestStreams := 0
	perConn := c.streamsPerConn()
	for _, e := range c.pool {
		st := e.conn.Stats()
		if st.Draining || isDead(e.conn) {
			continue
		}
		if c.peerCap > 0 && st.Opened >= perConn {
			continue // the server would refuse it: its cap is known now
		}
		if best == nil || st.Streams < bestStreams {
			best, bestStreams = e, st.Streams
		}
	}
	if best != nil {
		best.lastUsed = time.Now()
		c.mu.Unlock()
		return best, nil
	}
	var f *dialFlight
	for _, cand := range c.flights {
		if cand.slots > 0 {
			f = cand
			break
		}
	}
	if f == nil {
		f = &dialFlight{done: make(chan struct{}), slots: perConn}
		c.flights = append(c.flights, f)
		gen := c.gen
		dctx := c.dialCtx
		go func() {
			e, err := c.connect(dctx)
			var discard *mux.Conn
			c.mu.Lock()
			if err == nil {
				switch {
				case c.closed:
					discard = e.conn
					e, err = nil, ErrClosed
				case c.gen != gen:
					discard = e.conn
					e, err = nil, errPoolReset
				default:
					c.pool = append(c.pool, e)
				}
			} else if c.gen != gen && !c.closed {
				err = errPoolReset
			}
			f.entry, f.err = e, err
			c.flights = slices.DeleteFunc(c.flights, func(x *dialFlight) bool { return x == f })
			close(f.done)
			c.mu.Unlock()
			if discard != nil {
				discard.Close()
			}
		}()
	}
	f.slots--
	c.mu.Unlock()

	select {
	case <-f.done:
		return f.entry, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// DialUDP starts a datagram association. Replies go to recv; its payload is
// valid only during the call. The association lives on its own keys, so it
// survives the rotation of the TCP connection that created it. With reportLoss,
// a lost path ends the association (see udp.ClientConfig.ReportLoss) instead of
// moving it into the tunnel.
func (c *Client) DialUDP(recv func(src mux.Addr, payload []byte), reportLoss bool) (*udp.Assoc, error) {
	var e *poolEntry
	var id [8]byte
	var lo, hi uint16
	var lastErr error
	for attempt := 0; attempt < maxDialAttempts; attempt++ {
		var err error
		e, err = c.entry(c.closeCtx)
		if err != nil {
			if errors.Is(err, errPoolReset) {
				lastErr = err
				continue
			}
			return nil, err
		}
		if _, err = rand.Read(id[:]); err != nil {
			return nil, err
		}
		if c.cfg.DisableUDP {
			lastErr = nil
			break
		}
		lo, hi, err = e.conn.BindUDP(id, c.cfg.ConnectTimeout)
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		if !errors.Is(err, mux.ErrClosed) && !errors.Is(err, mux.ErrGoingAway) {
			return nil, err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}

	var host string
	if !c.cfg.DisableUDP && lo != 0 {
		switch {
		case c.cfg.UDPHost != "":
			host = c.cfg.UDPHost
		case len(c.cfg.Entries) == 0 && e.remoteIP != "":
			// Match the IP family and address TCP actually reached so dual-stack
			// DNS names do not pick IPv6 for an IPv4-only server (or vice versa).
			host = e.remoteIP
		default:
			var err error
			if host, _, err = net.SplitHostPort(c.cfg.Server); err != nil {
				return nil, err
			}
		}
		if c.cfg.OnServerUDPPorts != nil && host != "" {
			effHi := hi
			if effHi < lo {
				effHi = lo
			}
			c.cfg.OnServerUDPPorts(host, lo, effHi)
		}
	}
	return udp.Dial(udp.ClientConfig{
		Dialect:    e.d,
		Host:       host,
		PortLow:    lo,
		PortHigh:   hi,
		Keys:       e.session.UDPKeys(id),
		Recv:       recv,
		ReportLoss: reportLoss,
		ListenUDP:  c.cfg.ListenUDP,
		ResolveIP:  c.cfg.ResolveIP,
		OpenTunnelContext: func(ctx context.Context) (io.ReadWriteCloser, error) {
			st, err := c.OpenContext(ctx, udp.TunnelAddr(), nil)
			if err != nil {
				return nil, err
			}
			if err := waitReadyContext(ctx, st); err != nil {
				st.Reset()
				return nil, err
			}
			return tunnelStream{st}, nil
		},
	})
}

// tunnelStream closes a datagram tunnel with a reset: datagrams have nothing to
// flush, and a half-close would leave the reader waiting for the peer.
type tunnelStream struct{ *mux.Stream }

func (t tunnelStream) Close() error {
	t.Stream.Reset()
	return nil
}

// serverAddr returns where to connect: Server, or a random port of its range.
func (c *Client) serverAddr() string {
	if c.cfg.PortHigh <= c.cfg.PortLow {
		return c.cfg.Server
	}
	host, _, err := net.SplitHostPort(c.cfg.Server)
	if err != nil {
		return c.cfg.Server
	}
	port := c.cfg.PortLow + mrand.IntN(c.cfg.PortHigh-c.cfg.PortLow+1)
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// resolveDialAddrs resolves a non-IP host:port target using c.cfg.ResolveIPs
// (or c.cfg.ResolveIP) when configured, avoiding system DNS lookups (and TUN
// DNS loops) while returning all candidate IPs and leaving IP literals and
// c.cfg.Server untouched.
func (c *Client) resolveDialAddrs(ctx context.Context, addr string) ([]string, error) {
	if c.cfg.ResolveIPs == nil && c.cfg.ResolveIP == nil {
		return []string{addr}, nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return []string{addr}, nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return []string{addr}, nil
	}
	if c.cfg.ResolveIPs != nil {
		ips, err := c.cfg.ResolveIPs(ctx, host)
		if err != nil {
			return nil, err
		}
		targets := make([]string, 0, len(ips))
		seen := make(map[string]bool, len(ips))
		for _, ip := range ips {
			if len(ip) == 0 {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			s := ip.String()
			if seen[s] {
				continue
			}
			seen[s] = true
			targets = append(targets, net.JoinHostPort(s, port))
		}
		if len(targets) == 0 {
			return nil, fmt.Errorf("transport: ResolveIPs returned empty IP list for %s", host)
		}
		return targets, nil
	}
	ip, err := c.cfg.ResolveIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ip) == 0 {
		return nil, fmt.Errorf("transport: ResolveIP returned empty IP for %s", host)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return []string{net.JoinHostPort(ip.String(), port)}, nil
}

// dialPath connects to the server directly or through a random working entry.
// Entries forward to a fixed exit, so the port range does not apply to them.
func (c *Client) dialPath(ctx context.Context) (net.Conn, error) {
	dialOne := func(addr string) (net.Conn, error) {
		dctx, cancel := context.WithTimeout(ctx, c.cfg.ConnectTimeout)
		defer cancel()
		targets, err := c.resolveDialAddrs(dctx, addr)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for idx, target := range targets {
			if err := dctx.Err(); err != nil {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, err
			}
			attemptCtx := dctx
			var attemptCancel context.CancelFunc
			if remaining := len(targets) - idx; remaining > 1 {
				if deadline, ok := dctx.Deadline(); ok {
					left := time.Until(deadline)
					if left <= 0 {
						if lastErr != nil {
							return nil, lastErr
						}
						return nil, dctx.Err()
					}
					budget := left / time.Duration(remaining)
					if budget < 250*time.Millisecond && left > 250*time.Millisecond {
						budget = 250 * time.Millisecond
					}
					attemptCtx, attemptCancel = context.WithTimeout(dctx, budget)
				}
			}
			var conn net.Conn
			if c.cfg.DialContext != nil {
				conn, err = c.cfg.DialContext(attemptCtx, "tcp", target)
			} else {
				dialer := net.Dialer{Timeout: c.cfg.ConnectTimeout}
				conn, err = dialer.DialContext(attemptCtx, "tcp", target)
			}
			if attemptCancel != nil {
				attemptCancel()
			}
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
	if len(c.cfg.Entries) == 0 {
		return dialOne(c.serverAddr())
	}
	var last error
	for _, i := range mrand.Perm(len(c.cfg.Entries)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn, err := dialOne(c.cfg.Entries[i])
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// connect performs the TCP dial and the two-flight handshake and wraps
// the result in a mux client connection.
func (c *Client) connect(ctx context.Context) (*poolEntry, error) {
	conn, err := c.dialPath(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(c.cfg.ConnectTimeout))

	d := c.src.current(time.Now())
	init, err := handshake.ClientInitiate(d, c.cfg.User, rand.Reader)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(init.Wire); err != nil {
		conn.Close()
		return nil, err
	}

	// Read the whole server flight. Anything after it is session data.
	buf := make([]byte, 0, handshake.MaxFlight)
	chunk := make([]byte, readChunk)
	for {
		n, err := conn.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			session, used, ferr := handshake.ClientFinish(d, c.cfg.User, init, buf)
			if ferr == nil {
				conn.SetDeadline(time.Time{})
				stop()
				return c.wrap(withLeftover(conn, buf[used:]), session, d)
			}
			if !errors.Is(ferr, handshake.ErrIncomplete) {
				conn.Close()
				return nil, ferr
			}
		}
		if err != nil {
			conn.Close()
			if ctx.Err() != nil {
				return nil, ErrClosed
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				// The server is silent about every failure, so hint at
				// the usual causes here.
				return nil, fmt.Errorf("transport: no handshake reply from %s (check secrets, epoch, and that this clock is within %v of the server's): %w",
					c.cfg.Server, handshake.MaxClockSkew, err)
			}
			return nil, err
		}
	}
}

// wrap builds the mux connection from a finished handshake.
func (c *Client) wrap(conn net.Conn, session *handshake.Session, d *dialect.Dialect) (*poolEntry, error) {
	w, err := session.WriterC2S(d)
	if err != nil {
		conn.Close()
		return nil, err
	}
	r, err := session.ReaderS2C(d)
	if err != nil {
		conn.Close()
		return nil, err
	}
	p := muxParams(session.ConnParams)
	rotBytes := c.cfg.RotBytes
	if limit := c.cutoff.current(time.Now()); limit > 0 && (rotBytes > limit || (rotBytes == 0 && p.RotBytes > limit)) {
		rotBytes = limit
	}
	opt := mux.Options{
		RotBytes:       rotBytes,
		RotSec:         c.cfg.RotSec,
		RotStreams:     c.cfg.RotStreams,
		HoldMs:         c.cfg.HoldMs,
		IdleJunkSec:    c.cfg.IdleJunkSec,
		GoAwayGraceSec: c.cfg.GoAwayGraceSec,
		StallProbe:     c.cfg.StallProbe,
	}
	mc := mux.New(mux.Client, conn, w, r, p, opt)
	mc.Start()
	go c.watchDeath(mc)
	var remoteIP string
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
		remoteIP = ta.IP.String()
	}
	return &poolEntry{conn: mc, d: d, session: session, remoteIP: remoteIP, lastUsed: time.Now()}, nil
}

// maintain runs the background housekeeping loop: drop dead entries,
// retire idle ones.
func (c *Client) maintain() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-c.closeCtx.Done():
			return
		case <-tick.C:
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		var keep []*poolEntry
		for _, e := range c.pool {
			select {
			case <-e.conn.Dying():
				ms := e.conn.Stats()
				c.retiredSent += ms.BytesSent
				c.retiredRecv += ms.BytesRecv
				continue // dead: drop silently after banking its counters
			default:
			}
			if e.conn.Stats().Streams == 0 && time.Since(e.lastUsed) > time.Duration(c.cfg.IdleReapSec)*time.Second {
				e.conn.GoAway(mux.GoAwayIdle)
			}
			keep = append(keep, e)
		}
		c.pool = keep
		c.mu.Unlock()
	}
}

// ErrClosed is returned by Dial after Close.
var ErrClosed = errors.New("transport: client is closed")

var errPoolReset = errors.New("transport: connection pool reset")
