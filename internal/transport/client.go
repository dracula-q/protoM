package transport

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"

	"protom/internal/dialect"
	"protom/internal/handshake"
	"protom/internal/mux"
	"protom/internal/udp"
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
}

// Client is a pool of protoM connections. Dial opens a stream on the
// best available connection, creating a new one when the pool is
// exhausted or draining, and spreads streams so that no connection
// multiplexes more than the rotation cap.
type Client struct {
	cfg    ClientConfig
	src    *dialectSource
	cutoff cutoffTracker

	mu     sync.Mutex
	closed bool
	pool   []*poolEntry
}

type poolEntry struct {
	conn     *mux.Conn
	d        *dialect.Dialect
	session  *handshake.Session
	lastUsed time.Time
}

// NewClient derives the dialect and prepares the pool.
func NewClient(cfg ClientConfig) *Client {
	if cfg.IdleReapSec <= 0 {
		cfg.IdleReapSec = 120
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	c := &Client{
		cfg: cfg,
		src: newDialectSource(cfg.DialectSecret, cfg.Epoch, cfg.EpochDays, cfg.NoShield),
	}
	go c.maintain()
	return c
}

// Close tears down every connection; Dial fails afterwards.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	pool := c.pool
	c.pool = nil
	c.mu.Unlock()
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
	var last error
	for i := 0; i < maxDialAttempts; i++ {
		e, err := c.entry()
		if err != nil {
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

// maxOpenAttempts bounds how often Open retries on another connection.
const maxOpenAttempts = 3

// Open opens a stream carrying first, which may be empty, and waits for the
// server's answer. If the connection dies before the answer, nothing has come
// back from the target yet, so it is safe to retry on another connection: a new
// dial gets first again as a fresh connection would. An error means the server
// could not be used. A target's own refusal is not an error here: the stream is
// returned and its WaitReady reports the refusal.
func (c *Client) Open(a mux.Addr, first []byte) (*mux.Stream, error) {
	var last error
	for i := 0; i < maxOpenAttempts; i++ {
		st, err := c.DialWith(a, first)
		if err != nil {
			return nil, err
		}
		err = st.WaitReady()
		if err == nil {
			return st, nil
		}
		dying := false
		select {
		case <-st.ConnDying():
			dying = true
		default:
		}
		if !dying && !errors.Is(err, mux.ErrGoingAway) {
			return st, nil
		}
		st.Reset()
		last = err
	}
	return nil, last
}

// entry returns the least loaded live connection, opening one if there is none.
func (c *Client) entry() (*poolEntry, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	var best *poolEntry
	bestStreams := 0
	for _, e := range c.pool {
		st := e.conn.Stats()
		if st.Draining || isDead(e.conn) {
			continue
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
	c.mu.Unlock()

	e, err := c.connect()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		e.conn.Close()
		return nil, ErrClosed
	}
	c.pool = append(c.pool, e)
	return e, nil
}

// DialUDP starts a datagram association. Replies go to recv; its payload is
// valid only during the call. The association lives on its own keys, so it
// survives the rotation of the TCP connection that created it. With reportLoss,
// a lost path ends the association (see udp.ClientConfig.ReportLoss) instead of
// moving it into the tunnel.
func (c *Client) DialUDP(recv func(src mux.Addr, payload []byte), reportLoss bool) (*udp.Assoc, error) {
	e, err := c.entry()
	if err != nil {
		return nil, err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	var host string
	var lo, hi uint16
	if !c.cfg.DisableUDP {
		if lo, hi, err = e.conn.BindUDP(id, c.cfg.ConnectTimeout); err != nil {
			return nil, err
		}
		if lo != 0 {
			if host, _, err = net.SplitHostPort(c.cfg.Server); err != nil {
				return nil, err
			}
			if c.cfg.UDPHost != "" {
				host = c.cfg.UDPHost
			}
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
		OpenTunnel: func() (io.ReadWriteCloser, error) {
			st, err := c.Open(udp.TunnelAddr(), nil)
			if err != nil {
				return nil, err
			}
			if err := st.WaitReady(); err != nil {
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

// dialPath connects to the server directly or through a random working entry.
// Entries forward to a fixed exit, so the port range does not apply to them.
func (c *Client) dialPath() (net.Conn, error) {
	if len(c.cfg.Entries) == 0 {
		return net.DialTimeout("tcp", c.serverAddr(), c.cfg.ConnectTimeout)
	}
	var last error
	for _, i := range mrand.Perm(len(c.cfg.Entries)) {
		conn, err := net.DialTimeout("tcp", c.cfg.Entries[i], c.cfg.ConnectTimeout)
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// connect performs the TCP dial and the two-flight handshake and wraps
// the result in a mux client connection.
func (c *Client) connect() (*poolEntry, error) {
	conn, err := c.dialPath()
	if err != nil {
		return nil, err
	}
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
				return c.wrap(withLeftover(conn, buf[used:]), session, d)
			}
			if !errors.Is(ferr, handshake.ErrIncomplete) {
				conn.Close()
				return nil, ferr
			}
		}
		if err != nil {
			conn.Close()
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
	return &poolEntry{conn: mc, d: d, session: session, lastUsed: time.Now()}, nil
}

// maintain runs the background housekeeping loop: drop dead entries,
// retire idle ones.
func (c *Client) maintain() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range tick.C {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		var keep []*poolEntry
		for _, e := range c.pool {
			select {
			case <-e.conn.Dying():
				continue // dead: drop silently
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
