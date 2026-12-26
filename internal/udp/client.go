package udp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

const (
	probeAttempts = 3
	probeWait     = 400 * time.Millisecond

	// A hop keeps the old socket reading this long, for packets in flight.
	hopOverlap = 3 * time.Second

	keepaliveMin = 10 * time.Second
	keepaliveMax = 25 * time.Second
	// With this much silence after keepalives, UDP is treated as blocked.
	deadAfter = 45 * time.Second

	tunnelRetry = 200 * time.Millisecond

	// With ReportLoss, datagrams sent this long without any answer make the
	// association check its path with pings.
	silenceCheck = 3 * time.Second
	lossPings    = 4
	lossPingWait = 500 * time.Millisecond
)

// ErrClosed is returned by Send after Close.
var ErrClosed = errors.New("udp: association closed")

// ErrLost is returned by Send once a ReportLoss association has lost its path.
var ErrLost = errors.New("udp: association lost its path")

// ClientConfig configures one association.
type ClientConfig struct {
	Dialect *dialect.Dialect
	// Host and the port range are learned over TCP. An empty Host means the
	// server has no UDP port, and only the tunnel is available.
	Host              string
	PortLow, PortHigh uint16
	Keys              handshake.UDPKeys
	// OpenTunnel opens the fallback: a stream to TunnelAddr.
	OpenTunnel func() (io.ReadWriteCloser, error)
	// OpenTunnelContext, when set, is preferred over OpenTunnel so closing the
	// association cancels any dial in progress.
	OpenTunnelContext func(context.Context) (io.ReadWriteCloser, error)
	// Recv receives replies. The payload is valid only during the call.
	Recv func(src mux.Addr, payload []byte)

	// ReportLoss makes a lost path end the association, closing Lost, instead
	// of moving it into the tunnel to the same server. The caller then opens a
	// new association, possibly on another server. Loss is detected within a
	// few seconds of unanswered sending, and when the tunnel cannot be reopened.
	ReportLoss bool

	// HopEvery overrides the dialect's port change interval, for tests.
	HopEvery time.Duration

	// Optional socket/resolver hooks used in TUN and Android VpnService modes.
	ListenUDP func(ctx context.Context, network, addr string) (*net.UDPConn, error)
	ResolveIP func(ctx context.Context, host string) (net.IP, error)
}

// AssocStats reports direct UDP transport bytes for one association.
type AssocStats struct {
	DirectBytesSent int64
	DirectBytesRecv int64
	UsesTunnel      bool
}

// Assoc is the client side of one datagram association.
type Assoc struct {
	cfg ClientConfig

	sizeMu      sync.Mutex // serialize diagnostics and their reply token
	sizeSeq     uint64
	sizeToken   [16]byte
	sizeReplies chan sizeReply

	send *sender
	t    *table
	recv *receiver
	ip   net.IP
	dst  atomic.Pointer[net.UDPAddr] // the server port in use

	sock            atomic.Pointer[net.UDPConn]
	lastRecv        atomic.Int64
	lastSend        atomic.Int64
	directBytesSent atomic.Int64
	directBytesRecv atomic.Int64
	// unanswered is when the first datagram since the last answer was sent,
	// or 0 if everything sent has been answered.
	unanswered atomic.Int64
	gotPong    chan struct{}
	pongOnce   sync.Once
	pongs      chan struct{}

	mu         sync.Mutex
	tunnel     io.ReadWriteCloser
	tunnelMode bool
	closed     bool
	socks      []*net.UDPConn
	lost       chan struct{}
	lostOnce   sync.Once

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	wg     sync.WaitGroup
}

// Dial starts an association: it opens the UDP path and probes it, falling back
// to the tunnel if nothing answers.
func Dial(cfg ClientConfig) (*Assoc, error) {
	ctx, cancel := context.WithCancel(context.Background())
	a := &Assoc{cfg: cfg, t: newTable(), sizeReplies: make(chan sizeReply, 4), gotPong: make(chan struct{}), pongs: make(chan struct{}, 1), ctx: ctx, cancel: cancel, done: make(chan struct{}), lost: make(chan struct{})}
	if cfg.Host == "" {
		if err := a.useTunnel(); err != nil {
			cancel()
			return nil, err
		}
		return a, nil
	}
	var resolvedIP net.IP
	if cfg.ResolveIP != nil {
		var err error
		resolvedIP, err = cfg.ResolveIP(ctx, cfg.Host)
		if err != nil {
			cancel()
			return nil, err
		}
	} else {
		ip, err := net.ResolveIPAddr("ip", cfg.Host)
		if err != nil {
			cancel()
			return nil, err
		}
		resolvedIP = ip.IP
	}
	a.ip = resolvedIP
	a.pickPort()
	var err error
	if a.send, err = newSender(cfg.Dialect, cfg.Keys.C2S); err != nil {
		cancel()
		return nil, err
	}
	if a.recv, err = newReceiver(a.t, cfg.Keys.S2C, a); err != nil {
		cancel()
		return nil, err
	}
	if err := a.newSocket(); err != nil {
		cancel()
		return nil, err
	}
	a.sendJunk()
	if !a.probe() {
		a.closeSockets()
		if err := a.useTunnel(); err != nil {
			cancel()
			a.wg.Wait()
			return nil, err
		}
		return a, nil
	}
	a.wg.Add(1)
	go a.maintain()
	return a, nil
}

// UsesTunnel reports whether datagrams currently travel inside TCP.
func (a *Assoc) UsesTunnel() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tunnelMode || a.tunnel != nil
}

// Stats reports monotonic direct-UDP transport byte counters for this association.
func (a *Assoc) Stats() AssocStats {
	return AssocStats{
		DirectBytesSent: a.directBytesSent.Load(),
		DirectBytesRecv: a.directBytesRecv.Load(),
		UsesTunnel:      a.UsesTunnel(),
	}
}

func (a *Assoc) newSocket() error {
	var (
		c   *net.UDPConn
		err error
	)
	if a.cfg.ListenUDP != nil {
		c, err = a.cfg.ListenUDP(a.ctx, "udp", "")
	} else {
		c, err = net.ListenUDP("udp", nil)
	}
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		c.Close()
		return ErrClosed
	}
	a.socks = append(a.socks, c)
	a.mu.Unlock()
	a.sock.Store(c)
	a.wg.Add(1)
	go a.readLoop(c)
	return nil
}

func (a *Assoc) readLoop(c *net.UDPConn) {
	defer a.wg.Done()
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !from.IP.Equal(a.ip) || from.Port < int(a.cfg.PortLow) || from.Port > int(max(a.cfg.PortLow, a.cfg.PortHigh)) {
			continue
		}
		r, typ, payload := a.t.open(buf[:n], a.cfg.Dialect.UDPPrefix.Hi)
		if r == nil {
			continue
		}
		a.directBytesRecv.Add(int64(n))
		a.lastRecv.Store(time.Now().UnixNano())
		a.unanswered.Store(0)
		switch typ {
		case typeSizeReply:
			if len(payload) == probeHeader {
				reply := sizeReply{seq: binary.BigEndian.Uint64(payload), size: n, token: [16]byte(payload[10:])}
				select {
				case a.sizeReplies <- reply:
				default:
				}
			}
		case typePong:
			a.pongOnce.Do(func() { close(a.gotPong) })
			select {
			case a.pongs <- struct{}{}:
			default:
			}
		case typeData:
			if src, body, err := splitAddr(payload); err == nil && a.cfg.Recv != nil {
				a.cfg.Recv(src, body)
			}
		}
	}
}

func (a *Assoc) write(pkt []byte) error {
	sock := a.sock.Load()
	if sock == nil {
		return ErrClosed
	}
	now := time.Now().UnixNano()
	a.lastSend.Store(now)
	a.unanswered.CompareAndSwap(0, now)
	n, err := sock.WriteToUDP(pkt, a.dst.Load())
	if n > 0 {
		a.directBytesSent.Add(int64(n))
	}
	return err
}

// pickPort chooses the server port for the next stretch of the flow.
func (a *Assoc) pickPort() {
	port := randRange(int(a.cfg.PortLow), int(max(a.cfg.PortLow, a.cfg.PortHigh)))
	a.dst.Store(&net.UDPAddr{IP: a.ip, Port: port})
}

func (a *Assoc) sendJunk() {
	for n := randRange(a.cfg.Dialect.UDPJunkPkts.Lo, a.cfg.Dialect.UDPJunkPkts.Hi); n > 0; n-- {
		a.write(a.send.junk())
	}
}

func (a *Assoc) probe() bool {
	for i := 0; i < probeAttempts; i++ {
		a.write(a.send.seal(typePing, nil))
		select {
		case <-a.gotPong:
			return true
		case <-time.After(probeWait):
		}
	}
	return false
}

// maintain changes the local port on the dialect's schedule, and sends
// keepalives only when idle.
func (a *Assoc) maintain() {
	defer a.wg.Done()
	next := func() time.Duration {
		if a.cfg.HopEvery > 0 {
			return a.cfg.HopEvery
		}
		d := a.cfg.Dialect.UDPPortHopSec
		return time.Duration(randRange(d.Lo, d.Hi)) * time.Second
	}
	hop := time.NewTimer(next())
	defer hop.Stop()
	keepalive := time.NewTimer(randDuration(keepaliveMin, keepaliveMax))
	defer keepalive.Stop()
	var check <-chan time.Time
	if a.cfg.ReportLoss {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		check = t.C
	}
	hopFailures := 0
	for {
		select {
		case <-a.done:
			return
		case <-check:
			if u := a.unanswered.Load(); u != 0 && time.Since(time.Unix(0, u)) > silenceCheck && !a.pathAnswers() {
				a.loseUDP()
				return
			}
		case <-hop.C:
			old := a.sock.Load()
			if err := a.newSocket(); err != nil {
				if errors.Is(err, ErrClosed) {
					return
				}
				hopFailures++
				if hopFailures >= 3 {
					a.loseUDP()
					return
				}
				hop.Reset(next())
				continue
			}
			hopFailures = 0
			a.pickPort()
			// Say something at once: the server learns the new port from
			// the next authenticated packet, and replies follow it.
			a.write(a.send.seal(typePing, nil))
			time.AfterFunc(hopOverlap, func() { a.dropSocket(old) })
			hop.Reset(next())
		case <-keepalive.C:
			keepalive.Reset(randDuration(keepaliveMin, keepaliveMax))
			if time.Since(time.Unix(0, a.lastRecv.Load())) > deadAfter {
				a.loseUDP()
				return
			}
			if time.Since(time.Unix(0, a.lastSend.Load())) >= keepaliveMin {
				a.write(a.send.seal(typePing, nil))
			}
		}
	}
}

// pathAnswers pings the server a few times and reports whether any ping was
// answered. Any authenticated packet counts as an answer.
func (a *Assoc) pathAnswers() bool {
	start := a.lastRecv.Load()
	for i := 0; i < lossPings; i++ {
		a.write(a.send.seal(typePing, nil))
		select {
		case <-a.done:
			return true
		case <-time.After(lossPingWait):
		}
		if a.lastRecv.Load() != start {
			return true
		}
	}
	return false
}

// loseUDP handles a UDP path that stopped answering: the association reports the
// loss if asked to, and otherwise moves into the tunnel to the same server.
func (a *Assoc) loseUDP() {
	a.closeSockets()
	if a.cfg.ReportLoss {
		a.markLost()
		return
	}
	if a.useTunnel() != nil && (a.cfg.OpenTunnelContext != nil || a.cfg.OpenTunnel != nil) {
		// Enter tunnel mode and let tunnelLoop keep retrying until the server
		// returns or the association closes, instead of writing to a closed UDP socket.
		a.mu.Lock()
		closed := a.closed
		if !closed {
			a.tunnelMode = true
		}
		a.mu.Unlock()
		if !closed {
			a.wg.Add(1)
			go a.tunnelLoop(nil)
		}
	}
}

func (a *Assoc) markLost() {
	a.lostOnce.Do(func() { close(a.lost) })
}

// Lost is closed when a ReportLoss association has lost its path for good.
func (a *Assoc) Lost() <-chan struct{} { return a.lost }

func randDuration(lo, hi time.Duration) time.Duration {
	return time.Duration(randRange64(int64(lo), int64(hi)))
}

func (a *Assoc) dropSocket(c *net.UDPConn) {
	c.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.socks = slices.DeleteFunc(a.socks, func(x *net.UDPConn) bool { return x == c })
}

func (a *Assoc) closeSockets() {
	a.mu.Lock()
	socks := a.socks
	a.socks = nil
	a.mu.Unlock()
	for _, c := range socks {
		c.Close()
	}
}

func (a *Assoc) openTunnel() (io.ReadWriteCloser, error) {
	if a.cfg.OpenTunnelContext != nil {
		return a.cfg.OpenTunnelContext(a.ctx)
	}
	if a.cfg.OpenTunnel != nil {
		return a.cfg.OpenTunnel()
	}
	return nil, errors.New("udp: no path: UDP is unavailable and no tunnel is configured")
}

func (a *Assoc) useTunnel() error {
	t, err := a.openTunnel()
	if err != nil {
		return err
	}
	if !a.setTunnel(t) {
		t.Close()
		return ErrClosed
	}
	a.wg.Add(1)
	go a.tunnelLoop(t)
	return nil
}

func (a *Assoc) setTunnel(t io.ReadWriteCloser) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return false
	}
	a.tunnelMode = true
	a.tunnel = t
	return true
}

// tunnelLoop reads the tunnel and reopens it when it ends. The tunnel is an
// ordinary stream on a rotating TCP connection, so it does end, and a call must
// not die with it.
func (a *Assoc) tunnelLoop(t io.ReadWriteCloser) {
	defer a.wg.Done()
	buf := make([]byte, 0x10000)
	for {
		if t != nil {
			src, body, err := readTunnelFrame(t, buf)
			if err == ErrBadPacket {
				continue
			}
			if err == nil {
				if a.cfg.Recv != nil {
					a.cfg.Recv(src, body)
				}
				continue
			}
			t.Close()
			t = nil
			a.mu.Lock()
			if a.tunnel != nil {
				a.tunnel = nil
			}
			a.mu.Unlock()
		}
		for {
			select {
			case <-a.done:
				return
			case <-time.After(tunnelRetry):
			}
			next, err := a.openTunnel()
			if err != nil {
				if a.cfg.ReportLoss {
					// OpenTunnel already tried to reach the server.
					a.markLost()
					return
				}
				continue
			}
			if !a.setTunnel(next) {
				next.Close()
				return
			}
			t = next
			break
		}
	}
}

// Ping measures the UDP path: how many of n pings were answered within wait, and
// their mean round trip. It works only while the association is on UDP.
func (a *Assoc) Ping(n int, wait time.Duration) (answered int, rtt time.Duration, err error) {
	if a.UsesTunnel() {
		return 0, 0, errors.New("udp: association is in the tunnel")
	}
	var total time.Duration
	for i := 0; i < n; i++ {
		select { // a late answer from the previous round
		case <-a.pongs:
		default:
		}
		start := time.Now()
		if err := a.write(a.send.seal(typePing, nil)); err != nil {
			return answered, 0, err
		}
		timer := time.NewTimer(wait)
		select {
		case <-a.pongs:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			answered++
			total += time.Since(start)
		case <-a.done:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return answered, 0, ErrClosed
		case <-timer.C:
		}
	}
	if answered > 0 {
		rtt = total / time.Duration(answered)
	}
	return answered, rtt, nil
}

// Send sends one datagram right away.
func (a *Assoc) Send(dst mux.Addr, payload []byte) error {
	a.mu.Lock()
	closed, tunnel, tunnelMode := a.closed, a.tunnel, a.tunnelMode
	a.mu.Unlock()
	select {
	case <-a.lost:
		return ErrLost
	default:
	}
	switch {
	case closed:
		return ErrClosed
	case tunnel != nil:
		return writeTunnelFrame(tunnel, dst, payload)
	case tunnelMode:
		return ErrLost
	}
	b, err := appendAddr(make([]byte, 0, 24+len(payload)), dst)
	if err != nil {
		return err
	}
	if len(b)+len(payload) > maxDatagram-Overhead-dialect.MaxUDPPrefix {
		return ErrBadPacket
	}
	return a.write(a.send.seal(typeData, append(b, payload...)))
}

// Close ends the association and tells the server, if on UDP.
func (a *Assoc) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	tunnel := a.tunnel
	onUDP := a.socks != nil && !a.tunnelMode && tunnel == nil
	a.mu.Unlock()
	a.cancel()
	close(a.done)
	if onUDP {
		a.write(a.send.seal(typeClose, nil))
	}
	if tunnel != nil {
		tunnel.Close()
	}
	a.closeSockets()
	a.wg.Wait()
	return nil
}
