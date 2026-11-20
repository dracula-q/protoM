package mux

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"protom/internal/frame"
)

// ErrTooManyStreams is returned by Open when the connection already
// carries its stream cap; the caller should use or open another
// connection (this is the rotation signal on the client side).
var ErrTooManyStreams = errors.New("mux: connection stream cap reached")

// bulkFlushDefault is the pending size at which a held stream flushes
// early, before its formation window expires.
const bulkFlushDefault = 512

// gracefulCloseWait bounds how long a drained connection waits for the peer.
const gracefulCloseWait = 5 * time.Second

const stallProbeDefault = 5 * time.Second

// Params carries the dialect-sampled per-connection parameters the mux
// layer needs. It is a subset of dialect.ConnParams (kept separate so
// the mux package does not depend on the dialect package).
type Params struct {
	RotBytes    int
	RotSec      int
	RotStreams  int
	HoldMs      int
	IdleJunkSec int

	// Flow control; zero means the package defaults.
	Window      int
	CreditBatch int
	BulkFlush   int

	// WriteBatch bounds the bytes of ready frames gathered into one write;
	// each write draws its target in [0], [1]. Zero writes frame by frame.
	WriteBatch [2]int
}

// Conn multiplexes streams over one established protoM session.
//
// The connection is created after the handshake completes: the caller
// supplies the transport connection, the session-phase frame writer for
// the local direction, the session-phase frame reader for the peer's
// direction, and the per-connection parameters. Start launches the
// read, write and monitor goroutines.
type Conn struct {
	role Role
	rwc  io.ReadWriteCloser
	w    *frame.Writer
	r    *frame.Reader
	opt  Options

	initialWindow int
	creditBatch   int
	rotBytes      int
	rotSec        int
	rotStreams    int
	maxStreams    int
	holdMs        int
	bulkFlush     int
	writeBatch    [2]int
	idleJunkSec   int
	graceSec      int // 0: draining connections wait for their streams indefinitely
	dialTimeout   time.Duration

	lastSend   atomic.Int64 // when data last left, Unix nanoseconds
	writeStart atomic.Int64 // when the current write began; 0 if none
	pingAt     time.Time    // owned by the monitor goroutine

	now   func() time.Time
	start time.Time

	dying   chan struct{}
	dieOnce sync.Once
	deadErr error
	deadMu  sync.Mutex

	wg sync.WaitGroup

	mu       sync.Mutex
	streams  map[uint32]*Stream
	nextID   uint32
	opened   int
	draining bool
	goAwayAt time.Time
	drained  chan struct{} // closed once draining with no live streams

	opensQueuing int                        // streams allocated whose OPEN is not queued yet
	udpWait      map[[8]byte]chan [2]uint16 // binds awaiting a reply

	stopWrite  chan struct{} // tells the writer to exit for a graceful close
	writerDone chan struct{} // closed when the writer has exited

	held map[uint32]*Stream // streams inside their formation window

	controlCh chan []byte
	dataCh    chan struct{}

	bytesSent atomic.Int64
	bytesRecv atomic.Int64
	lastRecv  atomic.Int64 // unix nano; 0 until the first frame arrives
}

// New creates a Conn. rw is the transport connection, w and r are the
// session-phase frame codecs (from the handshake material).
func New(role Role, rw io.ReadWriteCloser, w *frame.Writer, r *frame.Reader, p Params, opt Options) *Conn {
	c := &Conn{
		role:    role,
		rwc:     rw,
		w:       w,
		r:       r,
		opt:     opt,
		dying:   make(chan struct{}),
		streams: make(map[uint32]*Stream),
		held:    make(map[uint32]*Stream),
		drained: make(chan struct{}),

		stopWrite:  make(chan struct{}),
		writerDone: make(chan struct{}),
		controlCh:  make(chan []byte, 256),
		dataCh:     make(chan struct{}, 1),
	}

	c.now = opt.Now
	if c.now == nil {
		c.now = time.Now
	}
	c.start = c.now()

	c.initialWindow = orDefault(opt.InitialWindow, orDefault(p.Window, 128<<10))
	c.creditBatch = orDefault(opt.CreditBatch, orDefault(p.CreditBatch, c.initialWindow/2))
	c.rotBytes = orDefault(opt.RotBytes, p.RotBytes)
	c.rotSec = orDefault(opt.RotSec, p.RotSec)
	c.rotStreams = orDefault(opt.RotStreams, p.RotStreams)
	c.maxStreams = orDefault(opt.MaxStreams, c.rotStreams)
	c.holdMs = orDefault(opt.HoldMs, p.HoldMs)
	c.writeBatch = p.WriteBatch
	if opt.WriteBatch[1] > 0 {
		c.writeBatch = opt.WriteBatch
	}
	if c.writeBatch[1] < c.writeBatch[0] {
		c.writeBatch[1] = c.writeBatch[0]
	}
	c.idleJunkSec = orDefault(opt.IdleJunkSec, p.IdleJunkSec)
	c.bulkFlush = orDefault(p.BulkFlush, bulkFlushDefault)
	c.graceSec = opt.GoAwayGraceSec
	c.dialTimeout = opt.DialTimeout
	if c.dialTimeout <= 0 {
		c.dialTimeout = 10 * time.Second
	}
	return c
}

func orDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

// Start launches the connection goroutines.
func (c *Conn) Start() {
	c.wg.Add(3)
	go c.readLoop()
	go c.writeLoop()
	go c.monitorLoop()
}

// openQueued records that one OPEN left the queuing stage, and reports whether
// the connection should now drain because it reached the stream cap.
func (c *Conn) openQueued() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opensQueuing--
	return c.opensQueuing == 0 && c.opened >= c.rotStreams
}

// Open creates a new stream to addr (client side). The dial result is
// asynchronous: wait on Stream.WaitReady before writing if the outcome
// matters.
func (c *Conn) Open(a Addr) (*Stream, error) { return c.OpenWith(a, nil) }

// OpenWith creates a new stream to addr carrying first as its first data, sent
// in the same write as the OPEN, without waiting for the dial result. This saves
// the round trip of OPEN and OPEN_OK, and it leaves no lone small OPEN on the
// wire. The server buffers the data until its dial completes. first skips the
// formation window: the caller has already gathered it.
func (c *Conn) OpenWith(a Addr, first []byte) (*Stream, error) {
	if c.role != Client {
		return nil, ErrNotClient
	}
	select {
	case <-c.dying:
		return nil, ErrClosed
	default:
	}
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		return nil, ErrGoingAway
	}
	if len(c.streams) >= c.maxStreams {
		c.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	c.nextID++
	id := c.nextID
	st := newStream(c, id)
	if len(first) > 0 {
		// Unflushed and not parked: the writer leaves the data alone until
		// it has encoded this stream's OPEN, so the data can never overtake
		// it, and both leave in the same write.
		st.pending.Write(first)
		st.awaitingOpen = true
	}
	c.streams[id] = st
	c.opened++
	c.opensQueuing++
	c.mu.Unlock()

	payload, err := ctrlOpenPayload(id, a)
	if err != nil {
		c.openQueued()
		c.removeStream(id)
		return nil, err
	}
	queue := c.sendControlAsync
	if len(first) > 0 {
		queue = c.sendControlQuiet
	}
	if !queue(payload) {
		c.openQueued()
		c.removeStream(id)
		return nil, ErrClosed
	}
	if len(first) > 0 {
		c.signalData() // one wakeup: the OPEN and the data leave together
	}
	// The stream cap must drain this connection only after every OPEN is
	// queued, including those of concurrent callers: the peer refuses any
	// OPEN it receives after GOAWAY.
	if c.openQueued() {
		c.GoAway(GoAwayRotation)
	}
	return st, nil
}

// Dying returns a channel closed when the connection is dead.
func (c *Conn) Dying() <-chan struct{} { return c.dying }

// GoAway begins draining this connection, notifying the peer.
func (c *Conn) GoAway(reason byte) {
	c.mu.Lock()
	c.startDrainingLocked(reason, true)
	c.mu.Unlock()
}

// Stats reports counters for diagnostics and rotation decisions.
type Stats struct {
	BytesSent int64
	BytesRecv int64
	Streams   int
	Opened    int
	Draining  bool
	Age       time.Duration
}

func (c *Conn) Stats() Stats {
	c.mu.Lock()
	s := Stats{
		Streams:  len(c.streams),
		Opened:   c.opened,
		Draining: c.draining,
	}
	c.mu.Unlock()
	s.BytesSent = c.bytesSent.Load()
	s.BytesRecv = c.bytesRecv.Load()
	s.Age = c.now().Sub(c.start)
	return s
}

// Close tears the connection down: every stream fails, queued data is
// lost, and the transport is closed. Use GoAway for graceful draining.
func (c *Conn) Close() error {
	c.die(ErrClosed)
	c.wg.Wait()
	return c.Err()
}

// ---- lifecycle ----

func (c *Conn) die(err error) {
	c.dieOnce.Do(func() {
		if err == nil {
			err = ErrClosed
		}
		c.deadMu.Lock()
		c.deadErr = err
		c.deadMu.Unlock()

		// Unblock both loops: the write loop may be blocked in a
		// transport Write and the read loop in a transport Read.
		c.rwc.Close()
		close(c.dying)

		c.mu.Lock()
		for _, st := range c.streams {
			st.mu.Lock()
			if st.dead == nil {
				st.dead = err
			}
			st.mu.Unlock()
			notify(st.recvNotify)
			notify(st.windowNotify)
		}
		c.mu.Unlock()
	})
}

// startDrainingLocked marks the connection draining; caller holds c.mu.
func (c *Conn) startDrainingLocked(reason byte, notifyPeer bool) {
	if c.draining {
		return
	}
	c.draining = true
	c.goAwayAt = c.now()
	if notifyPeer {
		c.sendControlAsync(ctrlGoAwayPayload(reason))
	}
	c.checkDrainedLocked()
}

// streamDone is called when a stream is finished (FIN both ways, RST or
// dial failure).
func (c *Conn) streamDone(st *Stream) { c.removeStream(st.id) }

func (c *Conn) checkDrainedLocked() {
	if c.draining && len(c.streams) == 0 {
		select {
		case <-c.drained:
		default:
			close(c.drained)
		}
	}
}

func (c *Conn) removeStream(id uint32) {
	c.mu.Lock()
	delete(c.streams, id)
	delete(c.held, id)
	c.checkDrainedLocked()
	c.mu.Unlock()
}

// ---- signaling ----

// signalData wakes the write loop.
func (c *Conn) signalData() { notify(c.dataCh) }

// sendControlAsync queues a control payload. It blocks while the queue
// is full (the writer drains it with priority) and gives up once the
// connection is dead, reporting false.
func (c *Conn) sendControlAsync(p []byte) bool {
	select {
	case c.controlCh <- p:
		notify(c.dataCh) // wake the writer for immediate pickup
		return true
	case <-c.dying:
		return false
	}
}

// openOKFallback is how long the server holds an OPEN_OK for a stream opened
// with data, waiting for the target's first bytes to carry it.
const openOKFallback = 300 * time.Millisecond

// takePrefix removes and returns the control payload due right before the
// stream's first frame, if any.
func (s *Stream) takePrefix() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.prefix
	s.prefix = nil
	return p
}

// batchTarget draws how many bytes the next write may gather.
func (c *Conn) batchTarget() int {
	lo, hi := c.writeBatch[0], c.writeBatch[1]
	if hi <= lo {
		return lo
	}
	return lo + mrand.IntN(hi-lo+1)
}

// sendControlQuiet queues a control payload without waking the writer, for a
// caller about to wake it with more to send in the same write.
func (c *Conn) sendControlQuiet(p []byte) bool {
	select {
	case c.controlCh <- p:
		return true
	case <-c.dying:
		return false
	}
}

// parkHeld places a stream inside its formation window. The writer
// releases it when the window expires or enough data accumulates.
func (c *Conn) parkHeld(st *Stream) {
	c.mu.Lock()
	if !st.flushedSet() {
		c.held[st.id] = st
	}
	c.mu.Unlock()
}

// releaseHeld removes a stream from the formation window and lets the
// writer take it (Close on a never-flushed stream).
func (c *Conn) releaseHeld(st *Stream) {
	c.mu.Lock()
	delete(c.held, st.id)
	c.mu.Unlock()
	st.markFlushed()
	c.signalData()
}

func (c *Conn) sweepHeld() {
	now := c.now()
	var ready bool
	c.mu.Lock()
	for id, st := range c.held {
		st.mu.Lock()
		if st.reset || st.dead != nil {
			delete(c.held, id)
			st.mu.Unlock()
			continue
		}
		elapsed := now.Sub(st.firstWrite)
		if st.awaitingOpen {
			// OpenWith data: the writer releases it with the OPEN.
			delete(c.held, id)
		} else if elapsed >= time.Duration(c.holdMs)*time.Millisecond || st.pending.Len() >= c.bulkFlush {
			delete(c.held, id)
			st.flushed = true
			ready = true
		}
		st.mu.Unlock()
	}
	c.mu.Unlock()
	if ready {
		c.signalData()
	}
}

// ---- read path ----

func (c *Conn) readLoop() {
	defer c.wg.Done()
	hl := c.r.HeaderLen()
	hdr := make([]byte, hl)
	frameBuf := make([]byte, 64<<10)
	for {
		if _, err := io.ReadFull(c.rwc, hdr); err != nil {
			c.die(err)
			return
		}
		total, err := c.r.FrameLen(hdr)
		if err != nil {
			c.die(err)
			return
		}
		if total < hl || total > len(frameBuf) {
			c.die(ErrProtocol)
			return
		}
		copy(frameBuf, hdr)
		if _, err := io.ReadFull(c.rwc, frameBuf[hl:total]); err != nil {
			c.die(err)
			return
		}
		f, err := c.r.Decode(frameBuf[:total])
		if err != nil {
			c.die(err)
			return
		}
		c.bytesRecv.Add(int64(total))
		c.lastRecv.Store(c.now().UnixNano())

		switch {
		case f.IsJunk():
			// Decrypted and dropped: junk costs bandwidth only.
		case f.StreamID == frame.StreamControl:
			msg, err := parseControl(f.Payload)
			if err != nil {
				c.die(err)
				return
			}
			if err := c.handleControl(msg); err != nil {
				c.die(err)
				return
			}
		default:
			if err := c.deliver(f); err != nil {
				c.die(err)
				return
			}
		}
	}
}

// BindUDP asks the server to register a UDP association and returns its UDP
// port range, or zeros if the server has no UDP (client side).
func (c *Conn) BindUDP(id [8]byte, timeout time.Duration) (low, high uint16, err error) {
	if c.role != Client {
		return 0, 0, ErrNotClient
	}
	ch := make(chan [2]uint16, 1)
	c.mu.Lock()
	if c.udpWait == nil {
		c.udpWait = make(map[[8]byte]chan [2]uint16)
	}
	c.udpWait[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.udpWait, id)
		c.mu.Unlock()
	}()
	if !c.sendControlAsync(append([]byte{ctrlUDPBind}, id[:]...)) {
		return 0, 0, ErrClosed
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case p := <-ch:
		return p[0], p[1], nil
	case <-c.dying:
		return 0, 0, ErrClosed
	case <-timer.C:
		return 0, 0, errors.New("mux: UDP bind timed out")
	}
}

func (c *Conn) handleUDPBind(m udpBindMsg) {
	var lo, hi uint16
	if c.opt.UDPBind != nil {
		if l, h, err := c.opt.UDPBind(m.id); err == nil {
			lo, hi = l, h
		}
	}
	reply := append([]byte{ctrlUDPBound}, m.id[:]...)
	reply = binary.LittleEndian.AppendUint16(reply, lo)
	c.sendControlAsync(binary.LittleEndian.AppendUint16(reply, hi))
}

func (c *Conn) handleControl(msg interface{}) error {
	switch m := msg.(type) {
	case pingMsg:
		if m.typ == ctrlPing {
			c.sendControlAsync([]byte{ctrlPong})
		}
		return nil // the pong's arrival already refreshed lastRecv

	case udpBindMsg:
		if c.role != Server {
			return ErrProtocol
		}
		c.handleUDPBind(m)
		return nil

	case udpBoundMsg:
		if c.role != Client {
			return ErrProtocol
		}
		c.mu.Lock()
		ch := c.udpWait[m.id]
		c.mu.Unlock()
		if ch != nil {
			select {
			case ch <- m.ports:
			default:
			}
		}
		return nil

	case openMsg:
		if c.role != Server {
			return ErrProtocol
		}
		return c.handleOpen(m)

	case idMsg:
		switch m.typ {
		case ctrlOpenOK:
			st := c.lookupStream(m.id)
			if st == nil {
				return nil // late reply after our RST
			}
			st.mu.Lock()
			if st.establishErr == nil && !isClosedChan(st.established) {
				close(st.established)
			}
			st.mu.Unlock()
			return nil
		case ctrlReset:
			st := c.lookupStream(m.id)
			if st == nil {
				return nil // duplicate RST
			}
			st.mu.Lock()
			st.reset = true
			st.pending.Reset()
			st.mu.Unlock()
			notify(st.recvNotify)
			notify(st.windowNotify)
			c.streamDone(st)
			return nil
		}
		return ErrProtocol

	case failMsg:
		st := c.lookupStream(m.id)
		if st == nil {
			return nil
		}
		err := failError(m.reason)
		st.mu.Lock()
		st.establishErr = err
		st.dead = err
		if !isClosedChan(st.established) {
			close(st.established)
		}
		st.mu.Unlock()
		notify(st.recvNotify)
		notify(st.windowNotify)
		c.streamDone(st)
		return nil

	case creditMsg:
		st := c.lookupStream(m.id)
		if st == nil {
			return nil
		}
		st.mu.Lock()
		st.window += int64(m.delta)
		if st.window > 1<<40 {
			st.window = 1 << 40 // absurd credit: clamp, not kill
		}
		st.mu.Unlock()
		c.signalData()
		return nil

	case goAwayMsg:
		c.mu.Lock()
		c.startDrainingLocked(GoAwayRotation, false)
		c.mu.Unlock()
		return nil

	default:
		return ErrProtocol
	}
}

func (c *Conn) lookupStream(id uint32) *Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

func isClosedChan(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func failError(reason byte) error {
	switch reason {
	case FailRefused:
		return errors.New("mux: connection refused")
	case FailUnreachable:
		return errors.New("mux: host unreachable")
	case FailNetError:
		return errors.New("mux: network error")
	case FailGoingAway:
		return ErrGoingAway
	case FailBadAddr:
		return ErrBadAddr
	default:
		return errors.New("mux: open failed")
	}
}

func (c *Conn) handleOpen(m openMsg) error {
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		c.sendControlAsync(ctrlOpenFailPayload(m.id, FailGoingAway))
		return nil
	}
	if _, exists := c.streams[m.id]; exists {
		c.mu.Unlock()
		return ErrProtocol // duplicate stream ID
	}
	if len(c.streams) >= c.maxStreams {
		c.mu.Unlock()
		// The client derives the same caps from its nonce, so
		// exceeding them means a broken or hostile peer.
		return ErrProtocol
	}
	st := newStream(c, m.id)
	close(st.established) // server streams are established by definition
	c.streams[m.id] = st
	c.opened++
	drainAfter := c.opened >= c.rotStreams
	c.mu.Unlock()

	go c.serveOpen(st, m.addr, drainAfter)
	return nil
}

func (c *Conn) serveOpen(st *Stream, a Addr, drainAfter bool) {
	if c.opt.Dial == nil {
		c.failOpen(st, FailNetError, errors.New("mux: no dial function"))
		return
	}
	type dialResult struct {
		target io.ReadWriteCloser
		err    error
	}
	ch := make(chan dialResult, 1)
	go func() {
		t, err := c.opt.Dial(a)
		ch <- dialResult{t, err}
	}()
	// A dial that finishes after we stopped waiting must not leak its connection.
	abandon := func() {
		go func() {
			if late := <-ch; late.target != nil {
				late.target.Close()
			}
		}()
	}
	var res dialResult
	select {
	case res = <-ch:
	case <-time.After(c.dialTimeout):
		abandon()
		c.failOpen(st, FailNetError, errors.New("mux: dial timeout"))
		return
	case <-c.dying:
		abandon()
		return
	}
	if res.err != nil {
		var reason byte = FailNetError
		if re, ok := res.err.(interface{ FailReason() byte }); ok {
			reason = re.FailReason()
		} else if errors.Is(res.err, ErrBadAddr) {
			reason = FailBadAddr
		}
		c.failOpen(st, reason, res.err)
		return
	}
	ok := ctrlSimple(ctrlOpenOK, st.id)
	st.mu.Lock()
	early := st.gotData
	if early {
		// The client sent data with its OPEN and is not waiting for this
		// answer to send more: OPEN_OK leaves in the same write as the
		// target's first bytes, so no lone small packet precedes the
		// response.
		st.prefix = ok
	}
	st.mu.Unlock()
	if !early {
		c.sendControlAsync(ok)
	} else {
		// A target that says nothing still gets its stream confirmed.
		time.AfterFunc(openOKFallback, func() {
			if p := st.takePrefix(); p != nil {
				c.sendControlAsync(p)
			}
		})
	}
	if drainAfter {
		// After OPEN_OK is queued: the cap-th stream is accepted, the
		// connection drains behind it.
		c.GoAway(GoAwayRotation)
	}
	c.pipeStream(st, res.target)
}

func (c *Conn) failOpen(st *Stream, reason byte, err error) {
	c.sendControlAsync(ctrlOpenFailPayload(st.id, reason))
	st.mu.Lock()
	st.establishErr = err
	st.dead = err
	if !isClosedChan(st.established) {
		close(st.established)
	}
	st.mu.Unlock()
	notify(st.recvNotify)
	notify(st.windowNotify)
	c.streamDone(st)
}

// pipeStream pumps both directions between stream and target. Half-closes are
// propagated (FIN -> CloseWrite). Any failure closes the target, because the
// other pump may be blocked reading from it and nothing else would wake it.
func (c *Conn) pipeStream(st *Stream, target io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	fail := func() {
		st.Reset()
		target.Close()
	}

	// target -> client
	go func() {
		defer wg.Done()
		if _, err := io.Copy(st, target); err != nil {
			fail()
			return
		}
		st.Close() // FIN: target sent everything
	}()

	// client -> target
	go func() {
		defer wg.Done()
		if _, err := io.Copy(target, st); err != nil {
			fail()
			return
		}
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()

	go func() {
		finished := make(chan struct{})
		go func() {
			wg.Wait()
			close(finished)
		}()
		select {
		case <-finished:
		case <-c.dying:
		}
		target.Close()
	}()
}

// maybeFinish removes the stream from the connection once both
// directions are complete: the local write side fully drained (FIN
// emitted or failed) and the read side closed (peer FIN, reset or
// connection death). Called by the writer after emitting FIN and by the
// reader after delivering one.
func (c *Conn) maybeFinish(st *Stream) {
	st.mu.Lock()
	done := (st.wroteFin || st.reset || st.dead != nil) &&
		(st.fin || st.reset || st.dead != nil)
	st.mu.Unlock()
	if done {
		c.streamDone(st)
	}
}

func (c *Conn) deliver(f *frame.Frame) error {
	st := c.lookupStream(f.StreamID)
	if st == nil {
		// Data for an unknown stream: a RST raced with in-flight
		// frames. Drop silently; the peer's stream is gone too.
		return nil
	}
	fin := f.Flags&frame.FlagFIN != 0
	st.mu.Lock()
	if st.reset || st.dead != nil {
		st.mu.Unlock()
		return nil
	}
	if st.recv.Len()+len(f.Payload) > 2*c.initialWindow {
		// The peer ignores the credit window (broken or hostile).
		st.mu.Unlock()
		return ErrProtocol
	}
	st.recv.Write(f.Payload)
	st.gotData = true
	if fin {
		st.fin = true
	}
	st.mu.Unlock()
	notify(st.recvNotify)
	if fin {
		c.maybeFinish(st)
	}
	return nil
}

// ---- write path ----

// grabResult is what one scheduling pass takes from a stream.
type grabResult struct {
	data []byte
	fin  bool
}

// grab takes at most one chunk from the stream, respecting the credit
// window; called only by the write loop.
func (s *Stream) grab(target int) grabResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reset || s.dead != nil || (!s.flushed && s.pending.Len() > 0) {
		return grabResult{}
	}
	var res grabResult
	if n := min(int64(s.pending.Len()), s.window, int64(target)); n > 0 {
		res.data = s.pending.Take(int(n))
		s.window -= n
		notify(s.windowNotify)
	}
	if s.pending.Len() == 0 && s.finQueued {
		res.fin = true
		s.finQueued = false
		s.wroteFin = true
	}
	return res
}

func (c *Conn) writeLoop() {
	defer c.wg.Done()
	defer close(c.writerDone)

	holdTick := time.NewTicker(5 * time.Millisecond)
	defer holdTick.Stop()
	sweepTick := time.NewTicker(100 * time.Millisecond)
	defer sweepTick.Stop()

	idleInterval := jitterInterval(c.idleJunkSec)
	idle := time.NewTimer(idleInterval)
	defer idle.Stop()

	out := make([]byte, 0, 32<<10)
	var credits [][]byte // small credits, sent by this goroutine directly

	for {
		var finished []*Stream
		var more bool
		var err error
		out, err = c.appendControl(out[:0], credits)
		credits = nil
		if err == nil {
			out, finished, more, err = c.appendStreams(out)
		}
		// Gather more of what is already waiting into the same write, up to
		// this write's target. Nothing waits for data that is not there.
		for target := c.batchTarget(); err == nil && more && len(out) < target; {
			var fin []*Stream
			out, fin, more, err = c.appendStreams(out)
			finished = append(finished, fin...)
		}
		if err == nil && len(out) > 0 {
			err = c.flush(out, finished)
			idle.Reset(idleInterval)
		}
		if err != nil {
			c.die(err)
			return
		}

		if more {
			// Keep moving data, but a bulk stream must not delay the formation
			// windows of other streams or the credits of slow readers.
			select {
			case <-holdTick.C:
				c.sweepHeld()
			case <-sweepTick.C:
				c.sweepHeld()
				credits = c.smallCredits()
			case <-c.stopWrite:
				return
			case <-c.dying:
				return
			default:
			}
			continue
		}

		select {
		case <-c.dataCh:
		case <-holdTick.C:
			c.sweepHeld()
		case <-sweepTick.C:
			c.sweepHeld()
			credits = c.smallCredits()
		case <-idle.C:
			// A structurally perfect encrypted frame the peer decrypts and
			// drops: a keepalive that looks like traffic. It does not count
			// as a request, so it cannot trigger stall detection.
			wire, err := c.w.EncodeJunk()
			if err == nil {
				_, err = c.rwc.Write(wire)
			}
			if err != nil {
				c.die(err)
				return
			}
			c.bytesSent.Add(int64(len(wire)))
			idle.Reset(idleInterval)
		case <-c.stopWrite:
			return
		case <-c.dying:
			return
		}
	}
}

// appendControl encodes the queued control frames, which have strict priority:
// credits, GOAWAYs and dials must never queue behind bulk data.
func (c *Conn) appendControl(out []byte, extra [][]byte) ([]byte, error) {
	encode := func(p []byte) error {
		wire, err := c.w.Encode(frame.StreamControl, 0, p, -1)
		if err == nil {
			out = append(out, wire...)
		}
		return err
	}
	for _, p := range extra {
		if err := encode(p); err != nil {
			return out, err
		}
	}
	for {
		select {
		case p := <-c.controlCh:
			if err := encode(p); err != nil {
				return out, err
			}
			if len(p) >= 5 && p[0] == ctrlOpen {
				c.releaseFirstData(binary.LittleEndian.Uint32(p[1:5]))
			}
		default:
			return out, nil
		}
	}
}

// releaseFirstData lets the writer send an OpenWith stream's data, now that its
// OPEN is ahead of it in the batch.
func (c *Conn) releaseFirstData(id uint32) {
	st := c.lookupStream(id)
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.awaitingOpen {
		st.awaitingOpen = false
		st.flushed = true
	}
	st.mu.Unlock()
}

// appendStreams encodes one chunk per stream, for round-robin fairness. It reports
// the streams whose FIN is in this batch and whether data is left to send.
func (c *Conn) appendStreams(out []byte) (_ []byte, finished []*Stream, more bool, _ error) {
	c.mu.Lock()
	live := make([]*Stream, 0, len(c.streams))
	for _, st := range c.streams {
		live = append(live, st)
	}
	c.mu.Unlock()

	for _, st := range live {
		g := st.grab(c.w.SampleChunkSize())
		if g.data == nil && !g.fin {
			continue
		}
		if p := st.takePrefix(); p != nil {
			wire, err := c.w.Encode(frame.StreamControl, 0, p, -1)
			if err != nil {
				return out, nil, false, err
			}
			out = append(out, wire...)
		}
		var flags uint8
		if g.fin {
			flags |= frame.FlagFIN
			finished = append(finished, st)
		}
		wire, err := c.w.Encode(st.id, flags, g.data, -1)
		if err != nil {
			return out, nil, false, err
		}
		out = append(out, wire...)
		if g.data != nil {
			st.mu.Lock()
			more = more || st.pending.Len() > 0
			st.mu.Unlock()
		}
	}
	return out, finished, more, nil
}

// flush writes a batch and does what must follow it being on the wire.
func (c *Conn) flush(out []byte, finished []*Stream) error {
	now := c.now().UnixNano()
	c.lastSend.Store(now)
	c.writeStart.Store(now)
	_, err := c.rwc.Write(out)
	c.writeStart.Store(0)
	if err != nil {
		return err
	}
	c.bytesSent.Add(int64(len(out)))
	// Completion, and thus connection teardown, waits for the FIN to be sent.
	for _, st := range finished {
		c.maybeFinish(st)
	}
	// Checked as data leaves, not on the monitor's tick: a fast connection must
	// not overshoot the cap by seconds' worth of traffic.
	if c.bytesSent.Load()+c.bytesRecv.Load() >= int64(c.rotBytes) {
		c.GoAway(GoAwayRotation)
	}
	return nil
}

// jitterInterval returns the idle junk interval scaled by an
// independent random factor in [0.75, 1.25]. Both endpoints derive the
// same base interval from the connection nonce, so without per-side
// jitter their junk frames would fire in lockstep, a faint synchronized
// pattern a full-capture observer could measure.
func jitterInterval(sec int) time.Duration {
	base := time.Duration(sec) * time.Second
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	// 256 steps spread over [-25%, +25%].
	off := int64(b[0]) - 128 // [-128, 127]
	return base + time.Duration(int64(base)/256*off)
}

// smallCredits collects small accumulated credit amounts, so trickle streams
// (interactive sessions, 1-byte reads) never starve their sender. It returns the
// payloads rather than queueing them, because its caller is the goroutine that
// drains the queue: blocking on a full queue there would freeze the connection.
func (c *Conn) smallCredits() [][]byte {
	if c.creditBatch < c.initialWindow {
		// Read credits every full batch, and a batch is less than the window,
		// so the sender can never run dry. Sweeping would only add a lone
		// small CREDIT about 100 ms into every stream, a visible beat.
		return nil
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	var payloads [][]byte
	for _, st := range c.streams {
		st.mu.Lock()
		if st.consumed > 0 && now.Sub(st.lastCredit) > 100*time.Millisecond {
			payloads = append(payloads, ctrlCreditPayload(st.id, uint32(st.consumed)))
			st.consumed = 0
			st.lastCredit = now
		}
		st.mu.Unlock()
	}
	return payloads
}

// checkStall detects a connection cut silently on the path. The test is that we
// sent something and the peer has answered nothing since, so a quiet connection
// never trips it, however long it idles. A slow target does not either: the server
// answers pings by itself, without waiting for the target. It reports true if the
// connection was declared dead.
func (c *Conn) checkStall(now time.Time) bool {
	if c.role != Client {
		return false
	}
	probe := c.opt.StallProbe
	if probe <= 0 {
		probe = stallProbeDefault
	}
	// A write blocked this long means TCP itself gets no acknowledgements.
	if ws := c.writeStart.Load(); ws != 0 && now.Sub(time.Unix(0, ws)) > 2*probe {
		c.die(ErrStalled)
		return true
	}
	last := c.lastRecv.Load()
	if last == 0 {
		last = c.start.UnixNano()
	}
	if c.lastSend.Load() <= last || now.Sub(time.Unix(0, last)) < probe {
		c.pingAt = time.Time{}
		return false
	}
	if c.pingAt.IsZero() {
		c.pingAt = now
		select {
		case c.controlCh <- []byte{ctrlPing}:
			notify(c.dataCh)
		default: // the writer is stuck: the check above will catch it
		}
		return false
	}
	if now.Sub(c.pingAt) >= probe {
		c.die(ErrStalled)
		return true
	}
	return false
}

// Err returns why the connection died, or nil while it lives.
func (c *Conn) Err() error {
	c.deadMu.Lock()
	defer c.deadMu.Unlock()
	return c.deadErr
}

// closeGracefully ends a drained connection without losing data in flight. Our
// streams are finished, but the peer may still be reading them and sending
// credits. Closing the socket now would make those writes fail and reset the
// connection, which destroys whatever the peer has not read yet. So: stop
// writing, send a FIN, and keep reading until the peer's FIN, for a bounded time.
func (c *Conn) closeGracefully() {
	cw, ok := c.rwc.(interface{ CloseWrite() error })
	if !ok {
		return
	}
	close(c.stopWrite)
	timer := time.NewTimer(gracefulCloseWait)
	defer timer.Stop()
	select {
	case <-c.writerDone:
	case <-c.dying:
		return
	case <-timer.C:
		return
	}
	if cw.CloseWrite() != nil {
		return
	}
	select {
	case <-c.dying: // the read loop saw the peer's FIN
	case <-timer.C:
	}
}

// ---- monitor ----

func (c *Conn) monitorLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-c.dying:
			return
		case <-c.drained:
			// Draining complete: everything finished gracefully.
			c.closeGracefully()
			c.die(nil)
			return
		case <-tick.C:
		}

		now := c.now()
		if c.checkStall(now) {
			return
		}
		c.mu.Lock()
		if !c.draining {
			if c.bytesSent.Load()+c.bytesRecv.Load() >= int64(c.rotBytes) ||
				c.opened >= c.rotStreams ||
				int(now.Sub(c.start).Seconds()) >= c.rotSec {
				c.startDrainingLocked(GoAwayRotation, true)
			}
		} else if c.graceSec > 0 && len(c.streams) > 0 &&
			now.Sub(c.goAwayAt) > time.Duration(c.graceSec)*time.Second {
			c.mu.Unlock()
			c.die(ErrGoingAway) // grace expired: force close
			return
		}
		c.mu.Unlock()

		// Peer silence beyond twice the junk interval plus slack
		// means the connection is blackholed.
		if lr := c.lastRecv.Load(); lr > 0 {
			last := time.Unix(0, lr)
			if now.Sub(last) > time.Duration(2*c.idleJunkSec+30)*time.Second {
				c.die(ErrStalled)
				return
			}
		}
	}
}
