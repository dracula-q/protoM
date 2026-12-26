package mux

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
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

// maxControlQueue caps queued outbound control payloads so a stalled or
// flooding peer cannot grow memory unboundedly.
const maxControlQueue = 4096

// adaptiveBudgetDefault caps the total extra receive window (above each
// stream's initial window) that adaptive growth may grant across one
// connection. A single stream can still reach adaptiveMaxWindow.
const adaptiveBudgetDefault = 4 << 20

// openOKFallback is how long the server holds an OPEN_OK for a stream opened
// with data, waiting for the target's first bytes to carry it.
const openOKFallback = 300 * time.Millisecond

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
//
// Lock order (never invert):
//
//	Conn.mu -> Stream.mu -> Conn.ctrlMu (leaf)
//	Conn.deadMu is an independent leaf lock.
type Conn struct {
	role Role
	rwc  io.ReadWriteCloser
	w    *frame.Writer
	r    *frame.Reader
	opt  Options

	initialWindow        int
	creditBatch          int
	adaptiveWindowBudget int
	rotBytes             int
	rotSec               int
	rotStreams           int
	maxStreams           int
	holdMs               int
	bulkFlush            int
	writeBatch           [2]int
	idleJunkSec          int
	graceSec             int // 0: draining connections wait for their streams indefinitely
	dialTimeout          time.Duration

	lastSend   atomic.Int64 // when data last left, Unix nanoseconds
	writeStart atomic.Int64 // when the current write began; 0 if none
	pingAt     time.Time    // owned by the monitor goroutine

	now   func() time.Time
	start time.Time

	ctx     context.Context
	cancel  context.CancelFunc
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
	dead     bool
	goAwayAt time.Time
	drained  chan struct{} // closed once draining with no live streams

	opensQueuing int                        // streams allocated whose OPEN is not queued yet
	udpWait      map[[8]byte]chan [2]uint16 // binds awaiting a reply

	stopWrite  chan struct{} // tells the writer to exit for a graceful close
	writerDone chan struct{} // closed when the writer has exited

	held map[uint32]*Stream // streams inside their formation window

	ctrlMu     sync.Mutex // leaf lock: never acquire c.mu or st.mu while holding ctrlMu
	ctrlClosed bool
	ctrlQueue  [][]byte
	dataCh     chan struct{}

	bytesSent       atomic.Int64
	bytesRecv       atomic.Int64
	extraWindowUsed atomic.Int64 // extra adaptive window currently granted
	lastRecv        atomic.Int64 // unix nano; 0 until the first frame arrives

	// peerCap is the peer's stream cap learned from its first "going away"
	// refusal: stream IDs are sequential, so it accepted exactly id-1 streams.
	// 0 until learned.
	peerCap atomic.Int32
}

// New creates a Conn. rw is the transport connection, w and r are the
// session-phase frame codecs (from the handshake material).
func New(role Role, rw io.ReadWriteCloser, w *frame.Writer, r *frame.Reader, p Params, opt Options) *Conn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Conn{
		role:    role,
		rwc:     rw,
		w:       w,
		r:       r,
		opt:     opt,
		ctx:     ctx,
		cancel:  cancel,
		dying:   make(chan struct{}),
		streams: make(map[uint32]*Stream),
		held:    make(map[uint32]*Stream),
		drained: make(chan struct{}),

		stopWrite:  make(chan struct{}),
		writerDone: make(chan struct{}),
		dataCh:     make(chan struct{}, 1),
	}

	c.now = opt.Now
	if c.now == nil {
		c.now = time.Now
	}
	c.start = c.now()

	c.initialWindow = orDefault(opt.InitialWindow, orDefault(p.Window, 128<<10))
	c.creditBatch = orDefault(opt.CreditBatch, orDefault(p.CreditBatch, c.initialWindow/2))
	c.adaptiveWindowBudget = opt.ExtraWindowBudget
	if c.adaptiveWindowBudget <= 0 {
		c.adaptiveWindowBudget = adaptiveBudgetDefault
	}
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
	if _, err := a.marshal(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.dead {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if c.draining {
		c.mu.Unlock()
		return nil, ErrGoingAway
	}
	if len(c.streams) >= c.maxStreams {
		c.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	c.nextID++
	for isReservedStreamID(c.nextID) {
		c.nextID++
	}
	id := c.nextID
	payload, _ := ctrlOpenPayload(id, a) // the address was validated above
	st := newStream(c, id)
	// Never emit DATA or FIN for this stream before its ctrlOpen has been
	// encoded by writeLoop, even when len(first) == 0.
	st.awaitingOpen = true
	if len(first) > 0 {
		// Unflushed and not parked: the writer leaves the data alone until
		// it has encoded this stream's OPEN, so the data can never overtake
		// it, and both leave in the same write.
		st.pending.Write(first)
		st.skipHold = true
	}
	c.streams[id] = st
	c.opened++
	c.opensQueuing++
	// Queued under c.mu (the control queue's lock is a leaf), so OPENs leave in
	// stream ID order even with concurrent callers. The peer accepts streams in
	// the order it receives them, which lets a "going away" refusal reveal its
	// stream cap as id-1.
	queued := c.enqueueControl(payload, len(first) == 0)
	c.mu.Unlock()

	if !queued {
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

// PeerStreamCap returns the peer's stream cap if the peer revealed it by
// refusing a stream as "going away", or 0.
func (c *Conn) PeerStreamCap() int { return int(c.peerCap.Load()) }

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

// Err returns why the connection died, or nil while it lives.
func (c *Conn) Err() error {
	c.deadMu.Lock()
	defer c.deadMu.Unlock()
	return c.deadErr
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
		c.cancel()
		c.ctrlMu.Lock()
		c.ctrlClosed = true
		c.ctrlQueue = nil
		c.ctrlMu.Unlock()

		// Mark the connection and all live streams dead BEFORE closing
		// c.dying so waiters waking on <-c.dying always observe st.dead != nil
		// and handleOpen cannot admit new streams after teardown.
		c.mu.Lock()
		c.dead = true
		for _, st := range c.streams {
			st.mu.Lock()
			if st.dead == nil {
				st.dead = err
			}
			st.pending.Reset()
			st.releaseExtraWindowLocked()
			st.mu.Unlock()
			notify(st.recvNotify)
			notify(st.windowNotify)
		}
		c.mu.Unlock()

		c.rwc.Close()
		close(c.dying)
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

// reserveExtraWindow grants up to want bytes from the connection-wide adaptive
// window budget. It never blocks and never revokes granted credit: when the
// budget is exhausted it returns 0 and the stream keeps its current window.
func (c *Conn) reserveExtraWindow(want int) int {
	if want <= 0 || c.adaptiveWindowBudget <= 0 {
		return 0
	}
	for {
		used := c.extraWindowUsed.Load()
		room := int64(c.adaptiveWindowBudget) - used
		if room <= 0 {
			return 0
		}
		grant := int64(want)
		if grant > room {
			grant = room
		}
		if c.extraWindowUsed.CompareAndSwap(used, used+grant) {
			return int(grant)
		}
	}
}

// streamDone is called when a stream is finished (FIN both ways, RST or
// dial failure). Releasing the extra-window charge here also covers every
// teardown path that removes a stream from the connection.
func (c *Conn) streamDone(st *Stream) {
	st.releaseExtraWindow()
	c.removeStream(st.id)
}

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
		return ErrRefused
	case FailUnreachable:
		return ErrUnreachable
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

// ---- signaling & formation window ----

// signalData wakes the write loop.
func (c *Conn) signalData() { notify(c.dataCh) }

// enqueueControl appends a control payload without blocking (preventing
// AB-BA and writeLoop self-deadlocks). If the outbound queue exceeds
// maxControlQueue, the connection is declared stalled and torn down.
func (c *Conn) enqueueControl(p []byte, wake bool) bool {
	c.ctrlMu.Lock()
	if c.ctrlClosed {
		c.ctrlMu.Unlock()
		return false
	}
	if len(c.ctrlQueue) >= maxControlQueue {
		c.ctrlMu.Unlock()
		go c.die(ErrStalled)
		return false
	}
	c.ctrlQueue = append(c.ctrlQueue, p)
	c.ctrlMu.Unlock()
	if wake {
		notify(c.dataCh)
	}
	return true
}

// sendControlAsync queues a control payload and wakes the writer.
func (c *Conn) sendControlAsync(p []byte) bool {
	return c.enqueueControl(p, true)
}

// sendControlQuiet queues a control payload without waking the writer, for a
// caller about to wake it with more to send in the same write.
func (c *Conn) sendControlQuiet(p []byte) bool {
	return c.enqueueControl(p, false)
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
			// OpenWith data: the writer releases it with the OPEN. For
			// Open(a) without initial data, keep st parked until OPEN leaves.
			if st.skipHold {
				delete(c.held, id)
			}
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
