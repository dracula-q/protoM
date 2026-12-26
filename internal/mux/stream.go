package mux

import (
	"io"
	"sync"
	"time"
)

// Stream is one multiplexed application stream (io.ReadWriteCloser).
//
// Concurrency contract: at most one goroutine in Read and one in Write
// (the natural piping pattern). Close and Reset are safe from any
// goroutine.
//
// Write never blocks on flow control directly; it queues into a bounded
// pending buffer (one credit window) and the connection writer drains
// it. Close is a half-close: queued data is flushed first, then a FIN
// frame is sent, and the stream keeps receiving until the peer's FIN
// arrives.
type Stream struct {
	id   uint32
	conn *Conn

	established chan struct{} // closed when the dial result is known

	mu           sync.Mutex
	establishErr error     // set before established closes
	recv         buf       // bounded by the credit window
	fin          bool      // peer sent FIN (EOF once recv drains)
	reset        bool      // hard error both ways
	dead         error     // connection-level failure
	consumed     int       // bytes consumed since the last CREDIT
	lastCredit   time.Time // when the last CREDIT was sent
	recvWindow   int       // total credit granted beyond bytes already returned
	extraHeld    int       // extra recvWindow charged to the connection budget
	fastBytes    int       // bytes consumed in consecutive promptly drained batches

	window    int64 // send credits remaining
	pending   buf   // unsent bytes (bounded by one window)
	finQueued bool  // send FIN after pending
	wroteFin  bool  // FIN sent
	flushed   bool  // first data chunk already scheduled
	// awaitingOpen: stream waits for writeLoop to encode its OPEN before any
	// DATA or FIN frame can be emitted.
	awaitingOpen bool
	// skipHold: OpenWith(a, first) with non-empty first data skips the
	// formation window as soon as OPEN is encoded.
	skipHold bool
	// gotData: the peer has sent data on this stream (server: before the
	// dial completed, it means the client opened with data).
	gotData bool
	// prefix is a control payload due right before the stream's first frame
	// (server: a held-back OPEN_OK).
	prefix     []byte
	firstWrite time.Time // start of the formation window

	recvNotify   chan struct{} // signaled on recv/fin/reset/dead change
	windowNotify chan struct{} // signaled when pending drains
}

// notify is a single-slot wakeup.
func notify(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// newStream builds a stream in the established-pending state (client
// side) or pre-established (server side closes the channel itself).
func newStream(c *Conn, id uint32) *Stream {
	return &Stream{
		id:           id,
		conn:         c,
		established:  make(chan struct{}),
		window:       int64(c.initialWindow),
		recvWindow:   c.initialWindow,
		recvNotify:   make(chan struct{}, 1),
		windowNotify: make(chan struct{}, 1),
		lastCredit:   c.now(),
	}
}

// flushedSet reports whether the formation window is over.
func (s *Stream) flushedSet() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.flushed
}

// markFlushed ends the formation window. OpenWith data stays put until the
// writer has encoded the stream's OPEN.
func (s *Stream) markFlushed() {
	s.mu.Lock()
	if !s.awaitingOpen {
		s.flushed = true
	}
	s.mu.Unlock()
}

// WaitReady blocks until the server reports the dial result for this
// stream (client side).
func (s *Stream) WaitReady() error {
	select {
	case <-s.established:
		return s.establishErr
	case <-s.conn.dying:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.establishErr != nil {
			return s.establishErr
		}
		if s.dead != nil {
			return s.dead
		}
		if err := s.conn.Err(); err != nil {
			return err
		}
		return ErrClosed
	}
}

const adaptiveMaxWindow = 1 << 20

// releaseExtraWindowLocked returns this stream's charged adaptive window to
// the connection budget. The advertised recvWindow itself is never reduced:
// credit already granted to the sender stays valid. Caller holds s.mu.
func (s *Stream) releaseExtraWindowLocked() {
	if s.extraHeld != 0 {
		s.conn.extraWindowUsed.Add(-int64(s.extraHeld))
		s.extraHeld = 0
	}
}

func (s *Stream) releaseExtraWindow() {
	s.mu.Lock()
	s.releaseExtraWindowLocked()
	s.mu.Unlock()
}

// growWindow returns the extra credit for this batch. The caller holds s.mu.
// Only the receiver enlarges its own buffer allowance, before advertising it.
// Growth additionally draws from a shared per-connection budget; if that
// budget is exhausted the stream keeps its current window and only returns
// the credit for bytes it consumed.
func (s *Stream) growWindow(now time.Time) int {
	c := s.conn
	if c.opt.InitialWindow != 0 || c.opt.CreditBatch != 0 || c.initialWindow >= adaptiveMaxWindow ||
		c.creditBatch >= c.initialWindow || s.reset || s.dead != nil {
		return 0
	}
	limit := min(8*c.initialWindow, adaptiveMaxWindow)
	if s.recvWindow >= limit {
		return 0
	}
	if now.Sub(s.lastCredit) > 500*time.Millisecond || s.recv.Len() > s.recvWindow/4 {
		s.fastBytes = 0
		return 0
	}
	warmup := max(256<<10, 2*c.initialWindow)
	if s.fastBytes < warmup {
		s.fastBytes += s.consumed
		return 0
	}
	extra := min(c.creditBatch, limit-s.recvWindow)
	if extra <= 0 {
		return 0
	}
	extra = c.reserveExtraWindow(extra)
	if extra <= 0 {
		return 0
	}
	s.recvWindow += extra
	s.extraHeld += extra
	return extra
}

// Read reads received data. It returns io.EOF once the peer's FIN has
// arrived and all buffered data is consumed. Consumed bytes are returned
// to the sender as credit window updates.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if n := s.recv.Len(); n > 0 {
			r := s.recv.Read(p)
			if s.fin && s.recv.Len() == 0 {
				s.recv.Reset()
			}
			s.consumed += r
			var credit int
			if !s.fin && s.consumed >= s.conn.creditBatch {
				now := s.conn.now()
				credit = s.consumed + s.growWindow(now)
				s.consumed = 0
				s.lastCredit = now
			}
			s.mu.Unlock()
			if credit > 0 {
				s.conn.sendControlAsync(ctrlCreditPayload(s.id, uint32(credit)))
			}
			return r, nil
		}
		if s.reset {
			s.mu.Unlock()
			return 0, ErrReset
		}
		if s.fin {
			s.recv.Reset()
			s.mu.Unlock()
			return 0, io.EOF
		}
		if s.dead != nil {
			s.mu.Unlock()
			return 0, s.dead
		}
		if isClosedChan(s.conn.dying) {
			s.mu.Unlock()
			if err := s.conn.Err(); err != nil {
				return 0, err
			}
			return 0, ErrClosed
		}
		s.mu.Unlock()

		select {
		case <-s.recvNotify:
		case <-s.conn.dying:
			// Loop: the state now carries the failure.
		}
	}
}

// Write queues data for sending. It blocks only while the pending buffer
// is full (one credit window), which is the stream's backpressure. The
// first write of a stream enters a short formation window (HoldMs): the
// data is held briefly so that a nested protocol handshake (e.g. a TLS
// ClientHello split across writes) leaves as few, fuller frames —
// breaking the tiny-request/bursty-response correlation a classifier
// could otherwise measure.
func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	maxPending := int64(s.conn.initialWindow)
	for {
		s.mu.Lock()
		if s.reset {
			s.mu.Unlock()
			return 0, ErrReset
		}
		if s.dead != nil {
			s.mu.Unlock()
			return 0, s.dead
		}
		if isClosedChan(s.conn.dying) {
			s.mu.Unlock()
			if err := s.conn.Err(); err != nil {
				return 0, err
			}
			return 0, ErrClosed
		}
		if s.wroteFin || s.finQueued {
			s.mu.Unlock()
			return 0, ErrStreamGone
		}
		if int64(s.pending.Len()) == 0 || int64(s.pending.Len()+len(p)) <= maxPending {
			if !s.flushed {
				if s.firstWrite.IsZero() {
					s.firstWrite = s.conn.now()
				}
				s.pending.Write(p)
				s.mu.Unlock()
				s.conn.parkHeld(s)
				return len(p), nil
			}
			s.pending.Write(p)
			s.mu.Unlock()
			s.conn.signalData()
			return len(p), nil
		}
		s.mu.Unlock()

		select {
		case <-s.windowNotify:
		case <-s.conn.dying:
			// Loop: the state now carries the failure.
		}
	}
}

// Close half-closes the write side: queued data is flushed, then FIN.
// Reading continues to work until the peer's FIN.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.wroteFin || s.finQueued {
		s.mu.Unlock()
		return nil
	}
	if s.reset || s.dead != nil {
		s.mu.Unlock()
		return ErrStreamGone
	}
	s.finQueued = true
	s.mu.Unlock()
	s.conn.signalData()
	s.conn.releaseHeld(s) // a closed stream must not stay parked
	return nil
}

// failEstablishLocked completes WaitReady with err if not already established.
// Caller must hold s.mu.
func (s *Stream) failEstablishLocked(err error) {
	if !isClosedChan(s.established) {
		s.establishErr = err
		close(s.established)
	}
}

// Reset aborts the stream in both directions without flushing (RST).
func (s *Stream) Reset() {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	s.reset = true
	s.pending.Reset()
	s.prefix = nil
	s.finQueued = false
	s.releaseExtraWindowLocked()
	s.failEstablishLocked(ErrReset)
	s.mu.Unlock()
	notify(s.recvNotify)
	notify(s.windowNotify)
	s.conn.sendControlAsync(ctrlSimple(ctrlReset, s.id))
	s.conn.streamDone(s)
}

// maxRetainedBuf is the largest ring-buffer backing array kept across idle
// periods. Buffers that grew above this during a burst are capped to this
// size once empty for bufShrinkIdleTicks monitor ticks, retaining a bounded
// buffer for reuse instead of freeing it and regrowing through 4 KiB steps.
const (
	maxRetainedBuf     = 64 << 10
	bufShrinkIdleTicks = 5
)

// buf is a growable ring buffer. It is not safe for concurrent use; it is
// always guarded by the owning Stream's mutex.
type buf struct {
	b         []byte
	head      int
	n         int
	idleTicks uint8
}

func (q *buf) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	q.idleTicks = 0
	if q.n+len(p) > len(q.b) {
		newCap := max(len(q.b)*2, 4096)
		for newCap < q.n+len(p) {
			newCap *= 2
		}
		nb := make([]byte, newCap)
		if q.n > 0 {
			first := min(q.n, len(q.b)-q.head)
			copy(nb, q.b[q.head:q.head+first])
			if first < q.n {
				copy(nb[first:], q.b[:q.n-first])
			}
		}
		q.b = nb
		q.head = 0
	}
	tail := (q.head + q.n) % len(q.b)
	first := min(len(p), len(q.b)-tail)
	copy(q.b[tail:tail+first], p[:first])
	if first < len(p) {
		copy(q.b[:len(p)-first], p[first:])
	}
	q.n += len(p)
}

func (q *buf) Read(p []byte) int {
	if q.n == 0 || len(p) == 0 {
		return 0
	}
	want := min(len(p), q.n)
	first := min(want, len(q.b)-q.head)
	copy(p[:first], q.b[q.head:q.head+first])
	if first < want {
		copy(p[first:want], q.b[:want-first])
	}
	q.n -= want
	if q.n == 0 {
		q.head = 0
	} else {
		q.head = (q.head + want) % len(q.b)
	}
	return want
}

func (q *buf) Len() int { return q.n }

func (q *buf) Reset() {
	q.b = nil
	q.head = 0
	q.n = 0
	q.idleTicks = 0
}

// maybeShrink caps an oversized empty backing array after limit consecutive
// empty ticks so idle streams do not retain peak burst allocations. It keeps a
// reusable maxRetainedBuf-sized backing array to avoid reallocating on every
// subsequent normal burst.
func (q *buf) maybeShrink(limit uint8) {
	if q.n > 0 || len(q.b) <= maxRetainedBuf {
		q.idleTicks = 0
		return
	}
	q.idleTicks++
	if q.idleTicks >= limit {
		q.b = make([]byte, maxRetainedBuf)
		q.head = 0
		q.idleTicks = 0
	}
}

// ConnDying exposes the owning connection's death channel (used by
// entry-point bridges to abort local sockets when the tunnel dies).
func (s *Stream) ConnDying() <-chan struct{} { return s.conn.dying }
