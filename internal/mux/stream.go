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

	window    int64 // send credits remaining
	pending   buf   // unsent bytes (bounded by one window)
	finQueued bool  // send FIN after pending
	wroteFin  bool  // FIN sent
	flushed   bool  // first data chunk already scheduled
	// awaitingOpen: OpenWith data waits for the writer to encode the OPEN.
	awaitingOpen bool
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
		return ErrClosed
	}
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
			s.consumed += r
			var credit int
			if s.consumed >= s.conn.creditBatch {
				credit = s.consumed
				s.consumed = 0
				s.lastCredit = s.conn.now()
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
		if s.dead != nil {
			s.mu.Unlock()
			return 0, s.dead
		}
		if s.fin {
			s.mu.Unlock()
			return 0, io.EOF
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

// Reset aborts the stream in both directions without flushing (RST).
func (s *Stream) Reset() {
	s.mu.Lock()
	if s.reset {
		s.mu.Unlock()
		return
	}
	s.reset = true
	s.pending.Reset()
	s.finQueued = false
	s.mu.Unlock()
	notify(s.recvNotify)
	notify(s.windowNotify)
	s.conn.sendControlAsync(ctrlSimple(ctrlReset, s.id))
	s.conn.streamDone(s)
}

// buf is a growable byte queue. It is not safe for concurrent use; it is
// always guarded by the owning Stream's mutex.
type buf struct{ b []byte }

func (q *buf) Write(p []byte) { q.b = append(q.b, p...) }
func (q *buf) Read(p []byte) int {
	n := copy(p, q.b)
	q.b = q.b[n:]
	return n
}
func (q *buf) Len() int { return len(q.b) }
func (q *buf) Reset()   { q.b = q.b[:0] }

// Take removes and returns the first n bytes.
func (q *buf) Take(n int) []byte {
	out := make([]byte, n)
	q.Read(out)
	return out
}

// ConnDying exposes the owning connection's death channel (used by
// entry-point bridges to abort local sockets when the tunnel dies).
func (s *Stream) ConnDying() <-chan struct{} { return s.conn.dying }
