package mux

import (
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
)

// grabResult is what one scheduling pass takes from a stream.
type grabResult struct {
	data []byte
	fin  bool
}

// takePrefix removes and returns the control payload due right before the
// stream's first frame, if any.
func (s *Stream) takePrefix() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.prefix
	s.prefix = nil
	return p
}

// grabInto takes at most one chunk from the stream into dst, respecting the
// credit window; called only by the write loop.
func (s *Stream) grabInto(dst []byte, target int) grabResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reset || s.dead != nil || s.awaitingOpen || (!s.flushed && s.pending.Len() > 0) {
		return grabResult{}
	}
	var res grabResult
	if n := min(int64(s.pending.Len()), s.window, int64(target), int64(len(dst))); n > 0 {
		got := s.pending.Read(dst[:int(n)])
		res.data = dst[:got]
		s.window -= int64(got)
		notify(s.windowNotify)
	}
	if s.pending.Len() == 0 && s.finQueued {
		res.fin = true
		s.finQueued = false
		s.wroteFin = true
		s.pending.Reset()
	}
	return res
}

// batchTarget draws how many bytes the next write may gather.
func (c *Conn) batchTarget() int {
	lo, hi := c.writeBatch[0], c.writeBatch[1]
	if hi <= lo {
		return lo
	}
	return lo + mrand.IntN(hi-lo+1)
}

func (c *Conn) writeLoop() {
	defer c.wg.Done()
	defer close(c.writerDone)

	holdTick := time.NewTicker(5 * time.Millisecond)
	defer holdTick.Stop()
	sweepTick := time.NewTicker(100 * time.Millisecond)
	defer sweepTick.Stop()

	idle := time.NewTimer(jitterInterval(c.idleJunkSec))
	defer idle.Stop()

	out := make([]byte, 0, 64<<10)
	chunkBuf := make([]byte, frame.MaxPlaintext)
	var live []*Stream
	var finished []*Stream
	var credits [][]byte // small credits, sent by this goroutine directly

	drainControl := func() {
		var derr error
		out, derr = c.appendControl(out[:0], credits)
		credits = nil
		if derr == nil && len(out) > 0 {
			_ = c.flush(out, nil)
		}
	}

	for {
		clear(finished)
		finished = finished[:0]
		var more bool
		var err error
		out, err = c.appendControl(out[:0], credits)
		credits = nil
		if err == nil {
			out, live, finished, more, err = c.appendStreams(out, live, finished, chunkBuf)
		}
		// Gather more of what is already waiting into the same write, up to
		// this write's target. Nothing waits for data that is not there.
		for target := c.batchTarget(); err == nil && more && len(out) < target; {
			out, live, finished, more, err = c.appendStreams(out, live, finished, chunkBuf)
		}
		if err == nil && len(out) > 0 {
			err = c.flush(out, finished)
			idle.Reset(jitterInterval(c.idleJunkSec))
		}
		// Release stream pointers before blocking so closed streams can be GC'd.
		clear(live)
		live = live[:0]
		clear(finished)
		finished = finished[:0]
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
				drainControl()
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
			out, err = c.w.EncodeJunkAppend(out[:0])
			if err == nil {
				c.writeStart.Store(c.now().UnixNano())
				_, err = c.rwc.Write(out)
				c.writeStart.Store(0)
			}
			if err != nil {
				c.die(err)
				return
			}
			c.bytesSent.Add(int64(len(out)))
			idle.Reset(jitterInterval(c.idleJunkSec))
		case <-c.stopWrite:
			drainControl()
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
		var err error
		out, err = c.w.EncodeAppend(out, frame.StreamControl, 0, p, -1)
		return err
	}
	for _, p := range extra {
		if err := encode(p); err != nil {
			return out, err
		}
	}
	c.ctrlMu.Lock()
	queued := c.ctrlQueue
	c.ctrlQueue = nil
	c.ctrlMu.Unlock()
	for _, p := range queued {
		if err := encode(p); err != nil {
			return out, err
		}
		if len(p) >= 5 && p[0] == ctrlOpen {
			c.releaseFirstData(binary.LittleEndian.Uint32(p[1:5]))
		}
	}
	return out, nil
}

// releaseFirstData lets the writer send a stream's data/FIN now that its
// OPEN is ahead of it in the batch.
func (c *Conn) releaseFirstData(id uint32) {
	st := c.lookupStream(id)
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.awaitingOpen {
		st.awaitingOpen = false
		if st.skipHold || st.finQueued {
			st.flushed = true
		}
	}
	st.mu.Unlock()
}

// appendStreams encodes one chunk per stream, for round-robin fairness. It reports
// the streams whose FIN is in this batch and whether data is left to send.
func (c *Conn) appendStreams(out []byte, live, finished []*Stream, chunkBuf []byte) (_ []byte, _ []*Stream, _ []*Stream, more bool, _ error) {
	c.mu.Lock()
	clear(live)
	live = live[:0]
	for _, st := range c.streams {
		live = append(live, st)
	}
	c.mu.Unlock()

	for _, st := range live {
		g := st.grabInto(chunkBuf, c.w.SampleChunkSize())
		if g.data == nil && !g.fin {
			continue
		}
		if p := st.takePrefix(); p != nil {
			var err error
			out, err = c.w.EncodeAppend(out, frame.StreamControl, 0, p, -1)
			if err != nil {
				return out, live, finished, false, err
			}
		}
		var flags uint8
		if g.fin {
			flags |= frame.FlagFIN
			finished = append(finished, st)
		}
		var err error
		out, err = c.w.EncodeAppend(out, st.id, flags, g.data, -1)
		if err != nil {
			return out, live, finished, false, err
		}
		if g.data != nil {
			st.mu.Lock()
			more = more || st.pending.Len() > 0
			st.mu.Unlock()
		}
	}
	return out, live, finished, more, nil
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
	if sec <= 0 {
		sec = 30
	}
	base := time.Duration(sec) * time.Second
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	// 256 steps spread over [-25%, +25%].
	off := int64(b[0]) - 128 // [-128, 127]
	return base + time.Duration(int64(base)/512*off)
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
