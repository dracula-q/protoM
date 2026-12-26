package mux

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
)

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
		f, err := c.r.DecodeReuse(frameBuf[:total])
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
			if err := c.deliver(&f); err != nil {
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
			if c.role != Client {
				return ErrProtocol
			}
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
			st.prefix = nil
			st.releaseExtraWindowLocked()
			st.failEstablishLocked(ErrReset)
			st.mu.Unlock()
			notify(st.recvNotify)
			notify(st.windowNotify)
			c.streamDone(st)
			return nil
		}
		return ErrProtocol

	case failMsg:
		if c.role != Client {
			return ErrProtocol
		}
		if m.reason == FailGoingAway {
			// The peer stopped taking streams on this connection. If its GOAWAY
			// has not arrived first (rotation and shutdown send GOAWAY before
			// refusing), the refusal reveals a stream cap lower than ours:
			// stream IDs are sequential, so it accepted exactly id-1 streams.
			c.mu.Lock()
			wasDraining := c.draining
			c.startDrainingLocked(GoAwayRotation, false)
			c.mu.Unlock()
			if accepted := int32(m.id) - 1; !wasDraining && accepted > 0 {
				c.peerCap.CompareAndSwap(0, accepted)
			}
		}
		st := c.lookupStream(m.id)
		if st == nil {
			return nil
		}
		err := failError(m.reason)
		st.mu.Lock()
		st.failEstablishLocked(err)
		if st.dead == nil {
			st.dead = err
		}
		st.releaseExtraWindowLocked()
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

func (c *Conn) handleOpen(m openMsg) error {
	if isReservedStreamID(m.id) {
		return ErrProtocol
	}
	c.mu.Lock()
	if c.dead {
		c.mu.Unlock()
		return ErrClosed
	}
	// opened >= rotStreams: the cap was reached and GOAWAY is on its way (it
	// leaves after the cap-th dial). A peer with a higher cap of its own, such
	// as a client whose server overrides rotation.streams lower, may still send
	// OPENs meanwhile; they move to another connection like any late OPEN.
	if c.draining || c.opened >= c.rotStreams {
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
	failAndMaybeDrain := func(reason byte, err error) {
		c.failOpen(st, reason, err)
		if drainAfter && c.ctx.Err() == nil {
			c.GoAway(GoAwayRotation)
		}
	}
	if c.opt.DialStream == nil && c.opt.DialContext == nil && c.opt.Dial == nil {
		failAndMaybeDrain(FailNetError, errors.New("mux: no dial function"))
		return
	}
	var target io.ReadWriteCloser
	var err error
	confirmed := false
	if c.opt.DialStream != nil || c.opt.DialContext != nil {
		dctx, dcancel := context.WithTimeout(c.ctx, c.dialTimeout)
		if c.opt.DialStream != nil {
			peek := func(ctx context.Context, limit int, inspect func([]byte) bool) error {
				return st.peekInitial(ctx, limit, inspect, &confirmed)
			}
			target, err = c.opt.DialStream(dctx, a, peek)
		} else {
			target, err = c.opt.DialContext(dctx, a)
		}
		dcancel()
		if err != nil && c.ctx.Err() != nil {
			return
		}
	} else {
		type dialResult struct {
			target io.ReadWriteCloser
			err    error
		}
		ch := make(chan dialResult, 1)
		go func() {
			t, derr := c.opt.Dial(a)
			ch <- dialResult{t, derr}
		}()
		// A dial that finishes after we stopped waiting must not leak its connection.
		abandon := func() {
			go func() {
				if late := <-ch; late.target != nil {
					late.target.Close()
				}
			}()
		}
		select {
		case res := <-ch:
			target, err = res.target, res.err
		case <-time.After(c.dialTimeout):
			abandon()
			failAndMaybeDrain(FailNetError, errors.New("mux: dial timeout"))
			return
		case <-c.dying:
			abandon()
			return
		}
	}
	if confirmed {
		// OPEN_OK already went out to unblock a client waiting for the
		// handshake. A subsequent refusal must be a reset, not OPEN_FAIL.
		if err != nil {
			st.Reset()
		}
		if drainAfter {
			c.GoAway(GoAwayRotation)
		}
		if err == nil {
			c.pipeStream(st, target)
		}
		return
	}
	if err != nil {
		var reason byte = FailNetError
		if re, ok := err.(interface{ FailReason() byte }); ok {
			reason = re.FailReason()
		} else if errors.Is(err, ErrBadAddr) {
			reason = FailBadAddr
		}
		failAndMaybeDrain(reason, err)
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
	c.pipeStream(st, target)
}

// No other goroutine reads this stream before pipeStream starts. The receive
// ring therefore begins at offset zero. Leave all bytes and credit untouched.
func (s *Stream) peekInitial(ctx context.Context, limit int, inspect func([]byte) bool, confirmed *bool) error {
	seen := 0
	for {
		s.mu.Lock()
		if s.reset || s.dead != nil {
			s.mu.Unlock()
			return ErrReset
		}
		n := min(s.recv.Len(), limit)
		fin := s.fin
		done := n > seen && inspect(s.recv.b[:n:n])
		s.mu.Unlock()
		if done || fin || n == limit {
			return nil
		}
		seen = n
		if !*confirmed {
			if !s.conn.sendControlAsync(ctrlSimple(ctrlOpenOK, s.id)) {
				return ErrClosed
			}
			*confirmed = true
		}
		select {
		case <-s.recvNotify:
		case <-s.conn.dying:
			return ErrClosed
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *Conn) failOpen(st *Stream, reason byte, err error) {
	c.sendControlAsync(ctrlOpenFailPayload(st.id, reason))
	st.mu.Lock()
	st.establishErr = err
	st.dead = err
	st.pending.Reset()
	st.releaseExtraWindowLocked()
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
		st.releaseExtraWindowLocked()
		st.mu.Unlock()
		return nil
	}
	if st.fin && len(f.Payload) > 0 {
		st.mu.Unlock()
		return ErrProtocol
	}
	// Retain the original tolerance for small windows. Extra credit only
	// authorizes the bytes explicitly granted by this receiver.
	if st.recv.Len()+len(f.Payload) > max(2*c.initialWindow, st.recvWindow) {
		// The peer ignores the credit window (broken or hostile).
		st.mu.Unlock()
		return ErrProtocol
	}
	st.recv.Write(f.Payload)
	st.gotData = true
	if fin {
		st.fin = true
		// No data may follow FIN, so its extra window no longer needs to
		// stay charged. recvWindow is deliberately left unchanged.
		st.releaseExtraWindowLocked()
	}
	st.mu.Unlock()
	notify(st.recvNotify)
	if fin {
		c.maybeFinish(st)
	}
	return nil
}
