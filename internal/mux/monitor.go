package mux

import "time"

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
		c.sendControlAsync([]byte{ctrlPing})
		return false
	}
	if now.Sub(c.pingAt) >= probe {
		c.die(ErrStalled)
		return true
	}
	return false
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

		c.shrinkIdleBuffers()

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

// shrinkIdleBuffers releases oversized ring-buffer allocations on streams
// whose buffers have been empty for several monitor ticks.
func (c *Conn) shrinkIdleBuffers() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, st := range c.streams {
		st.mu.Lock()
		st.recv.maybeShrink(bufShrinkIdleTicks)
		st.pending.maybeShrink(bufShrinkIdleTicks)
		st.mu.Unlock()
	}
}
