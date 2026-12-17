package tunnel

import (
	"context"
	"io"
	"net"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"protom/internal/mux"
)

type activeTCP struct {
	ep     tcpip.Endpoint
	conn   *gonet.TCPConn
	stream *mux.Stream
	direct net.Conn
	isDNS  bool
	once   sync.Once
}

func (a *activeTCP) abort() {
	a.once.Do(func() {
		if a.stream != nil {
			a.stream.Reset()
		}
		if a.direct != nil {
			_ = a.direct.Close()
		}
		if a.ep != nil {
			a.ep.Abort()
		}
		if a.conn != nil {
			_ = a.conn.Close()
		}
	})
}

func (st *Stack) registerTCP(a *activeTCP) bool {
	st.tcpMu.Lock()
	defer st.tcpMu.Unlock()
	if st.ctx.Err() != nil {
		return false
	}
	st.activeTCPs[a] = struct{}{}
	st.activeTCP.Add(1)
	return true
}

func (st *Stack) unregisterTCP(a *activeTCP) {
	st.tcpMu.Lock()
	if _, ok := st.activeTCPs[a]; ok {
		delete(st.activeTCPs, a)
		st.activeTCP.Add(-1)
	}
	st.tcpMu.Unlock()
}

func (st *Stack) abortAllTCP() {
	st.tcpMu.Lock()
	list := make([]*activeTCP, 0, len(st.activeTCPs))
	for a := range st.activeTCPs {
		list = append(list, a)
	}
	st.activeTCPs = make(map[*activeTCP]struct{})
	st.activeTCP.Store(0)
	st.tcpMu.Unlock()

	for _, a := range list {
		a.abort()
	}
}

func (st *Stack) handleTCP(r *tcp.ForwarderRequest) {
	if !st.enterHandler() {
		r.Complete(true)
		return
	}
	defer st.wg.Done()

	id := r.ID()
	dstAddrPort := id.Local

	// Enforce explicit IPv6 policy: never leak IPv6 outside TUN.
	if dstAddrPort.Addr().Is6() && st.cfg.IPv6Policy == IPv6Block {
		st.blockedIPv6.Add(1)
		r.Complete(true)
		return
	}

	var (
		dst   mux.Addr
		isDNS bool
	)
	if !st.isDNSBypassed(dstAddrPort.Addr()) {
		if up, ok := st.dns.match(dstAddrPort); ok {
			dst = up
			isDNS = true
			st.dnsQueriesTCP.Add(1)
		}
	}

	if !isDNS && st.shouldDirect(dstAddrPort.Addr()) {
		directConn, err := st.dialDirectTCP(st.ctx, dstAddrPort.String())
		if err != nil {
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, tcperr := r.CreateEndpoint(&wq)
		if tcperr != nil {
			_ = directConn.Close()
			r.Complete(true)
			return
		}
		r.Complete(false)

		conn := gonet.NewTCPConn(&wq, ep)
		active := &activeTCP{ep: ep, conn: conn, direct: directConn, isDNS: dstAddrPort.Port() == 53}
		if !st.registerTCP(active) {
			active.abort()
			return
		}
		st.directTCP.Add(1)
		defer func() {
			st.unregisterTCP(active)
			_ = directConn.Close()
			_ = conn.Close()
		}()
		st.bridgeDirectTCP(active)
		return
	}

	if !isDNS {
		var err error
		dst, err = addrPortToMux(dstAddrPort)
		if err != nil {
			r.Complete(true)
			return
		}
	}

	// Open the protoM stream once via the Dialer (no retries above Balancer!).
	// On dial failure or WaitReady failure, reject/RST immediately.
	stream, err := st.openStreamContext(st.ctx, dst)
	if err != nil {
		r.Complete(true)
		return
	}
	if err := waitStreamReady(st.ctx, stream); err != nil {
		stream.Reset()
		r.Complete(true)
		return
	}

	var wq waiter.Queue
	ep, tcperr := r.CreateEndpoint(&wq)
	if tcperr != nil {
		stream.Reset()
		r.Complete(true)
		return
	}
	r.Complete(false)

	conn := gonet.NewTCPConn(&wq, ep)
	active := &activeTCP{ep: ep, conn: conn, stream: stream, isDNS: isDNS}
	if !st.registerTCP(active) {
		active.abort()
		return
	}
	defer func() {
		st.unregisterTCP(active)
		_ = conn.Close()
	}()

	st.bridgeTCP(active)
}

func (st *Stack) openStreamContext(ctx context.Context, dst mux.Addr) (*mux.Stream, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	type openResult struct {
		st  *mux.Stream
		err error
	}
	ch := make(chan openResult, 1)
	go func() {
		s, err := st.dialer.Open(dst, nil)
		ch <- openResult{s, err}
	}()
	select {
	case res := <-ch:
		return res.st, res.err
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.st != nil {
				res.st.Reset()
			}
		}()
		return nil, ctx.Err()
	}
}

func waitStreamReady(ctx context.Context, s *mux.Stream) error {
	done := make(chan error, 1)
	go func() {
		done <- s.WaitReady()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		s.Reset()
		<-done
		return ctx.Err()
	}
}

func (st *Stack) bridgeTCP(a *activeTCP) {
	var wg sync.WaitGroup
	wg.Add(2)

	// stream -> local TCPConn
	go func() {
		defer wg.Done()
		var dstWriter io.Writer = a.conn
		if a.isDNS && st.split != nil && st.split.Active() {
			dstWriter = &dnsSniffWriter{
				w:       a.conn,
				sniffer: tcpDNSSniffer{onMsg: st.inspectDNSResponse},
			}
		}
		buf := make([]byte, defaultTCPCopyBufSize)
		if _, err := io.CopyBuffer(dstWriter, a.stream, buf); err != nil {
			a.ep.Abort()
			_ = a.conn.Close()
			return
		}
		_ = a.conn.CloseWrite()
	}()

	// local TCPConn -> stream
	go func() {
		defer wg.Done()
		buf := make([]byte, defaultTCPCopyBufSize)
		if _, err := io.CopyBuffer(a.stream, a.conn, buf); err != nil {
			a.stream.Reset()
			return
		}
		_ = a.stream.Close()
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-st.ctx.Done():
		a.abort()
		<-done
	case <-a.stream.ConnDying():
		// Close local read side gracefully without sending RST; if the stream
		// actually died before peer FIN, the stream->local copier will observe
		// the error and call ep.Abort() itself.
		_ = a.conn.CloseRead()
		<-done
	}
}

func (st *Stack) bridgeDirectTCP(a *activeTCP) {
	var wg sync.WaitGroup
	wg.Add(2)

	// direct -> local TCPConn
	go func() {
		defer wg.Done()
		var dstWriter io.Writer = a.conn
		if a.isDNS && st.split != nil && st.split.Active() {
			dstWriter = &dnsSniffWriter{
				w:       a.conn,
				sniffer: tcpDNSSniffer{onMsg: st.inspectDNSResponse},
			}
		}
		buf := make([]byte, defaultTCPCopyBufSize)
		if _, err := io.CopyBuffer(dstWriter, a.direct, buf); err != nil {
			a.ep.Abort()
			_ = a.conn.Close()
			return
		}
		_ = a.conn.CloseWrite()
	}()

	// local TCPConn -> direct
	go func() {
		defer wg.Done()
		buf := make([]byte, defaultTCPCopyBufSize)
		if _, err := io.CopyBuffer(a.direct, a.conn, buf); err != nil {
			_ = a.direct.Close()
			return
		}
		if cw, ok := a.direct.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-st.ctx.Done():
		a.abort()
		<-done
	}
}

// dnsSniffWriter feeds TCP DNS response bytes to tcpDNSSniffer BEFORE writing
// them to the local TUN socket so resolved IPs are cached in SplitMatcher
// before the application receives the DNS reply.
type dnsSniffWriter struct {
	w       io.Writer
	sniffer tcpDNSSniffer
}

func (d *dnsSniffWriter) Write(p []byte) (int, error) {
	d.sniffer.Feed(p)
	return d.w.Write(p)
}
