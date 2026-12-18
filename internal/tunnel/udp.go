package tunnel

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"protom/internal/balance"
	"protom/internal/mux"
)

const maxPendingDNSPerAssoc = 256

type udpFlowKey struct {
	client netip.AddrPort
	dst    netip.AddrPort
}

type udpFlow struct {
	key        udpFlowKey
	forwardDst mux.Addr
	isDNS      bool
	direct     bool
	ep         tcpip.Endpoint
	conn       *gonet.UDPConn
	directSock *net.UDPConn
	queries    dnsQueries
	assoc      *udpClientAssoc

	lastActive atomic.Int64 // unix nanos
	closeOnce  sync.Once
}

func (f *udpFlow) touch() {
	f.lastActive.Store(time.Now().UnixNano())
}

func (f *udpFlow) close() {
	f.closeOnce.Do(func() {
		_ = f.conn.Close()
		if f.directSock != nil {
			_ = f.directSock.Close()
		}
	})
}

// udpClientAssoc owns one balance.Datagrams association per client source
// IP:port so all outbound UDP packets from one client socket share a single
// stable NAT mapping on the protoM exit server.
type udpClientAssoc struct {
	client   netip.AddrPort
	dgram    balance.Datagrams
	closedCh chan struct{}

	mu         sync.Mutex
	flows      map[netip.AddrPort]*udpFlow // keyed by original dst IP:port
	pendingDNS map[uint16]*udpFlow         // DNS TXID -> hijacked DNS flow (preserves original queried dst IP)
	lastDNS    *udpFlow                    // fallback for hijacked DNS replies
	closed     bool
}

func (a *udpClientAssoc) close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	if a.closedCh != nil {
		close(a.closedCh)
	}
	d := a.dgram
	flows := make([]*udpFlow, 0, len(a.flows))
	for _, f := range a.flows {
		flows = append(flows, f)
	}
	a.flows = nil
	a.pendingDNS = nil
	a.lastDNS = nil
	a.mu.Unlock()

	for _, f := range flows {
		f.close()
	}
	if d != nil {
		_ = d.Close()
	}
}

type udpTable struct {
	st *Stack

	mu     sync.Mutex
	closed bool
	assocs map[netip.AddrPort]*udpClientAssoc
	flows  map[udpFlowKey]*udpFlow
}

func newUDPTable(st *Stack) *udpTable {
	return &udpTable{
		st:     st,
		assocs: make(map[netip.AddrPort]*udpClientAssoc),
		flows:  make(map[udpFlowKey]*udpFlow),
	}
}

func (st *Stack) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst := id.Local
	src := id.Remote

	// Enforce explicit IPv6 policy. Returning false ensures gVisor DecRefs r.pkt.
	if dst.Addr().Is6() && st.cfg.IPv6Policy == IPv6Block {
		st.blockedIPv6.Add(1)
		return false
	}

	// Drop QUIC (UDP/443) when configured so browsers fall back to TCP.
	if st.cfg.BlockQUIC && dst.Port() == 443 {
		st.blockedQUIC.Add(1)
		return false
	}

	var forwardDst mux.Addr
	var isDNS bool
	var direct bool
	if !st.isDNSBypassed(dst.Addr()) {
		if up, ok := st.dns.match(dst); ok {
			forwardDst = up
			isDNS = true
		}
	}
	if !isDNS {
		if st.shouldDirect(dst.Addr()) {
			direct = true
		} else {
			var err error
			forwardDst, err = addrPortToMux(dst)
			if err != nil {
				return false
			}
		}
	}

	if !st.enterHandler() {
		return false
	}

	var wq waiter.Queue
	ep, tcperr := r.CreateEndpoint(&wq)
	if tcperr != nil {
		st.wg.Done()
		return false
	}

	conn := gonet.NewUDPConn(&wq, ep)
	key := udpFlowKey{client: src, dst: dst}
	flow := &udpFlow{
		key:        key,
		forwardDst: forwardDst,
		isDNS:      isDNS,
		direct:     direct,
		ep:         ep,
		conn:       conn,
	}
	flow.touch()

	if direct {
		go st.udpMgr.serveDirectFlow(flow)
	} else {
		go st.udpMgr.serveFlow(flow)
	}
	return true
}

func (t *udpTable) getOrCreateAssoc(client netip.AddrPort) (*udpClientAssoc, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, mux.ErrClosed
	}
	if a, ok := t.assocs[client]; ok {
		t.mu.Unlock()
		return a, nil
	}
	t.mu.Unlock()

	assoc := &udpClientAssoc{
		client:     client,
		closedCh:   make(chan struct{}),
		flows:      make(map[netip.AddrPort]*udpFlow),
		pendingDNS: make(map[uint16]*udpFlow),
	}
	dgram, err := t.st.dialer.DialUDP(func(from mux.Addr, payload []byte) {
		t.deliverReply(assoc, from, payload)
	})
	if err != nil {
		return nil, err
	}
	assoc.dgram = dgram

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = dgram.Close()
		return nil, mux.ErrClosed
	}
	if existing, ok := t.assocs[client]; ok {
		t.mu.Unlock()
		_ = dgram.Close()
		return existing, nil
	}
	t.assocs[client] = assoc
	t.mu.Unlock()

	if lostCh := dgram.Lost(); lostCh != nil {
		go func(a *udpClientAssoc, lost <-chan struct{}) {
			select {
			case <-lost:
				t.invalidateAssoc(a)
			case <-a.closedCh:
			case <-t.st.ctx.Done():
			}
		}(assoc, lostCh)
	}
	return assoc, nil
}

func (t *udpTable) invalidateAssoc(a *udpClientAssoc) {
	if a == nil {
		return
	}
	t.mu.Lock()
	if cur, ok := t.assocs[a.client]; ok && cur == a {
		delete(t.assocs, a.client)
	}
	t.mu.Unlock()
	a.close()
}

func (t *udpTable) isClosed() bool {
	t.mu.Lock()
	c := t.closed
	t.mu.Unlock()
	return c
}

func (t *udpTable) registerFlow(flow *udpFlow, assoc *udpClientAssoc) bool {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return false
	}

	var evicted *udpFlow
	if len(t.flows) >= t.st.cfg.MaxUDPFlows {
		// Evict the oldest idle flow to stay strictly bounded by MaxUDPFlows.
		var oldestKey udpFlowKey
		var oldestTS int64
		for k, f := range t.flows {
			ts := f.lastActive.Load()
			if evicted == nil || ts < oldestTS {
				evicted = f
				oldestKey = k
				oldestTS = ts
			}
		}
		if evicted != nil {
			delete(t.flows, oldestKey)
			t.st.activeUDP.Add(-1)
		}
	}

	flow.assoc = assoc
	t.flows[flow.key] = flow
	t.st.activeUDP.Add(1)
	t.mu.Unlock()

	if evicted != nil {
		t.detachFromAssoc(evicted)
		evicted.close()
	}

	if assoc == nil {
		return true
	}

	assoc.mu.Lock()
	if assoc.closed {
		assoc.mu.Unlock()
		t.removeFlow(flow)
		return false
	}
	assoc.flows[flow.key.dst] = flow
	if flow.isDNS {
		assoc.lastDNS = flow
	}
	assoc.mu.Unlock()
	return true
}

func (t *udpTable) detachFromAssoc(flow *udpFlow) {
	if flow.assoc == nil {
		return
	}
	a := flow.assoc
	a.mu.Lock()
	if cur, ok := a.flows[flow.key.dst]; ok && cur == flow {
		delete(a.flows, flow.key.dst)
	}
	for txid, f := range a.pendingDNS {
		if f == flow {
			delete(a.pendingDNS, txid)
		}
	}
	if a.lastDNS == flow {
		a.lastDNS = nil
		for _, f := range a.flows {
			if f.isDNS {
				a.lastDNS = f
				break
			}
		}
	}
	empty := len(a.flows) == 0
	a.mu.Unlock()

	if empty {
		t.mu.Lock()
		if cur, ok := t.assocs[a.client]; ok && cur == a {
			a.mu.Lock()
			stillEmpty := len(a.flows) == 0
			a.mu.Unlock()
			if stillEmpty {
				delete(t.assocs, a.client)
				t.mu.Unlock()
				a.close()
				return
			}
		}
		t.mu.Unlock()
	}
}

func (t *udpTable) removeFlow(flow *udpFlow) {
	t.mu.Lock()
	if cur, ok := t.flows[flow.key]; ok && cur == flow {
		delete(t.flows, flow.key)
		t.st.activeUDP.Add(-1)
	}
	t.mu.Unlock()
	t.detachFromAssoc(flow)
	flow.close()
}

func (t *udpTable) serveFlow(flow *udpFlow) {
	defer t.st.wg.Done()
	defer flow.close()

	var assoc *udpClientAssoc
	for attempt := 0; attempt < 2; attempt++ {
		var err error
		assoc, err = t.getOrCreateAssoc(flow.key.client)
		if err != nil {
			return
		}
		if t.registerFlow(flow, assoc) {
			break
		}
		assoc = nil
		if t.isClosed() {
			return
		}
	}
	if assoc == nil {
		return
	}
	defer t.removeFlow(flow)

	buf := make([]byte, 65535)
	for {
		n, err := flow.conn.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		flow.touch()
		if flow.isDNS {
			if t.st.split.Active() {
				flow.queries.sent(buf[:n])
			}
			t.st.dnsQueriesUDP.Add(1)
			assoc.mu.Lock()
			if !assoc.closed {
				assoc.lastDNS = flow
				if n >= 2 {
					if len(assoc.pendingDNS) >= maxPendingDNSPerAssoc {
						clear(assoc.pendingDNS)
					}
					txid := binary.BigEndian.Uint16(buf[:2])
					assoc.pendingDNS[txid] = flow
				}
			}
			assoc.mu.Unlock()
		}
		if err := assoc.dgram.Send(flow.forwardDst, buf[:n]); err != nil {
			t.invalidateAssoc(assoc)
			return
		}
	}
}

func (t *udpTable) serveDirectFlow(flow *udpFlow) {
	defer t.st.wg.Done()
	defer flow.close()

	dst := netip.AddrPortFrom(flow.key.dst.Addr().Unmap(), flow.key.dst.Port())
	sock, err := t.st.listenDirectUDP(t.st.ctx, dst.Addr().Is6())
	if err != nil {
		return
	}
	flow.directSock = sock
	if !t.registerFlow(flow, nil) {
		return
	}
	t.st.directUDP.Add(1)
	defer t.removeFlow(flow)

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		rbuf := make([]byte, 65535)
		for {
			rn, from, rerr := sock.ReadFromUDPAddrPort(rbuf)
			if rerr != nil {
				return
			}
			if rn == 0 {
				continue
			}
			fromUnmapped := netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if dst.Port() == 53 {
				if fromUnmapped != dst {
					continue
				}
				if t.st.split.Active() {
					flow.queries.receive(t.st, rbuf[:rn])
				}
			}
			flow.touch()
			if fromUnmapped == dst {
				_, _ = flow.conn.Write(rbuf[:rn])
			} else {
				t.injectReplyPacket(fromUnmapped, flow.key.client, rbuf[:rn])
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, err := flow.conn.Read(buf)
		if err != nil {
			break
		}
		if n == 0 {
			continue
		}
		flow.touch()
		if dst.Port() == 53 && t.st.split.Active() {
			flow.queries.sent(buf[:n])
		}
		if _, err := sock.WriteToUDPAddrPort(buf[:n], dst); err != nil {
			break
		}
	}
	flow.close()
	<-readDone
}

func (t *udpTable) deliverReply(assoc *udpClientAssoc, from mux.Addr, payload []byte) {
	if len(payload) == 0 {
		return
	}

	assoc.mu.Lock()
	if assoc.closed {
		assoc.mu.Unlock()
		return
	}

	var target *udpFlow
	if t.st.dns.matchesUpstream(from) {
		if len(payload) >= 2 {
			txid := binary.BigEndian.Uint16(payload[:2])
			if f, ok := assoc.pendingDNS[txid]; ok {
				target = f
				delete(assoc.pendingDNS, txid)
			}
		}
		if target == nil {
			if fromAP, ok := muxToAddrPort(from); ok {
				target = assoc.flows[fromAP]
			}
		}
		if target == nil {
			target = assoc.lastDNS
		}
	} else if fromAP, ok := muxToAddrPort(from); ok {
		target = assoc.flows[fromAP]
	}
	assoc.mu.Unlock()

	if target != nil {
		if target.isDNS && t.st.split.Active() && t.st.dns.matchesUpstream(from) {
			// Record resolved IPs in SplitMatcher BEFORE writing the DNS reply
			// back to the client so subsequent TCP/UDP connections see them immediately.
			target.queries.receive(t.st, payload)
		}
		target.touch()
		_, _ = target.conn.Write(payload)
		return
	}

	// Fallback for asymmetric UDP replies where a remote responder replies from
	// a different IP:port than the outbound 4-tuple: emit a reply packet with
	// the exact original remote source IP:port preserved.
	fromAP, ok := muxToAddrPort(from)
	if !ok {
		return
	}
	t.injectReplyPacket(fromAP, assoc.client, payload)
}

func (t *udpTable) injectReplyPacket(src, dst netip.AddrPort, payload []byte) {
	netProto := ipv4.ProtocolNumber
	if src.Addr().Is6() {
		if t.st.cfg.IPv6Policy == IPv6Block {
			return
		}
		netProto = ipv6.ProtocolNumber
	}
	if src.Addr().Is4() != dst.Addr().Is4() {
		return
	}

	var wq waiter.Queue
	ep, err := t.st.netstack.NewEndpoint(udp.ProtocolNumber, netProto, &wq)
	if err != nil {
		return
	}
	defer ep.Close()

	if err := ep.Bind(tcpip.FullAddress{NIC: defaultNICID, Addr: src.Addr(), Port: src.Port()}); err != nil {
		return
	}
	var r bytes.Reader
	r.Reset(payload)
	_, _ = ep.Write(&r, tcpip.WriteOptions{
		To: &tcpip.FullAddress{
			NIC:  defaultNICID,
			Addr: dst.Addr(),
			Port: dst.Port(),
		},
	})
}

func (t *udpTable) reapLoop() {
	defer t.st.wg.Done()
	interval := t.st.cfg.UDPIdleTimeout / 4
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	if interval > 2*time.Second {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-t.st.ctx.Done():
			return
		case now := <-ticker.C:
			cutoff := now.Add(-t.st.cfg.UDPIdleTimeout).UnixNano()
			t.mu.Lock()
			var stale []*udpFlow
			for k, f := range t.flows {
				if f.lastActive.Load() < cutoff {
					stale = append(stale, f)
					delete(t.flows, k)
					t.st.activeUDP.Add(-1)
				}
			}
			t.mu.Unlock()
			for _, f := range stale {
				t.detachFromAssoc(f)
				f.close()
			}
		}
	}
}

func (t *udpTable) closeAll() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	assocs := make([]*udpClientAssoc, 0, len(t.assocs))
	for _, a := range t.assocs {
		assocs = append(assocs, a)
	}
	flows := make([]*udpFlow, 0, len(t.flows))
	for _, f := range t.flows {
		flows = append(flows, f)
	}
	t.assocs = nil
	t.flows = nil
	t.st.activeUDP.Store(0)
	t.mu.Unlock()

	for _, f := range flows {
		f.close()
	}
	for _, a := range assocs {
		a.close()
	}
}
