package udp

import (
	"context"
	"sync"
	"time"

	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
)

// One pool per client association. Never wait for a SOCKS handshake on the
// shared UDP reader. Only configured endpoints can create entries.
type proxyPool struct {
	ctx       context.Context
	cancel    context.CancelFunc
	read      func(*netx.SOCKS5UDPAssoc)
	mu        sync.Mutex
	entries   map[*netx.SOCKS5Endpoint]*proxyEntry
	dnsActive int
	wg        sync.WaitGroup
}

type proxyEntry struct {
	assoc      *netx.SOCKS5UDPAssoc
	pending    []pendingPacket
	retryAfter time.Time
}

type pendingPacket struct {
	addr    mux.Addr
	payload []byte
}

func newProxyPool(read func(*netx.SOCKS5UDPAssoc)) *proxyPool {
	ctx, cancel := context.WithCancel(context.Background())
	return &proxyPool{ctx: ctx, cancel: cancel, read: read, entries: make(map[*netx.SOCKS5Endpoint]*proxyEntry)}
}

func (p *proxyPool) send(ep *netx.SOCKS5Endpoint, a mux.Addr, payload []byte) {
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return
	}
	entry := p.entries[ep]
	if entry == nil {
		entry = &proxyEntry{}
		p.entries[ep] = entry
	}
	if assoc := entry.assoc; assoc != nil {
		p.mu.Unlock()
		_ = assoc.WriteTo(a.ATYP, a.Host, a.Port, payload)
		return
	}
	if len(entry.pending) < maxWaiting && time.Now().After(entry.retryAfter) {
		entry.pending = append(entry.pending, pendingPacket{a, append([]byte(nil), payload...)})
		if len(entry.pending) == 1 {
			p.wg.Add(1)
			go p.connect(ep, entry)
		}
	}
	p.mu.Unlock()
}

func (p *proxyPool) connect(ep *netx.SOCKS5Endpoint, entry *proxyEntry) {
	defer p.wg.Done()
	ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
	assoc, err := ep.AssociateUDP(ctx, 15*time.Second)
	cancel()
	p.mu.Lock()
	queue := entry.pending
	entry.pending = nil
	if err != nil || p.ctx.Err() != nil {
		entry.retryAfter = time.Now().Add(time.Second)
		p.mu.Unlock()
		if assoc != nil {
			_ = assoc.Close()
		}
		return
	}
	entry.assoc = assoc
	p.mu.Unlock()
	for _, packet := range queue {
		a := packet.addr
		_ = assoc.WriteTo(a.ATYP, a.Host, a.Port, packet.payload)
	}
	p.read(assoc)
	_ = assoc.Close()
	p.mu.Lock()
	delete(p.entries, ep)
	p.mu.Unlock()
}

func (p *proxyPool) close() {
	p.mu.Lock()
	p.cancel()
	for _, entry := range p.entries {
		if entry.assoc != nil {
			_ = entry.assoc.Close()
		}
	}
	p.mu.Unlock()
	p.wg.Wait()
}
