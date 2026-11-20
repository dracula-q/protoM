// Package relay is the entry node: a blind TCP forwarder to one exit server.
//
// It holds no keys and parses nothing. It sees only ciphertext and the exit's
// address, and it adds no reaction of its own: a prober gets exactly what the
// exit would answer. The exit is fixed by the operator, so a relay cannot be used
// as an open proxy.
package relay

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"protom/internal/netx"
)

// Config configures a relay.
type Config struct {
	Listen      string
	To          string // exit server, host:port
	MaxConns    int    // default 1024
	DialTimeout time.Duration
}

// Relay forwards connections.
type Relay struct {
	cfg Config
	ln  net.Listener

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// New binds the listener.
func New(cfg Config) (*Relay, error) {
	if cfg.To == "" {
		return nil, errors.New("relay: no exit server")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 1024
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	return &Relay{cfg: cfg, ln: ln, conns: make(map[net.Conn]struct{})}, nil
}

// Addr returns the bound address.
func (r *Relay) Addr() net.Addr { return r.ln.Addr() }

// Serve forwards connections until Close.
func (r *Relay) Serve() error {
	for {
		c, err := netx.Accept(r.ln)
		if err != nil {
			r.mu.Lock()
			closed := r.closed
			r.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		if !r.track(c) {
			c.Close()
			continue
		}
		go r.forward(c)
	}
}

func (r *Relay) track(c net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || len(r.conns) >= r.cfg.MaxConns {
		return false
	}
	r.conns[c] = struct{}{}
	return true
}

func (r *Relay) untrack(c net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, c)
}

func (r *Relay) forward(c net.Conn) {
	defer r.untrack(c)
	defer c.Close()
	u, err := net.DialTimeout("tcp", r.cfg.To, r.cfg.DialTimeout)
	if err != nil {
		return
	}
	defer u.Close()
	if !r.track(u) {
		return
	}
	defer r.untrack(u)

	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		// Half-close travels through, which the session's graceful close needs.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go pipe(u, c)
	go pipe(c, u)
	wg.Wait()
}

// Close stops the relay and drops live connections.
func (r *Relay) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	conns := make([]net.Conn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()
	r.ln.Close()
	for _, c := range conns {
		c.Close()
	}
	return nil
}
