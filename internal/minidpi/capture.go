// Package minidpi is protoM's detection test bench. It generates traffic from
// the real protoM client and server under many dialects and from other
// protocols, then measures how well a censor-style classifier separates them.
//
// The headline number is cross-dialect: the classifier trains on some dialects
// and is tested on dialects it has never seen, which is the position of a
// censor facing a new server. See docs/mini-dpi.md for what the results can
// and cannot show.
package minidpi

import (
	"io"
	"math"
	"math/rand/v2"
	"net"
	"sync"
	"time"
)

// Path model. Each server gets its own one-way delay between the observer and
// the far end, so timing features cannot key on the bench's fixed round trip or
// on sub-millisecond processing differences, and every segment gets jitter.
const (
	pathDelay = -1 // newProxy: draw a per-server delay
	minOneWay = 5 * time.Millisecond
	maxOneWay = 60 * time.Millisecond
	maxJitter = 2 * time.Millisecond
)

// MSS is the segment size captures are cut to. Loopback has a huge MTU, so
// without this every packet-size feature would be unrealistic.
const MSS = 1448

// headBytes is how much of each direction's stream a trace keeps.
const headBytes = 16 << 10

// Direction of a segment.
const (
	C2S = 0
	S2C = 1
)

// Segment is one captured packet: when it passed and how big it was.
type Segment struct {
	At   time.Duration // since the connection was accepted
	Dir  int
	Size int
}

// Trace is one captured TCP connection, as an on-path observer sees it.
type Trace struct {
	Segs []Segment
	Head [2][]byte // first bytes of each direction

	Class    string // traffic class: "protom", "tls13", "sim-obfs", ...
	Group    string // server identity: train/test splits never share a group
	Positive bool   // true for protoM

	mu sync.Mutex
}

func (t *Trace) record(at time.Duration, dir int, b []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if room := headBytes - len(t.Head[dir]); room > 0 {
		t.Head[dir] = append(t.Head[dir], b[:min(room, len(b))]...)
	}
	for n := len(b); n > 0; {
		s := min(n, MSS)
		t.Segs = append(t.Segs, Segment{At: at, Dir: dir, Size: s})
		n -= s
	}
}

// proxy is a recording TCP relay with a fixed one-way delay on each side of
// the observer, so timing features see a realistic round trip.
type proxy struct {
	ln     net.Listener
	target string
	delay  time.Duration

	mu     sync.Mutex
	traces []*Trace
	conns  []net.Conn
	wg     sync.WaitGroup
}

func newProxy(target string, oneWay time.Duration) (*proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	if oneWay == pathDelay {
		// Servers sit at different distances: log-uniform one-way delay.
		oneWay = time.Duration(float64(minOneWay) * math.Pow(float64(maxOneWay)/float64(minOneWay), rand.Float64()))
	}
	p := &proxy{ln: ln, target: target, delay: oneWay}
	p.wg.Add(1)
	go p.accept()
	return p, nil
}

func (p *proxy) Addr() string { return p.ln.Addr().String() }

func (p *proxy) accept() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		u, err := net.Dial("tcp", p.target)
		if err != nil {
			c.Close()
			continue
		}
		t := &Trace{}
		start := time.Now()
		p.mu.Lock()
		p.traces = append(p.traces, t)
		p.conns = append(p.conns, c, u)
		p.mu.Unlock()
		p.wg.Add(2)
		go p.pump(u, c, t, C2S, start)
		go p.pump(c, u, t, S2C, start)
	}
}

// pump relays one direction through a delay line: bytes are recorded when
// they reach the observer and forwarded one delay later, in order.
func (p *proxy) pump(dst, src net.Conn, t *Trace, dir int, start time.Time) {
	defer p.wg.Done()
	type item struct {
		b   []byte
		due time.Time
	}
	q := make(chan item, 256)
	var lastDue time.Time
	done := make(chan struct{})
	go func() {
		defer close(done)
		for it := range q {
			time.Sleep(time.Until(it.due))
			if _, err := dst.Write(it.b); err != nil {
				io.Copy(io.Discard, src)
				return
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			now := time.Now()
			t.record(now.Sub(start), dir, buf[:n])
			// Jitter, but a TCP stream keeps its order.
			due := now.Add(p.delay + time.Duration(rand.Int64N(int64(maxJitter))))
			if due.Before(lastDue) {
				due = lastDue
			}
			lastDue = due
			select {
			case q <- item{append([]byte(nil), buf[:n]...), due}:
			case <-done:
			}
		}
		if err != nil {
			break
		}
	}
	close(q)
	<-done
}

// Close stops the relay and returns the captured traces.
func (p *proxy) Close() []*Trace {
	p.ln.Close()
	p.mu.Lock()
	conns := p.conns
	p.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	p.wg.Wait()
	return p.traces
}
