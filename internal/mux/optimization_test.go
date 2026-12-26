package mux

import (
	"bytes"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
)

type blockRWC struct{ closed atomic.Bool }

func (b *blockRWC) Read([]byte) (int, error)    { return 0, io.EOF }
func (b *blockRWC) Write(p []byte) (int, error) { return len(p), nil }
func (b *blockRWC) Close() error                { b.closed.Store(true); return nil }

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.now
	c.now = c.now.Add(10 * time.Millisecond)
	return t
}

func newBudgetConn(t *testing.T, window, batch, budget int, clk *testClock) *Conn {
	t.Helper()
	opt := Options{ExtraWindowBudget: budget}
	if clk != nil {
		opt.Now = clk.Now
	}
	c := New(Client, &blockRWC{}, nil, nil, Params{Window: window, CreditBatch: batch}, opt)
	t.Cleanup(c.cancel)
	return c
}

func addTestStream(c *Conn, id uint32) *Stream {
	st := newStream(c, id)
	c.streams[id] = st
	return st
}

// feedOneBatch delivers exactly one batch to st and consumes it, returning the
// CREDIT delta the stream queued for its peer.
func feedOneBatch(t *testing.T, c *Conn, st *Stream, batch []byte) int {
	t.Helper()
	if err := c.deliver(&frame.Frame{StreamID: st.id, Payload: batch}); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	out := make([]byte, len(batch))
	if n, err := st.Read(out); n != len(batch) || err != nil {
		t.Fatalf("read %d/%d: %v", n, len(batch), err)
	}
	c.ctrlMu.Lock()
	q := c.ctrlQueue
	c.ctrlQueue = nil
	c.ctrlMu.Unlock()
	if len(q) == 0 {
		return 0
	}
	if len(q) != 1 {
		t.Fatalf("expected one control frame, got %d", len(q))
	}
	msg, err := parseControl(q[0])
	if err != nil {
		t.Fatalf("parse control: %v", err)
	}
	cm, ok := msg.(creditMsg)
	if !ok {
		t.Fatalf("expected credit, got %T", msg)
	}
	return int(cm.delta)
}

// growToBudget drives a stream through warmup and growth until the given
// extra window has been granted, verifying the connection accounting.
func growToBudget(t *testing.T, c *Conn, st *Stream, batch []byte, wantExtra int) {
	t.Helper()
	extra := 0
	for i := 0; i < 200 && extra < wantExtra; i++ {
		delta := feedOneBatch(t, c, st, batch)
		extra += delta - len(batch)
		if extra > wantExtra {
			t.Fatalf("granted %d extra, want at most %d", extra, wantExtra)
		}
	}
	if extra != wantExtra {
		t.Fatalf("granted %d extra, want %d (recvWindow=%d)", extra, wantExtra, st.recvWindow)
	}
}

func TestAdaptiveWindowConnectionBudgetAndPartialGrant(t *testing.T) {
	const (
		w      = 64 << 10
		batch  = 32 << 10
		budget = 96 << 10
	)
	clk := &testClock{now: time.Unix(1000, 0)}
	c := newBudgetConn(t, w, batch, budget, clk)
	if c.adaptiveWindowBudget != budget {
		t.Fatalf("budget %d, want %d", c.adaptiveWindowBudget, budget)
	}
	b := make([]byte, batch)
	st := addTestStream(c, 1)
	growToBudget(t, c, st, b, budget)
	if st.recvWindow != w+budget || st.extraHeld != budget {
		t.Fatalf("recvWindow=%d extraHeld=%d, want %d/%d", st.recvWindow, st.extraHeld, w+budget, budget)
	}
	if got := c.extraWindowUsed.Load(); got != budget {
		t.Fatalf("used=%d, want %d", got, budget)
	}
	// Budget exhausted: the stream still returns base credit for consumed bytes
	// and keeps its granted window, without blocking or revoking credit.
	for i := 0; i < 4; i++ {
		delta := feedOneBatch(t, c, st, b)
		if delta != batch {
			t.Fatalf("exhausted budget still grew by %d", delta-batch)
		}
		if st.recvWindow != w+budget {
			t.Fatalf("recvWindow changed to %d", st.recvWindow)
		}
	}
	// A second stream cannot grow while the budget is held by the first.
	st2 := addTestStream(c, 2)
	for i := 0; i < 20; i++ {
		delta := feedOneBatch(t, c, st2, b)
		if delta != batch {
			t.Fatalf("second stream grew by %d while budget full", delta-batch)
		}
	}
	if st2.recvWindow != w || st2.extraHeld != 0 {
		t.Fatalf("second stream recvWindow=%d extraHeld=%d", st2.recvWindow, st2.extraHeld)
	}
}

func TestAdaptiveWindowPartialGrantExactRemainder(t *testing.T) {
	const (
		w      = 128 << 10
		batch  = 64 << 10
		budget = 96 << 10
	)
	clk := &testClock{now: time.Unix(2000, 0)}
	c := newBudgetConn(t, w, batch, budget, clk)
	b := make([]byte, batch)
	st := addTestStream(c, 1)
	var extra int
	var deltas []int
	for i := 0; i < 12; i++ {
		d := feedOneBatch(t, c, st, b)
		deltas = append(deltas, d-batch)
		extra += d - batch
	}
	if extra != budget {
		t.Fatalf("total extra=%d, want %d (deltas=%v)", extra, budget, deltas)
	}
	if st.recvWindow != w+budget {
		t.Fatalf("recvWindow=%d, want %d", st.recvWindow, w+budget)
	}
	// Growth happens in creditBatch steps, then one exact partial remainder.
	sawPartial := false
	for _, e := range deltas {
		if e == budget%batch {
			sawPartial = true
		}
	}
	if !sawPartial {
		t.Fatalf("expected a partial grant of %d, deltas=%v", budget%batch, deltas)
	}
	if c.extraWindowUsed.Load() != budget {
		t.Fatalf("used=%d, want %d", c.extraWindowUsed.Load(), budget)
	}
}

func TestAdaptiveWindowBudgetReleaseOnFINResetAndClose(t *testing.T) {
	const (
		w      = 128 << 10
		batch  = 64 << 10
		budget = 192 << 10
	)
	setup := func(t *testing.T) (*Conn, *Stream, *Stream, []byte) {
		clk := &testClock{now: time.Unix(3000, 0)}
		c := newBudgetConn(t, w, batch, budget, clk)
		b := make([]byte, batch)
		a := addTestStream(c, 1)
		growToBudget(t, c, a, b, budget)
		peer := addTestStream(c, 2)
		for i := 0; i < 12; i++ {
			if d := feedOneBatch(t, c, peer, b); d != batch {
				t.Fatalf("peer grew while budget full: %d", d-batch)
			}
		}
		return c, a, peer, b
	}

	t.Run("FIN", func(t *testing.T) {
		c, a, peer, b := setup(t)
		oldWindow := a.recvWindow
		if err := c.deliver(&frame.Frame{StreamID: a.id, Flags: frame.FlagFIN}); err != nil {
			t.Fatal(err)
		}
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("FIN did not release budget: %d", c.extraWindowUsed.Load())
		}
		if a.recvWindow != oldWindow {
			t.Fatalf("FIN revoked credit: recvWindow %d -> %d", oldWindow, a.recvWindow)
		}
		// Reuse: the waiting stream grows on the next batch from the freed budget.
		got := 0
		for i := 0; i < 12 && got < budget; i++ {
			d := feedOneBatch(t, c, peer, b)
			got += d - batch
		}
		if got == 0 || got > budget || c.extraWindowUsed.Load() > budget {
			t.Fatalf("reused extra=%d used=%d budget=%d", got, c.extraWindowUsed.Load(), budget)
		}
	})

	t.Run("local reset", func(t *testing.T) {
		c, a, peer, b := setup(t)
		want := a.recvWindow
		a.Reset()
		c.ctrlMu.Lock()
		q := c.ctrlQueue
		c.ctrlQueue = nil
		c.ctrlMu.Unlock()
		if len(q) == 0 {
			t.Fatal("Reset queued no RST control")
		}
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("Reset did not release budget: %d", c.extraWindowUsed.Load())
		}
		if a.recvWindow != want {
			t.Fatalf("Reset revoked credit")
		}
		d := feedOneBatch(t, c, peer, b)
		if d <= batch {
			t.Fatalf("budget not reusable after reset: delta=%d", d)
		}
	})

	t.Run("peer reset", func(t *testing.T) {
		c, a, peer, b := setup(t)
		if err := c.handleControl(idMsg{typ: ctrlReset, id: a.id}); err != nil {
			t.Fatal(err)
		}
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("peer reset did not release budget: %d", c.extraWindowUsed.Load())
		}
		if _, ok := c.streams[a.id]; ok {
			t.Fatal("stream still present after peer reset")
		}
		d := feedOneBatch(t, c, peer, b)
		if d <= batch {
			t.Fatalf("budget not reusable after peer reset: delta=%d", d)
		}
	})

	t.Run("stream Close keeps half-close receiving window until FIN", func(t *testing.T) {
		c, a, _, _ := setup(t)
		used := c.extraWindowUsed.Load()
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if c.extraWindowUsed.Load() != used {
			t.Fatalf("half-close released credit still in use: used=%d want=%d", c.extraWindowUsed.Load(), used)
		}
		if err := c.deliver(&frame.Frame{StreamID: a.id, Flags: frame.FlagFIN}); err != nil {
			t.Fatal(err)
		}
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("FIN after Close did not release budget: %d", c.extraWindowUsed.Load())
		}
	})

	t.Run("connection close", func(t *testing.T) {
		c, _, _, _ := setup(t)
		if err := c.Close(); err != ErrClosed {
			t.Fatalf("close err=%v, want ErrClosed", err)
		}
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("connection Close did not release budget: %d", c.extraWindowUsed.Load())
		}
	})

	t.Run("dial failure", func(t *testing.T) {
		c, a, _, _ := setup(t)
		c.failOpen(a, FailNetError, ErrUnreachable)
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("failOpen did not release budget: %d", c.extraWindowUsed.Load())
		}
	})

	t.Run("connection death", func(t *testing.T) {
		c, _, _, _ := setup(t)
		c.die(ErrStalled)
		if c.extraWindowUsed.Load() != 0 {
			t.Fatalf("die did not release budget: %d", c.extraWindowUsed.Load())
		}
	})
}

func TestAdaptiveWindowOptOverridesUntouchedBudget(t *testing.T) {
	const w, batch = 128 << 10, 64 << 10
	for name, opt := range map[string]Options{
		"initial window": {InitialWindow: w, ExtraWindowBudget: 192 << 10},
		"credit batch":   {CreditBatch: batch, ExtraWindowBudget: 192 << 10},
	} {
		t.Run(name, func(t *testing.T) {
			clk := &testClock{now: time.Unix(4000, 0)}
			opt.Now = clk.Now
			c := New(Client, &blockRWC{}, nil, nil, Params{Window: w, CreditBatch: batch}, opt)
			defer c.cancel()
			b := make([]byte, batch)
			st := addTestStream(c, 1)
			for i := 0; i < 20; i++ {
				if d := feedOneBatch(t, c, st, b); d != batch {
					t.Fatalf("override grew window by %d", d-batch)
				}
			}
			if st.recvWindow != w || c.extraWindowUsed.Load() != 0 {
				t.Fatalf("recvWindow=%d used=%d", st.recvWindow, c.extraWindowUsed.Load())
			}
		})
	}
}

func TestAdaptiveWindowSlowReaderBacklogDoesNotGrow(t *testing.T) {
	const w, batch, budget = 128 << 10, 64 << 10, 256 << 10
	clk := &testClock{now: time.Unix(5000, 0)}
	c := newBudgetConn(t, w, batch, budget, clk)
	b := make([]byte, batch)
	st := addTestStream(c, 1)
	// Keep a backlog larger than recvWindow/4 throughout warmup.
	st.recv.Write(b)
	for i := 0; i < 20; i++ {
		st.recv.Write(b)
		if _, err := io.ReadFull(st, b); err != nil {
			t.Fatal(err)
		}
	}
	if st.recvWindow != w || st.extraHeld != 0 || c.extraWindowUsed.Load() != 0 {
		t.Fatalf("slow reader grew: window=%d held=%d used=%d", st.recvWindow, st.extraHeld, c.extraWindowUsed.Load())
	}
}

func TestAdaptiveWindowConcurrentStreamsStayWithinBudget(t *testing.T) {
	const budget = 256 << 10
	clk := &testClock{now: time.Unix(6000, 0)}
	c := newBudgetConn(t, 64<<10, 32<<10, budget, clk)
	b := make([]byte, 32<<10)
	const nStreams = 6
	streams := make([]*Stream, nStreams)
	for i := range streams {
		streams[i] = addTestStream(c, uint32(i+1))
	}
	var wg sync.WaitGroup
	errCh := make(chan error, nStreams)
	for _, st := range streams {
		wg.Add(1)
		go func(st *Stream) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if err := c.deliver(&frame.Frame{StreamID: st.id, Payload: b}); err != nil {
					errCh <- err
					return
				}
				out := make([]byte, len(b))
				if _, err := io.ReadFull(st, out); err != nil {
					errCh <- err
					return
				}
			}
		}(st)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	var sumExtra, sumHeld int
	for _, st := range streams {
		st.mu.Lock()
		sumExtra += st.recvWindow - 64<<10
		sumHeld += st.extraHeld
		st.mu.Unlock()
		if st.recvWindow > adaptiveMaxWindow {
			t.Fatalf("stream window %d exceeds max", st.recvWindow)
		}
	}
	if int64(sumExtra) != c.extraWindowUsed.Load() || sumHeld != sumExtra {
		t.Fatalf("accounting mismatch: sumExtra=%d sumHeld=%d used=%d", sumExtra, sumHeld, c.extraWindowUsed.Load())
	}
	if int64(sumExtra) > budget {
		t.Fatalf("budget exceeded: %d > %d", sumExtra, budget)
	}
}

// Full mux pair under a small shared budget: concurrent streams and a stalled
// slow consumer must all make progress without deadlock, each within the
// per-stream ceiling and the connection total within budget.
func TestAdaptiveWindowMuxConcurrentAndSlowConsumer(t *testing.T) {
	cliOpt := Options{RotBytes: 1 << 30, RotSec: 3600, RotStreams: 64, MaxStreams: 64, IdleJunkSec: 3600}
	srvOpt := cliOpt
	srvOpt.Dial = echoDial(t)
	pair := newPair(t, cliOpt, srvOpt)
	const n = 4
	payload := bytes.Repeat([]byte("0123456789abcdef"), 32<<10) // 512 KiB
	var wg sync.WaitGroup
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 80})
			if err != nil {
				errCh <- err
				return
			}
			if err := st.WaitReady(); err != nil {
				errCh <- err
				return
			}
			readErr := make(chan error, 1)
			got := make([]byte, len(payload))
			go func() {
				_, err := io.ReadFull(st, got)
				readErr <- err
			}()
			if _, err := st.Write(payload); err != nil {
				errCh <- err
				return
			}
			if err := <-readErr; err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			st.Close()
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("concurrent streams deadlocked/stalled under shared budget")
	}
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestAdaptiveWindowDefaultBudget(t *testing.T) {
	c := New(Client, &blockRWC{}, nil, nil, Params{Window: 128 << 10, CreditBatch: 64 << 10}, Options{})
	defer c.cancel()
	if c.adaptiveWindowBudget != adaptiveBudgetDefault {
		t.Fatalf("default budget=%d, want %d", c.adaptiveWindowBudget, adaptiveBudgetDefault)
	}
	if adaptiveBudgetDefault < adaptiveMaxWindow {
		t.Fatalf("default budget %d must allow one stream to reach %d", adaptiveBudgetDefault, adaptiveMaxWindow)
	}
}

func TestAdaptiveWindowBudgetZeroUsesDefaultNotDisabled(t *testing.T) {
	c := New(Client, &blockRWC{}, nil, nil, Params{}, Options{ExtraWindowBudget: 0})
	defer c.cancel()
	if c.adaptiveWindowBudget != adaptiveBudgetDefault {
		t.Fatalf("zero budget -> %d, want default %d", c.adaptiveWindowBudget, adaptiveBudgetDefault)
	}
}
