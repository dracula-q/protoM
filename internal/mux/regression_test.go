package mux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/frame"
)

type resetImmediatelyTarget struct{}

func (resetImmediatelyTarget) Read([]byte) (int, error) {
	return 0, errors.New("connection reset by peer")
}
func (resetImmediatelyTarget) Write(p []byte) (int, error) { return len(p), nil }
func (resetImmediatelyTarget) Close() error                { return nil }

func newRawPair(t *testing.T, cliOpt, srvOpt Options) (*Conn, *Conn) {
	t.Helper()
	c1, c2 := net.Pipe()
	d := dialect.FromServerSecret([32]byte{1, 2, 3}, "regression")
	var base [24]byte
	cC2S, _ := aead.New(make([]byte, 32), base)
	cS2C, _ := aead.New(make([]byte, 32), base)
	p := Params{RotBytes: 64 << 20, RotSec: 600, RotStreams: 64, HoldMs: 5, IdleJunkSec: 60}
	cp := d.ConnectionParams([16]byte{})
	cli := New(Client, c1, frame.NewSessionWriter(d, cp, cC2S), frame.NewReader(d, cS2C), p, cliOpt)
	srv := New(Server, c2, frame.NewSessionWriter(d, cp, cS2C), frame.NewReader(d, cC2S), p, srvOpt)
	cli.Start()
	srv.Start()
	t.Cleanup(func() {
		cli.Close()
		srv.Close()
	})
	return cli, srv
}

// Regression: when a target resets immediately on an OpenWith stream, the
// server sends RST before the held OPEN_OK leaves. WaitReady must return
// ErrReset promptly instead of hanging until connection death.
func TestWaitReadyUnblocksOnEarlyReset(t *testing.T) {
	cli, _ := newRawPair(t, Options{}, Options{
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			time.Sleep(20 * time.Millisecond)
			return resetImmediatelyTarget{}, nil
		},
	})
	st, err := cli.OpenWith(Addr{ATYP: 1, Host: "1.2.3.4", Port: 443}, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- st.WaitReady() }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrReset) {
			t.Fatalf("WaitReady = %v, want ErrReset", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitReady hung after early RST")
	}
}

// Regression: jitterInterval must stay within [-25%, +25%] and handle sec <= 0.
func TestJitterIntervalBounds(t *testing.T) {
	if d := jitterInterval(0); d < 20*time.Second || d > 40*time.Second {
		t.Fatalf("jitterInterval(0) = %v, want ~30s", d)
	}
	const base = 100 * time.Second
	lo := base * 3 / 4
	hi := base * 5 / 4
	var seenLow, seenHigh bool
	for range 5000 {
		d := jitterInterval(100)
		if d < lo || d > hi {
			t.Fatalf("jitterInterval(100) = %v, outside [%v, %v]", d, lo, hi)
		}
		if d < 85*time.Second {
			seenLow = true
		}
		if d > 115*time.Second {
			seenHigh = true
		}
	}
	if !seenLow || !seenHigh {
		t.Fatal("jitterInterval did not span its range")
	}
}

// Regression: queueing >256 control frames and calling GoAway must never deadlock.
func TestControlQueueNoDeadlockUnderPressure(t *testing.T) {
	cli, _ := newRawPair(t, Options{}, Options{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 500 {
			cli.sendControlAsync([]byte{ctrlPing})
		}
		cli.GoAway(GoAwayRotation)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("control queue deadlocked under burst + GoAway")
	}
}

// Regression: server must reject client-sent OPEN_OK / OPEN_FAIL, and client
// must handle a late OPEN_FAIL after OPEN_OK without racing with WaitReady.
func TestRoleValidationAndLateOpenFail(t *testing.T) {
	cli, srv := newRawPair(t, Options{}, Options{
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		},
	})
	st, err := cli.Open(Addr{ATYP: 1, Host: "1.2.3.4", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	// Inject a late OPEN_FAIL on the client side after WaitReady returned.
	if err := cli.handleControl(failMsg{id: st.id, reason: FailRefused}); err != nil {
		t.Fatalf("late failMsg: %v", err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatalf("establishErr mutated after established closed: %v", err)
	}
	// Server must reject OPEN_OK / OPEN_FAIL from a client.
	if err := srv.handleControl(idMsg{typ: ctrlOpenOK, id: 1}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("server accepted ctrlOpenOK: %v", err)
	}
	if err := srv.handleControl(failMsg{id: 1, reason: FailRefused}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("server accepted ctrlOpenFail: %v", err)
	}
}

// Regression: DialContext cancels promptly when the mux connection dies.
func TestDialContextCancelsOnConnDeath(t *testing.T) {
	canceled := make(chan struct{})
	cli, srv := newRawPair(t, Options{}, Options{
		DialTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, _ Addr) (io.ReadWriteCloser, error) {
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		},
	})
	if _, err := cli.Open(Addr{ATYP: 1, Host: "1.2.3.4", Port: 443}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	srv.Close()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("DialContext was not canceled on server close")
	}
}

func TestRingBufWrapAndGrow(t *testing.T) {
	var q buf
	// Exercise wrap-around across multiple cycles and dynamic growth.
	var expected []byte
	var got []byte
	chunk := make([]byte, 1500)
	readBuf := make([]byte, 900)
	for round := 0; round < 50; round++ {
		for i := range chunk {
			chunk[i] = byte((round*31 + i) & 0xff)
		}
		q.Write(chunk)
		expected = append(expected, chunk...)
		if round%3 != 0 {
			n := q.Read(readBuf)
			got = append(got, readBuf[:n]...)
		}
	}
	for q.Len() > 0 {
		n := q.Read(readBuf)
		got = append(got, readBuf[:n]...)
	}
	if len(got) != len(expected) {
		t.Fatalf("len got=%d want=%d", len(got), len(expected))
	}
	for i := range expected {
		if got[i] != expected[i] {
			t.Fatalf("mismatch at byte %d: got %d want %d", i, got[i], expected[i])
		}
	}
}

func TestRingBufShrinksWhenIdle(t *testing.T) {
	var q buf
	big := make([]byte, 512<<10)
	q.Write(big)
	if cap(q.b) < len(big) {
		t.Fatalf("expected buffer >= %d, got %d", len(big), cap(q.b))
	}
	drain := make([]byte, 64<<10)
	for q.Len() > 0 {
		q.Read(drain)
	}
	// Still retained before reaching the idle tick limit.
	for range bufShrinkIdleTicks - 1 {
		q.maybeShrink(bufShrinkIdleTicks)
		if len(q.b) == 0 {
			t.Fatal("buffer shrank too early")
		}
	}
	// A write resets the idle tick counter.
	q.Write([]byte("x"))
	q.Read(drain[:1])
	q.maybeShrink(bufShrinkIdleTicks)
	if len(q.b) == 0 {
		t.Fatal("buffer shrank after activity reset")
	}
	// After bufShrinkIdleTicks consecutive empty ticks, the backing array is
	// capped to the bounded retained size instead of keeping the peak burst.
	for range bufShrinkIdleTicks {
		q.maybeShrink(bufShrinkIdleTicks)
	}
	if len(q.b) != maxRetainedBuf || cap(q.b) != maxRetainedBuf {
		t.Fatalf("expected buffer capped to %d, len=%d cap=%d", maxRetainedBuf, len(q.b), cap(q.b))
	}
	// The retained buffer is reused by ordinary writes without reallocating.
	base := &q.b[0]
	q.Write([]byte("hello"))
	if &q.b[0] != base {
		t.Fatal("small write after shrink reallocated the retained buffer")
	}
	n := q.Read(drain)
	if string(drain[:n]) != "hello" {
		t.Fatalf("after shrink: got %q, want hello", drain[:n])
	}
	// A later burst still grows and carries data correctly.
	burst := make([]byte, 192<<10)
	for i := range burst {
		burst[i] = byte(i)
	}
	q.Write(burst)
	for got := 0; got < len(burst); {
		n := q.Read(drain)
		if n == 0 {
			t.Fatal("short read after regrow")
		}
		if !bytes.Equal(drain[:n], burst[got:got+n]) {
			t.Fatalf("burst mismatch at %d", got)
		}
		got += n
	}
}

func TestMuxReleasesStreamsAndGoroutines(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	base := runtime.NumGoroutine()

	for range 5 {
		cli, srv := newRawPair(t, Options{}, Options{
			Dial: func(Addr) (io.ReadWriteCloser, error) {
				return net.Dial("tcp", echoLn.Addr().String())
			},
		})
		for range 8 {
			st, err := cli.Open(Addr{ATYP: 1, Host: "1.2.3.4", Port: 443})
			if err != nil {
				t.Fatal(err)
			}
			if err := st.WaitReady(); err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, 128<<10)
			doneW := make(chan error, 1)
			go func() {
				_, err := st.Write(payload)
				st.Close()
				doneW <- err
			}()
			got, err := io.ReadAll(st)
			if err != nil || len(got) != len(payload) {
				t.Fatalf("ReadAll len=%d err=%v", len(got), err)
			}
			if err := <-doneW; err != nil {
				t.Fatalf("Write err=%v", err)
			}
			// Half-closed and drained stream must have released its ring buffers.
			st.mu.Lock()
			recvCap := cap(st.recv.b)
			pendCap := cap(st.pending.b)
			st.mu.Unlock()
			if recvCap != 0 || pendCap != 0 {
				t.Fatalf("finished stream retained buffers: recvCap=%d pendCap=%d", recvCap, pendCap)
			}
		}
		deadline := time.Now().Add(2 * time.Second)
		for (cli.Stats().Streams != 0 || srv.Stats().Streams != 0) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if cli.Stats().Streams != 0 || srv.Stats().Streams != 0 {
			t.Fatalf("streams not released: cli=%d srv=%d", cli.Stats().Streams, srv.Stats().Streams)
		}
		cli.Close()
		srv.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > base+6 && time.Now().Before(deadline) {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > base+6 {
		t.Fatalf("goroutine leak: before=%d after=%d", base, after)
	}
}

func BenchmarkMuxThroughput(b *testing.B) {
	c1, c2 := net.Pipe()
	d := dialect.FromServerSecret([32]byte{7, 8, 9}, "bench")
	var base [24]byte
	cC2S, _ := aead.New(make([]byte, 32), base)
	cS2C, _ := aead.New(make([]byte, 32), base)
	p := Params{RotBytes: 1 << 30, RotSec: 3600, RotStreams: 100, HoldMs: 5, IdleJunkSec: 3600, WriteBatch: [2]int{16 << 10, 32 << 10}}
	cp := d.ConnectionParams([16]byte{})
	cli := New(Client, c1, frame.NewSessionWriter(d, cp, cC2S), frame.NewReader(d, cS2C), p, Options{})
	srv := New(Server, c2, frame.NewSessionWriter(d, cp, cS2C), frame.NewReader(d, cC2S), p, Options{
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			in, out := net.Pipe()
			go func() {
				defer in.Close()
				io.Copy(io.Discard, in)
			}()
			return out, nil
		},
	})
	cli.Start()
	srv.Start()
	defer cli.Close()
	defer srv.Close()

	st, err := cli.Open(Addr{ATYP: 1, Host: "1.2.3.4", Port: 443})
	if err != nil {
		b.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		b.Fatal(err)
	}
	chunk := make([]byte, 32<<10)
	b.SetBytes(int64(len(chunk)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
}
