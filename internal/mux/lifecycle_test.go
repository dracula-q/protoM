package mux

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Rotation must let live streams finish: an SSH session or a long download must
// outlive its connection's rotation limit.
func TestLongStreamSurvivesRotation(t *testing.T) {
	var offset atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	dial := echoDial(t)
	// A long idle-junk interval keeps the jump of the fake clock from looking like
	// a silent peer: this test is about rotation only.
	pair := newPair(t, Options{Now: clock, IdleJunkSec: 3600}, Options{Dial: dial, Now: clock, IdleJunkSec: 3600})
	st, err := pair.client.Open(Addr{ATYP: 3, Host: "a.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	pair.client.GoAway(GoAwayRotation)
	time.Sleep(50 * time.Millisecond)
	offset.Store(int64(30 * time.Minute))
	time.Sleep(2500 * time.Millisecond) // several monitor ticks past any grace
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatalf("stream was killed by rotation: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("stream was killed by rotation: %v", err)
	}
}

// An explicit grace still force-closes: an operator may want that.
func TestExplicitGraceForcesClose(t *testing.T) {
	var offset atomic.Int64
	clock := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	dial := echoDial(t)
	pair := newPair(t, Options{Now: clock, GoAwayGraceSec: 60}, Options{Dial: dial, Now: clock, GoAwayGraceSec: 60})
	st, err := pair.client.Open(Addr{ATYP: 3, Host: "a.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	pair.client.GoAway(GoAwayRotation)
	offset.Store(int64(10 * time.Minute))
	select {
	case <-pair.client.Dying():
	case <-time.After(4 * time.Second):
		t.Fatal("grace did not expire")
	}
}

// A stream reset by the client must release the exit's connection to the target,
// even if the target stays silent. Browsers cancel requests all the time.
func TestResetClosesTarget(t *testing.T) {
	closed := make(chan struct{})
	dial := func(Addr) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go func() {
			io.Copy(io.Discard, b)
			close(closed)
		}()
		return a, nil
	}
	pair := newPair(t, Options{}, Options{Dial: dial})
	st, err := pair.client.Open(Addr{ATYP: 3, Host: "a.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	st.Reset()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the target stays open after a reset")
	}
}

type trackedConn struct {
	io.ReadWriteCloser
	closed chan struct{}
}

func (c trackedConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return c.ReadWriteCloser.Close()
}

// A dial that finishes after its timeout must not leak the connection it made.
func TestLateDialIsClosed(t *testing.T) {
	closed := make(chan struct{})
	dial := func(Addr) (io.ReadWriteCloser, error) {
		time.Sleep(300 * time.Millisecond)
		a, _ := net.Pipe()
		return trackedConn{a, closed}, nil
	}
	pair := newPair(t, Options{}, Options{Dial: dial, DialTimeout: 50 * time.Millisecond})
	st, err := pair.client.Open(Addr{ATYP: 3, Host: "slow.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err == nil {
		t.Fatal("dial timeout not reported")
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the late connection leaked")
	}
}

// While one stream runs in bulk, a new stream's held first bytes must still leave.
func TestHeldStreamNotStarvedByBulk(t *testing.T) {
	dial := echoDial(t)
	opt := Options{RotStreams: 16, InitialWindow: 4 << 20, HoldMs: 20, RotBytes: 1 << 30, RotSec: 3600}
	sopt := opt
	sopt.Dial = dial
	pair := newPair(t, opt, sopt)
	bulk, err := pair.client.Open(Addr{ATYP: 3, Host: "bulk.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := bulk.WaitReady(); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, bulk)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := bulk.Write(chunk); err != nil {
				return
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)

	st, err := pair.client.Open(Addr{ATYP: 3, Host: "small.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(st, make([]byte, 2))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("small stream starved behind a bulk stream")
	}
}

// The writer must never block on its own control queue. A full queue while it
// flushes small credits would freeze the connection for good.
func TestWriterSurvivesFullControlQueue(t *testing.T) {
	dial := echoDial(t)
	opt := Options{RotStreams: 2000, MaxStreams: 2000, Now: time.Now}
	sopt := opt
	sopt.Dial = dial
	pair := newPair(t, opt, sopt)
	var streams []*Stream
	for i := 0; i < 400; i++ {
		st, err := pair.client.Open(Addr{ATYP: 3, Host: "a.example", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		streams = append(streams, st)
	}
	for _, st := range streams {
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
	}
	// Every stream now has a small unsent credit, more than the queue holds.
	for _, st := range streams {
		st.Write([]byte("x"))
	}
	for _, st := range streams {
		if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(400 * time.Millisecond)
	st := streams[0]
	st.Write([]byte("y"))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(st, make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection froze")
	}
}
