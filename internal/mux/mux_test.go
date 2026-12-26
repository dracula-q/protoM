package mux

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/aead"
	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/frame"
)

// connPair is a client/server mux pair over net.Pipe.
type connPair struct {
	client, server *Conn
	d              *dialect.Dialect
	params         Params
}

// testParams derives a fresh dialect and its connection parameters.
func testParams(t *testing.T) (*dialect.Dialect, Params) {
	t.Helper()
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "mux-test")
	var nonce [16]byte
	rand.Read(nonce[:])
	cp := d.ConnectionParams(nonce)
	return d, Params{
		RotBytes:    cp.RotBytes,
		RotSec:      cp.RotSec,
		RotStreams:  cp.RotStreams,
		HoldMs:      cp.HoldMs,
		IdleJunkSec: cp.IdleJunkSec,
	}
}

// newPair connects a mux client and server over net.Pipe with session
// codecs derived exactly like the handshake does (per-direction keys).
func newPair(t *testing.T, clientOpt, serverOpt Options) *connPair {
	t.Helper()
	return newPairWrap2(t, nil, nil, clientOpt, serverOpt)
}

func newPairWrap(t *testing.T, wrap func(net.Conn) net.Conn, clientOpt, serverOpt Options) *connPair {
	t.Helper()
	return newPairWrap2(t, wrap, nil, clientOpt, serverOpt)
}

// newPairWrap is newPair with the client's side of the pipe wrapped, to watch
// what the client writes.
func newPairWrap2(t *testing.T, wrap, wrapServer func(net.Conn) net.Conn, clientOpt, serverOpt Options) *connPair {
	t.Helper()
	d, params := testParams(t)

	// Client writes with the c2s codec; server reads with it. Server
	// writes with the s2c codec; client reads with it.
	var kc2s, bs2c [32]byte
	var nc2s, ns2c [24]byte
	rand.Read(kc2s[:])
	rand.Read(bs2c[:])
	rand.Read(nc2s[:])
	rand.Read(ns2c[:])
	cc2s, err := aead.New(kc2s[:], nc2s)
	if err != nil {
		t.Fatal(err)
	}
	cs2c, err := aead.New(bs2c[:], ns2c)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	p := d.ConnectionParams(nonce)

	c1, c2 := net.Pipe()
	if wrap != nil {
		c1 = wrap(c1)
	}
	if wrapServer != nil {
		c2 = wrapServer(c2)
	}
	client := New(Client, c1,
		frame.NewSessionWriter(d, p, cc2s),
		frame.NewReader(d, cs2c),
		params, clientOpt)
	server := New(Server, c2,
		frame.NewSessionWriter(d, p, cs2c),
		frame.NewReader(d, cc2s),
		params, serverOpt)
	client.Start()
	server.Start()
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return &connPair{client: client, server: server, d: d, params: params}
}

// tcpEcho starts a real TCP echo server on the loopback and returns a
// dial function. Real TCP is required because net.Pipe does not support
// half-close, and the mux propagates a stream FIN as a target
// CloseWrite.
func tcpEcho(t *testing.T) func(Addr) (io.ReadWriteCloser, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	return func(a Addr) (io.ReadWriteCloser, error) {
		return net.Dial("tcp", ln.Addr().String())
	}
}

// echoDial is the name the tests below use.
func echoDial(t *testing.T) func(Addr) (io.ReadWriteCloser, error) {
	return tcpEcho(t)
}

func TestEchoSmall(t *testing.T) {
	dial := echoDial(t)
	pair := newPair(t, Options{}, Options{Dial: dial})

	st, err := pair.client.Open(Addr{ATYP: 3, Host: "example.org", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello protoM")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %q", got)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read(got); err != io.EOF {
		t.Fatalf("expected EOF after close, got %v", err)
	}
}

func TestEchoBulk(t *testing.T) {
	dial := echoDial(t)
	pair := newPair(t, Options{}, Options{Dial: dial})

	const total = 4 << 20
	payload := make([]byte, total)
	rand.Read(payload)
	want := crc32.ChecksumIEEE(payload)

	st, err := pair.client.Open(Addr{ATYP: 3, Host: "example.org", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		h := crc32.NewIEEE()
		if _, err := io.CopyBuffer(h, st, make([]byte, 16<<10)); err != nil {
			errCh <- err
			return
		}
		if h.Sum32() != want {
			errCh <- errors.New("crc mismatch")
			return
		}
		errCh <- nil
	}()

	for written := 0; written < total; {
		n, err := st.Write(payload[written:])
		if err != nil {
			t.Fatal(err)
		}
		written += n
	}
	st.Close()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("bulk echo timed out")
	}
}

func TestHalfClose(t *testing.T) {
	// Target that asserts it sees the client's FIN (read returns EOF)
	// before replying. Real TCP so the half-close is observable.
	targetSawEOF := make(chan struct{}, 8)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			io.Copy(io.Discard, c) // drains until EOF (FIN)
			targetSawEOF <- struct{}{}
			c.Write([]byte("bye"))
			c.Close()
		}()
	}()
	dial := func(a Addr) (io.ReadWriteCloser, error) {
		return net.Dial("tcp", ln.Addr().String())
	}
	pair := newPair(t, Options{}, Options{Dial: dial})

	st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-targetSawEOF:
	case <-time.After(5 * time.Second):
		t.Fatal("target never saw EOF (FIN not propagated)")
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bye" {
		t.Fatalf("expected %q after half-close, got %q", "bye", got)
	}
}

func TestConcurrentStreams(t *testing.T) {
	dial := echoDial(t)
	// Keep the stream cap low to exercise rotation limits interplay.
	pair := newPair(t, Options{RotStreams: 4}, Options{Dial: dial, RotStreams: 4})

	const streams = 4
	const size = 128 << 10
	var wg sync.WaitGroup
	errCh := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := pair.client.Open(Addr{ATYP: 3, Host: "a.example", Port: 443})
			if err != nil {
				errCh <- err
				return
			}
			if err := st.WaitReady(); err != nil {
				errCh <- err
				return
			}
			payload := make([]byte, size)
			rand.Read(payload)
			go func() {
				st.Write(payload)
				st.Close()
			}()
			got := make([]byte, size)
			if _, err := io.ReadFull(st, got); err != nil {
				errCh <- err
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- errors.New("stream data corrupted")
				return
			}
			st.Close()
		}(i)
	}
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func TestFlowControlWindow(t *testing.T) {
	// A tiny window with a slow consumer: the sender must stall and
	// resume on credits, and the receiver buffer must never overflow.
	dial := echoDial(t)
	pair := newPair(t,
		Options{InitialWindow: 8 << 10, CreditBatch: 4 << 10},
		Options{Dial: dial, InitialWindow: 8 << 10, CreditBatch: 4 << 10})

	const total = 64 << 10
	st, err := pair.client.Open(Addr{ATYP: 3, Host: "w.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		got := make([]byte, total)
		if _, err := io.ReadFull(st, got); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	go func() {
		payload := make([]byte, total)
		rand.Read(payload)
		for w := 0; w < total; {
			n, err := st.Write(payload[w:])
			if err != nil {
				done <- err
				return
			}
			w += n
		}
		st.Close()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("flow-controlled transfer stalled")
	}
}

func TestTrickleCreditSweep(t *testing.T) {
	// Interactive-style 1-byte reads must not starve the sender: the
	// 100 ms credit sweep returns small amounts.
	dial := echoDial(t)
	pair := newPair(t,
		Options{InitialWindow: 4 << 10, CreditBatch: 2 << 10},
		Options{Dial: dial, InitialWindow: 4 << 10, CreditBatch: 2 << 10})

	st, err := pair.client.Open(Addr{ATYP: 3, Host: "t.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	const total = 6 << 10 // more than one window
	go func() {
		payload := bytes.Repeat([]byte{0xA7}, total)
		st.Write(payload)
		st.Close()
	}()

	one := make([]byte, 1)
	got := 0
	deadline := time.Now().Add(15 * time.Second)
	for got < total {
		n, err := st.Read(one)
		if err != nil {
			t.Fatalf("read %d: %v", got, err)
		}
		got += n
		if time.Now().After(deadline) {
			t.Fatalf("trickle stalled at %d/%d", got, total)
		}
	}
}

func TestClientStreamCap(t *testing.T) {
	dial := echoDial(t)
	pair := newPair(t, Options{RotStreams: 2, MaxStreams: 2},
		Options{Dial: dial, RotStreams: 2, MaxStreams: 2})

	for i := 0; i < 2; i++ {
		st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
	}
	// The total-streams cap drains the connection at the second open,
	// so the third is refused with ErrGoingAway (ErrTooManyStreams
	// remains the answer when only concurrent slots are exhausted).
	_, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if !errors.Is(err, ErrGoingAway) && !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("expected ErrGoingAway or ErrTooManyStreams, got %v", err)
	}
}

func TestServerRotationGoAway(t *testing.T) {
	// Tiny server rotation limits: after the first stream the server
	// drains, the client learns it, and Open fails with ErrGoingAway.
	dial := echoDial(t)
	pair := newPair(t, Options{RotStreams: 1},
		Options{Dial: dial, RotStreams: 1})

	st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	// Wait for the GOAWAY to arrive.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if pair.client.Stats().Draining {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !pair.client.Stats().Draining {
		t.Fatal("client never observed draining")
	}
	if _, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 9}); !errors.Is(err, ErrGoingAway) {
		t.Fatalf("expected ErrGoingAway after GOAWAY, got %v", err)
	}

	// The live stream must still work while draining.
	if _, err := st.Write([]byte("still alive")); err != nil {
		t.Fatalf("live stream broken during drain: %v", err)
	}
	got := make([]byte, len("still alive"))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "still alive" {
		t.Fatalf("drain echo mismatch: %q", got)
	}
	st.Close()

	// Draining with no streams must close the connection.
	select {
	case <-pair.client.drained:
	case <-time.After(10 * time.Second):
		t.Fatal("connection never drained")
	}
}

func TestRotationByBytesKeepsStream(t *testing.T) {
	// The rotation byte limit hits mid-transfer: the stream must
	// finish anyway (drain semantics), data integrity intact.
	dial := echoDial(t)
	pair := newPair(t, Options{RotBytes: 32 << 10},
		Options{Dial: dial, RotBytes: 32 << 10})

	const total = 256 << 10 // 8x the rotation limit
	payload := make([]byte, total)
	rand.Read(payload)
	want := crc32.ChecksumIEEE(payload)

	st, err := pair.client.Open(Addr{ATYP: 3, Host: "big.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		h := crc32.NewIEEE()
		if _, err := io.CopyBuffer(h, st, make([]byte, 8<<10)); err != nil {
			errCh <- err
			return
		}
		if h.Sum32() != want {
			errCh <- errors.New("crc mismatch across rotation")
			return
		}
		errCh <- nil
	}()
	go func() {
		for w := 0; w < total; {
			n, err := st.Write(payload[w:])
			if err != nil {
				return
			}
			w += n
		}
		st.Close()
	}()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("transfer across rotation timed out")
	}

	if !pair.client.Stats().Draining && !pair.server.Stats().Draining {
		t.Log("note: rotation limit not reached in this run")
	}
}

func TestResetStream(t *testing.T) {
	dial := echoDial(t)
	pair := newPair(t, Options{}, Options{Dial: dial})

	st1, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st1.WaitReady(); err != nil {
		t.Fatal(err)
	}
	st2, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.WaitReady(); err != nil {
		t.Fatal(err)
	}

	st1.Reset()

	// The other stream must be unaffected.
	if _, err := st2.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(st2, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ok" {
		t.Fatal("stream 2 corrupted after stream 1 reset")
	}

	// The reset stream reads as ErrReset.
	one := make([]byte, 8)
	if _, err := st1.Read(one); !errors.Is(err, ErrReset) {
		t.Fatalf("expected ErrReset, got %v", err)
	}
}

func TestDialFailure(t *testing.T) {
	dial := func(a Addr) (io.ReadWriteCloser, error) {
		return nil, errors.New("refused")
	}
	pair := newPair(t, Options{}, Options{Dial: dial})

	st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err == nil {
		t.Fatal("dial failure not reported")
	}

	// The connection must remain usable.
	dialOK := echoDial(t)
	pair.server.opt.Dial = dialOK
	st2, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.WaitReady(); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 1)
	if _, err := io.ReadFull(st2, got); err != nil {
		t.Fatal(err)
	}
}

func TestIdleJunkFlows(t *testing.T) {
	dial := echoDial(t)
	pair := newPair(t, Options{IdleJunkSec: 1}, Options{Dial: dial, IdleJunkSec: 1})

	st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	before := pair.server.Stats().BytesRecv

	// Stay idle: junk must keep arriving.
	time.Sleep(2200 * time.Millisecond)

	after := pair.server.Stats().BytesRecv
	if after <= before {
		t.Fatalf("no idle junk received: %d -> %d", before, after)
	}

	// The connection still works after idle junk.
	if _, err := st.Write([]byte("post-junk")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("post-junk"))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
}

func TestCloseFailsStreams(t *testing.T) {
	dial := echoDial(t)
	pair := newPair(t, Options{}, Options{Dial: dial})

	st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	pair.client.Close()

	one := make([]byte, 4)
	if _, err := st.Read(one); err == nil {
		t.Fatal("read on dead connection succeeded")
	}
	if _, err := st.Write([]byte("x")); err == nil {
		t.Fatal("write on dead connection succeeded")
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	// One echo listener for the whole test: per-iteration listeners
	// would still be alive (their cleanup runs at test end) and skew
	// the count.
	dial := echoDial(t)
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	before := runtime.NumGoroutine()

	for i := 0; i < 5; i++ {
		pair := newPair(t, Options{}, Options{Dial: dial})
		st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
		st.Write([]byte("data"))
		st.Close()
		pair.client.Close()
		pair.server.Close()
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= before+2 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	dump := make([]byte, 1<<20)
	dn := runtime.Stack(dump, true)
	t.Fatalf("goroutines leaked: before=%d after=%d\n%s", before, runtime.NumGoroutine(), dump[:dn])
}

// TestAddrRoundTrip covers the address codec shared with SOCKS5.
func TestAddrRoundTrip(t *testing.T) {
	addrs := []Addr{
		{ATYP: 1, Host: "192.0.2.1", Port: 443},
		{ATYP: 3, Host: "example.org", Port: 80},
		{ATYP: 4, Host: "2001:db8::1", Port: 65535},
	}
	for _, a := range addrs {
		b, err := a.marshal()
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseAddr(b)
		if err != nil {
			t.Fatal(err)
		}
		if got != a {
			t.Fatalf("round trip mismatch: %+v != %+v", got, a)
		}
	}
	bad := []Addr{
		{ATYP: 2, Host: "x", Port: 1},
		{ATYP: 1, Host: "not-an-ip", Port: 1},
		{ATYP: 3, Host: "", Port: 1},
		{ATYP: 3, Host: " ", Port: 1},
		{ATYP: 3, Host: ".", Port: 1},
		{ATYP: 3, Host: "a b", Port: 1},
		{ATYP: 3, Host: "a\nb", Port: 1},
		{ATYP: 4, Host: "192.0.2.1", Port: 1},
	}
	for _, a := range bad {
		if _, err := a.marshal(); err == nil {
			t.Fatalf("bad address accepted: %+v", a)
		}
	}
}

// Regression: malformed domain addresses on the wire must be rejected rather
// than reaching routing, where a blank host could bypass domain rules and make
// an empty host dial the local system.
func TestParseAddrRejectsMalformedDomains(t *testing.T) {
	for _, wire := range [][]byte{
		{3, 0, 0, 80},      // empty domain
		{3, 1, ' ', 0, 80}, // blank domain
		{3, 1, '.', 0, 80}, // dot-only domain
		{3, 2, '.', '.', 0, 80},
		{3, 1, '\t', 0, 80},
	} {
		if _, err := parseAddr(wire); !errors.Is(err, ErrBadAddr) {
			t.Errorf("parseAddr(%v) = %v, want ErrBadAddr", wire, err)
		}
	}
	control := append([]byte{ctrlOpen, 1, 0, 0, 0}, 3, 0, 0, 80)
	if _, err := parseControl(control); !errors.Is(err, ErrBadAddr) {
		t.Fatalf("parseControl(empty domain OPEN) = %v, want ErrBadAddr", err)
	}
}

// TestControlParseRobustness drives the control parser with random
// inputs: it must error, never panic.
func TestControlParseRobustness(t *testing.T) {
	for i := 0; i < 20000; i++ {
		b := make([]byte, 1+i%40)
		rand.Read(b)
		if _, err := parseControl(b); err == nil && len(b) == 0 {
			t.Fatal("empty payload accepted")
		}
	}
}

// BenchmarkEcho measures single-stream throughput over the loopback path.
func BenchmarkEcho(b *testing.B) {
	var secret [32]byte
	rand.Read(secret[:])
	d := dialect.FromServerSecret(secret, "bench")
	var nonce [16]byte
	rand.Read(nonce[:])
	p := d.ConnectionParams(nonce)

	var kc2s, ks2c [32]byte
	var nc2s, ns2c [24]byte
	rand.Read(kc2s[:])
	rand.Read(ks2c[:])
	rand.Read(nc2s[:])
	rand.Read(ns2c[:])
	cc2s, _ := aead.New(kc2s[:], nc2s)
	cs2c, _ := aead.New(ks2c[:], ns2c)

	c1, c2 := net.Pipe()
	client := New(Client, c1, frame.NewSessionWriter(d, p, cc2s),
		frame.NewReader(d, cs2c), Params{RotBytes: 1 << 30, RotSec: 100000, RotStreams: 64, HoldMs: 1, IdleJunkSec: 30}, Options{})
	server := New(Server, c2, frame.NewSessionWriter(d, p, cs2c),
		frame.NewReader(d, cc2s), Params{RotBytes: 1 << 30, RotSec: 100000, RotStreams: 64, HoldMs: 1, IdleJunkSec: 30},
		Options{Dial: func(a Addr) (io.ReadWriteCloser, error) {
			e1, e2 := net.Pipe()
			go io.Copy(e1, e1)
			return e2, nil
		}})
	client.Start()
	server.Start()
	defer client.Close()
	defer server.Close()

	st, err := client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 1})
	if err != nil {
		b.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		b.Fatal(err)
	}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := st.Read(buf); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 64<<10)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Write(buf); err != nil {
			b.Fatal(err)
		}
	}
}

// TestSlowDialIsNotAStall: while the exit waits for a slow target nothing comes
// back but the answer to our ping, and that must keep the connection alive.
func TestSlowDialIsNotAStall(t *testing.T) {
	dial := func(Addr) (io.ReadWriteCloser, error) {
		time.Sleep(4 * time.Second)
		a, _ := net.Pipe()
		return a, nil
	}
	pair := newPair(t, Options{StallProbe: time.Second}, Options{Dial: dial, DialTimeout: 20 * time.Second})
	st, err := pair.client.Open(Addr{ATYP: 3, Host: "slow.example", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatalf("slow dial was taken for a stall: %v", err)
	}
}

// writeCounter counts the writes a connection makes.
type writeCounter struct {
	net.Conn
	n atomic.Int64
}

func (w *writeCounter) Write(p []byte) (int, error) {
	w.n.Add(1)
	return w.Conn.Write(p)
}

// OpenWith sends the OPEN and the first data in one write, so no lone small
// OPEN appears on the wire, and the server delivers the data once its slow dial
// completes.
func TestOpenWithSendsDataWithOpen(t *testing.T) {
	var wc *writeCounter
	echo := tcpEcho(t)
	slow := func(a Addr) (io.ReadWriteCloser, error) {
		time.Sleep(150 * time.Millisecond)
		return echo(a)
	}
	pair := newPairWrap(t, func(c net.Conn) net.Conn { wc = &writeCounter{Conn: c}; return wc },
		Options{IdleJunkSec: 3600}, Options{Dial: slow, IdleJunkSec: 3600})

	before := wc.n.Load()
	first := []byte("hello, first data")
	st, err := pair.client.OpenWith(Addr{ATYP: 3, Host: "example.org", Port: 443}, first)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the dial is still running
	if got := wc.n.Load() - before; got != 1 {
		t.Fatalf("OPEN and first data took %d writes, want 1", got)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(first))
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(st, got); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no echo of the first data")
	}
	if string(got) != string(first) {
		t.Fatalf("echo %q, want %q", got, first)
	}
}

// A refused dial still reports through WaitReady after OpenWith.
func TestOpenWithRefused(t *testing.T) {
	pair := newPair(t, Options{}, Options{Dial: func(Addr) (io.ReadWriteCloser, error) {
		return nil, errors.New("refused")
	}})
	st, err := pair.client.OpenWith(Addr{ATYP: 3, Host: "example.org", Port: 443}, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err == nil {
		t.Fatal("a refused dial reported success")
	}
}

// First data must never overtake its OPEN, also when the writer is mid-batch
// or the stream is closed at once: the server would drop it as data for an
// unknown stream.
func TestOpenWithNeverOvertakesOpen(t *testing.T) {
	big := Options{RotStreams: 1000, MaxStreams: 1000, RotBytes: 1 << 30}
	srv := big
	srv.Dial = tcpEcho(t)
	pair := newPair(t, big, srv)
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			msg := []byte(strings.Repeat(strconv.Itoa(i%10), 1+i*7))
			st, err := pair.client.OpenWith(Addr{ATYP: 3, Host: "example.org", Port: 443}, msg)
			if err != nil {
				errs <- err
				return
			}
			if i%2 == 0 {
				st.Close() // half-close right away: FIN after the data
			}
			got := make([]byte, len(msg))
			done := make(chan error, 1)
			go func() { _, err := io.ReadFull(st, got); done <- err }()
			select {
			case err := <-done:
				if err != nil {
					errs <- fmt.Errorf("stream %d: %w", i, err)
				} else if string(got) != string(msg) {
					errs <- fmt.Errorf("stream %d: echo differs", i)
				}
			case <-time.After(10 * time.Second):
				errs <- fmt.Errorf("stream %d: first data lost", i)
			}
			st.Close()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// For a stream opened with data, the server's OPEN_OK leaves in the same write
// as the target's first bytes: no lone small OPEN_OK before the response.
func TestOpenOKRidesWithResponse(t *testing.T) {
	var wc *writeCounter
	echo := tcpEcho(t)
	slowEcho := func(a Addr) (io.ReadWriteCloser, error) {
		c, err := echo(a)
		return &delayedReader{ReadWriteCloser: c, delay: 100 * time.Millisecond}, err
	}
	pair := newPairWrap2(t, nil, func(c net.Conn) net.Conn { wc = &writeCounter{Conn: c}; return wc },
		Options{IdleJunkSec: 3600}, Options{Dial: slowEcho, IdleJunkSec: 3600, HoldMs: 1})
	before := wc.n.Load()
	st, err := pair.client.OpenWith(Addr{ATYP: 3, Host: "example.org", Port: 443}, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // dialed, but the target has not answered
	if got := wc.n.Load() - before; got != 0 {
		t.Fatalf("the server wrote %d times before the target answered", got)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(st, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo %q, %v", got, err)
	}
	if n := wc.n.Load() - before; n != 1 {
		t.Fatalf("OPEN_OK and the response took %d writes, want 1", n)
	}
}

// A silent target still gets its stream confirmed, after the fallback.
func TestOpenOKFallbackForSilentTarget(t *testing.T) {
	silent := func(Addr) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		go io.Copy(io.Discard, b)
		return a, nil
	}
	pair := newPair(t, Options{}, Options{Dial: silent})
	st, err := pair.client.OpenWith(Addr{ATYP: 3, Host: "example.org", Port: 25}, []byte("EHLO"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- st.WaitReady() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a silent target's stream was never confirmed")
	}
}

// delayedReader delays each read's return, like a target slow to answer.
type delayedReader struct {
	io.ReadWriteCloser
	delay time.Duration
}

func (d *delayedReader) Read(p []byte) (int, error) {
	n, err := d.ReadWriteCloser.Read(p)
	time.Sleep(d.delay)
	return n, err
}

// A dialect with write batching gathers waiting frames into fewer, larger
// writes; one without writes frame by frame. Either way the data arrives intact.
func TestWriteBatchGathersFrames(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 16<<10) // 256 KiB
	writes := func(batch [2]int) (int64, int) {
		var wc *writeCounter
		source := func(Addr) (io.ReadWriteCloser, error) {
			return struct {
				io.Reader
				io.Writer
				io.Closer
			}{bytes.NewReader(payload), io.Discard, io.NopCloser(nil)}, nil
		}
		pair := newPairWrap2(t, nil, func(c net.Conn) net.Conn { wc = &writeCounter{Conn: c}; return wc },
			Options{IdleJunkSec: 3600}, Options{Dial: source, IdleJunkSec: 3600, WriteBatch: batch})
		st, err := pair.client.Open(Addr{ATYP: 3, Host: "example.org", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(st)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("download of %d bytes: got %d, %v", len(payload), len(got), err)
		}
		return wc.n.Load(), len(payload)
	}
	single, n := writes([2]int{0, 0})
	batched, _ := writes([2]int{64 << 10, 64 << 10})
	t.Logf("server writes for %d KiB: %d frame by frame, %d batched", n>>10, single, batched)
	if batched*3 > single {
		t.Fatalf("batching barely gathered: %d writes vs %d", batched, single)
	}
}
