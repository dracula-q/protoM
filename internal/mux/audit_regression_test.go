package mux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
)

func TestParseControlRejectsReservedStreamIDs(t *testing.T) {
	addr := Addr{ATYP: 1, Host: "127.0.0.1", Port: 80}
	for _, badID := range []uint32{frame.StreamControl, frame.StreamJunk} {
		openPayload, err := ctrlOpenPayload(badID, addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseControl(openPayload); !errors.Is(err, ErrProtocol) {
			t.Fatalf("parseControl(ctrlOpen, id=%d) = %v, want ErrProtocol", badID, err)
		}
		if _, err := parseControl(ctrlSimple(ctrlOpenOK, badID)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("parseControl(ctrlOpenOK, id=%d) = %v, want ErrProtocol", badID, err)
		}
		if _, err := parseControl(ctrlOpenFailPayload(badID, FailRefused)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("parseControl(ctrlOpenFail, id=%d) = %v, want ErrProtocol", badID, err)
		}
		if _, err := parseControl(ctrlCreditPayload(badID, 1024)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("parseControl(ctrlCredit, id=%d) = %v, want ErrProtocol", badID, err)
		}
		if _, err := parseControl(ctrlSimple(ctrlReset, badID)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("parseControl(ctrlReset, id=%d) = %v, want ErrProtocol", badID, err)
		}
	}

	_, srv := newRawPair(t, Options{}, Options{})
	for _, badID := range []uint32{frame.StreamControl, frame.StreamJunk} {
		if err := srv.handleOpen(openMsg{id: badID, addr: addr}); !errors.Is(err, ErrProtocol) {
			t.Fatalf("handleOpen(id=%d) = %v, want ErrProtocol", badID, err)
		}
	}
}

func TestOpenWithoutFirstDataDoesNotOvertakeOpen(t *testing.T) {
	msg := []byte("ping-without-waitready")
	cli, _ := newRawPair(t, Options{}, Options{
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(b, buf); err == nil {
					_, _ = b.Write(buf)
				}
			}()
			return a, nil
		},
	})

	// Repeatedly open without initial data and immediately Write+Close while
	// concurrent streams keep writeLoop actively batching.
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, err := cli.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: uint16(1000 + i)})
			if err != nil {
				t.Errorf("Open %d: %v", i, err)
				return
			}
			if _, err := st.Write(msg); err != nil {
				t.Errorf("Write %d: %v", i, err)
				return
			}
			if err := st.Close(); err != nil {
				t.Errorf("Close %d: %v", i, err)
				return
			}
			got, err := io.ReadAll(st)
			if err != nil {
				t.Errorf("ReadAll %d: %v", i, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("stream %d echoed %q, want %q", i, got, msg)
			}
		}(i)
	}
	wg.Wait()
}

func TestDieMarksStreamsDeadBeforeDyingClosesAndRejectsHandleOpen(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)
	cli, srv := newRawPair(t, Options{}, Options{
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			<-unblock
			a, _ := net.Pipe()
			return a, nil
		},
	})
	st, err := cli.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 443})
	if err != nil {
		t.Fatal(err)
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- st.WaitReady() }()

	readCh := make(chan error, 1)
	go func() {
		var b [16]byte
		_, rerr := st.Read(b[:])
		readCh <- rerr
	}()

	time.Sleep(15 * time.Millisecond)
	cli.die(ErrStalled)

	select {
	case err := <-waitCh:
		if !errors.Is(err, ErrStalled) {
			t.Fatalf("WaitReady = %v, want ErrStalled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitReady hung after die")
	}

	select {
	case err := <-readCh:
		if !errors.Is(err, ErrStalled) {
			t.Fatalf("Read = %v, want ErrStalled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read hung after die")
	}

	srv.die(ErrClosed)
	if err := srv.handleOpen(openMsg{id: 99, addr: Addr{ATYP: 1, Host: "127.0.0.1", Port: 80}}); !errors.Is(err, ErrClosed) {
		t.Fatalf("handleOpen after die = %v, want ErrClosed", err)
	}
}

type testRefusedErr struct{}

func (testRefusedErr) Error() string    { return "refused" }
func (testRefusedErr) FailReason() byte { return FailRefused }

func TestRotStreamsDialFailureStillSendsGoAway(t *testing.T) {
	cli, srv := newRawPair(t, Options{RotStreams: 10}, Options{
		RotStreams: 1,
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			return nil, testRefusedErr{}
		},
	})
	st, err := cli.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); !errors.Is(err, ErrRefused) {
		t.Fatalf("WaitReady = %v, want ErrRefused", err)
	}

	// Server must have transitioned to draining and flushed GOAWAY so client
	// also observes draining before closing gracefully.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Stats().Draining && cli.Stats().Draining {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected both sides draining after rotStreams-th dial failure (srv=%v cli=%v)", srv.Stats().Draining, cli.Stats().Draining)
}

// Regression (F07): when a draining connection's last stream receives peer FIN
// and the connection finishes draining before the application drains st.recv,
// Stream.Read must still deliver every buffered byte and terminate with io.EOF
// (never ErrClosed).
func TestStreamReadReturnsEOFAfterFINAndGracefulDrain(t *testing.T) {
	const payloadSize = 64 << 10
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}

	cli, srv := newRawPair(t, Options{RotBytes: 16 << 10}, Options{
		RotBytes: 16 << 10,
		Dial:     echoDial(t),
	})

	st, err := cli.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WaitReady(); err != nil {
		t.Fatal(err)
	}

	// Write payload in a goroutine and half-close without reading yet, so all
	// echoed data + FIN land in st.recv and trigger connection drain + close.
	writeDone := make(chan error, 1)
	go func() {
		_, werr := st.Write(payload)
		if werr == nil {
			werr = st.Close()
		}
		writeDone <- werr
	}()

	// Wait until the peer's FIN arrives and the draining connection actually dies
	// BEFORE the application has drained st.recv.
	select {
	case <-cli.Dying():
	case <-time.After(5 * time.Second):
		// Even if flow-control window held the echo back until we start reading,
		// drain progressively and still verify clean EOF with zero ErrClosed.
	}

	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatalf("io.ReadAll after rotation/FIN failed: %v (got %d/%d bytes)", err, len(got), payloadSize)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch across rotation drain: got %d bytes, want %d", len(got), payloadSize)
	}
	if werr := <-writeDone; werr != nil {
		t.Fatalf("Write/Close failed: %v", werr)
	}
	_ = srv.Stats()
}
