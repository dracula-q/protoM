package mux

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Regression: an OPEN that arrives after the server's stream cap was reached but
// before its GOAWAY left (GOAWAY follows the cap-th dial) used to be a protocol
// violation that killed the connection with every live stream. It must be
// refused as "going away" so the client retries elsewhere.
func TestLateOpenAfterServerCapIsRefusedNotFatal(t *testing.T) {
	cli, srv := newRawPair(t, Options{RotStreams: 6}, Options{
		RotStreams: 2,
		Dial: func(Addr) (io.ReadWriteCloser, error) {
			time.Sleep(150 * time.Millisecond)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		},
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var ok, goingAway int
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := cli.Open(Addr{ATYP: 1, Host: "1.2.3.4", Port: 443})
			if err != nil {
				return
			}
			err = st.WaitReady()
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrGoingAway):
				goingAway++
			}
		}()
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond)
	select {
	case <-srv.Dying():
		t.Fatalf("server killed the connection: %v", srv.Err())
	default:
	}
	if ok != 2 || goingAway != 2 {
		t.Fatalf("got %d established and %d going-away streams, want 2 and 2", ok, goingAway)
	}
	if got := cli.PeerStreamCap(); got != 2 {
		t.Fatalf("learned peer cap %d, want 2", got)
	}
}

// A refusal that follows the peer's GOAWAY (rotation, shutdown) says nothing
// about its stream cap and must not lower what the client assumes.
func TestRefusalAfterGoAwayDoesNotTeachCap(t *testing.T) {
	cli, _ := newRawPair(t, Options{}, Options{})
	if err := cli.handleControl(goAwayMsg{reason: GoAwayRotation}); err != nil {
		t.Fatal(err)
	}
	if err := cli.handleControl(failMsg{id: 2, reason: FailGoingAway}); err != nil {
		t.Fatal(err)
	}
	if got := cli.PeerStreamCap(); got != 0 {
		t.Fatalf("refusal after GOAWAY taught cap %d", got)
	}
}
