package netx

import (
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestSplitPortRange(t *testing.T) {
	for in, want := range map[string][3]any{
		"0.0.0.0:443":         {"0.0.0.0", 443, 443},
		"0.0.0.0:20000-20100": {"0.0.0.0", 20000, 20100},
		"[::]:8443":           {"::", 8443, 8443},
		"127.0.0.1:0":         {"127.0.0.1", 0, 0},
	} {
		h, lo, hi, err := SplitPortRange(in)
		if err != nil || h != want[0] || lo != want[1] || hi != want[2] {
			t.Errorf("%s: %s %d %d %v", in, h, lo, hi, err)
		}
		if back := JoinPortRange(h, lo, hi); back != in {
			t.Errorf("%s: joined back as %s", in, back)
		}
	}
	for _, bad := range []string{"host", "h:70000", "h:20-10", "h:1-2000", "h:0-10", "h:a-b", "h:1-"} {
		if _, _, _, err := SplitPortRange(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

type failing struct {
	net.Listener
	n atomic.Int64
}

func (l *failing) Accept() (net.Conn, error) {
	if l.n.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

func TestAcceptWaitsOutFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &failing{Listener: ln}
	f.n.Store(3)
	go func() {
		time.Sleep(50 * time.Millisecond)
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			c.Close()
		}
	}()
	c, err := Accept(f)
	if err != nil {
		t.Fatalf("Accept gave up: %v", err)
	}
	c.Close()
	ln.Close()
	if _, err := Accept(f); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed listener: %v", err)
	}
}
