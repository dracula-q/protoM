package transport

import (
	"crypto/rand"
	"errors"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

// flakyListener fails Accept a few times, as a machine out of file descriptors does.
type flakyListener struct {
	net.Listener
	fail atomic.Int64
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fail.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// A prober must not be able to kill the server by exhausting file descriptors.
func TestServeSurvivesAcceptErrors(t *testing.T) {
	user := testUser(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv, err := NewServer(ServerConfig{Users: []handshake.User{user}, DialectSecret: secret, Epoch: "test-epoch", Listen: "127.0.0.1:0", AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	fl := &flakyListener{Listener: srv.lns[0]}
	fl.fail.Store(3)
	srv.lns[0] = fl
	served := make(chan error, 1)
	go func() { served <- srv.Serve() }()
	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	defer cli.Close()
	echo := startEcho(t)
	select {
	case err := <-served:
		t.Fatalf("Serve gave up on a temporary error: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	dialEcho(t, cli, echo)
}

// An unencodable address must fail at once, not open connections forever.
func TestDialBadAddressFailsFast(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	cli := NewClient(newClientCfg(srv.Addr().String(), user, secret))
	defer cli.Close()
	done := make(chan error, 1)
	go func() {
		_, err := cli.Dial(mux.Addr{ATYP: 9, Host: "x", Port: 1})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, mux.ErrBadAddr) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("Dial spins: %d connections so far", srv.Accepts())
	}
	if got := srv.Accepts(); got > 1 {
		t.Fatalf("%d connections for a bad address", got)
	}
}

// Connections rotated out with live streams must still be closed by Close.
func TestCloseReachesDrainingConnections(t *testing.T) {
	srv, user, secret := newTestServer(t, nil)
	echo := startEcho(t)
	cfg := newClientCfg(srv.Addr().String(), user, secret)
	cfg.RotStreams = 1
	cli := NewClient(cfg)
	st1, err := cli.Open(addrOf(t, echo), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Open(addrOf(t, echo), nil); err != nil { // rotates st1's connection out
		t.Fatal(err)
	}
	cli.Close()
	st1.Write([]byte("x"))
	got := make(chan error, 1)
	go func() {
		_, err := st1.Read(make([]byte, 8))
		if err == nil {
			_, err = st1.Read(make([]byte, 8))
		}
		got <- err
	}()
	select {
	case err := <-got:
		if err == nil {
			t.Fatal("stream alive after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a draining connection outlived Client.Close")
	}
}

func freeTCPRange(t *testing.T, n int) int {
	t.Helper()
	for base := 30000 + int(time.Now().UnixNano()%20000); base < 60000; base += n + 7 {
		var held []net.Listener
		ok := true
		for p := base; p < base+n; p++ {
			l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
			if err != nil {
				ok = false
				break
			}
			held = append(held, l)
		}
		for _, l := range held {
			l.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free TCP port range")
	return 0
}

// TestServerPortRange: a server listens on every port of its range, and a client
// spreads its connections over the range.
func TestServerPortRange(t *testing.T) {
	base := freeTCPRange(t, 5)
	_, user, secret := newTestServer(t, func(c *ServerConfig) {
		c.Listen = "127.0.0.1:" + strconv.Itoa(base) + "-" + strconv.Itoa(base+4)
	})
	echo := startEcho(t)
	for p := base; p <= base+4; p++ {
		cli := NewClient(newClientCfg("127.0.0.1:"+strconv.Itoa(p), user, secret))
		dialEcho(t, cli, echo)
		cli.Close()
	}

	cfg := newClientCfg("127.0.0.1:"+strconv.Itoa(base), user, secret)
	cfg.PortLow, cfg.PortHigh = base, base+4
	cli := NewClient(cfg)
	defer cli.Close()
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		seen[cli.serverAddr()] = true
	}
	if len(seen) != 5 {
		t.Fatalf("connections use %d of 5 ports: %v", len(seen), seen)
	}
	dialEcho(t, cli, echo)
}

func TestNewServerRejectsDuplicateUserIDs(t *testing.T) {
	u := testUser(t)
	if _, err := NewServer(ServerConfig{
		Users:         []handshake.User{u, u},
		DialectSecret: [32]byte{1},
		Epoch:         "duplicate",
	}); err == nil {
		t.Fatal("NewServer accepted duplicate user ids")
	}
}
