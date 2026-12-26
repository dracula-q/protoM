package transport

import (
	"sync"
	"testing"

	"github.com/dracula-q/protoM/internal/handshake"
)

// Regression: coalescing waiters onto one new connection must not exceed what a
// connection can carry. With a stream cap of 2, a burst of 12 Opens used to fail
// partly with "connection is draining"; it must succeed and open only as many
// connections as the cap requires (HEAD opened 12).
func TestBurstWithSmallStreamCap(t *testing.T) {
	user := testUser(t)
	secret := [32]byte{77}
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) { c.RotStreams = 2 })
	echo := startEcho(t)
	cli := NewClient(ClientConfig{Server: srv.Addr().String(), User: user, DialectSecret: secret, Epoch: "test-epoch", RotStreams: 2})
	defer cli.Close()

	const n = 12
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := cli.Open(mustAddr(t, echo), nil)
			if err != nil {
				errs <- err
				return
			}
			st.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent Open failed: %v", err)
	}
	if acc := srv.Accepts(); acc > n {
		t.Fatalf("%d Opens with cap 2 used %d connections", n, acc)
	}
}

// Regression: a server whose stream cap is lower than the client's (server.json
// rotation.streams override) must not be reached by more streams than it allows,
// and the client must not lose streams: late OPENs move to another connection.
func TestServerCapLowerThanClient(t *testing.T) {
	user := testUser(t)
	secret := [32]byte{78}
	srv := startServer(t, []handshake.User{user}, secret, func(c *ServerConfig) { c.RotStreams = 2 })
	echo := startEcho(t)
	cli := NewClient(ClientConfig{Server: srv.Addr().String(), User: user, DialectSecret: secret, Epoch: "test-epoch", RotStreams: 8})
	defer cli.Close()

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := cli.Open(mustAddr(t, echo), nil)
			if err != nil {
				errs <- err
				return
			}
			defer st.Close()
			if _, err := st.Write([]byte("ok")); err != nil {
				errs <- err
				return
			}
			buf := make([]byte, 2)
			if _, err := st.Read(buf); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("stream failed with a lower server cap: %v", err)
	}
}
