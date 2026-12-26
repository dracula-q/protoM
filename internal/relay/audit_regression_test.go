package relay

import (
	"net"
	"sync"
	"testing"
	"time"
)

func TestServeCloseConcurrentWithUDPNoRace(t *testing.T) {
	for range 20 {
		r, err := New(Config{
			Listen:    "127.0.0.1:0",
			To:        "127.0.0.1:1",
			UDPListen: "127.0.0.1:0",
			UDPTo:     "127.0.0.1:1",
		})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = r.Serve()
		}()
		go func() {
			defer wg.Done()
			_ = r.Close()
		}()
		wg.Wait()
	}
}

func TestTrackEvictionCancelsSessionDialContext(t *testing.T) {
	r, err := New(Config{
		Listen:        "127.0.0.1:0",
		To:            "127.0.0.1:1",
		MaxConns:      1,
		MaxConnsPerIP: 1,
		DialTimeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	a1, b1 := net.Pipe()
	defer a1.Close()
	defer b1.Close()
	s1 := r.track(a1)
	if s1 == nil {
		t.Fatal("track s1 failed")
	}

	a2, b2 := net.Pipe()
	defer a2.Close()
	defer b2.Close()
	s2 := r.track(a2)
	if s2 == nil {
		t.Fatal("track s2 failed")
	}

	select {
	case <-s1.dialCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("evicted session dialCtx was not canceled")
	}
}
