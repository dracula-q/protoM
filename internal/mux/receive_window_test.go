package mux

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/frame"
)

func TestReceiveCreditGrowth(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		window, batch, limit int
		opt                  Options
	}{
		{"small", 64 << 10, 8 << 10, 512 << 10, Options{}},
		{"uneven", 110 << 10, (110 << 10) / 3, 880 << 10, Options{}},
		{"large", 768 << 10, 384 << 10, 1 << 20, Options{}},
		{"fixed window", 128 << 10, 64 << 10, 128 << 10, Options{InitialWindow: 128 << 10}},
		{"fixed batch", 128 << 10, 64 << 10, 128 << 10, Options{CreditBatch: 64 << 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			tc.opt.Now = func() time.Time { return now }
			c := New(Client, nil, nil, nil, Params{Window: tc.window, CreditBatch: tc.batch}, tc.opt)
			defer c.cancel()
			st := newStream(c, 1)
			c.streams[st.id] = st
			batch := make([]byte, tc.batch)
			total, granted := 0, tc.window
			for total < 3<<20 {
				now = now.Add(10 * time.Millisecond)
				if err := c.deliver(&frame.Frame{StreamID: st.id, Payload: batch}); err != nil {
					t.Fatal(err)
				}
				if n, err := st.Read(batch); n != len(batch) || err != nil {
					t.Fatalf("read %d: %v", n, err)
				}
				if len(c.ctrlQueue) != 1 {
					t.Fatalf("%d control frames per batch", len(c.ctrlQueue))
				}
				msg, err := parseControl(c.ctrlQueue[0])
				if err != nil {
					t.Fatal(err)
				}
				c.ctrlQueue = nil
				delta := int(msg.(creditMsg).delta)
				if delta < tc.batch || delta > 2*tc.batch {
					t.Fatalf("credit %d", delta)
				}
				if total < max(256<<10, 2*tc.window) && delta != tc.batch {
					t.Fatal("early growth")
				}
				total += len(batch)
				granted += delta - len(batch)
				if granted != st.recvWindow || granted > tc.limit {
					t.Fatalf("granted %d, window %d", granted, st.recvWindow)
				}
			}
			if granted != tc.limit {
				t.Fatalf("granted %d want %d", granted, tc.limit)
			}
			if err := c.deliver(&frame.Frame{StreamID: st.id, Payload: make([]byte, granted)}); err != nil {
				t.Fatal(err)
			}
			overflow := max(tc.window*2, granted) - granted + 1
			if err := c.deliver(&frame.Frame{StreamID: st.id, Payload: make([]byte, overflow)}); err != ErrProtocol {
				t.Fatalf("overflow: %v", err)
			}
		})
	}
}

func TestReceiveCreditSlowReader(t *testing.T) {
	now := time.Now()
	const w = 128 << 10
	c := New(Client, nil, nil, nil, Params{Window: w, CreditBatch: w / 4}, Options{Now: func() time.Time { return now }})
	defer c.cancel()
	st := newStream(c, 1)
	b := make([]byte, c.creditBatch)
	for i := 0; i < 16; i++ {
		st.recv.Write(b)
		now = now.Add(time.Second)
		if _, err := io.ReadFull(st, b); err != nil {
			t.Fatal(err)
		}
	}
	st.recv.Write(make([]byte, w/2))
	for i := 0; i < 16; i++ {
		st.recv.Write(b)
		if _, err := io.ReadFull(st, b); err != nil {
			t.Fatal(err)
		}
	}
	if st.recvWindow != w || st.fastBytes != 0 {
		t.Fatal("grew while slow or backlogged")
	}
	before := len(c.ctrlQueue)
	st.fin = true
	if _, err := io.Copy(io.Discard, st); err != nil {
		t.Fatal(err)
	}
	if len(c.ctrlQueue) != before {
		t.Fatal("granted credit after FIN")
	}
}

func TestReceiveWindowMixedPeers(t *testing.T) {
	for _, fixed := range []Role{Client, Server} {
		client, server := Options{}, Options{Dial: echoDial(t)}
		if fixed == Client {
			client.InitialWindow = 128 << 10
		} else {
			server.InitialWindow = 128 << 10
		}
		pair := newPair(t, client, server)
		st, err := pair.client.Open(Addr{ATYP: 1, Host: "127.0.0.1", Port: 80})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.WaitReady(); err != nil {
			t.Fatal(err)
		}
		peer := pair.server.lookupStream(st.id)
		if peer == nil {
			t.Fatal("server stream missing")
		}
		payload := bytes.Repeat([]byte("window-test"), 256<<10)
		done := make(chan error, 1)
		go func() {
			_, err := io.Copy(st, io.LimitReader(bytes.NewReader(payload), int64(len(payload))))
			done <- err
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(st, got); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("echo corrupted")
		}
		for role, s := range map[Role]*Stream{Client: st, Server: peer} {
			s.mu.Lock()
			w := s.recvWindow
			s.mu.Unlock()
			if (w == 128<<10) != (role == fixed) {
				t.Fatalf("fixed %v, role %v, window %d", fixed, role, w)
			}
		}
		st.Close()
	}
}
