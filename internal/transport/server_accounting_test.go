package transport

import (
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
)

func randomTestUser() handshake.User {
	var u handshake.User
	rand.Read(u.ID[:])
	rand.Read(u.PSK[:])
	return u
}

func startLocalEcho(t *testing.T) (mux.Addr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	return mux.Addr{ATYP: 1, Host: h, Port: uint16(p)}, func() { ln.Close() }
}

func TestServerPerUserAccountingAndKick(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	alice := randomTestUser()
	bob := randomTestUser()

	srv, err := NewServer(ServerConfig{
		Accounts: []UserAccount{
			{Name: "alice", Keys: alice, Enabled: true},
			{Name: "bob", Keys: bob, Enabled: true, QuotaBytes: 1 << 20},
		},
		DialectSecret: secret,
		Epoch:         "acct-test",
		Listen:        "127.0.0.1:0",
		AllowPrivate:  true,
		NoShield:      true,
		StrangerMin:   80 * time.Millisecond,
		StrangerMax:   120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve()

	echoAddr, stopEcho := startLocalEcho(t)
	defer stopEcho()

	// Send one stranger connection so HandshakesFailed increments.
	stranger, err := net.DialTimeout("tcp", srv.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = stranger.Write([]byte("not-a-valid-protom-flight"))
	_, _ = io.ReadAll(stranger)
	stranger.Close()

	cli := NewClient(ClientConfig{
		Server:         srv.Addr().String(),
		User:           alice,
		DialectSecret:  secret,
		Epoch:          "acct-test",
		NoShield:       true,
		ConnectTimeout: 2 * time.Second,
	})
	defer cli.Close()

	st, err := cli.Open(echoAddr, nil)
	if err != nil {
		t.Fatalf("alice Open: %v", err)
	}
	payload := make([]byte, 4096)
	for i := range payload {
		payload[i] = byte(i)
	}
	if _, err := st.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatalf("read: %v", err)
	}

	// Verify live snapshot shows active session, stream, and byte accounting.
	snap := srv.MetricsSnapshot()
	if snap.ActiveSessions < 1 {
		t.Fatalf("ActiveSessions = %d, want >= 1", snap.ActiveSessions)
	}
	if snap.ActiveStreams < 1 {
		t.Fatalf("ActiveStreams = %d, want >= 1", snap.ActiveStreams)
	}
	if snap.HandshakesOK < 1 {
		t.Fatalf("HandshakesOK = %d, want >= 1", snap.HandshakesOK)
	}
	if snap.HandshakesFailed < 1 {
		t.Fatalf("HandshakesFailed = %d, want >= 1", snap.HandshakesFailed)
	}
	if snap.BytesTX < int64(len(payload)) || snap.BytesRX < int64(len(payload)) {
		t.Fatalf("server bytes too low: tx=%d rx=%d", snap.BytesTX, snap.BytesRX)
	}
	var aliceSnap *UserMetricsSnapshot
	for i := range snap.Users {
		if snap.Users[i].Name == "alice" {
			aliceSnap = &snap.Users[i]
			break
		}
	}
	if aliceSnap == nil {
		t.Fatal("alice missing from MetricsSnapshot")
	}
	if aliceSnap.ActiveSessions < 1 || aliceSnap.UploadBytes < int64(len(payload)) || aliceSnap.DownloadBytes < int64(len(payload)) {
		t.Fatalf("unexpected alice snapshot: %+v", *aliceSnap)
	}

	// KickUser("alice") must disconnect active stream immediately.
	kicked := srv.KickUser("alice")
	if kicked < 1 {
		t.Fatalf("KickUser returned %d, want >= 1", kicked)
	}
	readErr := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 16))
		readErr <- err
	}()
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("expected stream error after KickUser")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not close after KickUser")
	}
	st.Close()
}

func TestServerRejectsDisabledExpiredAndOverQuotaUsers(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	disabledUser := randomTestUser()
	expiredUser := randomTestUser()
	overQuotaUser := randomTestUser()

	srv, err := NewServer(ServerConfig{
		Accounts: []UserAccount{
			{Name: "disabled", Keys: disabledUser, Enabled: false},
			{Name: "expired", Keys: expiredUser, Enabled: true, ExpireUnix: time.Now().Add(-time.Hour).Unix()},
			{Name: "overquota", Keys: overQuotaUser, Enabled: true, QuotaBytes: 1000, UploadBytes: 600, DownloadBytes: 500},
		},
		DialectSecret: secret,
		Epoch:         "enforce-test",
		Listen:        "127.0.0.1:0",
		AllowPrivate:  true,
		NoShield:      true,
		StrangerMin:   80 * time.Millisecond,
		StrangerMax:   120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve()

	echoAddr, stopEcho := startLocalEcho(t)
	defer stopEcho()

	for _, tc := range []struct {
		name string
		user handshake.User
	}{
		{"disabled", disabledUser},
		{"expired", expiredUser},
		{"overquota", overQuotaUser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli := NewClient(ClientConfig{
				Server:         srv.Addr().String(),
				User:           tc.user,
				DialectSecret:  secret,
				Epoch:          "enforce-test",
				NoShield:       true,
				ConnectTimeout: 600 * time.Millisecond,
			})
			defer cli.Close()
			st, err := cli.Open(echoAddr, []byte("hi"))
			if err == nil {
				st.Close()
				t.Fatalf("user %s was admitted despite policy block", tc.name)
			}
		})
	}

	snap := srv.MetricsSnapshot()
	if snap.HandshakesRejected < 3 {
		t.Fatalf("HandshakesRejected = %d, want >= 3", snap.HandshakesRejected)
	}

	// Resetting traffic for overquota user must allow them to connect immediately.
	if !srv.ResetUserTraffic(overQuotaUser.ID) {
		t.Fatal("ResetUserTraffic returned false")
	}
	cli := NewClient(ClientConfig{
		Server:         srv.Addr().String(),
		User:           overQuotaUser,
		DialectSecret:  secret,
		Epoch:          "enforce-test",
		NoShield:       true,
		ConnectTimeout: 2 * time.Second,
	})
	defer cli.Close()
	st, err := cli.Open(echoAddr, nil)
	if err != nil {
		t.Fatalf("overquota user still rejected after traffic reset: %v", err)
	}
	st.Close()
}

func TestServerMidSessionQuotaEnforcement(t *testing.T) {
	var secret [32]byte
	rand.Read(secret[:])
	u := randomTestUser()

	srv, err := NewServer(ServerConfig{
		Accounts: []UserAccount{
			{Name: "capped", Keys: u, Enabled: true, QuotaBytes: 8192},
		},
		DialectSecret: secret,
		Epoch:         "quota-live",
		Listen:        "127.0.0.1:0",
		AllowPrivate:  true,
		NoShield:      true,
		StrangerMin:   80 * time.Millisecond,
		StrangerMax:   120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve()

	echoAddr, stopEcho := startLocalEcho(t)
	defer stopEcho()

	cli := NewClient(ClientConfig{
		Server:         srv.Addr().String(),
		User:           u,
		DialectSecret:  secret,
		Epoch:          "quota-live",
		NoShield:       true,
		ConnectTimeout: 600 * time.Millisecond,
	})
	defer cli.Close()

	st, err := cli.Open(echoAddr, nil)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	// Send > 8 KiB to exceed quota mid-session.
	big := make([]byte, 16384)
	_, _ = st.Write(big)
	readErr := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(st)
		readErr <- err
	}()
	select {
	case <-readErr:
	case <-time.After(2 * time.Second):
		t.Fatal("session was not closed after exceeding quota mid-session")
	}
	st.Close()

	// Subsequent connection must be rejected.
	cli2 := NewClient(ClientConfig{
		Server:         srv.Addr().String(),
		User:           u,
		DialectSecret:  secret,
		Epoch:          "quota-live",
		NoShield:       true,
		ConnectTimeout: 500 * time.Millisecond,
	})
	defer cli2.Close()
	if st2, err := cli2.Open(echoAddr, []byte("after-quota")); err == nil {
		st2.Close()
		t.Fatal("user reconnected after exceeding quota")
	}
}

func TestFrameCounterChunking(t *testing.T) {
	var fc frameCounter
	// Two frames: len=3 ("abc") and len=1 ("z"), split across arbitrary chunks.
	stream := []byte{0x00, 0x03, 'a', 'b', 'c', 0x00, 0x01, 'z'}
	var total int64
	for _, b := range stream {
		total += fc.feed([]byte{b})
	}
	if total != 2 {
		t.Fatalf("frameCounter = %d, want 2", total)
	}
}
