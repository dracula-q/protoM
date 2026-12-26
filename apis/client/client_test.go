package client_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/dracula-q/protoM/apis/client"
	"github.com/dracula-q/protoM/apis/profile"
	"github.com/dracula-q/protoM/apis/testkit"
)

func TestExternalConsumerFromLinkToEcho(t *testing.T) {
	var user testkit.User
	var key [32]byte
	for _, b := range [][]byte{user.ID[:], user.PSK[:], key[:]} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := testkit.NewServer(testkit.ServerConfig{Listen: "127.0.0.1:0", Users: []testkit.User{user}, DialectSecret: key, Epoch: "external-consumer", AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			_, _ = io.Copy(conn, conn)
		}
	}()
	link := profile.Link{Server: srv.Addr().String(), UserID: user.ID, PSK: user.PSK, DialectSecret: key, Epoch: "external-consumer"}
	c, err := client.New(link.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	stream, err := c.DialContext(ctx, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	const message = "independent client application"
	done := make(chan error, 1)
	buf := make([]byte, len(message))
	go func() {
		_, err := io.WriteString(stream, message)
		if err == nil {
			_, err = io.ReadFull(stream, buf)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf, []byte(message)) {
			t.Fatal("wrong echo")
		}
	case <-ctx.Done():
		t.Fatal("external SDK echo timed out")
	}
}

func TestExternalConsumerRejectsInvalidLink(t *testing.T) {
	if _, err := client.New("not-a-profile"); err == nil {
		t.Fatal("invalid profile was accepted")
	}
}
