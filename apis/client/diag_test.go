package client_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/dracula-q/protoM/apis/client"
	"github.com/dracula-q/protoM/apis/profile"
	"github.com/dracula-q/protoM/apis/testkit"
)

func TestRunDiagnosticThroughPublicSDK(t *testing.T) {
	var user testkit.User
	var secret [32]byte
	for _, b := range [][]byte{user.ID[:], user.PSK[:], secret[:]} {
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := testkit.NewServer(testkit.ServerConfig{
		Users:         []testkit.User{user},
		DialectSecret: secret,
		Epoch:         "diag-public",
		Listen:        "127.0.0.1:0",
		UDPListen:     "127.0.0.1:0",
		AllowPrivate:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })

	link := profile.Link{Server: srv.Addr().String(), UserID: user.ID, PSK: user.PSK, DialectSecret: secret, Epoch: "diag-public"}
	cfg := client.Configure(link, nil, client.Hooks{}, nil)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := client.RunDiagnosticContext(ctx, client.DiagnosticTarget{Name: "public", Cfg: cfg}, client.DiagnosticOptions{
		StepTimeout: 5 * time.Second,
		Downloads:   []int{16 << 10},
		Uploads:     []int{16 << 10},
	}, &out)
	if !res.Connected || !res.UDPDirect || res.Throughput <= 0 {
		t.Fatalf("unexpected public diagnostic result: %+v\n%s", res, out.String())
	}
	if !strings.Contains(out.String(), "== public") || !strings.Contains(out.String(), "download 16 KiB: ok") {
		t.Fatalf("missing full report:\n%s", out.String())
	}
}
