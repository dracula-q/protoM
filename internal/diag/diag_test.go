package diag

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/transport"
)

func startServer(t *testing.T, udp bool) (*transport.Server, transport.ClientConfig) {
	t.Helper()
	var u handshake.User
	rand.Read(u.ID[:])
	rand.Read(u.PSK[:])
	var secret [32]byte
	rand.Read(secret[:])
	cfg := transport.ServerConfig{
		Users: []handshake.User{u}, DialectSecret: secret, Epoch: "diag", Listen: "127.0.0.1:0",
		StrangerMin: time.Minute, StrangerMax: time.Minute,
	}
	if udp {
		cfg.UDPListen = "127.0.0.1:0"
	}
	srv, err := transport.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	return srv, transport.ClientConfig{Server: srv.Addr().String(), User: u, DialectSecret: secret, Epoch: "diag"}
}

var quick = Options{StepTimeout: 10 * time.Second, Downloads: []int{16 << 10, 256 << 10}, Uploads: []int{64 << 10}}

func TestHealthyPath(t *testing.T) {
	_, cfg := startServer(t, true)
	var out bytes.Buffer
	r := Run(Target{Name: "s", Cfg: cfg}, quick, &out)
	if !r.Connected || r.CutDownload != 0 || r.CutUpload != 0 || !r.UDPDirect || r.UDPAnswered != r.UDPSent {
		t.Fatalf("%+v\n%s", r, out.String())
	}
	for _, size := range []int{256, 1000, 1350} {
		if !strings.Contains(out.String(), fmt.Sprintf("udp size %d B: upload 10/10, download 10/10", size)) {
			t.Fatalf("missing size result: %s", out.String())
		}
	}

	if r.Throughput <= 0 {
		t.Fatalf("no throughput: %+v", r)
	}
}

func TestRunAcceptsNilWriter(t *testing.T) {
	_, cfg := startServer(t, false)
	var r Result
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("Run with nil writer panicked: %v", p)
			}
		}()
		r = Run(Target{Name: "nil-out", Cfg: cfg}, Options{
			StepTimeout: 5 * time.Second,
			Downloads:   []int{16 << 10},
			Uploads:     []int{16 << 10},
		}, nil)
	}()
	if !r.Connected || r.Cut || r.Throughput <= 0 {
		t.Fatalf("unexpected result with nil writer: %+v", r)
	}
}

func TestCancelDuringTransferIsNotReportedAsCut(t *testing.T) {
	_, cfg := startServer(t, false)
	var dials atomic.Int32
	stalled := make(chan net.Conn, 1)
	secondStarted := make(chan struct{})
	cfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		a, b := net.Pipe()
		stalled <- b
		close(secondStarted)
		return a, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-secondStarted:
			cancel()
		case <-ctx.Done():
		}
	}()
	var out bytes.Buffer
	r := RunContext(ctx, Target{Name: "cancel", Cfg: cfg}, Options{
		StepTimeout: 5 * time.Second,
		Downloads:   []int{16 << 10},
		Uploads:     []int{},
	}, &out)
	if !r.Connected {
		t.Fatalf("probe failed: %s", out.String())
	}
	if r.Cut || r.CutDownload != 0 || r.CutUpload != 0 {
		t.Fatalf("cancelled transfer reported as cut: %+v\n%s", r, out.String())
	}
	if strings.Contains(out.String(), "CUT") || strings.Contains(out.String(), "download ") {
		t.Fatalf("cancellation produced a cut line:\n%s", out.String())
	}
	select {
	case b := <-stalled:
		b.Close()
	default:
	}
}

func TestUnreachableServer(t *testing.T) {
	_, cfg := startServer(t, false)
	rand.Read(cfg.User.PSK[:]) // the server stays silent to a wrong key
	cfg.ConnectTimeout = 300 * time.Millisecond
	var out bytes.Buffer
	r := Run(Target{Name: "s", Cfg: cfg}, quick, &out)
	if r.Connected {
		t.Fatal("connected with a wrong key")
	}
	if !strings.Contains(out.String(), "clock") {
		t.Fatalf("no hint about causes:\n%s", out.String())
	}
}

func TestNoUDPPortIsReported(t *testing.T) {
	_, cfg := startServer(t, false)
	var out bytes.Buffer
	r := Run(Target{Name: "s", Cfg: cfg}, quick, &out)
	if !r.Connected || r.UDPDirect || !strings.Contains(out.String(), "tunnel") {
		t.Fatalf("%+v\n%s", r, out.String())
	}
}

func TestCutIsMeasured(t *testing.T) {
	srv, cfg := startServer(t, false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const cutAt = 64 << 10
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				u, err := net.Dial("tcp", srv.Addr().String())
				if err != nil {
					return
				}
				defer u.Close()
				var total atomic.Int64
				pump := func(dst, src net.Conn) {
					buf := make([]byte, 4096)
					for {
						n, err := src.Read(buf)
						if total.Add(int64(n)) > cutAt {
							c.(*net.TCPConn).SetLinger(0)
							c.Close()
							u.Close()
							return
						}
						if n > 0 {
							dst.Write(buf[:n])
						}
						if err != nil {
							return
						}
					}
				}
				go pump(u, c)
				pump(c, u)
			}()
		}
	}()
	cfg.Server = ln.Addr().String()
	var out bytes.Buffer
	r := Run(Target{Name: "s", Cfg: cfg}, quick, &out)
	if !r.Connected {
		t.Fatalf("not connected\n%s", out.String())
	}
	if r.CutDownload <= 0 || r.CutDownload > cutAt {
		t.Fatalf("cut measured at %d, real %d\n%s", r.CutDownload, cutAt, out.String())
	}
	if !strings.Contains(out.String(), "CUT") || !strings.Contains(out.String(), "live streams do not move") {
		t.Fatalf("report misses the cut or its limit:\n%s", out.String())
	}
}
