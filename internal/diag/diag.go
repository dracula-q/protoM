// Package diag measures the path to protoM servers, for field testing: can the
// client connect at all, how much traffic passes before a connection is cut, and
// does UDP work. It needs only the server's own check service, so it contacts no
// outside target.
package diag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/transport"
	"github.com/dracula-q/protoM/internal/udp"
)

// Target is one server to check.
type Target struct {
	Name string
	Cfg  transport.ClientConfig
}

// Options tunes a run. Zero values are the defaults.
type Options struct {
	StepTimeout time.Duration // per transfer, default 30 s
	Downloads   []int         // sizes to try, in order
	Uploads     []int
}

// Result is the outcome for one server.
type Result struct {
	Connected bool
	Handshake time.Duration
	// CutDownload and CutUpload hold the bytes received or sent when a transfer
	// was cut, or 0 if every size passed. Cut is true if any transfer failed
	// (including at 0 bytes).
	Cut                    bool
	CutDownload, CutUpload int64
	Throughput             float64 // MiB/s of the largest passed download
	UDPDirect              bool    // false: datagrams can only use the TCP tunnel
	UDPAnswered, UDPSent   int
	UDPRTT                 time.Duration
}

func (o Options) withDefaults() Options {
	if o.StepTimeout <= 0 {
		o.StepTimeout = 30 * time.Second
	}
	if o.Downloads == nil {
		o.Downloads = []int{16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20}
	}
	if o.Uploads == nil {
		o.Uploads = []int{64 << 10, 1 << 20}
	}
	return o
}

// Probe verifies that a single server completes handshake and accepts a check
// stream within ctx, returning the round-trip latency until confirmation.
func Probe(ctx context.Context, cfg transport.ClientConfig) (time.Duration, error) {
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 15 * time.Second
	}
	start := time.Now()
	if err := connectOnce(ctx, cfg); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// Run checks a target and writes a report. It returns the result; a server that
// cannot be reached is a result, not an error.
func Run(t Target, opt Options, out io.Writer) Result {
	return RunContext(context.Background(), t, opt, out)
}

// RunContext is Run with cancellation support.
func RunContext(ctx context.Context, t Target, opt Options, out io.Writer) Result {
	opt = opt.withDefaults()
	if out == nil {
		out = io.Discard
	}
	var r Result
	fmt.Fprintf(out, "== %s\n", t.Name)

	cfg := t.Cfg
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 15 * time.Second
	}
	took, err := Probe(ctx, cfg)
	if err != nil {
		fmt.Fprintf(out, "connect: FAILED: %v\n", err)
		fmt.Fprintln(out, "  The server answers nothing on any failure, so check: the address and port, that")
		fmt.Fprintln(out, "  the link is current, that this clock is within 10 minutes of the server's, and")
		fmt.Fprintln(out, "  that the network does not block this address.")
		return r
	}
	r.Connected, r.Handshake = true, took
	fmt.Fprintf(out, "connect: ok in %v\n", r.Handshake.Round(time.Millisecond))

	for _, size := range opt.Downloads {
		if ctx.Err() != nil {
			return r
		}
		got, took, err := transfer(ctx, cfg, size, 0, opt.StepTimeout)
		if err != nil {
			if ctx.Err() != nil {
				return r
			}
			r.Cut = true
			r.CutDownload = got
			fmt.Fprintf(out, "download %s: CUT after %s: %v\n", human(int64(size)), human(got), err)
			break
		}
		r.Throughput = mibPerSec(size, took)
		fmt.Fprintf(out, "download %s: ok, %.1f MiB/s\n", human(int64(size)), r.Throughput)
	}
	for _, size := range opt.Uploads {
		if ctx.Err() != nil {
			return r
		}
		got, took, err := transfer(ctx, cfg, 0, size, opt.StepTimeout)
		if err != nil {
			if ctx.Err() != nil {
				return r
			}
			r.Cut = true
			r.CutUpload = got
			if got == int64(size) {
				fmt.Fprintf(out, "upload %s: CUT before server acknowledged all %s: %v\n", human(int64(size)), human(got), err)
			} else {
				fmt.Fprintf(out, "upload %s: CUT after %s: %v\n", human(int64(size)), human(got), err)
			}
			break
		}
		fmt.Fprintf(out, "upload %s: ok, %.1f MiB/s\n", human(int64(size)), mibPerSec(size, took))
	}
	if r.Cut {
		fmt.Fprintln(out, "  A connection was cut under load. If this repeats at the same volume, the client")
		fmt.Fprintln(out, "  learns to rotate below it, which helps many small streams. A single transfer")
		fmt.Fprintln(out, "  larger than the cut still fails: live streams do not move between connections.")
	}
	if ctx.Err() != nil {
		return r
	}

	checkUDP(ctx, cfg, &r, out)
	return r
}

func connectOnce(ctx context.Context, cfg transport.ClientConfig) error {
	cli := transport.NewClient(cfg)
	defer cli.Close()
	stop := context.AfterFunc(ctx, cli.Close)
	defer stop()
	st, err := cli.OpenContext(ctx, transport.CheckAddr(), nil)
	if err != nil {
		return err
	}
	if err := st.WaitReady(); err != nil {
		return err
	}
	st.Reset()
	return nil
}

// transfer runs one transfer on a fresh connection, so that each size is measured
// against a new connection's volume counter. It reports the bytes that got through.
func transfer(ctx context.Context, cfg transport.ClientConfig, download, upload int, timeout time.Duration) (int64, time.Duration, error) {
	cli := transport.NewClient(cfg)
	defer cli.Close()
	stop := context.AfterFunc(ctx, cli.Close)
	defer stop()
	timer := time.AfterFunc(timeout, cli.Close)
	defer timer.Stop()

	st, err := cli.OpenContext(ctx, transport.CheckAddr(), nil)
	if err != nil {
		return 0, 0, err
	}
	if err := st.WaitReady(); err != nil {
		return 0, 0, err
	}
	if _, err := st.Write(transport.CheckRequest(download, upload)); err != nil {
		return 0, 0, err
	}
	start := time.Now()
	var moved int64
	if upload > 0 {
		chunk := make([]byte, 32<<10)
		for moved < int64(upload) {
			n, err := st.Write(chunk[:min(int64(len(chunk)), int64(upload)-moved)])
			moved += int64(n)
			if err != nil {
				return moved, 0, explain(ctx, err, timer)
			}
		}
		st.Close()
		// The server closes when it has read everything.
		if _, err := io.Copy(io.Discard, st); err != nil {
			return moved, 0, explain(ctx, err, timer)
		}
		return moved, time.Since(start), nil
	}
	moved, err = io.CopyN(io.Discard, st, int64(download))
	if err != nil {
		return moved, 0, explain(ctx, err, timer)
	}
	return moved, time.Since(start), nil
}

func explain(ctx context.Context, err error, timer *time.Timer) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, mux.ErrClosed) && !timer.Stop() {
		return errors.New("timed out")
	}
	return err
}

func checkUDP(ctx context.Context, cfg transport.ClientConfig, r *Result, out io.Writer) {
	cli := transport.NewClient(cfg)
	defer cli.Close()
	stop := context.AfterFunc(ctx, cli.Close)
	defer stop()
	a, err := cli.DialUDP(func(mux.Addr, []byte) {}, false)
	if err != nil {
		fmt.Fprintf(out, "udp: FAILED: %v\n", err)
		return
	}
	defer a.Close()
	stopAssoc := context.AfterFunc(ctx, func() { _ = a.Close() })
	defer stopAssoc()
	if a.UsesTunnel() {
		fmt.Fprintln(out, "udp: not available directly, datagrams use the TCP tunnel (higher latency)")
		return
	}
	r.UDPDirect, r.UDPSent = true, 20
	r.UDPAnswered, r.UDPRTT, err = a.Ping(r.UDPSent, 500*time.Millisecond)
	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintf(out, "udp: FAILED: %v\n", ctx.Err())
			return
		}
		fmt.Fprintf(out, "udp: FAILED: %v\n", err)
		return
	}
	fmt.Fprintf(out, "udp: ok, %d of %d answered, %v round trip\n", r.UDPAnswered, r.UDPSent, r.UDPRTT.Round(time.Millisecond))
	const wait = 500 * time.Millisecond
	supported := false
	for range 3 {
		if ctx.Err() != nil {
			fmt.Fprintf(out, "udp sizes: %v\n", ctx.Err())
			return
		}
		supported, err = a.ProbeSize(udp.SmallProbe, udp.SmallProbe, wait)
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			fmt.Fprintf(out, "udp sizes: %v\n", err)
			return
		}
		if supported {
			break
		}
	}
	if !supported {
		fmt.Fprintln(out, "udp sizes: no size-probe reply (older server or path loss)")
		return
	}
	const attempts = 10
	for _, size := range []int{256, 1000, 1350} {
		var up, down int
		for range attempts {
			if ctx.Err() != nil {
				fmt.Fprintf(out, "udp sizes: %v\n", ctx.Err())
				return
			}
			ok, err := a.ProbeSize(size, udp.SmallProbe, wait)
			if err != nil {
				if ctx.Err() != nil {
					err = ctx.Err()
				}
				fmt.Fprintf(out, "udp sizes: %v\n", err)
				return
			}
			if ok {
				up++
			}
			if ctx.Err() != nil {
				fmt.Fprintf(out, "udp sizes: %v\n", ctx.Err())
				return
			}
			ok, err = a.ProbeSize(udp.SmallProbe, size, wait)
			if err != nil {
				if ctx.Err() != nil {
					err = ctx.Err()
				}
				fmt.Fprintf(out, "udp sizes: %v\n", err)
				return
			}
			if ok {
				down++
			}
		}
		fmt.Fprintf(out, "udp size %d B: upload %d/%d, download %d/%d\n", size, up, attempts, down, attempts)
	}
}

func mibPerSec(size int, took time.Duration) float64 {
	if took <= 0 {
		took = time.Nanosecond
	}
	return float64(size) / took.Seconds() / (1 << 20)
}

func human(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}
