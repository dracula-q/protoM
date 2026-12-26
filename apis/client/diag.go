package client

import (
	"context"
	"io"
	"time"

	"github.com/dracula-q/protoM/internal/diag"
)

// DiagnosticTarget is one server to check with the full diagnostic suite.
type DiagnosticTarget struct {
	Name string
	Cfg  ClientConfig
}

// DiagnosticOptions tunes a diagnostic run. Zero values use the defaults.
type DiagnosticOptions struct {
	StepTimeout time.Duration // per transfer, default 30 s
	Downloads   []int         // sizes to try, in order
	Uploads     []int
}

// DiagnosticResult is the outcome of a diagnostic run.
type DiagnosticResult struct {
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

// RunDiagnostic performs the full diagnostic check (connect, transfers, UDP)
// against one server and writes the report to out.
func RunDiagnostic(target DiagnosticTarget, opt DiagnosticOptions, out io.Writer) DiagnosticResult {
	return RunDiagnosticContext(context.Background(), target, opt, out)
}

// RunDiagnosticContext is RunDiagnostic with cancellation support.
func RunDiagnosticContext(ctx context.Context, target DiagnosticTarget, opt DiagnosticOptions, out io.Writer) DiagnosticResult {
	if out == nil {
		out = io.Discard
	}
	res := diag.RunContext(ctx, diag.Target{Name: target.Name, Cfg: target.Cfg.configured()}, diag.Options{
		StepTimeout: opt.StepTimeout,
		Downloads:   opt.Downloads,
		Uploads:     opt.Uploads,
	}, out)
	return DiagnosticResult{
		Connected:   res.Connected,
		Handshake:   res.Handshake,
		Cut:         res.Cut,
		CutDownload: res.CutDownload,
		CutUpload:   res.CutUpload,
		Throughput:  res.Throughput,
		UDPDirect:   res.UDPDirect,
		UDPAnswered: res.UDPAnswered,
		UDPSent:     res.UDPSent,
		UDPRTT:      res.UDPRTT,
	}
}
