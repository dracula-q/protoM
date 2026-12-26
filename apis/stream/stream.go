// Package stream contains the endpoint and byte-stream types used by the client SDK.
package stream

import "github.com/dracula-q/protoM/internal/mux"

type Addr = mux.Addr
type Stream = mux.Stream

var (
	ErrBadAddr     = mux.ErrBadAddr
	ErrClosed      = mux.ErrClosed
	ErrRefused     = mux.ErrRefused
	ErrUnreachable = mux.ErrUnreachable
)
