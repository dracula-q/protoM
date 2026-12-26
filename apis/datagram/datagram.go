// Package datagram provides the datagram association returned by the client SDK.
package datagram

import (
	"github.com/dracula-q/protoM/apis/stream"
	"github.com/dracula-q/protoM/internal/udp"
)

// Stats is the snapshot of an established association used by the application.
type Stats = udp.AssocStats

// Session describes only the operations needed to relay ordinary datagrams.
type Session interface {
	Send(stream.Addr, []byte) error
	Lost() <-chan struct{}
	Close() error
	UsesTunnel() bool
	Stats() Stats
}

// Assoc deliberately hides the implementation behind the SDK's session API.
type Assoc struct{ session Session }

func Wrap(s Session) *Assoc                           { return &Assoc{session: s} }
func (a *Assoc) Send(dst stream.Addr, p []byte) error { return a.session.Send(dst, p) }
func (a *Assoc) Lost() <-chan struct{}                { return a.session.Lost() }
func (a *Assoc) Close() error                         { return a.session.Close() }
func (a *Assoc) UsesTunnel() bool                     { return a.session.UsesTunnel() }
func (a *Assoc) Stats() Stats                         { return a.session.Stats() }
