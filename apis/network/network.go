// Package network provides shared socket adapters used by protoM front ends.
package network

import (
	"io"
	"net"
	"net/netip"

	"github.com/dracula-q/protoM/internal/netx"
)

type TunnelStream = netx.TunnelStream
type CountingStream = netx.CountingStream

const SOCKS5RepCmdNotSupported = netx.SOCKS5RepCmdNotSupported

func Accept(ln net.Listener) (net.Conn, error) { return netx.Accept(ln) }
func Bridge(local net.Conn, lr io.Reader, st TunnelStream, rr io.Reader) {
	netx.Bridge(local, lr, st, rr)
}
func IsLoopbackListen(addr string) bool { return netx.IsLoopbackListen(addr) }
func EncodeSOCKS5UDPDatagram(atyp byte, host string, port uint16, payload []byte) ([]byte, error) {
	return netx.EncodeSOCKS5UDPDatagram(atyp, host, port, payload)
}
func ParseSOCKS5UDPHeader(pkt []byte) (byte, string, netip.Addr, uint16, []byte, error) {
	return netx.ParseSOCKS5UDPHeader(pkt)
}
func ReadSOCKS5Addr(r io.Reader) (byte, string, netip.Addr, uint16, error) {
	return netx.ReadSOCKS5Addr(r)
}
