package udp

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
)

func proxyQuery(typ uint16) []byte {
	q := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0}
	q = binary.BigEndian.AppendUint16(q, typ)
	return append(q, 0, 1)
}

func TestProxyDNSValidationAndTruncation(t *testing.T) {
	for _, typ := range []uint16{1, 28, 65, 16} {
		query := proxyQuery(typ)
		q, limit, ok := udpDNSQuery(query)
		if !ok || limit != 512 {
			t.Fatalf("missed type %d", typ)
		}
		resp := bytes.Clone(query)
		resp[2], resp[3] = 0x81, 0x83 // NXDOMAIN
		if got := dnsUDPReply(resp, 7, q, limit); !bytes.Equal(got, resp) {
			t.Fatal("lost negative response")
		}
		if dnsUDPReply(resp, 8, q, limit) != nil || dnsUDPReply(query, 7, q, limit) != nil {
			t.Fatal("accepted wrong ID or QR")
		}
		resp[13] = 'b'
		if dnsUDPReply(resp, 7, q, limit) != nil {
			t.Fatal("accepted mismatched question")
		}
		resp[13] = 'a'
		large := append(resp, make([]byte, 600)...)
		short := dnsUDPReply(large, 7, q, limit)
		var parsed dnsmessage.Message
		if err := parsed.Unpack(short); err != nil || !parsed.Truncated || parsed.ID != 7 || len(parsed.Questions) != 1 || parsed.Questions[0] != q {
			t.Fatalf("TC answer %v, %v", short, err)
		}
		query[11] = 1
		query = append(query, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0)
		q, limit, ok = udpDNSQuery(query)
		if !ok || limit != 1232 || !bytes.Equal(dnsUDPReply(large, 7, q, limit), large) {
			t.Fatal("bad EDNS response limit")
		}
	}
	for _, msg := range [][]byte{nil, []byte("not dns"), proxyQuery(252), proxyQuery(251), proxyQuery(1)[:15]} {
		if _, _, ok := udpDNSQuery(msg); ok {
			t.Fatal("accepted non-standard query")
		}
	}
}

// A TCP-only proxy must support DNS even without explicit egress.rules.
// The reply comes from the requested address and survives a fragmented frame.
func TestGlobalProxyDNSViaTCP(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	routes, err := egress.Compile(nil, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	dst := mux.Addr{ATYP: 1, Host: "1.1.1.1", Port: 53}
	got := make(chan []byte, 1)
	e, err := newRoutedExit(exitpolicy.New(false), defaultResolver, routes, func(src mux.Addr, data []byte) {
		if src != dst {
			t.Errorf("source %+v", src)
		}
		got <- bytes.Clone(data)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	q := proxyQuery(1)
	e.send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: 53}, q)
	e.send(dst, q)
	clear(q)
	_ = ln.SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr != [3]byte{5, 1, 0} {
		t.Fatalf("greeting %v %v", hdr, err)
	}
	_, _ = conn.Write([]byte{5, 0})
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr != [3]byte{5, 1, 0} {
		t.Fatalf("wanted CONNECT: %v %v", hdr, err)
	}
	_, host, _, port, err := netx.ReadSOCKS5Addr(conn)
	if err != nil || host != dst.Host || port != dst.Port {
		t.Fatalf("resolver %s:%d %v", host, port, err)
	}
	_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
	frame := make([]byte, len(q)+2)
	if _, err = io.ReadFull(conn, frame); err != nil || int(binary.BigEndian.Uint16(frame)) != len(q) || !bytes.Equal(frame[2:], proxyQuery(1)) {
		t.Fatal("incorrect query framing")
	}
	frame[4], frame[5] = 0x81, 0x80
	_, _ = conn.Write(frame[:1])
	_, _ = conn.Write(frame[1:])
	select {
	case data := <-got:
		if !bytes.Equal(data, frame[2:]) {
			t.Fatal("reply changed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no reply")
	}
}
