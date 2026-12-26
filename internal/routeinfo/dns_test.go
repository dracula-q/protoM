package routeinfo

import (
	"net/netip"
	"testing"
)

func TestRepliesRequireMatchingResolverAndQuestion(t *testing.T) {
	var pending DNSQueries
	peer := netip.MustParseAddrPort("192.0.2.1:53")
	other := netip.MustParseAddrPort("192.0.2.2:53")
	q := []byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1}
	resp := append([]byte(nil), q...)
	resp[2] = 0x81
	pending.Sent(peer, q)
	if pending.Accept(other, resp) {
		t.Fatal("wrong peer accepted")
	}
	resp[13] = 'b'
	if pending.Accept(peer, resp) {
		t.Fatal("wrong question accepted")
	}
	resp[13] = 'a'
	if !pending.Accept(peer, resp) || pending.Accept(peer, resp) {
		t.Fatal("response must be accepted exactly once")
	}
}
