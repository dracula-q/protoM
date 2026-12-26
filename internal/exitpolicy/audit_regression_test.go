package exitpolicy

import (
	"net/netip"
	"testing"
)

func TestBlockedIPv6SpecialAndEmbeddingPrefixes(t *testing.T) {
	p := New(false)
	blockedAddrs := []string{
		"::127.0.0.1",
		"::ffff:0:127.0.0.1",
		"2002:a9fe:a9fe::1",
		"2002:7f00:0001::1",
		"2001::1",
		"2001:2::1",
		"2001:10::1",
		"2001:20::1",
		"3fff::1",
	}
	for _, s := range blockedAddrs {
		ip := netip.MustParseAddr(s)
		if p.Allowed(ip) {
			t.Errorf("expected %s to be blocked by exitpolicy", s)
		}
	}
	// Globally routable IPv6 must remain allowed.
	if !p.Allowed(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Error("expected global IPv6 2606:4700:4700::1111 to be allowed")
	}
}
