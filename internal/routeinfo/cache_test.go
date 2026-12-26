package routeinfo

import (
	"net/netip"
	"testing"
	"time"
)

func TestDNSCache_TTLAndBounding(t *testing.T) {
	now := time.Unix(2000, 0)
	c := NewDNSCache(2)
	c.nowFn = func() time.Time { return now }

	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")
	ip3 := netip.MustParseAddr("2001:db8::3")

	// TTL=0 must never be cached.
	c.Record("zero.test", []netip.Addr{ip1}, 0)
	if _, ok := c.Lookup(ip1); ok {
		t.Fatal("TTL=0 entry was cached")
	}

	c.Record("one.test", []netip.Addr{ip1}, 5*time.Second)
	c.Record("two.test", []netip.Addr{ip2}, 20*time.Second)
	if d, ok := c.Lookup(ip1); !ok || d != "one.test" {
		t.Fatalf("lookup ip1 = (%q, %t)", d, ok)
	}

	// Inserting ip3 when cap=2 must evict ip1 (soonest expiring).
	c.Record("three.v6.test", []netip.Addr{ip3}, 30*time.Second)
	if c.Len() != 2 {
		t.Fatalf("expected bounded cache len 2, got %d", c.Len())
	}
	if _, ok := c.Lookup(ip1); ok {
		t.Fatal("expected soonest-expiring ip1 to be evicted")
	}
	if d, ok := c.Lookup(ip3); !ok || d != "three.v6.test" {
		t.Fatalf("lookup IPv6 ip3 = (%q, %t)", d, ok)
	}

	// Advance clock past ip2 expiry.
	now = now.Add(25 * time.Second)
	if _, ok := c.Lookup(ip2); ok {
		t.Fatal("expired ip2 entry still returned")
	}
	if d, ok := c.Lookup(ip3); !ok || d != "three.v6.test" {
		t.Fatalf("ip3 should still be live, got (%q, %t)", d, ok)
	}
}
