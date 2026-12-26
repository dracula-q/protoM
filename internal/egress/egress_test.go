package egress

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestMatch(t *testing.T) {
	cfg := &Config{
		Proxies: []Proxy{
			{Name: "warp", Protocol: "SOCKS5_PROXY_PROTOCOL", Host: "::1", Port: 1080, SOCKS5Authentication: &Authentication{User: "u", Password: "p"}},
			{Name: "second", Protocol: "SOCKS5_PROXY_PROTOCOL", Host: "proxy.test", Port: 1081},
		},
		Rules: []Rule{
			{DomainNames: []string{"static.example.com"}, Action: "DIRECT"},
			{IPRanges: []string{"192.0.2.1", "2001:db8:1::/48"}, DomainNames: []string{"blocked.example.com"}, Action: "REJECT"},
			{IPRanges: []string{"192.0.2.0/24", "2001:db8::/32"}, DomainNames: []string{"EXAMPLE.com."}, Action: "PROXY", ProxyNames: []string{"warp"}},
			{IPRanges: []string{"*"}, Action: "PROXY", ProxyNames: []string{"second"}},
		},
	}
	r, err := Compile(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ host, want string }{
		{"static.example.com", "DIRECT"}, {"sub.static.example.com.", "DIRECT"},
		{"blocked.example.com", "REJECT"}, {"EXAMPLE.COM", "[::1]:1080"},
		{"www.Example.com.", "[::1]:1080"}, {"badexample.com", "DIRECT"},
		{"example.com.invalid", "DIRECT"}, {"192.0.2.1", "REJECT"},
		{"::ffff:192.0.2.1", "REJECT"}, {"192.0.2.23", "[::1]:1080"},
		{"2001:db8:1::1", "REJECT"}, {"2001:db8::1", "[::1]:1080"},
		{"8.8.8.8", "proxy.test:1081"}, {"::1", "proxy.test:1081"},
	} {
		ep, blocked := r.Match(tc.host)
		got := "DIRECT"
		if blocked {
			got = "REJECT"
		} else if ep != nil {
			got = ep.Addr
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.host, got, tc.want)
		}
		if got == "[::1]:1080" && (ep.Username != "u" || ep.Password != "p") {
			t.Error("missing authentication")
		}
	}
	for _, host := range []string{"", " ", ".", " . ", ".."} {
		if _, reject := r.Match(host); !reject {
			t.Errorf("malformed host %q was not rejected", host)
		}
	}
	for _, r := range []*Router{nil} {
		if _, reject := r.Match(""); !reject {
			t.Error("nil router accepted an empty host")
		}
	}
}

func TestLegacyAndRules(t *testing.T) {
	const outbound = "127.0.0.1:1080"
	for _, cfg := range []*Config{nil, {}} {
		r, err := Compile(cfg, outbound)
		if err != nil {
			t.Fatal(err)
		}
		if ep, reject := r.Match("example.com"); reject || ep == nil || ep.Addr != outbound || ep != r.GlobalProxy() {
			t.Fatal("missing global proxy")
		}
	}
	r, err := Compile(&Config{Rules: []Rule{{DomainNames: []string{"*"}, Action: "PROXY"}}}, outbound)
	if err != nil {
		t.Fatal(err)
	}
	if r.GlobalProxy() != nil {
		t.Fatal("should connect on demand")
	}
	if ep, reject := r.Match("example.com"); reject || ep == nil || ep.Addr != outbound {
		t.Fatal("missing default proxy")
	}
	if ep, reject := r.Match("1.1.1.1"); reject || ep != nil {
		t.Fatal("domain wildcard matched IP")
	}
}

func TestProxyPoolStablePerDestination(t *testing.T) {
	r, err := Compile(&Config{Proxies: []Proxy{
		{Name: "a", Protocol: "SOCKS5_PROXY_PROTOCOL", Host: "127.0.0.1", Port: 1080},
		{Name: "b", Protocol: "SOCKS5_PROXY_PROTOCOL", Host: "127.0.0.1", Port: 1081},
	}, Rules: []Rule{{DomainNames: []string{"*"}, Action: "PROXY", ProxyNames: []string{"a", "b"}}}}, "")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := r.Match("a.test")
	b, _ := r.Match("b.test")
	again, _ := r.Match("A.TEST.")
	if a == nil || b == nil || a == b || a != again {
		t.Fatal("expected stable distribution across both proxies")
	}
}

func TestInvalidEgress(t *testing.T) {
	p := Proxy{Name: "warp", Protocol: "SOCKS5_PROXY_PROTOCOL", Host: "127.0.0.1", Port: 1080}
	for _, cfg := range []Config{
		{Proxies: []Proxy{p, p}},
		{Proxies: []Proxy{{Name: "x", Protocol: "HTTP", Host: "proxy.test", Port: 1080}}},
		{Proxies: []Proxy{{Name: "x", Protocol: p.Protocol, Host: "socks5://secret:secret@localhost", Port: 1080}}},
		{Proxies: []Proxy{{Name: "x", Protocol: p.Protocol, Host: "localhost", Port: 65536}}},
		{Proxies: []Proxy{{Name: "x", Protocol: p.Protocol, Host: "localhost", Port: 1080, SOCKS5Authentication: &Authentication{User: "secret"}}}},
		{Rules: []Rule{{Action: "DIRECT"}}},
		{Rules: []Rule{{IPRanges: []string{"127.0.0.1/33"}, Action: "REJECT"}}},
		{Rules: []Rule{{DomainNames: []string{"example..com"}, Action: "DIRECT"}}},
		{Rules: []Rule{{DomainNames: []string{"1.2.3.4"}, Action: "DIRECT"}}},
		{Rules: []Rule{{DomainNames: []string{"*"}, Action: "UNKNOWN"}}},
		{Rules: []Rule{{DomainNames: []string{"*"}, Action: "PROXY"}}},
		{Rules: []Rule{{DomainNames: []string{"*"}, Action: "PROXY", ProxyNames: []string{"missing"}}}},
		{Proxies: []Proxy{p}, Rules: []Rule{{DomainNames: []string{"*"}, Action: "REJECT", ProxyNames: []string{"warp"}}}},
	} {
		if _, err := Compile(&cfg, ""); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("expected safe config error, got %v", err)
		}
	}
}

func TestObservedDomainAndIPRuleOrder(t *testing.T) {
	r, err := Compile(&Config{Rules: []Rule{
		{IPRanges: []string{"192.0.2.1"}, Action: "REJECT"},
		{DomainNames: []string{"warp.test"}, Action: "PROXY"},
		{IPRanges: []string{"*"}, Action: "DIRECT"},
	}}, "127.0.0.1:1080")
	if err != nil {
		t.Fatal(err)
	}
	if r.NeedsHost(netip.MustParseAddr("192.0.2.1")) || !r.NeedsHost(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("wrong inspection decision")
	}
	if _, reject := r.MatchWithHost("192.0.2.1", "warp.test"); !reject {
		t.Fatal("hostname overrode earlier IP policy")
	}
	a, b := r.ForUser(), r.ForUser()
	ip := netip.MustParseAddr("192.0.2.2")
	a.cache.Record("warp.test", []netip.Addr{ip}, time.Minute)
	if p, _ := a.Match(ip.String()); p == nil {
		t.Fatal("missing DNS route")
	}
	if p, _ := b.Match(ip.String()); p != nil {
		t.Fatal("DNS information crossed users")
	}
	a.cache.Record("other.test", []netip.Addr{ip}, time.Minute)
	if p, _ := a.Match(ip.String()); p != nil {
		t.Fatal("guessed a domain on shared IP")
	}
	if p, _ := a.MatchWithHost(ip.String(), "warp.test"); p == nil {
		t.Fatal("ignored explicit hostname on shared IP")
	}
}
