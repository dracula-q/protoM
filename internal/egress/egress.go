// Package egress selects the server's outbound path for a client destination.
package egress

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/dracula-q/protoM/internal/netx"
	"github.com/dracula-q/protoM/internal/routeinfo"
)

// Config uses the field names from Mieru's server egress section.
type Config struct {
	Proxies []Proxy `json:"proxies,omitempty"`
	Rules   []Rule  `json:"rules,omitempty"`
}

type Proxy struct {
	Name                 string          `json:"name"`
	Protocol             string          `json:"protocol"`
	Host                 string          `json:"host"`
	Port                 int             `json:"port"`
	SOCKS5Authentication *Authentication `json:"socks5Authentication,omitempty"`
}

type Authentication struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

type Rule struct {
	IPRanges    []string `json:"ipRanges,omitempty"`
	DomainNames []string `json:"domainNames,omitempty"`
	Action      string   `json:"action"`
	ProxyNames  []string `json:"proxyNames,omitempty"`
}

type Router struct {
	global  *netx.SOCKS5Endpoint
	rules   []compiledRule
	domains bool
	cache   *routeinfo.DNSCache
}

type compiledRule struct {
	anyIP, anyDomain bool
	prefixes         []netip.Prefix
	domains          map[string]bool
	reject           bool
	proxies          []*netx.SOCKS5Endpoint
}

func validDomain(s string) bool {
	if len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (p Proxy) endpoint() (*netx.SOCKS5Endpoint, error) {
	if !strings.EqualFold(p.Protocol, "SOCKS5_PROXY_PROTOCOL") {
		return nil, errors.New("expected protocol SOCKS5_PROXY_PROTOCOL")
	}
	host := strings.TrimSpace(p.Host)
	if _, err := netip.ParseAddr(host); err != nil && !validDomain(strings.TrimSuffix(strings.ToLower(host), ".")) {
		return nil, errors.New("invalid host")
	}
	ep, err := netx.ParseSOCKS5Endpoint(net.JoinHostPort(host, strconv.Itoa(p.Port)))
	if err != nil {
		return nil, err
	}
	if a := p.SOCKS5Authentication; a != nil {
		if len(a.User) == 0 || len(a.User) > 255 || len(a.Password) == 0 || len(a.Password) > 255 {
			return nil, errors.New("socks5Authentication requires user and password of 1..255 bytes each")
		}
		ep.Username, ep.Password = a.User, a.Password
	}
	return &ep, nil
}

// Compile validates all references before the server starts. Without rules the
// existing outbound_socks5 setting continues to apply to every destination.
// A nil Router is the direct-only configuration and supports all methods.
func Compile(cfg *Config, outbound string) (*Router, error) {
	var legacy *netx.SOCKS5Endpoint
	if strings.TrimSpace(outbound) != "" {
		ep, err := netx.ParseSOCKS5Endpoint(outbound)
		if err != nil {
			return nil, fmt.Errorf("outbound_socks5: %w", err)
		}
		legacy = &ep
	}
	if cfg == nil {
		cfg = &Config{}
	}
	named := make(map[string]*netx.SOCKS5Endpoint)
	for i, p := range cfg.Proxies {
		name := strings.TrimSpace(p.Name)
		if name == "" || named[name] != nil {
			return nil, fmt.Errorf("egress.proxies[%d]: missing or duplicate name", i)
		}
		ep, err := p.endpoint()
		if err != nil {
			return nil, fmt.Errorf("egress.proxies[%d]: %w", i, err)
		}
		named[name] = ep
	}
	if len(cfg.Rules) == 0 {
		if legacy == nil {
			return nil, nil
		}
		return &Router{global: legacy}, nil
	}
	router := &Router{}
	for i, rule := range cfg.Rules {
		var r compiledRule
		if err := r.compile(rule, named, legacy); err != nil {
			return nil, fmt.Errorf("egress.rules[%d]: %w", i, err)
		}
		router.rules = append(router.rules, r)
		router.domains = router.domains || len(r.domains) > 0 || r.anyDomain && !r.anyIP
	}
	return router, nil
}

func (r *compiledRule) compile(rule Rule, named map[string]*netx.SOCKS5Endpoint, legacy *netx.SOCKS5Endpoint) error {
	if len(rule.IPRanges) == 0 && len(rule.DomainNames) == 0 {
		return errors.New("expected ipRanges or domainNames")
	}
	for i, raw := range rule.IPRanges {
		s := strings.TrimSpace(raw)
		if s == "*" {
			r.anyIP = true
			continue
		}
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			ip, err := netip.ParseAddr(s)
			if err != nil || ip.Zone() != "" {
				return fmt.Errorf("ipRanges[%d]: expected IP, CIDR or *", i)
			}
			ip = ip.Unmap()
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return fmt.Errorf("ipRanges[%d]: invalid mapped IPv4 prefix", i)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		r.prefixes = append(r.prefixes, prefix.Masked())
	}
	r.domains = make(map[string]bool)
	for i, raw := range rule.DomainNames {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "*" {
			r.anyDomain = true
			continue
		}
		s = strings.TrimSuffix(s, ".")
		if _, err := netip.ParseAddr(s); err == nil || !validDomain(s) {
			return fmt.Errorf("domainNames[%d]: expected DNS suffix or *", i)
		}
		r.domains[s] = true
	}
	action := strings.ToUpper(strings.TrimSpace(rule.Action))
	switch action {
	case "DIRECT", "REJECT":
		if len(rule.ProxyNames) != 0 {
			return errors.New("proxyNames requires PROXY")
		}
		r.reject = action == "REJECT"
	case "PROXY":
		if len(rule.ProxyNames) == 0 {
			if legacy == nil {
				return errors.New("PROXY requires proxyNames or outbound_socks5")
			}
			r.proxies = append(r.proxies, legacy)
		}
		for i, name := range rule.ProxyNames {
			ep := named[strings.TrimSpace(name)]
			if ep == nil {
				return fmt.Errorf("proxyNames[%d]: unknown proxy", i)
			}
			r.proxies = append(r.proxies, ep)
		}
	default:
		return errors.New("expected action DIRECT, PROXY or REJECT")
	}
	return nil
}

// GlobalProxy is the sole proxy for configurations without routing rules.
func (r *Router) GlobalProxy() *netx.SOCKS5Endpoint {
	if r == nil {
		return nil
	}
	return r.global
}

// ForUser shares immutable rules but never DNS answers across accounts.
func (r *Router) ForUser() *Router {
	if !r.TracksDomains() {
		return r
	}
	user := *r
	user.cache = routeinfo.NewDNSCache(1024)
	return &user
}

func (r *Router) TracksDomains() bool {
	return r != nil && r.domains
}

// NeedsHost skips inspection when an earlier address rule already decides.
func (r *Router) NeedsHost(ip netip.Addr) bool {
	if !r.TracksDomains() || !ip.IsValid() {
		return false
	}
	for i := range r.rules {
		rule := &r.rules[i]
		if rule.matchesIP(ip.Unmap()) {
			return false
		}
		if rule.anyDomain || len(rule.domains) > 0 {
			return true
		}
	}
	return false
}

func (r *Router) LearnDNS(msg []byte) {
	if r == nil || r.cache == nil {
		return
	}
	if name, ips, ttl, ok := routeinfo.ParseDNSResponse(msg); ok && validDomain(name) {
		r.cache.Record(name, ips, ttl)
	}
}

func (r *compiledRule) matchesIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if r.anyIP {
		return true
	}
	for _, prefix := range r.prefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *compiledRule) matchesDomain(host string) bool {
	if host == "" {
		return false
	}
	if r.anyDomain {
		return true
	}
	for host != "" && len(r.domains) != 0 {
		if r.domains[host] {
			return true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}

// Match uses the original destination before DNS. A nil proxy with reject=false
// means DIRECT. Endpoints are shared across sessions and must not be modified.
func (r *Router) Match(host string) (proxy *netx.SOCKS5Endpoint, reject bool) {
	return r.MatchWithHost(host, "")
}

// MatchWithHost checks an IP and its observed hostname in the same rule order.
// The hint is never used as a dial target. SNI/Host outranks DNS cache entries.
func (r *Router) MatchWithHost(host, observed string) (proxy *netx.SOCKS5Endpoint, reject bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	ip, _ := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if ip.IsValid() {
		ip = ip.Unmap().WithZone("")
	} else if strings.Trim(host, ".") == "" {
		// A blank or dot-only destination must never fall through to DIRECT
		// (where an empty host would dial the local system).
		return nil, true
	}
	if r == nil || len(r.rules) == 0 {
		return r.GlobalProxy(), false
	}
	if ip.IsValid() {
		host = observed
		if host == "" && r.cache != nil {
			host, _ = r.cache.LookupUnambiguous(ip)
		}
	}
	for i := range r.rules {
		rule := &r.rules[i]
		if !rule.matchesIP(ip) && !rule.matchesDomain(host) {
			continue
		}
		switch len(rule.proxies) {
		case 0:
			return nil, rule.reject
		case 1:
			return rule.proxies[0], false
		default:
			// Keep all packets for the same destination on the same proxy.
			if host == "" {
				host = ip.String()
			}
			h := fnv.New32a()
			h.Write([]byte(host))
			return rule.proxies[h.Sum32()%uint32(len(rule.proxies))], false
		}
	}
	return nil, false
}
