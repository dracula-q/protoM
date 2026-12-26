package routeinfo

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultDNSCacheCap      = 4096
	maxDNSCacheDomainsPerIP = 8
	maxDNSCacheTTL          = 1 * time.Hour
)

type dnsCacheEntry struct {
	domain string
	expiry time.Time
}

// DNSCache is a bounded, thread-safe TTL cache mapping resolved IPv4/IPv6
// addresses back to their queried domain names from hijacked/observed DNS answers.
type DNSCache struct {
	mu     sync.RWMutex
	byIP   map[netip.Addr][]dnsCacheEntry
	maxCap int
	nowFn  func() time.Time
}

func NewDNSCache(maxCap int) *DNSCache {
	if maxCap <= 0 {
		maxCap = defaultDNSCacheCap
	}
	return &DNSCache{
		byIP:   make(map[netip.Addr][]dnsCacheEntry),
		maxCap: maxCap,
		nowFn:  time.Now,
	}
}

// Record stores domain -> ips with the given TTL (entries with ttl <= 0 are ignored).
func (c *DNSCache) Record(domain string, ips []netip.Addr, ttl time.Duration) {
	if c == nil || len(ips) == 0 || ttl <= 0 {
		return
	}
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if norm == "" {
		return
	}
	if _, err := netip.ParseAddr(strings.Trim(norm, "[]")); err == nil {
		return
	}
	if ttl > maxDNSCacheTTL {
		ttl = maxDNSCacheTTL
	}
	now := c.now()
	exp := now.Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byIP == nil {
		c.byIP = make(map[netip.Addr][]dnsCacheEntry)
	}
	limit := c.maxCap
	if limit <= 0 {
		limit = defaultDNSCacheCap
	}

	for _, rawIP := range ips {
		if !rawIP.IsValid() {
			continue
		}
		ip := rawIP.Unmap()
		if _, exists := c.byIP[ip]; !exists && len(c.byIP) >= limit {
			c.evictLocked(now, limit)
		}
		list := c.byIP[ip]
		kept := list[:0]
		updated := false
		for _, e := range list {
			if !e.expiry.After(now) {
				continue
			}
			if e.domain == norm {
				if exp.After(e.expiry) {
					e.expiry = exp
				}
				updated = true
			}
			kept = append(kept, e)
		}
		if !updated {
			if len(kept) >= maxDNSCacheDomainsPerIP {
				copy(kept, kept[1:])
				kept[len(kept)-1] = dnsCacheEntry{domain: norm, expiry: exp}
			} else {
				kept = append(kept, dnsCacheEntry{domain: norm, expiry: exp})
			}
		}
		c.byIP[ip] = kept
	}
}

func (c *DNSCache) evictLocked(now time.Time, limit int) {
	for ip, list := range c.byIP {
		kept := list[:0]
		for _, e := range list {
			if e.expiry.After(now) {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(c.byIP, ip)
		} else {
			c.byIP[ip] = kept
		}
	}
	if len(c.byIP) < limit {
		return
	}
	var oldestIP netip.Addr
	var oldestExp time.Time
	first := true
	for ip, list := range c.byIP {
		var maxExp time.Time
		for _, e := range list {
			if e.expiry.After(maxExp) {
				maxExp = e.expiry
			}
		}
		if first || maxExp.Before(oldestExp) {
			oldestIP = ip
			oldestExp = maxExp
			first = false
		}
	}
	if !first {
		delete(c.byIP, oldestIP)
	}
}

// Lookup returns the most recently recorded non-expired domain for ip.
func (c *DNSCache) Lookup(ip netip.Addr) (string, bool) {
	if c == nil || !ip.IsValid() {
		return "", false
	}
	domains := c.LookupAll(ip)
	if len(domains) == 0 {
		return "", false
	}
	return domains[len(domains)-1], true
}

// LookupUnambiguous returns the active non-expired domain for ip ONLY when
// exactly one domain maps to ip. If zero or multiple domains share ip, it
// returns ("", false) so callers never guess a random domain.
func (c *DNSCache) LookupUnambiguous(ip netip.Addr) (string, bool) {
	if c == nil || !ip.IsValid() {
		return "", false
	}
	domains := c.LookupAll(ip)
	if len(domains) != 1 {
		return "", false
	}
	return domains[0], true
}

// Clear removes all cached IP -> domain entries (e.g. on network change).
func (c *DNSCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.byIP)
	c.mu.Unlock()
}

// LookupAll returns all active non-expired domains cached for ip.
func (c *DNSCache) LookupAll(ip netip.Addr) []string {
	if c == nil || !ip.IsValid() {
		return nil
	}
	now := c.now()
	uip := ip.Unmap()
	c.mu.RLock()
	list := c.byIP[uip]
	if len(list) == 0 {
		c.mu.RUnlock()
		return nil
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		if e.expiry.After(now) {
			out = append(out, e.domain)
		}
	}
	c.mu.RUnlock()
	return out
}

// Len returns the number of IP keys currently stored in the cache.
func (c *DNSCache) Len() int {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	n := len(c.byIP)
	c.mu.RUnlock()
	return n
}

func (c *DNSCache) now() time.Time {
	if c != nil && c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}
