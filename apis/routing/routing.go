// Package routing supplies the shared destination metadata used in routing decisions.
package routing

import (
	"net/netip"
	"time"

	"github.com/dracula-q/protoM/internal/routeinfo"
)

type DNSCache = routeinfo.DNSCache
type DNSQueries = routeinfo.DNSQueries
type DNSStream = routeinfo.DNSStream
type Question = routeinfo.Question

const MaxSniffBytes = routeinfo.MaxSniffBytes

func NewDNSCache(size int) *DNSCache { return routeinfo.NewDNSCache(size) }
func ParseDNSResponse(msg []byte) (string, []netip.Addr, time.Duration, bool) {
	return routeinfo.ParseDNSResponse(msg)
}
func ParseQuestion(msg []byte, response bool) (Question, int, bool) {
	return routeinfo.ParseQuestion(msg, response)
}
func ReadDNSName(msg []byte, off int) (string, int, error) { return routeinfo.ReadDNSName(msg, off) }
func Host(payload []byte) (string, bool)                   { return routeinfo.Host(payload) }
