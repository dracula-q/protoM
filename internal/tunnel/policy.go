package tunnel

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"protom/internal/config"
)

// ErrUnsupportedDomainPin is returned when TUN mode is started with a strict
// balance.pin rule targeting a domain name rather than an IP literal.
var ErrUnsupportedDomainPin = errors.New("tunnel: strict domain pin is not supported in TUN mode")

// ValidateTunnelPolicy validates whether cfg can safely run in TUN mode.
//
// Because TUN receives raw IP packets without reliable application domain names
// (and protoM never fakes domain matching with reverse DNS), any strict
// balance.pin entry targeting a domain name is rejected with an actionable error.
// IP literal pins (IPv4 and IPv6) are permitted and enforced directly.
func ValidateTunnelPolicy(cfg *config.Client, servers []config.Link) error {
	if cfg == nil {
		return errors.New("tunnel: nil client configuration")
	}
	if len(servers) > 0 {
		if _, err := cfg.PinIndexes(servers); err != nil {
			return err
		}
	}
	if len(cfg.Balance.Pin) == 0 {
		return nil
	}
	keys := make([]string, 0, len(cfg.Balance.Pin))
	for site := range cfg.Balance.Pin {
		keys = append(keys, site)
	}
	sort.Strings(keys)

	for _, site := range keys {
		norm := config.NormalizePinHost(site)
		trimmed := strings.TrimSuffix(strings.TrimPrefix(norm, "["), "]")
		if _, err := netip.ParseAddr(trimmed); err != nil {
			return fmt.Errorf(
				"%w: balance.pin entry %q targets a domain name, but IP packets in TUN mode do not carry reliable domain names (protoM will not fake domain matching via reverse DNS); replace with IP literal pins or use SOCKS5/HTTP proxy mode",
				ErrUnsupportedDomainPin, site,
			)
		}
	}
	return nil
}
