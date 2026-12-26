// Package config loads and validates protoM JSON configuration files.
//
// Validation is strict: anything that would silently weaken the
// protocol's shape (empty epoch, missing secrets, unreachable values)
// is a startup error, not a warning.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/netx"
)

// Rotation overrides dialect-derived limits; zero means "derive".
type Rotation struct {
	Bytes    int `json:"bytes"`
	Sec      int `json:"sec"`
	Streams  int `json:"streams"`
	HoldMs   int `json:"hold_ms"`
	GraceSec int `json:"grace_sec"` // force-close draining connections after this; 0 = never
}

// Server is the server configuration file.
type Server struct {
	Listen           string   `json:"listen"`
	Epoch            string   `json:"epoch"`
	SecretFile       string   `json:"secret_file"`
	UsersFile        string   `json:"users_file"`
	ReplayFile       string   `json:"replay_file"`
	UDPListen        string   `json:"udp_listen"`
	EpochDays        int      `json:"epoch_days"`                // change the dialect by itself; 0 = never
	OpeningShield    *bool    `json:"opening_shield"`            // default false
	AllowPrivate     bool     `json:"allow_private"`             // let users reach private networks here
	OutboundSOCKS5   string   `json:"outbound_socks5,omitempty"` // optional upstream SOCKS5 proxy for TCP+UDP egress (host:port or socks5://[user:pass@]host:port)
	MaxConns         int      `json:"max_conns"`
	MaxPending       int      `json:"max_pending"`
	DialTimeoutSec   int      `json:"dial_timeout_sec"`
	IdleJunkSec      int      `json:"idle_junk_sec"`
	Rotation         Rotation `json:"rotation"`
	MetricsListen    string   `json:"metrics_listen,omitempty"`
	AdminListen      string   `json:"admin_listen,omitempty"`
	AdminToken       string   `json:"admin_token,omitempty"`
	AdminTokenFile   string   `json:"admin_token_file,omitempty"`
	AdminTLSCert     string   `json:"admin_tls_cert,omitempty"`
	AdminTLSKey      string   `json:"admin_tls_key,omitempty"`
	AdminTLSClientCA string   `json:"admin_tls_client_ca,omitempty"`
	SubListen        string   `json:"sub_listen,omitempty"`
	SubPublicAddr    string   `json:"sub_public_addr,omitempty"`
	SubTitle         string   `json:"sub_title,omitempty"`
	SubIntervalHours int      `json:"sub_interval_hours,omitempty"`

	Egress *egress.Config `json:"egress,omitempty"`
}

// Balance selects how a client with several servers spreads its traffic.
type Balance struct {
	Mode     string            `json:"mode"`     // "site" (default), "random" or "single"
	Active   int               `json:"active"`   // servers in use at once; 0 means all
	Failover *bool             `json:"failover"` // move traffic off a failed server; default true
	Pin      map[string]string `json:"pin"`      // site -> name of its only server
}

// FailoverOn reports whether traffic moves off a server that cannot be used.
func (b Balance) FailoverOn() bool { return b.Failover == nil || *b.Failover }

// NormalizePinHost canonicalizes a domain or IP address (including IPv6
// representations) used in balance.pin rules.
func NormalizePinHost(h string) string {
	h = strings.TrimSpace(h)
	trimmed := strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// PinIndexes resolves pins to indexes of servers. A pin names a server by the
// name in its link (the part after #), which must then be unique.
func (c *Client) PinIndexes(servers []Link) (map[string]int, error) {
	if len(c.Balance.Pin) == 0 {
		return nil, nil
	}
	byName := make(map[string]int)
	for i, s := range servers {
		if s.Name == "" {
			continue
		}
		if _, dup := byName[s.Name]; dup {
			byName[s.Name] = -1
			continue
		}
		byName[s.Name] = i
	}
	out := make(map[string]int, len(c.Balance.Pin))
	for site, name := range c.Balance.Pin {
		norm := NormalizePinHost(site)
		idx, ok := byName[name]
		switch {
		case norm == "":
			return nil, errors.New("config: balance.pin has an empty site")
		case !ok:
			return nil, fmt.Errorf("config: balance.pin: no link named %q (the name is the part after # in the link)", name)
		case idx < 0:
			return nil, fmt.Errorf("config: balance.pin: several links are named %q", name)
		}
		if prev, dup := out[norm]; dup {
			if prev != idx {
				return nil, fmt.Errorf("config: balance.pin has conflicting entries for %q", norm)
			}
			return nil, fmt.Errorf("config: balance.pin has duplicate entries for %q", norm)
		}
		out[norm] = idx
	}
	return out, nil
}

// SOCKS5Auth sets optional username/password authentication for the local
// SOCKS5 (RFC 1929) and HTTP (Basic) listeners.
type SOCKS5Auth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Client is the client configuration file.
type Client struct {
	SOCKS5      string      `json:"socks5"`
	HTTP        string      `json:"http"`        // optional local HTTP/HTTPS proxy address
	SOCKS5Auth  *SOCKS5Auth `json:"socks5_auth"` // optional local proxy auth
	Links       []string    `json:"links"`
	Balance     Balance     `json:"balance"`
	BlockQUIC   *bool       `json:"block_quic"`  // default true
	DisableUDP  bool        `json:"disable_udp"` // datagrams only inside TCP
	IdleReapSec int         `json:"idle_reap_sec"`
	IdleJunkSec int         `json:"idle_junk_sec"`
	Rotation    Rotation    `json:"rotation"`
}

// QUICBlocked reports whether datagrams to UDP port 443 are dropped, which makes
// browsers fall back to TCP, where the tunnel's shaping protects them.
func (c *Client) QUICBlocked() bool { return c.BlockQUIC == nil || *c.BlockQUIC }

// Servers returns the configured servers.
func (c *Client) Servers() ([]Link, error) {
	out := make([]Link, 0, len(c.Links))
	for i, s := range c.Links {
		l, err := ParseLink(s)
		if err != nil {
			return nil, fmt.Errorf("config: link %d: %w", i, err)
		}
		out = append(out, l)
	}
	return out, nil
}

// UserEntry is one line of the users file.
type UserEntry struct {
	Name          string `json:"name,omitempty"`
	ID            string `json:"id"`
	PSK           string `json:"psk"`
	Enabled       *bool  `json:"enabled,omitempty"`
	QuotaBytes    int64  `json:"quota_bytes,omitempty"`
	ExpireUnix    int64  `json:"expire_unix,omitempty"`
	SubToken      string `json:"sub_token,omitempty"`
	UploadBytes   int64  `json:"upload_bytes,omitempty"`
	DownloadBytes int64  `json:"download_bytes,omitempty"`
}

// NoShield reports whether connections open with plain noise.
func (c *Server) NoShield() bool { return c.OpeningShield == nil || !*c.OpeningShield }

// Upper bounds for numeric configuration fields. Generous enough for real
// deployments while rejecting typos and overflow-prone extremes.
const (
	maxEpochDays        = 3650 // ~10 years
	maxConnsLimit       = 100000
	maxPendingLimit     = 100000
	maxDialTimeoutSec   = 300   // 5 minutes
	maxIdleJunkSec      = 86400 // 24 hours
	maxIdleReapSec      = 86400 // 24 hours
	maxBalanceActive    = 10000
	maxRotBytes         = 1 << 30    // 1 GiB (safe on 32-bit int)
	maxRotSec           = 86400 * 30 // 30 days
	maxRotStreams       = 10000
	maxRotHoldMs        = 10000 // 10 seconds
	maxRotGraceSec      = 86400 // 24 hours
	maxSubIntervalHours = 8760  // 1 year
)

// decodeJSONBytes rejects unknown fields, duplicate JSON keys, and trailing data.
func decodeJSONBytes(raw []byte, dst any) error {
	if err := checkNoDuplicateJSONKeys(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if len(bytes.Trim(raw[dec.InputOffset():], " \t\r\n")) != 0 {
		return errors.New("unexpected data after JSON value")
	}
	return nil
}

// loadConfig rejects unknown fields and duplicate JSON keys, including inside
// nested objects and arrays.
func loadConfig(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := decodeJSONBytes(raw, dst); err != nil {
		return fmt.Errorf("config: %s: %w", path, err)
	}
	return nil
}

func checkNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	return checkJSONValue(dec)
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		var seen []string
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected object key, got %v", keyTok)
			}
			for _, prev := range seen {
				if strings.EqualFold(prev, key) {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
			}
			seen = append(seen, key)
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

// ValidateListenConflicts ensures metrics_listen, admin_listen, and sub_listen
// do not bind conflicting addresses (called both during LoadServer and after
// applying CLI flag overrides).
func (c *Server) ValidateListenConflicts() error {
	if c.MetricsListen != "" && c.AdminListen != "" && listenAddrsConflict(c.MetricsListen, c.AdminListen) {
		return fmt.Errorf("config: metrics_listen (%s) and admin_listen (%s) conflict on the same listen address", c.MetricsListen, c.AdminListen)
	}
	if c.MetricsListen != "" && c.SubListen != "" && listenAddrsConflict(c.MetricsListen, c.SubListen) {
		return fmt.Errorf("config: metrics_listen (%s) and sub_listen (%s) conflict on the same listen address", c.MetricsListen, c.SubListen)
	}
	if c.AdminListen != "" && c.SubListen != "" && listenAddrsConflict(c.AdminListen, c.SubListen) {
		return fmt.Errorf("config: admin_listen (%s) and sub_listen (%s) conflict on the same listen address", c.AdminListen, c.SubListen)
	}
	return nil
}

// LoadServer reads and validates a server config.
func LoadServer(path string) (*Server, error) {
	var c Server
	if err := loadConfig(path, &c); err != nil {
		return nil, err
	}
	if c.Listen == "" {
		return nil, errors.New("config: listen is required")
	}
	if _, _, _, err := netx.SplitPortRange(c.Listen); err != nil {
		return nil, fmt.Errorf("config: listen: %w", err)
	}
	if c.UDPListen != "" {
		if _, _, _, err := netx.SplitPortRange(c.UDPListen); err != nil {
			return nil, fmt.Errorf("config: udp_listen: %w", err)
		}
	}
	c.OutboundSOCKS5 = strings.TrimSpace(c.OutboundSOCKS5)
	if _, err := egress.Compile(c.Egress, c.OutboundSOCKS5); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.Epoch == "" {
		return nil, errors.New("config: epoch is required (rotating it rotates the wire grammar)")
	}
	if c.SecretFile == "" {
		c.SecretFile = "dialect.secret"
	}
	if c.UsersFile == "" {
		c.UsersFile = "users.json"
	}
	if c.EpochDays < 0 || c.EpochDays > maxEpochDays {
		return nil, fmt.Errorf("config: epoch_days must be between 0 and %d", maxEpochDays)
	}
	if c.ReplayFile == "" {
		c.ReplayFile = "replay.cache"
	}
	// Relative paths are relative to the config file, so everything can live
	// in one folder and the server can be started from anywhere.
	dir := filepath.Dir(path)
	for _, f := range []*string{&c.SecretFile, &c.UsersFile, &c.ReplayFile} {
		if !filepath.IsAbs(*f) {
			*f = filepath.Join(dir, *f)
		}
	}
	for _, f := range []*string{&c.AdminTokenFile, &c.AdminTLSCert, &c.AdminTLSKey, &c.AdminTLSClientCA} {
		if *f != "" && !filepath.IsAbs(*f) {
			*f = filepath.Join(dir, *f)
		}
	}
	if c.MetricsListen != "" {
		if err := validateListenAddr(c.MetricsListen); err != nil {
			return nil, fmt.Errorf("config: metrics_listen: %w", err)
		}
	}
	if c.AdminListen != "" {
		if err := validateListenAddr(c.AdminListen); err != nil {
			return nil, fmt.Errorf("config: admin_listen: %w", err)
		}
	}
	if c.SubListen != "" {
		if err := validateListenAddr(c.SubListen); err != nil {
			return nil, fmt.Errorf("config: sub_listen: %w", err)
		}
	}
	if err := c.ValidateListenConflicts(); err != nil {
		return nil, err
	}
	if c.AdminToken != "" && c.AdminTokenFile != "" {
		return nil, errors.New("config: set only one of admin_token or admin_token_file")
	}
	if (c.AdminTLSCert == "") != (c.AdminTLSKey == "") {
		return nil, errors.New("config: admin_tls_cert and admin_tls_key must be set together")
	}
	if c.AdminTLSClientCA != "" && c.AdminTLSCert == "" {
		return nil, errors.New("config: admin_tls_client_ca requires admin_tls_cert and admin_tls_key")
	}
	if c.SubIntervalHours < 0 || c.SubIntervalHours > maxSubIntervalHours {
		return nil, fmt.Errorf("config: sub_interval_hours must be between 0 and %d", maxSubIntervalHours)
	}
	if c.SubPublicAddr != "" {
		if _, _, _, err := LinkAddress(c.SubPublicAddr, c.Listen); err != nil {
			return nil, fmt.Errorf("config: sub_public_addr: %w", err)
		}
	}
	if c.MaxConns < 0 || c.MaxConns > maxConnsLimit {
		return nil, fmt.Errorf("config: max_conns must be between 0 and %d", maxConnsLimit)
	}
	if c.MaxPending < 0 || c.MaxPending > maxPendingLimit {
		return nil, fmt.Errorf("config: max_pending must be between 0 and %d", maxPendingLimit)
	}
	if c.DialTimeoutSec < 0 || c.DialTimeoutSec > maxDialTimeoutSec {
		return nil, fmt.Errorf("config: dial_timeout_sec must be between 0 and %d", maxDialTimeoutSec)
	}
	if c.IdleJunkSec < 0 || c.IdleJunkSec > maxIdleJunkSec {
		return nil, fmt.Errorf("config: idle_junk_sec must be between 0 and %d", maxIdleJunkSec)
	}
	if c.Rotation.HoldMs != 0 {
		return nil, errors.New("config: rotation.hold_ms can only be set on the client")
	}
	if err := c.Rotation.validate(); err != nil {
		return nil, err
	}
	if err := validateServerFileConflicts(path, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// validateServerFileConflicts ensures config, secret_file, users_file and
// replay_file (plus its sibling lock file) never refer to the same file via
// relative paths, symlinks or hardlinks.
func validateServerFileConflicts(cfgPath string, c *Server) error {
	type fileRole struct {
		name  string
		path  string
		canon string
		info  os.FileInfo
	}
	roles := []fileRole{
		{name: "config", path: cfgPath},
		{name: "secret_file", path: c.SecretFile},
		{name: "users_file", path: c.UsersFile},
		{name: "replay_file", path: c.ReplayFile},
	}
	if c.ReplayFile != "" {
		roles = append(roles, fileRole{name: "replay_file lock", path: c.ReplayFile + ".lock"})
	}
	for i := range roles {
		canon, err := canonicalPath(roles[i].path)
		if err != nil {
			return fmt.Errorf("config: %s: %w", roles[i].name, err)
		}
		roles[i].canon = canon
		if fi, err := os.Stat(roles[i].path); err == nil {
			roles[i].info = fi
		}
	}
	for i := 0; i < len(roles); i++ {
		for j := i + 1; j < len(roles); j++ {
			a, b := roles[i], roles[j]
			if a.canon == b.canon || (a.info != nil && b.info != nil && os.SameFile(a.info, b.info)) {
				return fmt.Errorf("config: %s and %s refer to the same file", a.name, b.name)
			}
		}
	}
	return nil
}

// canonicalPath resolves p to an absolute path, following symlinks (including
// dangling symlinks) and normalizing existing ancestor directories.
func canonicalPath(p string) (string, error) {
	cur, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	for hops := 0; hops < 40; hops++ {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return resolved, nil
		}
		// If cur itself is a dangling symlink, follow its target.
		if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			continue
		}
		// Otherwise resolve the deepest existing ancestor directory and append
		// the remaining path segments.
		var tail []string
		anc := cur
		for {
			parent := filepath.Dir(anc)
			if parent == anc {
				break
			}
			tail = append(tail, filepath.Base(anc))
			anc = parent
			if resolved, err := filepath.EvalSymlinks(anc); err == nil {
				for k := len(tail) - 1; k >= 0; k-- {
					resolved = filepath.Join(resolved, tail[k])
				}
				return filepath.Clean(resolved), nil
			}
		}
		return filepath.Clean(cur), nil
	}
	return "", errors.New("too many symbolic links")
}

// LoadClient reads and validates a client config from disk.
func LoadClient(path string) (*Client, error) {
	var c Client
	if err := loadConfig(path, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseClientJSON decodes and validates a client config directly from JSON bytes
// without touching the filesystem.
func ParseClientJSON(raw []byte) (*Client, error) {
	return ParseClientJSONWithOptions(raw, true)
}

// ParseClientJSONWithOptions decodes and validates a client config directly
// from JSON bytes. When requireSOCKS5 is false, an empty socks5 address is
// permitted (used for TUN-only sessions).
func ParseClientJSONWithOptions(raw []byte, requireSOCKS5 bool) (*Client, error) {
	var c Client
	if err := decodeJSONBytes(raw, &c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.ValidateWithOptions(requireSOCKS5); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks a client configuration using the same rules as LoadClient.
func (c *Client) Validate() error {
	return c.ValidateWithOptions(true)
}

// ValidateWithOptions validates a client configuration. When requireSOCKS5 is
// false, an empty socks5 address is permitted (used for TUN-only sessions).
func (c *Client) ValidateWithOptions(requireSOCKS5 bool) error {
	if c.SOCKS5 == "" {
		if requireSOCKS5 {
			return errors.New("config: socks5 is required")
		}
	} else if err := validateListenAddr(c.SOCKS5); err != nil {
		return fmt.Errorf("config: socks5: %w", err)
	}
	if c.HTTP != "" {
		if err := validateListenAddr(c.HTTP); err != nil {
			return fmt.Errorf("config: http: %w", err)
		}
		if c.SOCKS5 != "" && listenAddrsConflict(c.SOCKS5, c.HTTP) {
			return fmt.Errorf("config: socks5 (%s) and http (%s) conflict on the same listen address", c.SOCKS5, c.HTTP)
		}
	}
	if c.SOCKS5Auth != nil {
		if c.SOCKS5Auth.Username == "" || c.SOCKS5Auth.Password == "" {
			return errors.New("config: socks5_auth requires non-empty username and password")
		}
		if len(c.SOCKS5Auth.Username) > 255 || len(c.SOCKS5Auth.Password) > 255 {
			return errors.New("config: socks5_auth username and password must be at most 255 bytes")
		}
		if strings.Contains(c.SOCKS5Auth.Username, ":") {
			return errors.New("config: socks5_auth.username must not contain ':' (incompatible with HTTP Basic authentication)")
		}
	}
	if len(c.Links) == 0 {
		return errors.New("config: links is required: get one with protom-server -link")
	}
	servers, err := c.Servers()
	if err != nil {
		return err
	}
	switch c.Balance.Mode {
	case "", "site", "random", "single":
	default:
		return errors.New(`config: balance.mode must be "site", "random" or "single"`)
	}
	if _, err := c.PinIndexes(servers); err != nil {
		return err
	}
	if c.Balance.Active < 0 || c.Balance.Active > maxBalanceActive {
		return fmt.Errorf("config: balance.active must be between 0 and %d", maxBalanceActive)
	}
	if c.IdleReapSec < 0 || c.IdleReapSec > maxIdleReapSec {
		return fmt.Errorf("config: idle_reap_sec must be between 0 and %d", maxIdleReapSec)
	}
	if c.IdleJunkSec < 0 || c.IdleJunkSec > maxIdleJunkSec {
		return fmt.Errorf("config: idle_junk_sec must be between 0 and %d", maxIdleJunkSec)
	}
	if err := c.Rotation.validate(); err != nil {
		return err
	}
	return nil
}

func validateListenAddr(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("bad port %q", portStr)
	}
	return nil
}

func listenAddrsConflict(a, b string) bool {
	ha, paStr, errA := net.SplitHostPort(a)
	hb, pbStr, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil {
		return false
	}
	pa, errA := strconv.Atoi(paStr)
	pb, errB := strconv.Atoi(pbStr)
	if errA != nil || errB != nil || pa == 0 || pb == 0 || pa != pb {
		return false
	}
	normHost := func(h string) (canon string, ip netip.Addr, isIP bool, wildcardAll bool, wildcardV4 bool) {
		h = strings.TrimSpace(h)
		if h == "" {
			return "", netip.Addr{}, false, true, false
		}
		if addr, err := netip.ParseAddr(h); err == nil {
			addr = addr.Unmap().WithZone("")
			if addr.IsUnspecified() {
				if addr.Is4() {
					return addr.String(), addr, true, false, true
				}
				return addr.String(), addr, true, true, false
			}
			return addr.String(), addr, true, false, false
		}
		return strings.ToLower(strings.TrimSuffix(h, ".")), netip.Addr{}, false, false, false
	}
	ca, ipa, isIPA, allA, v4A := normHost(ha)
	cb, ipb, isIPB, allB, v4B := normHost(hb)
	if allA || allB {
		return true
	}
	if (v4A && (!isIPB || ipb.Is4())) || (v4B && (!isIPA || ipa.Is4())) {
		return true
	}
	return ca == cb
}

func (r Rotation) validate() error {
	if r.Bytes < 0 || r.Sec < 0 || r.Streams < 0 || r.HoldMs < 0 || r.GraceSec < 0 {
		return errors.New("config: rotation values must not be negative")
	}
	if r.Bytes > maxRotBytes {
		return fmt.Errorf("config: rotation.bytes must be at most %d", maxRotBytes)
	}
	if r.Sec > maxRotSec {
		return fmt.Errorf("config: rotation.sec must be at most %d", maxRotSec)
	}
	if r.Streams > maxRotStreams {
		return fmt.Errorf("config: rotation.streams must be at most %d", maxRotStreams)
	}
	if r.HoldMs > maxRotHoldMs {
		return fmt.Errorf("config: rotation.hold_ms must be at most %d", maxRotHoldMs)
	}
	if r.GraceSec > maxRotGraceSec {
		return fmt.Errorf("config: rotation.grace_sec must be at most %d", maxRotGraceSec)
	}
	return nil
}

// NamedUser keeps the local account label and optional quota/subscription
// metadata separate from the keys used on the wire. Zero-value metadata fields
// represent an enabled, unlimited, non-expiring account so legacy users stay
// value-compatible.
type NamedUser struct {
	Name          string
	Keys          handshake.User
	Disabled      bool   // false (default) means enabled
	QuotaBytes    int64  // 0 = unlimited
	ExpireUnix    int64  // 0 = never
	SubToken      string // random hex token for /sub/{token}
	UploadBytes   int64
	DownloadBytes int64
}

// IsEnabled reports whether this account is enabled.
func (u NamedUser) IsEnabled() bool { return !u.Disabled }

func (u NamedUser) Entry() UserEntry {
	var enabled *bool
	if u.Disabled {
		f := false
		enabled = &f
	}
	return UserEntry{
		Name:          u.Name,
		ID:            hex.EncodeToString(u.Keys.ID[:]),
		PSK:           hex.EncodeToString(u.Keys.PSK[:]),
		Enabled:       enabled,
		QuotaBytes:    u.QuotaBytes,
		ExpireUnix:    u.ExpireUnix,
		SubToken:      u.SubToken,
		UploadBytes:   u.UploadBytes,
		DownloadBytes: u.DownloadBytes,
	}
}

func ValidateUserName(name string) error {
	if name == "" || name != strings.TrimSpace(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("user name must be nonempty, without surrounding whitespace or control characters")
	}
	return nil
}

// ValidateSubToken validates a subscription URL token.
func ValidateSubToken(tok string) error {
	if tok == "" || tok != strings.TrimSpace(tok) || strings.IndexFunc(tok, unicode.IsControl) >= 0 || strings.ContainsAny(tok, " \t/?#\\") {
		return errors.New("sub_token must be URL-path safe without whitespace or control characters")
	}
	return nil
}

// GenerateSubToken generates a cryptographically random 192-bit hex subscription token.
func GenerateSubToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// LoadAdminToken resolves the bearer token from either AdminToken or AdminTokenFile.
func LoadAdminToken(cfg *Server) (string, error) {
	if cfg == nil {
		return "", nil
	}
	if cfg.AdminToken != "" && cfg.AdminTokenFile != "" {
		return "", errors.New("config: set only one of admin_token or admin_token_file")
	}
	if cfg.AdminTokenFile != "" {
		raw, err := os.ReadFile(cfg.AdminTokenFile)
		if err != nil {
			return "", fmt.Errorf("config: reading admin_token_file: %w", err)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", errors.New("config: admin_token_file is empty")
		}
		return tok, nil
	}
	return strings.TrimSpace(cfg.AdminToken), nil
}

// LoadNamedUsers also accepts an empty list so an administrator can add the next user.
func LoadNamedUsers(path string) ([]NamedUser, error) {
	var entries []UserEntry
	if err := loadConfig(path, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		return nil, errors.New("config: users file must contain a JSON array")
	}
	users := make([]NamedUser, 0, len(entries))
	seen := make(map[[8]byte]bool)
	names := make(map[string]bool)
	subTokens := make(map[string]bool)
	for i, e := range entries {
		id, err := ParseHex8(e.ID)
		if err != nil {
			return nil, fmt.Errorf("config: user %d id: %w", i, err)
		}
		psk, err := ParseHex32(e.PSK)
		if err != nil {
			return nil, fmt.Errorf("config: user %d psk: %w", i, err)
		}
		if seen[id] {
			return nil, fmt.Errorf("config: duplicate user id %s", e.ID)
		}
		seen[id] = true
		if e.Name != "" {
			if err := ValidateUserName(e.Name); err != nil {
				return nil, fmt.Errorf("config: user %d: %w", i, err)
			}
			if names[e.Name] {
				return nil, fmt.Errorf("config: duplicate user name %q", e.Name)
			}
			names[e.Name] = true
		}
		if e.QuotaBytes < 0 {
			return nil, fmt.Errorf("config: user %d: quota_bytes must not be negative", i)
		}
		if e.ExpireUnix < 0 {
			return nil, fmt.Errorf("config: user %d: expire_unix must not be negative", i)
		}
		if e.UploadBytes < 0 {
			return nil, fmt.Errorf("config: user %d: upload_bytes must not be negative", i)
		}
		if e.DownloadBytes < 0 {
			return nil, fmt.Errorf("config: user %d: download_bytes must not be negative", i)
		}
		if e.SubToken != "" {
			if err := ValidateSubToken(e.SubToken); err != nil {
				return nil, fmt.Errorf("config: user %d: %w", i, err)
			}
			if subTokens[e.SubToken] {
				return nil, fmt.Errorf("config: user %d: duplicate sub_token", i)
			}
			subTokens[e.SubToken] = true
		}
		disabled := e.Enabled != nil && !*e.Enabled
		users = append(users, NamedUser{
			Name:          e.Name,
			Keys:          handshake.User{ID: id, PSK: psk},
			Disabled:      disabled,
			QuotaBytes:    e.QuotaBytes,
			ExpireUnix:    e.ExpireUnix,
			SubToken:      e.SubToken,
			UploadBytes:   e.UploadBytes,
			DownloadBytes: e.DownloadBytes,
		})
	}
	return users, nil
}

// LoadUsers returns the keys used by a running server.
func LoadUsers(path string) ([]handshake.User, error) {
	users, err := LoadNamedUsers(path)
	if err != nil {
		return nil, err
	}
	keys := make([]handshake.User, len(users))
	for i, u := range users {
		keys[i] = u.Keys
	}
	return keys, nil
}

// LoadSecret reads the 32-byte dialect secret from its hex file.
func LoadSecret(path string) ([32]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return [32]byte{}, err
	}
	return ParseHex32(strings.TrimSpace(string(raw)))
}

// ParseHex32 decodes a 64-character hex string into 32 bytes.
func ParseHex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return out, err
	}
	if len(b) != 32 {
		return out, errors.New("expected 64 hex characters (32 bytes)")
	}
	copy(out[:], b)
	return out, nil
}

// ParseHex8 decodes a 16-character hex string into 8 bytes.
func ParseHex8(s string) ([8]byte, error) {
	var out [8]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return out, err
	}
	if len(b) != 8 {
		return out, errors.New("expected 16 hex characters (8 bytes)")
	}
	copy(out[:], b)
	return out, nil
}
