// Package config loads and validates protoM JSON configuration files.
//
// Validation is strict: anything that would silently weaken the
// protocol's shape (empty epoch, missing secrets, unreachable values)
// is a startup error, not a warning.
package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"protom/internal/handshake"
	"protom/internal/netx"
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
	Listen         string   `json:"listen"`
	Epoch          string   `json:"epoch"`
	SecretFile     string   `json:"secret_file"`
	UsersFile      string   `json:"users_file"`
	ReplayFile     string   `json:"replay_file"`
	UDPListen      string   `json:"udp_listen"`
	EpochDays      int      `json:"epoch_days"`     // change the dialect by itself; 0 = never
	OpeningShield  *bool    `json:"opening_shield"` // default false
	AllowPrivate   bool     `json:"allow_private"`  // let users reach private networks here
	MaxConns       int      `json:"max_conns"`
	MaxPending     int      `json:"max_pending"`
	DialTimeoutSec int      `json:"dial_timeout_sec"`
	IdleJunkSec    int      `json:"idle_junk_sec"`
	Rotation       Rotation `json:"rotation"`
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
		idx, ok := byName[name]
		switch {
		case site == "":
			return nil, errors.New("config: balance.pin has an empty site")
		case !ok:
			return nil, fmt.Errorf("config: balance.pin: no link named %q (the name is the part after # in the link)", name)
		case idx < 0:
			return nil, fmt.Errorf("config: balance.pin: several links are named %q", name)
		}
		out[site] = idx
	}
	return out, nil
}

// Client is the client configuration file.
type Client struct {
	SOCKS5      string   `json:"socks5"`
	Links       []string `json:"links"`
	Balance     Balance  `json:"balance"`
	BlockQUIC   *bool    `json:"block_quic"`  // default true
	DisableUDP  bool     `json:"disable_udp"` // datagrams only inside TCP
	IdleReapSec int      `json:"idle_reap_sec"`
	IdleJunkSec int      `json:"idle_junk_sec"`
	Rotation    Rotation `json:"rotation"`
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
	Name string `json:"name,omitempty"`
	ID   string `json:"id"`
	PSK  string `json:"psk"`
}

// NoShield reports whether connections open with plain noise.
func (c *Server) NoShield() bool { return c.OpeningShield == nil || !*c.OpeningShield }

// loadConfig rejects unknown fields, including those in nested settings.
func loadConfig(path string, dst any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("config: %s: %w", path, err)
	}
	if len(bytes.Trim(raw[dec.InputOffset():], " \t\r\n")) != 0 {
		return fmt.Errorf("config: %s: unexpected data after JSON value", path)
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
	if c.Epoch == "" {
		return nil, errors.New("config: epoch is required (rotating it rotates the wire grammar)")
	}
	if c.SecretFile == "" {
		c.SecretFile = "dialect.secret"
	}
	if c.UsersFile == "" {
		c.UsersFile = "users.json"
	}
	if c.EpochDays < 0 {
		return nil, errors.New("config: epoch_days must not be negative")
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
	if c.MaxConns < 0 {
		return nil, errors.New("config: max_conns must not be negative")
	}
	if c.MaxPending < 0 {
		return nil, errors.New("config: max_pending must not be negative")
	}
	if c.DialTimeoutSec < 0 {
		return nil, errors.New("config: dial_timeout_sec must not be negative")
	}
	if c.IdleJunkSec < 0 {
		return nil, errors.New("config: idle_junk_sec must not be negative")
	}
	if c.Rotation.HoldMs != 0 {
		return nil, errors.New("config: rotation.hold_ms can only be set on the client")
	}
	if err := c.Rotation.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// LoadClient reads and validates a client config.
func LoadClient(path string) (*Client, error) {
	var c Client
	if err := loadConfig(path, &c); err != nil {
		return nil, err
	}
	if c.SOCKS5 == "" {
		return nil, errors.New("config: socks5 is required")
	}
	if len(c.Links) == 0 {
		return nil, errors.New("config: links is required: get one with protom-server -link")
	}
	if _, err := c.Servers(); err != nil {
		return nil, err
	}
	switch c.Balance.Mode {
	case "", "site", "random", "single":
	default:
		return nil, errors.New(`config: balance.mode must be "site", "random" or "single"`)
	}
	if servers, err := c.Servers(); err == nil {
		if _, err := c.PinIndexes(servers); err != nil {
			return nil, err
		}
	}
	if c.Balance.Active < 0 {
		return nil, errors.New("config: balance.active must not be negative")
	}
	if c.IdleReapSec < 0 {
		return nil, errors.New("config: idle_reap_sec must not be negative")
	}
	if c.IdleJunkSec < 0 {
		return nil, errors.New("config: idle_junk_sec must not be negative")
	}
	if err := c.Rotation.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (r Rotation) validate() error {
	if r.Bytes < 0 || r.Sec < 0 || r.Streams < 0 || r.HoldMs < 0 || r.GraceSec < 0 {
		return errors.New("config: rotation values must not be negative")
	}
	return nil
}

// NamedUser keeps the local account label separate from the keys used on the wire.
type NamedUser struct {
	Name string
	Keys handshake.User
}

func (u NamedUser) Entry() UserEntry {
	return UserEntry{Name: u.Name, ID: hex.EncodeToString(u.Keys.ID[:]), PSK: hex.EncodeToString(u.Keys.PSK[:])}
}

func ValidateUserName(name string) error {
	if name == "" || name != strings.TrimSpace(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("user name must be nonempty, without surrounding whitespace or control characters")
	}
	return nil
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
		users = append(users, NamedUser{Name: e.Name, Keys: handshake.User{ID: id, PSK: psk}})
	}
	return users, nil
}

// LoadUsers returns the keys used by a running server.
func LoadUsers(path string) ([]handshake.User, error) {
	users, err := LoadNamedUsers(path)
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, errors.New("config: users file is empty")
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
