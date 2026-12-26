// Package profile reads the public protoM connection-link and client-profile formats.
package profile

import "github.com/dracula-q/protoM/internal/config"

type Client = config.Client
type Link = config.Link
type Balance = config.Balance
type Rotation = config.Rotation
type SOCKS5Auth = config.SOCKS5Auth
type ServerNameIndex = config.ServerNameIndex

var ErrAmbiguousServerName = config.ErrAmbiguousServerName

func LoadClient(path string) (*Client, error)     { return config.LoadClient(path) }
func ParseClientJSON(raw []byte) (*Client, error) { return config.ParseClientJSON(raw) }
func ParseClientJSONWithOptions(raw []byte, requireSOCKS5 bool) (*Client, error) {
	return config.ParseClientJSONWithOptions(raw, requireSOCKS5)
}
func ParseLink(raw string) (Link, error)                { return config.ParseLink(raw) }
func NewServerNameIndex(names []string) ServerNameIndex { return config.NewServerNameIndex(names) }
func NormalizePinHost(host string) string               { return config.NormalizePinHost(host) }
