package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadServerEgress(t *testing.T) {
	cfg, err := LoadServer(filepath.Join("..", "..", "configs", "server.egress.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Egress == nil || len(cfg.Egress.Proxies) != 1 || len(cfg.Egress.Rules) != 4 {
		t.Fatal("expected named WARP proxy and four example rules")
	}
	const start = `{"listen":"127.0.0.1:443","epoch":"routing","egress":`
	for _, bad := range []string{
		`{"rules":[{"action":"PROXY","domainNames":["example.org"],"proxyNames":["missing"]}]}`,
		`{"rules":[{"action":"REJECT","ipRanges":["bad"]}]}`,
		`{"rules":[{"action":"DIRECT","domainName":["example.org"]}]}`,
		`{"rules":[{"action":"DIRECT","action":"PROXY","domainNames":["*"]}]}`,
		`{"proxies":[{"name":"warp","protocol":"SOCKS5_PROXY_PROTOCOL","host":"::1","port":1080,"socks5Authentication":{"password":"secret"}}]}`,
	} {
		if _, err := LoadServer(write(t, "server.json", start+bad+"}")); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("expected a safe configuration error, got %v", err)
		}
	}
}
