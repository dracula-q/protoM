package config

import (
	"strings"
	"testing"
)

func testLink() Link {
	l := Link{Name: "home server", Server: "203.0.113.10:20000", PortLow: 20000, PortHigh: 20100, Epoch: "2026 11/a",
		Via: []string{"198.51.100.1:443", "[2001:db8::1]:8443"}, EpochDays: 30, NoShield: true}
	l.UserID[0], l.PSK[0], l.DialectSecret[0] = 1, 2, 3
	return l
}

func TestLinkRoundTrip(t *testing.T) {
	want := testLink()
	got, err := ParseLink(want.String())
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != want.Name || got.Server != want.Server || got.Epoch != want.Epoch ||
		got.EpochDays != 30 || !got.NoShield || got.PortLow != 20000 || got.PortHigh != 20100 || got.UserID != want.UserID || got.PSK != want.PSK || got.DialectSecret != want.DialectSecret ||
		strings.Join(got.Via, " ") != strings.Join(want.Via, " ") {
		t.Fatalf("got %+v", got)
	}
	minimal := testLink()
	minimal.Via, minimal.Name, minimal.EpochDays, minimal.NoShield, minimal.PortLow, minimal.PortHigh = nil, "", 0, false, 0, 0
	if strings.Contains(minimal.String(), "shield") || strings.Contains(minimal.String(), "days") || strings.Contains(minimal.String(), "ports") {
		t.Fatalf("defaults must stay out of the link: %s", minimal.String())
	}
	if got, err := ParseLink(minimal.String()); err != nil || got.Via != nil || got.NoShield {
		t.Fatalf("minimal link: %+v, %v", got, err)
	}
}

func TestLinkRejectsBadInput(t *testing.T) {
	good := testLink().String()
	secret := strings.Split(strings.Split(good, "secret=")[1], "&")[0]
	bad := map[string]string{
		"scheme":  strings.Replace(good, "protom://", "http://", 1),
		"no user": "protom://203.0.113.10:443?secret=" + secret + "&epoch=e",
		"no port": strings.Replace(good, "203.0.113.10:20000", "203.0.113.10", 1),
		"secret":  strings.Replace(good, secret, "zz", 1),
		"epoch":   strings.Replace(good, "epoch=2026", "x=2026", 1),
		"garbage": "\x7f://",
		"shield":  strings.Replace(good, "shield=off", "shield=maybe", 1),
		"days":    strings.Replace(good, "days=30", "days=x", 1),
		"ports":   strings.Replace(good, "ports=20000-20100", "ports=20100-20000", 1),
	}
	for name, s := range bad {
		_, err := ParseLink(s)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error quotes a secret: %v", name, err)
		}
	}
}

func TestClientConfigWithLinks(t *testing.T) {
	body := `{"socks5":"127.0.0.1:1080","links":["` + testLink().String() + `"],"balance":{"mode":"site","active":1}}`
	c, err := LoadClient(write(t, "c.json", body))
	if err != nil {
		t.Fatal(err)
	}
	servers, err := c.Servers()
	if err != nil || len(servers) != 1 || servers[0].Server != "203.0.113.10:20000" {
		t.Fatalf("servers %+v, %v", servers, err)
	}
	if !c.QUICBlocked() {
		t.Fatal("QUIC must be blocked by default")
	}
	for name, b := range map[string]string{
		"bad mode":   `{"socks5":"a:1","links":["` + testLink().String() + `"],"balance":{"mode":"x"}}`,
		"bad active": `{"socks5":"a:1","links":["` + testLink().String() + `"],"balance":{"active":-1}}`,
		"bad link":   `{"socks5":"a:1","links":["protom://x"]}`,
	} {
		if _, err := LoadClient(write(t, "c.json", b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	off, err := LoadClient(write(t, "c.json", clientBody(`,"block_quic":false`)))
	if err != nil {
		t.Fatal(err)
	}
	if off.QUICBlocked() {
		t.Fatal("block_quic=false ignored")
	}
}

func TestShieldAndEpochSettings(t *testing.T) {
	c, err := LoadServer(write(t, "s.json", `{"listen":"a:1","epoch":"e","epoch_days":30,"opening_shield":false,"allow_private":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.EpochDays != 30 || !c.NoShield() || !c.AllowPrivate {
		t.Fatalf("%+v", c)
	}
	d, err := LoadServer(write(t, "s.json", `{"listen":"a:1","epoch":"e"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !d.NoShield() || d.AllowPrivate {
		t.Fatal("the shield and private targets must both be off by default")
	}
	on, err := LoadServer(write(t, "s.json", `{"listen":"a:1","epoch":"e","opening_shield":true}`))
	if err != nil || on.NoShield() {
		t.Fatalf("explicit opening_shield=true was not applied: %v", err)
	}
	if _, err := LoadServer(write(t, "s.json", `{"listen":"a:1","epoch":"e","epoch_days":-1}`)); err == nil {
		t.Fatal("negative epoch_days accepted")
	}
}

func TestBalanceSettings(t *testing.T) {
	a, b := testLink(), testLink()
	a.Name, b.Name = "fast", "home"
	links := `"links":["` + a.String() + `","` + b.String() + `"]`
	c, err := LoadClient(write(t, "c.json", `{"socks5":"a:1",`+links+`,"balance":{"mode":"single","failover":false,"pin":{"bank.example":"home"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Balance.FailoverOn() {
		t.Fatal("failover=false ignored")
	}
	servers, _ := c.Servers()
	pins, err := c.PinIndexes(servers)
	if err != nil || pins["bank.example"] != 1 {
		t.Fatalf("pins %v, %v", pins, err)
	}
	def, err := LoadClient(write(t, "c.json", `{"socks5":"a:1",`+links+`}`))
	if err != nil || !def.Balance.FailoverOn() {
		t.Fatalf("failover must default to on: %v", err)
	}
	for name, body := range map[string]string{
		"unknown server": `{"socks5":"a:1",` + links + `,"balance":{"pin":{"x.example":"nope"}}}`,
		"bad mode":       `{"socks5":"a:1",` + links + `,"balance":{"mode":"nearest"}}`,
	} {
		if _, err := LoadClient(write(t, "c.json", body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	b.Name = "fast"
	dup := `"links":["` + a.String() + `","` + b.String() + `"]`
	if _, err := LoadClient(write(t, "c.json", `{"socks5":"a:1",`+dup+`,"balance":{"pin":{"x.example":"fast"}}}`)); err == nil {
		t.Error("pin to a duplicated name accepted")
	}
}

func TestServerPortRangeSettings(t *testing.T) {
	if _, err := LoadServer(write(t, "s.json", `{"listen":"0.0.0.0:20000-20100","udp_listen":"0.0.0.0:30000-30010","epoch":"e"}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"listen":"0.0.0.0:20100-20000"`, `"listen":"0.0.0.0"`, `"listen":"0.0.0.0:1","udp_listen":"x"`} {
		if _, err := LoadServer(write(t, "s.json", `{`+bad+`,"epoch":"e"}`)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
