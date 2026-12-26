package config

import (
	"strings"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
)

func TestParseLinkRejectsUnboundedEpochDaysAndDialectNoDivByZero(t *testing.T) {
	base := "protom://0102030405060708:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff@1.2.3.4:443?secret=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100&epoch=test"
	for _, bad := range []string{"-1", "3651", "33554432", "144115188075855872"} {
		if _, err := ParseLink(base + "&days=" + bad); err == nil {
			t.Fatalf("ParseLink accepted invalid days=%s", bad)
		}
	}
	if _, err := ParseLink(base + "&days=3650"); err != nil {
		t.Fatalf("ParseLink rejected valid max days=3650: %v", err)
	}

	// Defense-in-depth: EffectiveEpoch must never panic on huge days values.
	for _, huge := range []int{1 << 25, 1 << 57, 1<<62 - 1} {
		_ = dialect.EffectiveEpoch("e", huge, time.Unix(1700000000, 0))
	}
}

func TestParseClientJSONRejectsUnicodeCaseFoldDuplicateKeys(t *testing.T) {
	// '\u017f' (Latin small letter long s) case-folds to 's' in encoding/json.
	raw := `{"socks5":"127.0.0.1:1080","\u017focks5":"0.0.0.0:1080","links":["protom://0102030405060708:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff@1.2.3.4:443?secret=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100&epoch=test"]}`
	if _, err := ParseClientJSON([]byte(raw)); err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
		t.Fatalf("expected duplicate JSON key error for Unicode case-fold collision, got: %v", err)
	}
}
