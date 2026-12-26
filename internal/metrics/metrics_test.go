package metrics

import (
	"bytes"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestEscaping(t *testing.T) {
	if got := EscapeLabelValue("alice\"bob\\charlie\ndave"); got != `alice\"bob\\charlie\ndave` {
		t.Fatalf("EscapeLabelValue = %q", got)
	}
	if got := EscapeHelp("line1\\mid\nline2"); got != `line1\\mid\nline2` {
		t.Fatalf("EscapeHelp = %q", got)
	}
}

func TestCounterGaugeConcurrency(t *testing.T) {
	var c Counter
	var g Gauge
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				c.Inc()
				c.Add(-5) // ignored
				g.Inc()
				g.Dec()
			}
		}()
	}
	wg.Wait()
	if c.Load() != 8000 {
		t.Fatalf("counter = %d, want 8000", c.Load())
	}
	if g.Load() != 0 {
		t.Fatalf("gauge = %d, want 0", g.Load())
	}
}

func TestServerCollectorFormat(t *testing.T) {
	reg := NewRegistry()
	reg.Register(ServerCollector("1.0", func() ServerMetrics {
		return ServerMetrics{
			UptimeSeconds:      42.5,
			ActiveSessions:     3,
			ActiveStreams:      7,
			HandshakesOK:       10,
			HandshakesFailed:   2,
			HandshakesRejected: 1,
			BytesTX:            1024,
			BytesRX:            2048,
			UDPPacketsTX:       5,
			UDPPacketsRX:       6,
			Users: []UserMetrics{
				{User: `bob"1`, ActiveSessions: 1, BytesTX: 100, BytesRX: 200, QuotaBytes: 5000},
				{User: "alice", ActiveSessions: 2, BytesTX: 924, BytesRX: 1848, QuotaBytes: 0},
			},
		}
	}))

	srv := httptest.NewServer(reg.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != ContentType {
		t.Fatalf("Content-Type = %q, want %q", ct, ContentType)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)

	wants := []string{
		`# TYPE protom_server_build_info gauge`,
		`protom_server_build_info{version="1.0",go_version="`,
		`protom_server_uptime_seconds 42.5`,
		`protom_server_active_sessions 3`,
		`protom_server_active_streams 7`,
		`protom_server_handshakes_total{result="ok"} 10`,
		`protom_server_handshakes_total{result="failed"} 2`,
		`protom_server_handshakes_total{result="rejected"} 1`,
		`protom_server_bytes_total{direction="tx"} 1024`,
		`protom_server_bytes_total{direction="rx"} 2048`,
		`protom_server_udp_packets_total{direction="tx"} 5`,
		`protom_server_udp_packets_total{direction="rx"} 6`,
		`protom_server_user_active_sessions{user="alice"} 2`,
		`protom_server_user_active_sessions{user="bob\"1"} 1`,
		`protom_server_user_bytes_total{user="alice",direction="tx"} 924`,
		`protom_server_user_bytes_total{user="alice",direction="rx"} 1848`,
		`protom_server_user_quota_bytes{user="bob\"1"} 5000`,
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, body)
		}
	}

	// POST must be rejected with 405.
	postResp, err := http.Post(srv.URL, "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", postResp.StatusCode)
	}
}

func TestRelayCollectorAndStartHTTPServer(t *testing.T) {
	reg := NewRegistry()
	reg.Register(RelayCollector("1.0", func() RelayMetrics {
		return RelayMetrics{
			UptimeSeconds:     12.25,
			ActiveConns:       4,
			ConnsOK:           20,
			ConnsRejected:     2,
			ConnsError:        1,
			BytesClientToExit: 4096,
			BytesExitToClient: 8192,
			UDPPacketsTX:      11,
			UDPPacketsRX:      13,
		}
	}))
	srv, ln, err := StartHTTPServer("127.0.0.1:0", reg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	body := string(bodyBytes)

	wants := []string{
		`protom_relay_build_info{version="1.0",go_version="`,
		`protom_relay_uptime_seconds 12.25`,
		`protom_relay_active_conns 4`,
		`protom_relay_conns_total{result="ok"} 20`,
		`protom_relay_conns_total{result="rejected"} 2`,
		`protom_relay_conns_total{result="error"} 1`,
		`protom_relay_bytes_total{direction="client_to_exit"} 4096`,
		`protom_relay_bytes_total{direction="exit_to_client"} 8192`,
		`protom_relay_udp_packets_total{direction="tx"} 11`,
		`protom_relay_udp_packets_total{direction="rx"} 13`,
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("relay metrics missing %q\nfull output:\n%s", want, body)
		}
	}

	// Unknown path returns 404.
	r404, err := http.Get("http://" + ln.Addr().String() + "/other")
	if err != nil {
		t.Fatal(err)
	}
	r404.Body.Close()
	if r404.StatusCode != http.StatusNotFound {
		t.Fatalf("/other status = %d, want 404", r404.StatusCode)
	}
}

func TestFloatSpecialValues(t *testing.T) {
	var buf bytes.Buffer
	_, err := WriteFamilies(&buf, []Family{
		{
			Name: "test_special",
			Type: TypeGauge,
			Samples: []Sample{
				FloatSample(math.NaN(), Label{Name: "k", Value: "nan"}),
				FloatSample(math.Inf(1), Label{Name: "k", Value: "pos"}),
				FloatSample(math.Inf(-1), Label{Name: "k", Value: "neg"}),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{`k="nan"} NaN`, `k="pos"} +Inf`, `k="neg"} -Inf`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
	}
}
