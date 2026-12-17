// Package metrics implements a zero-dependency Prometheus / OpenMetrics text
// exposition format (0.0.4) registry, atomic primitives, and HTTP handler.
package metrics

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ContentType is the standard Prometheus text exposition media type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// MetricType is the Prometheus metric type.
type MetricType string

const (
	TypeCounter MetricType = "counter"
	TypeGauge   MetricType = "gauge"
)

// Label is a key/value pair attached to a metric sample.
type Label struct {
	Name  string
	Value string
}

// Sample is a single time-series observation within a metric family.
type Sample struct {
	Labels []Label
	Value  float64
	IntVal int64
	IsInt  bool
}

// IntSample builds a sample holding an exact int64 value.
func IntSample(v int64, labels ...Label) Sample {
	return Sample{Labels: labels, IntVal: v, IsInt: true}
}

// FloatSample builds a sample holding a float64 value.
func FloatSample(v float64, labels ...Label) Sample {
	return Sample{Labels: labels, Value: v}
}

// Family is a group of samples sharing a metric name, HELP, and TYPE.
type Family struct {
	Name    string
	Help    string
	Type    MetricType
	Samples []Sample
}

// Collector produces metric families dynamically at scrape time.
type Collector func() []Family

// Counter is a monotonically increasing thread-safe atomic counter.
type Counter struct {
	v atomic.Int64
}

// Add increments the counter by delta (non-positive values are ignored).
func (c *Counter) Add(delta int64) {
	if delta > 0 {
		c.v.Add(delta)
	}
}

// Inc increments the counter by 1.
func (c *Counter) Inc() { c.v.Add(1) }

// Load returns the current counter value.
func (c *Counter) Load() int64 { return c.v.Load() }

// Gauge is a thread-safe atomic integer gauge.
type Gauge struct {
	v atomic.Int64
}

// Set sets the gauge to value.
func (g *Gauge) Set(v int64) { g.v.Store(v) }

// Add adds delta to the gauge.
func (g *Gauge) Add(delta int64) { g.v.Add(delta) }

// Inc increments the gauge by 1.
func (g *Gauge) Inc() { g.v.Add(1) }

// Dec decrements the gauge by 1.
func (g *Gauge) Dec() { g.v.Add(-1) }

// Load returns the current gauge value.
func (g *Gauge) Load() int64 { return g.v.Load() }

// Registry gathers metric families from registered collectors and renders them
// in Prometheus 0.0.4 text format.
type Registry struct {
	mu         sync.RWMutex
	collectors []Collector
}

// NewRegistry creates an empty metric registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// Register adds a collector to the registry.
func (r *Registry) Register(c Collector) {
	if c == nil {
		return
	}
	r.mu.Lock()
	r.collectors = append(r.collectors, c)
	r.mu.Unlock()
}

// Gather collects all metric families across registered collectors.
func (r *Registry) Gather() []Family {
	r.mu.RLock()
	cols := slices.Clone(r.collectors)
	r.mu.RUnlock()

	var out []Family
	for _, c := range cols {
		out = append(out, c()...)
	}
	return out
}

// WriteTo renders all gathered families into w in Prometheus text format,
// implementing io.WriterTo.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	return WriteFamilies(w, r.Gather())
}

// Handler returns an http.Handler serving the Prometheus metrics exposition.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var buf bytes.Buffer
		if _, err := r.WriteTo(&buf); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.WriteHeader(http.StatusOK)
		if req.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(buf.Bytes())
	})
}

// NewHTTPServer builds a hardened HTTP server exposing /metrics from reg.
func NewHTTPServer(addr string, reg *Registry) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", reg.Handler())
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// StartHTTPServer binds listenAddr and starts serving /metrics in the background.
// Call srv.Close() or srv.Shutdown(ctx) to stop it.
func StartHTTPServer(listenAddr string, reg *Registry) (*http.Server, net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	srv := NewHTTPServer(ln.Addr().String(), reg)
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln, nil
}

// EscapeHelp escapes HELP text per Prometheus exposition format (backslash and newline).
func EscapeHelp(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// EscapeLabelValue escapes a label value per Prometheus exposition format
// (backslash, double-quote, and newline).
func EscapeLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// WriteFamilies encodes families in deterministic Prometheus 0.0.4 text format.
func WriteFamilies(w io.Writer, families []Family) (int64, error) {
	var buf bytes.Buffer
	for _, f := range families {
		if f.Name == "" {
			continue
		}
		if f.Help != "" {
			buf.WriteString("# HELP ")
			buf.WriteString(f.Name)
			buf.WriteByte(' ')
			buf.WriteString(EscapeHelp(f.Help))
			buf.WriteByte('\n')
		}
		if f.Type != "" {
			buf.WriteString("# TYPE ")
			buf.WriteString(f.Name)
			buf.WriteByte(' ')
			buf.WriteString(string(f.Type))
			buf.WriteByte('\n')
		}
		for _, s := range f.Samples {
			buf.WriteString(f.Name)
			if len(s.Labels) > 0 {
				buf.WriteByte('{')
				for i, l := range s.Labels {
					if i > 0 {
						buf.WriteByte(',')
					}
					buf.WriteString(l.Name)
					buf.WriteString(`="`)
					buf.WriteString(EscapeLabelValue(l.Value))
					buf.WriteByte('"')
				}
				buf.WriteByte('}')
			}
			buf.WriteByte(' ')
			if s.IsInt {
				buf.WriteString(strconv.FormatInt(s.IntVal, 10))
			} else {
				buf.WriteString(formatFloat(s.Value))
			}
			buf.WriteByte('\n')
		}
	}
	n, err := w.Write(buf.Bytes())
	return int64(n), err
}

func formatFloat(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	default:
		return strconv.FormatFloat(v, 'g', -1, 64)
	}
}

// UserMetrics holds per-user runtime values exported by ServerCollector.
type UserMetrics struct {
	User           string
	ActiveSessions int64
	BytesTX        int64
	BytesRX        int64
	QuotaBytes     int64
}

// ServerMetrics is a snapshot of protom-server metrics for exposition.
type ServerMetrics struct {
	UptimeSeconds      float64
	ActiveSessions     int64
	ActiveStreams      int64
	HandshakesOK       int64
	HandshakesFailed   int64
	HandshakesRejected int64
	BytesTX            int64
	BytesRX            int64
	UDPPacketsTX       int64
	UDPPacketsRX       int64
	Users              []UserMetrics
}

// ServerCollector builds a Collector exposing all standard protom-server metrics.
func ServerCollector(version string, snapshot func() ServerMetrics) Collector {
	goVer := runtime.Version()
	return func() []Family {
		snap := snapshot()
		users := slices.Clone(snap.Users)
		slices.SortFunc(users, func(a, b UserMetrics) int {
			return strings.Compare(a.User, b.User)
		})

		userActive := make([]Sample, 0, len(users))
		userBytes := make([]Sample, 0, len(users)*2)
		userQuota := make([]Sample, 0, len(users))
		for _, u := range users {
			userActive = append(userActive, IntSample(u.ActiveSessions, Label{Name: "user", Value: u.User}))
			userBytes = append(userBytes,
				IntSample(u.BytesTX, Label{Name: "user", Value: u.User}, Label{Name: "direction", Value: "tx"}),
				IntSample(u.BytesRX, Label{Name: "user", Value: u.User}, Label{Name: "direction", Value: "rx"}),
			)
			userQuota = append(userQuota, IntSample(u.QuotaBytes, Label{Name: "user", Value: u.User}))
		}

		return []Family{
			{
				Name: "protom_server_build_info",
				Help: "Build metadata for protom-server.",
				Type: TypeGauge,
				Samples: []Sample{
					IntSample(1, Label{Name: "version", Value: version}, Label{Name: "go_version", Value: goVer}),
				},
			},
			{
				Name: "protom_server_uptime_seconds",
				Help: "Seconds since protom-server started.",
				Type: TypeGauge,
				Samples: []Sample{
					FloatSample(math.Max(0, snap.UptimeSeconds)),
				},
			},
			{
				Name: "protom_server_active_sessions",
				Help: "Current number of authenticated TCP sessions.",
				Type: TypeGauge,
				Samples: []Sample{
					IntSample(snap.ActiveSessions),
				},
			},
			{
				Name: "protom_server_active_streams",
				Help: "Current number of open multiplexed streams across all sessions.",
				Type: TypeGauge,
				Samples: []Sample{
					IntSample(snap.ActiveStreams),
				},
			},
			{
				Name: "protom_server_handshakes_total",
				Help: "Total number of client handshakes by outcome.",
				Type: TypeCounter,
				Samples: []Sample{
					IntSample(snap.HandshakesOK, Label{Name: "result", Value: "ok"}),
					IntSample(snap.HandshakesFailed, Label{Name: "result", Value: "failed"}),
					IntSample(snap.HandshakesRejected, Label{Name: "result", Value: "rejected"}),
				},
			},
			{
				Name: "protom_server_bytes_total",
				Help: "Total session bytes transferred by direction (tx = server to client, rx = client to server).",
				Type: TypeCounter,
				Samples: []Sample{
					IntSample(snap.BytesTX, Label{Name: "direction", Value: "tx"}),
					IntSample(snap.BytesRX, Label{Name: "direction", Value: "rx"}),
				},
			},
			{
				Name: "protom_server_udp_packets_total",
				Help: "Total UDP packets forwarded by direction.",
				Type: TypeCounter,
				Samples: []Sample{
					IntSample(snap.UDPPacketsTX, Label{Name: "direction", Value: "tx"}),
					IntSample(snap.UDPPacketsRX, Label{Name: "direction", Value: "rx"}),
				},
			},
			{
				Name:    "protom_server_user_active_sessions",
				Help:    "Current active sessions per user.",
				Type:    TypeGauge,
				Samples: userActive,
			},
			{
				Name:    "protom_server_user_bytes_total",
				Help:    "Total session bytes per user and direction.",
				Type:    TypeCounter,
				Samples: userBytes,
			},
			{
				Name:    "protom_server_user_quota_bytes",
				Help:    "Configured traffic quota in bytes per user (0 means unlimited).",
				Type:    TypeGauge,
				Samples: userQuota,
			},
		}
	}
}

// RelayMetrics is a snapshot of protom-relay metrics for exposition.
type RelayMetrics struct {
	UptimeSeconds     float64
	ActiveConns       int64
	ConnsOK           int64
	ConnsRejected     int64
	ConnsError        int64
	BytesClientToExit int64
	BytesExitToClient int64
	UDPPacketsTX      int64
	UDPPacketsRX      int64
}

// RelayCollector builds a Collector exposing all standard protom-relay metrics.
func RelayCollector(version string, snapshot func() RelayMetrics) Collector {
	goVer := runtime.Version()
	return func() []Family {
		snap := snapshot()
		return []Family{
			{
				Name: "protom_relay_build_info",
				Help: "Build metadata for protom-relay.",
				Type: TypeGauge,
				Samples: []Sample{
					IntSample(1, Label{Name: "version", Value: version}, Label{Name: "go_version", Value: goVer}),
				},
			},
			{
				Name: "protom_relay_uptime_seconds",
				Help: "Seconds since protom-relay started.",
				Type: TypeGauge,
				Samples: []Sample{
					FloatSample(math.Max(0, snap.UptimeSeconds)),
				},
			},
			{
				Name: "protom_relay_active_conns",
				Help: "Current number of active forwarded TCP connections.",
				Type: TypeGauge,
				Samples: []Sample{
					IntSample(snap.ActiveConns),
				},
			},
			{
				Name: "protom_relay_conns_total",
				Help: "Total relayed TCP connections by outcome.",
				Type: TypeCounter,
				Samples: []Sample{
					IntSample(snap.ConnsOK, Label{Name: "result", Value: "ok"}),
					IntSample(snap.ConnsRejected, Label{Name: "result", Value: "rejected"}),
					IntSample(snap.ConnsError, Label{Name: "result", Value: "error"}),
				},
			},
			{
				Name: "protom_relay_bytes_total",
				Help: "Total TCP bytes relayed by direction.",
				Type: TypeCounter,
				Samples: []Sample{
					IntSample(snap.BytesClientToExit, Label{Name: "direction", Value: "client_to_exit"}),
					IntSample(snap.BytesExitToClient, Label{Name: "direction", Value: "exit_to_client"}),
				},
			},
			{
				Name: "protom_relay_udp_packets_total",
				Help: "Total UDP packets relayed by direction.",
				Type: TypeCounter,
				Samples: []Sample{
					IntSample(snap.UDPPacketsTX, Label{Name: "direction", Value: "tx"}),
					IntSample(snap.UDPPacketsRX, Label{Name: "direction", Value: "rx"}),
				},
			},
		}
	}
}

// ValidateListenAddr ensures addr is a valid host:port string.
func ValidateListenAddr(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("metrics: invalid listen address %q: %w", addr, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("metrics: invalid port %q", portStr)
	}
	return nil
}
