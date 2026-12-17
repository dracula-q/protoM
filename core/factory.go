package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"protom/internal/balance"
	"protom/internal/config"
	"protom/internal/handshake"
	"protom/internal/mux"
	"protom/internal/netx"
	"protom/internal/profiles"
	"protom/internal/transport"
	"protom/internal/udp"
)

// IsLoopbackListen reports whether addr binds to a loopback interface
// (127.0.0.0/8, ::1, or localhost).
func IsLoopbackListen(addr string) bool {
	return netx.IsLoopbackListen(addr)
}

// BuildClientConfig converts a parsed server link and client configuration into
// a transport.ClientConfig with optional platform socket hooks and notice callback.
func BuildClientConfig(link config.Link, cfg *config.Client, hooks SocketHooks, notice func(string)) transport.ClientConfig {
	var safeNotice func(string)
	if notice != nil {
		safeNotice = func(msg string) {
			notice(profiles.SanitizeText(msg))
		}
	}
	return transport.ClientConfig{
		Server:         link.Server,
		PortLow:        link.PortLow,
		PortHigh:       link.PortHigh,
		Entries:        link.Via,
		User:           handshake.User{ID: link.UserID, PSK: link.PSK},
		DialectSecret:  link.DialectSecret,
		Epoch:          link.Epoch,
		EpochDays:      link.EpochDays,
		NoShield:       link.NoShield,
		RotBytes:       cfg.Rotation.Bytes,
		RotSec:         cfg.Rotation.Sec,
		RotStreams:     cfg.Rotation.Streams,
		GoAwayGraceSec: cfg.Rotation.GraceSec,
		HoldMs:         cfg.Rotation.HoldMs,
		IdleReapSec:    cfg.IdleReapSec,
		IdleJunkSec:    cfg.IdleJunkSec,
		DisableUDP:     cfg.DisableUDP,
		Notice:         safeNotice,
		DialContext:    hooks.DialContext,
		ListenUDP:      hooks.ListenUDP,
		ResolveIP:      hooks.ResolveIP,
		ResolveIPs:     hooks.ResolveIPs,
	}
}

// RuntimeOptions configures BuildRuntime.
type RuntimeOptions struct {
	Hooks            SocketHooks
	Notice           func(string)
	AllowEmptySOCKS5 bool
	ConnectTimeout   time.Duration
	OnServerActivity func(index int, ok bool)
}

// Runtime owns the transport clients, UDP association trackers, and balancer
// created for one client configuration.
type Runtime struct {
	Config   *config.Client
	Servers  []config.Link
	Clients  []*transport.Client
	Balancer *balance.Balancer

	udpTrackers []*udpAssocTracker
	closeOnce   sync.Once
}

// BuildRuntime validates cfg and constructs the transport clients and balancer.
func BuildRuntime(cfg *config.Client, opts RuntimeOptions) (*Runtime, error) {
	if cfg == nil {
		return nil, &CodedError{Code: "invalid_config", Message: "client config is nil"}
	}
	if err := cfg.ValidateWithOptions(!opts.AllowEmptySOCKS5); err != nil {
		return nil, &CodedError{Code: "invalid_config", Message: profiles.RedactError(err), Err: err}
	}
	servers, err := cfg.Servers()
	if err != nil {
		return nil, &CodedError{Code: "invalid_config", Message: profiles.RedactError(err), Err: err}
	}
	pins, err := cfg.PinIndexes(servers)
	if err != nil {
		return nil, &CodedError{Code: "invalid_config", Message: profiles.RedactError(err), Err: err}
	}

	clients := make([]*transport.Client, 0, len(servers))
	trackers := make([]*udpAssocTracker, 0, len(servers))
	backends := make([]balance.Backend, 0, len(servers))

	for i, s := range servers {
		cc := BuildClientConfig(s, cfg, opts.Hooks, opts.Notice)
		if opts.ConnectTimeout > 0 {
			cc.ConnectTimeout = opts.ConnectTimeout
		}
		tc := transport.NewClient(cc)
		tracker := newUDPAssocTracker()
		clients = append(clients, tc)
		trackers = append(trackers, tracker)
		backends = append(backends, &trackedBackend{
			index:      i,
			client:     tc,
			udpTracker: tracker,
			onActivity: opts.OnServerActivity,
		})
	}

	bal, err := balance.New(backends, balance.Options{
		Mode:       balance.Mode(cfg.Balance.Mode),
		Active:     cfg.Balance.Active,
		NoFailover: !cfg.Balance.FailoverOn(),
		Pins:       pins,
	})
	if err != nil {
		for _, tc := range clients {
			tc.Close()
		}
		return nil, &CodedError{Code: "invalid_balance", Message: profiles.RedactError(err), Err: err}
	}

	return &Runtime{
		Config:      cfg,
		Servers:     servers,
		Clients:     clients,
		Balancer:    bal,
		udpTrackers: trackers,
	}, nil
}

// DirectUDPStats returns monotonic direct-UDP wire bytes for server index i.
func (r *Runtime) DirectUDPStats(index int) (tx, rx int64) {
	if r == nil || index < 0 || index >= len(r.udpTrackers) {
		return 0, 0
	}
	return r.udpTrackers[index].totals()
}

// ResetConnections resets pooled transport connections and backoff state across
// all servers (for example after system wake from sleep or a network switch).
func (r *Runtime) ResetConnections() {
	if r == nil {
		return
	}
	for _, tc := range r.Clients {
		if tc != nil {
			tc.ResetConnections()
		}
	}
}

// BypassIPs collects unique server/entry IP literals and currently resolved
// remote transport IPs so a Kill Switch firewall can keep VPN servers reachable.
func (r *Runtime) BypassIPs() []netip.Addr {
	if r == nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	addIP := func(ip netip.Addr) {
		if !ip.IsValid() {
			return
		}
		ip = ip.Unmap()
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	addHostPort := func(hp string) {
		host, _, err := net.SplitHostPort(hp)
		if err != nil {
			host = hp
		}
		host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
		if ip, err := netip.ParseAddr(host); err == nil {
			addIP(ip)
		}
	}
	for _, s := range r.Servers {
		addHostPort(s.Server)
		for _, via := range s.Via {
			addHostPort(via)
		}
	}
	for _, tc := range r.Clients {
		if tc == nil {
			continue
		}
		for _, ip := range tc.ResolvedRemoteIPs() {
			addIP(ip)
		}
	}
	return out
}

// Close closes the balancer, all transport clients, and any tracked UDP associations.
func (r *Runtime) Close() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() {
		for _, tr := range r.udpTrackers {
			tr.closeAll()
		}
		if r.Balancer != nil {
			r.Balancer.Close()
		}
	})
}

// serverDisplayName returns a secret-free label for server index i.
func serverDisplayName(s config.Link, idx int) string {
	if s.Name != "" {
		return profiles.SanitizeText(s.Name)
	}
	if s.Server != "" {
		return profiles.SanitizeText(s.Server)
	}
	return fmt.Sprintf("server-%d", idx+1)
}

// udpAssocTracker tracks live *udp.Assoc instances for one server backend and
// banks their final stats when closed so DirectUDP counters remain strictly
// monotonic with zero double-counting.
type udpAssocTracker struct {
	mu        sync.Mutex
	active    map[*udp.Assoc]struct{}
	retiredTx int64
	retiredRx int64
}

func newUDPAssocTracker() *udpAssocTracker {
	return &udpAssocTracker{active: make(map[*udp.Assoc]struct{})}
}

func (t *udpAssocTracker) add(a *udp.Assoc) {
	t.mu.Lock()
	t.active[a] = struct{}{}
	t.mu.Unlock()
}

func (t *udpAssocTracker) retire(a *udp.Assoc) {
	t.mu.Lock()
	if _, ok := t.active[a]; ok {
		st := a.Stats()
		t.retiredTx += st.DirectBytesSent
		t.retiredRx += st.DirectBytesRecv
		delete(t.active, a)
	}
	t.mu.Unlock()
}

func (t *udpAssocTracker) totals() (tx, rx int64) {
	t.mu.Lock()
	tx, rx = t.retiredTx, t.retiredRx
	for a := range t.active {
		st := a.Stats()
		tx += st.DirectBytesSent
		rx += st.DirectBytesRecv
	}
	t.mu.Unlock()
	return tx, rx
}

func (t *udpAssocTracker) closeAll() {
	t.mu.Lock()
	list := make([]*udp.Assoc, 0, len(t.active))
	for a := range t.active {
		list = append(list, a)
	}
	t.mu.Unlock()
	for _, a := range list {
		_ = a.Close()
		t.retire(a)
	}
}

type trackedAssoc struct {
	assoc   *udp.Assoc
	tracker *udpAssocTracker
}

func (ta *trackedAssoc) Send(dst mux.Addr, payload []byte) error {
	return ta.assoc.Send(dst, payload)
}

func (ta *trackedAssoc) Lost() <-chan struct{} {
	return ta.assoc.Lost()
}

func (ta *trackedAssoc) Close() error {
	err := ta.assoc.Close()
	ta.tracker.retire(ta.assoc)
	return err
}

// trackedBackend wraps *transport.Client to satisfy balance.Backend and
// balance.ContextBackend while collecting direct-UDP stats and server health.
type trackedBackend struct {
	index      int
	client     *transport.Client
	udpTracker *udpAssocTracker
	onActivity func(index int, ok bool)
}

func (b *trackedBackend) Open(a mux.Addr, first []byte) (*mux.Stream, error) {
	st, err := b.client.Open(a, first)
	if b.onActivity != nil {
		b.onActivity(b.index, err == nil)
	}
	return st, err
}

func (b *trackedBackend) OpenContext(ctx context.Context, a mux.Addr, first []byte) (*mux.Stream, error) {
	st, err := b.client.OpenContext(ctx, a, first)
	if b.onActivity != nil && ctx.Err() == nil {
		b.onActivity(b.index, err == nil)
	}
	return st, err
}

func (b *trackedBackend) DialUDP(recv func(src mux.Addr, payload []byte), reportLoss bool) (balance.Datagrams, error) {
	a, err := b.client.DialUDP(recv, reportLoss)
	if b.onActivity != nil {
		b.onActivity(b.index, err == nil)
	}
	if err != nil {
		return nil, err
	}
	b.udpTracker.add(a)
	return &trackedAssoc{assoc: a, tracker: b.udpTracker}, nil
}

func (b *trackedBackend) Close() {
	b.udpTracker.closeAll()
	b.client.Close()
}
