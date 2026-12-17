// Package gui implements the native GPU-accelerated Gio desktop client for
// protoM ("Obsidian, bone, cream" design system).
package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"protom/core"
	"protom/internal/balance"
	"protom/internal/config"
	"protom/internal/mux"
	"protom/internal/platform"
	"protom/internal/profiles"
	"protom/internal/tunnel"
)

// ErrStorageUnavailablePrompt signals to the Profiles import panel that OS
// secure storage is unavailable and explicit user consent is required before
// keeping profiles in memory only (§6.4).
var ErrStorageUnavailablePrompt = errors.New("secure storage unavailable; user confirmation required")

// ModeAvailability reports whether a desktop session mode can be started and
// the exact sanitized reason shown in the state line when unavailable (§4.2, §5.2).
type ModeAvailability struct {
	Available bool
	Reason    string
}

// ProfileSummary holds strictly non-secret metadata and local endpoint defaults
// for rendering profile rows and idle planned telemetry without touching keys.
type ProfileSummary struct {
	ID             string
	Name           string
	ServerCount    int
	ServerNames    []string
	BalanceMode    string
	SOCKS5         string
	HTTP           string
	HasAuth        bool
	ExternalListen bool
	AllowExternal  bool
	UpdatedAt      time.Time
}

// Backend decouples the Gio UI from OS side effects so both production wiring
// (LiveBackend) and deterministic visual/unit tests share the exact same UI code.
type Backend interface {
	ListProfiles() []ProfileSummary
	ValidateRaw(raw []byte, allowExternal bool) core.ValidationResult
	ImportProfile(name string, raw []byte, allowExternal bool, forceMemory bool) (ProfileSummary, error)
	RenameProfile(id, newName string) (ProfileSummary, error)
	DeleteProfile(id string) error

	InMemoryOnly() bool
	SecureStorageUnavailable() bool
	RetrySecureStorage() error

	RestorePending() bool
	RetryRestore() error

	CheckMode(mode core.Mode) ModeAvailability

	StartSession(ctx context.Context, profileID string, mode core.Mode) (uint64, error)
	StopSession(ctx context.Context) error
	Snapshot() core.Snapshot
	Subscribe() (<-chan core.Event, func())

	ProbeServer(ctx context.Context, profileID string, serverIndex int) (core.ProbeResult, error)
	DiagnoseServer(ctx context.Context, profileID string, serverIndex int, onStep func(step, total int, label string)) (core.DiagnoseResult, error)

	Close() error
}

// LiveBackendOptions configures a production LiveBackend.
type LiveBackendOptions struct {
	StateDir      string
	MemoryOnly    bool
	WintunDLLDir  string
	TunName       string
	TunCIDR       string
	TunDNS        string
	IPv6Policy    tunnel.IPv6Policy
	SecretBackend profiles.SecretBackend
	ProxyDriver   platform.SystemProxyDriver
	OpenTun       func(platform.TunConfig) (platform.TunDevice, error)
}

// LiveBackend wires the Gio desktop UI to core.Engine, profiles.Store,
// platform.ProxyManager, and platform.OpenTun + tunnel.Stack.
type LiveBackend struct {
	mu                sync.Mutex
	opts              LiveBackendOptions
	stateDir          string
	store             *profiles.Store
	secureUnavailable bool
	restorePending    bool
	proxyMgr          *platform.ProxyManager
	engine            *core.Engine
	extraCache        map[string]profileCachedConfig
}

type profileCachedConfig struct {
	BalanceMode    string
	SOCKS5         string
	HTTP           string
	ExternalListen bool
}

// NewLiveBackend initializes the desktop backend and safely attempts crash-recovery
// of any stale OS system proxy journal before rendering the first frame.
func NewLiveBackend(opts LiveBackendOptions) (*LiveBackend, error) {
	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		if base, err := os.UserConfigDir(); err == nil && strings.TrimSpace(base) != "" {
			stateDir = filepath.Join(base, "protom")
		} else {
			stateDir = filepath.Join(os.TempDir(), fmt.Sprintf("protom-gui-%d", os.Getpid()))
		}
	}
	if opts.TunName == "" {
		opts.TunName = platform.DefaultTunName
	}
	if opts.TunCIDR == "" {
		opts.TunCIDR = platform.DefaultTunIPv4CIDR
	}
	if opts.TunDNS == "" {
		opts.TunDNS = platform.DefaultTunDNSIP
	}
	if opts.IPv6Policy == "" {
		opts.IPv6Policy = tunnel.IPv6Block
	}

	proxyMgr, err := platform.NewProxyManager(stateDir, opts.ProxyDriver)
	if err != nil {
		return nil, err
	}

	restorePending := false
	if recErr := proxyMgr.RecoverStale(); recErr != nil &&
		!errors.Is(recErr, platform.ErrUnsupported) &&
		!errors.Is(recErr, platform.ErrProxyConflict) {
		restorePending = true
	}

	lb := &LiveBackend{
		opts:           opts,
		stateDir:       stateDir,
		proxyMgr:       proxyMgr,
		restorePending: restorePending,
		engine:         core.NewEngine(),
		extraCache:     make(map[string]profileCachedConfig),
	}

	store, err := profiles.OpenStore(profiles.StoreOptions{
		Dir:               stateDir,
		Backend:           opts.SecretBackend,
		AllowInMemoryOnly: opts.MemoryOnly,
	})
	if err != nil {
		if errors.Is(err, profiles.ErrSecretStoreUnavailable) && !opts.MemoryOnly {
			// Do not silently fall back to memory-only (§6.4); wait for explicit consent.
			lb.secureUnavailable = true
		} else {
			return nil, err
		}
	} else {
		lb.store = store
		lb.warmProfileCacheLocked()
	}

	return lb, nil
}

func (b *LiveBackend) warmProfileCacheLocked() {
	if b.store == nil {
		return
	}
	for _, m := range b.store.List() {
		if loaded, err := b.store.Load(m.ID); err == nil {
			b.cacheConfigLocked(m.ID, loaded.Config)
		}
	}
}

func (b *LiveBackend) cacheConfigLocked(id string, cfg *config.Client) {
	if cfg == nil {
		return
	}
	bm := cfg.Balance.Mode
	if bm == "" {
		bm = "site"
	}
	ext := (cfg.SOCKS5 != "" && !core.IsLoopbackListen(cfg.SOCKS5)) ||
		(cfg.HTTP != "" && !core.IsLoopbackListen(cfg.HTTP))
	b.extraCache[id] = profileCachedConfig{
		BalanceMode:    bm,
		SOCKS5:         cfg.SOCKS5,
		HTTP:           cfg.HTTP,
		ExternalListen: ext,
	}
}

func (b *LiveBackend) toSummaryLocked(m profiles.ProfileMeta) ProfileSummary {
	names := make([]string, len(m.ServerNames))
	for i, n := range m.ServerNames {
		names[i] = profiles.SanitizeText(n)
	}
	extra, ok := b.extraCache[m.ID]
	if !ok {
		extra = profileCachedConfig{
			BalanceMode: "site",
			SOCKS5:      profiles.DefaultSOCKS5Listen,
		}
	}
	return ProfileSummary{
		ID:             m.ID,
		Name:           profiles.SanitizeText(m.Name),
		ServerCount:    m.ServerCount,
		ServerNames:    names,
		BalanceMode:    extra.BalanceMode,
		SOCKS5:         extra.SOCKS5,
		HTTP:           extra.HTTP,
		HasAuth:        m.HasAuth,
		ExternalListen: extra.ExternalListen,
		AllowExternal:  m.ModeDefaults.AllowExternalListen,
		UpdatedAt:      m.UpdatedAt,
	}
}

func (b *LiveBackend) ListProfiles() []ProfileSummary {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.store == nil {
		return nil
	}
	metas := b.store.List()
	out := make([]ProfileSummary, len(metas))
	for i, m := range metas {
		out[i] = b.toSummaryLocked(m)
	}
	return out
}

func (b *LiveBackend) ValidateRaw(raw []byte, allowExternal bool) core.ValidationResult {
	return core.Validate(raw, core.ValidateOptions{
		AllowExternalListen: allowExternal,
	})
}

func (b *LiveBackend) ImportProfile(name string, raw []byte, allowExternal bool, forceMemory bool) (ProfileSummary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.store == nil {
		// Re-probe OS secret store before prompting or opting into memory-only.
		st, err := profiles.OpenStore(profiles.StoreOptions{
			Dir:               b.stateDir,
			Backend:           b.opts.SecretBackend,
			AllowInMemoryOnly: false,
		})
		if err == nil {
			b.store = st
			b.secureUnavailable = false
			b.warmProfileCacheLocked()
		} else if errors.Is(err, profiles.ErrSecretStoreUnavailable) {
			if !forceMemory {
				b.secureUnavailable = true
				return ProfileSummary{}, ErrStorageUnavailablePrompt
			}
			memStore, merr := profiles.OpenStore(profiles.StoreOptions{
				Dir:               b.stateDir,
				Backend:           profiles.NewMemorySecretBackend(),
				AllowInMemoryOnly: true,
			})
			if merr != nil {
				return ProfileSummary{}, merr
			}
			b.store = memStore
			b.secureUnavailable = true
		} else {
			return ProfileSummary{}, err
		}
	}

	impOpts := profiles.ImportOptions{
		Name:                name,
		AllowExternalListen: allowExternal,
	}
	imp, err := profiles.ImportRaw(raw, impOpts)
	if err != nil {
		return ProfileSummary{}, err
	}
	defer clear(imp.Canonical)

	meta, err := b.store.ImportAndSave(raw, impOpts, profiles.ModeDefaults{
		AllowExternalListen: allowExternal,
	})
	if err != nil {
		if errors.Is(err, profiles.ErrSecretStoreUnavailable) && !forceMemory && !b.store.InMemoryOnly() {
			b.secureUnavailable = true
			return ProfileSummary{}, ErrStorageUnavailablePrompt
		}
		return ProfileSummary{}, err
	}
	b.cacheConfigLocked(meta.ID, imp.Config)
	return b.toSummaryLocked(meta), nil
}

func (b *LiveBackend) RenameProfile(id, newName string) (ProfileSummary, error) {
	newName = strings.TrimSpace(profiles.SanitizeText(newName))
	if newName == "" {
		return ProfileSummary{}, errors.New("profile name cannot be empty")
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.store == nil {
		return ProfileSummary{}, profiles.ErrProfileNotFound
	}
	loaded, err := b.store.Load(id)
	if err != nil {
		return ProfileSummary{}, err
	}
	raw, err := json.Marshal(loaded.Config)
	if err != nil {
		return ProfileSummary{}, err
	}
	defer clear(raw)

	md := loaded.Meta.ModeDefaults
	updated, err := b.store.Update(id, raw, profiles.ImportOptions{
		Name:                newName,
		AllowEmptySOCKS5:    md.AllowEmptySOCKS5,
		AllowExternalListen: md.AllowExternalListen,
	}, &md)
	if err != nil {
		return ProfileSummary{}, err
	}
	b.cacheConfigLocked(updated.ID, loaded.Config)
	return b.toSummaryLocked(updated), nil
}

func (b *LiveBackend) DeleteProfile(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.store == nil {
		return profiles.ErrProfileNotFound
	}
	if err := b.store.Delete(id); err != nil {
		return err
	}
	delete(b.extraCache, id)
	return nil
}

func (b *LiveBackend) InMemoryOnly() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.store != nil && b.store.InMemoryOnly()
}

func (b *LiveBackend) SecureStorageUnavailable() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.secureUnavailable || (b.store != nil && b.store.InMemoryOnly())
}

func (b *LiveBackend) RetrySecureStorage() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, err := profiles.OpenStore(profiles.StoreOptions{
		Dir:               b.stateDir,
		Backend:           b.opts.SecretBackend,
		AllowInMemoryOnly: false,
	})
	if err != nil {
		b.secureUnavailable = true
		return err
	}
	// Migrate any volatile in-memory profiles into persistent secure storage.
	if b.store != nil && b.store.InMemoryOnly() {
		for _, m := range b.store.List() {
			loaded, lerr := b.store.Load(m.ID)
			if lerr != nil {
				continue
			}
			raw, merr := json.Marshal(loaded.Config)
			if merr != nil {
				continue
			}
			_, _ = st.ImportAndSave(raw, profiles.ImportOptions{
				Name:                m.Name,
				AllowEmptySOCKS5:    m.ModeDefaults.AllowEmptySOCKS5,
				AllowExternalListen: m.ModeDefaults.AllowExternalListen,
			}, m.ModeDefaults)
			clear(raw)
		}
	}
	b.store = st
	b.secureUnavailable = false
	b.warmProfileCacheLocked()
	return nil
}

func (b *LiveBackend) RestorePending() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.restorePending
}

func (b *LiveBackend) RetryRestore() error {
	b.mu.Lock()
	pm := b.proxyMgr
	b.mu.Unlock()

	err := pm.RecoverStale()
	if errors.Is(err, platform.ErrProxyConflict) || errors.Is(err, platform.ErrUnsupported) {
		err = nil
	}
	b.mu.Lock()
	b.restorePending = err != nil
	b.mu.Unlock()
	return err
}

func (b *LiveBackend) CheckMode(mode core.Mode) ModeAvailability {
	switch mode {
	case core.ModeLocal:
		return ModeAvailability{Available: true}
	case core.ModeSystemProxy:
		if err := b.proxyMgr.Supported(); err != nil {
			return ModeAvailability{
				Available: false,
				Reason:    "system proxy unsupported here, use Local",
			}
		}
		return ModeAvailability{Available: true}
	case core.ModeTUN:
		return checkPlatformTunAvailability(b.opts.WintunDLLDir)
	default:
		return ModeAvailability{Available: false, Reason: "unsupported mode"}
	}
}

type guiProxyHook struct {
	b *LiveBackend
}

func (h *guiProxyHook) Apply(_ context.Context, httpAddr, socksAddr string) error {
	st, err := platform.ManualProxyState(httpAddr, socksAddr, platform.DefaultProxyBypass)
	if err != nil {
		return err
	}
	return h.b.proxyMgr.Apply(st)
}

func (h *guiProxyHook) Restore(_ context.Context) error {
	err := h.b.proxyMgr.Restore()
	if errors.Is(err, platform.ErrProxyConflict) {
		err = nil
	}
	h.b.mu.Lock()
	if err != nil {
		h.b.restorePending = true
	} else {
		h.b.restorePending = false
	}
	h.b.mu.Unlock()
	return err
}

type guiTunHook struct {
	opts      LiveBackendOptions
	bypassIPs []netip.Addr
}

type guiCountingTun struct {
	platform.TunDevice
	onPayload func(tx, rx int64)
}

func (d *guiCountingTun) ReadPacket(buf []byte) (int, error) {
	n, err := d.TunDevice.ReadPacket(buf)
	if n > 0 && d.onPayload != nil {
		d.onPayload(int64(n), 0)
	}
	return n, err
}

func (d *guiCountingTun) WritePacket(pkt []byte) (int, error) {
	n, err := d.TunDevice.WritePacket(pkt)
	if n > 0 && d.onPayload != nil {
		d.onPayload(0, int64(n))
	}
	return n, err
}

type guiObservingDialer struct {
	bal   *balance.Balancer
	onErr func(error)
}

func (d *guiObservingDialer) Open(a mux.Addr, first []byte) (*mux.Stream, error) {
	st, err := d.bal.Open(a, first)
	if err != nil && d.onErr != nil {
		d.onErr(err)
	}
	return st, err
}

func (d *guiObservingDialer) DialUDP(recv func(src mux.Addr, payload []byte)) (balance.Datagrams, error) {
	dg, err := d.bal.DialUDP(recv)
	if err != nil && d.onErr != nil {
		d.onErr(err)
	}
	return dg, err
}

func (h *guiTunHook) Start(ctx context.Context, req core.TunStartRequest) (core.TunSession, error) {
	if err := tunnel.ValidateTunnelPolicy(req.Config, req.Servers); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := platform.DefaultTunConfig()
	if h.opts.TunName != "" {
		cfg.Name = h.opts.TunName
	}
	if h.opts.TunCIDR != "" {
		cfg.IPv4CIDR = h.opts.TunCIDR
	}
	dnsAddr, err := netip.ParseAddr(strings.TrimSpace(h.opts.TunDNS))
	if err != nil {
		return nil, err
	}
	cfg.DNSServers = []string{dnsAddr.String()}
	cfg.BypassIPs = h.bypassIPs
	cfg.WintunDLLDir = h.opts.WintunDLLDir

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := platform.PreflightTun(cfg); err != nil {
		return nil, err
	}
	opener := h.opts.OpenTun
	if opener == nil {
		opener = platform.OpenTun
	}
	dev, err := opener(cfg)
	if err != nil {
		return nil, err
	}
	st, err := tunnel.New(
		&guiCountingTun{TunDevice: dev, onPayload: req.OnPayload},
		&guiObservingDialer{bal: req.Balancer, onErr: req.OnServerErr},
		tunnel.Config{
			MTU:         dev.MTU(),
			BlockQUIC:   req.Config.QUICBlocked(),
			IPv6Policy:  h.opts.IPv6Policy,
			DNSAddr:     dnsAddr,
			UpstreamDNS: "1.1.1.1:53",
		},
	)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	return st, nil
}

func preResolveServers(ctx context.Context, servers []config.Link) ([]netip.Addr, map[string]net.IP) {
	var bypass []netip.Addr
	seen := make(map[netip.Addr]bool)
	cache := make(map[string]net.IP)

	resolveOne := func(hp string) {
		hp = strings.TrimSpace(hp)
		if hp == "" {
			return
		}
		host := hp
		if h, _, err := net.SplitHostPort(hp); err == nil {
			host = h
		}
		host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
		if host == "" {
			return
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			u := ip.Unmap()
			if !seen[u] {
				seen[u] = true
				bypass = append(bypass, u)
			}
			cache[strings.ToLower(host)] = net.IP(u.AsSlice())
			return
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
		cancel()
		if err != nil {
			return
		}
		for _, ip := range addrs {
			u := ip.Unmap()
			if !seen[u] {
				seen[u] = true
				bypass = append(bypass, u)
			}
			key := strings.ToLower(host)
			if _, ok := cache[key]; !ok || u.Is4() {
				cache[key] = net.IP(u.AsSlice())
			}
		}
	}

	for _, s := range servers {
		resolveOne(s.Server)
		for _, v := range s.Via {
			resolveOne(v)
		}
	}
	return bypass, cache
}

func (b *LiveBackend) StartSession(ctx context.Context, profileID string, mode core.Mode) (uint64, error) {
	b.mu.Lock()
	st := b.store
	opts := b.opts
	b.mu.Unlock()

	if st == nil {
		return 0, profiles.ErrProfileNotFound
	}
	loaded, err := st.Load(profileID)
	if err != nil {
		return 0, err
	}

	b.mu.Lock()
	b.cacheConfigLocked(loaded.Meta.ID, loaded.Config)
	b.mu.Unlock()

	var hooks core.SocketHooks
	var tunHook core.TunHook
	if mode == core.ModeTUN {
		bypass, ipCache := preResolveServers(ctx, loaded.Servers)
		if len(ipCache) > 0 {
			hooks.ResolveIP = func(rctx context.Context, host string) (net.IP, error) {
				key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]"))
				if ip, ok := ipCache[key]; ok {
					cp := make(net.IP, len(ip))
					copy(cp, ip)
					return cp, nil
				}
				ips, lerr := net.DefaultResolver.LookupIP(rctx, "ip", host)
				if lerr != nil || len(ips) == 0 {
					if lerr != nil {
						return nil, lerr
					}
					return nil, fmt.Errorf("no IP addresses found")
				}
				return ips[0], nil
			}
		}
		tunHook = &guiTunHook{opts: opts, bypassIPs: bypass}
	}

	return b.engine.Start(ctx, core.StartRequest{
		Mode:                mode,
		ProfileID:           loaded.Meta.ID,
		ProfileName:         loaded.Meta.Name,
		Config:              loaded.Config,
		SkipLocalListeners:  mode == core.ModeTUN,
		AllowExternalListen: loaded.Meta.ModeDefaults.AllowExternalListen,
		Hooks:               hooks,
		SystemProxy:         &guiProxyHook{b: b},
		TunHook:             tunHook,
	})
}

func (b *LiveBackend) StopSession(ctx context.Context) error {
	err := b.engine.Stop(ctx)
	var re *core.RestoreError
	if errors.As(err, &re) && re.RecoveryPending {
		b.mu.Lock()
		b.restorePending = true
		b.mu.Unlock()
	}
	return err
}

func (b *LiveBackend) Snapshot() core.Snapshot {
	return b.engine.Snapshot()
}

func (b *LiveBackend) Subscribe() (<-chan core.Event, func()) {
	return b.engine.Subscribe()
}

func (b *LiveBackend) ProbeServer(ctx context.Context, profileID string, serverIndex int) (core.ProbeResult, error) {
	b.mu.Lock()
	st := b.store
	b.mu.Unlock()
	if st == nil {
		return core.ProbeResult{}, profiles.ErrProfileNotFound
	}
	loaded, err := st.Load(profileID)
	if err != nil {
		return core.ProbeResult{}, err
	}
	return b.engine.Probe(ctx, loaded.Config, serverIndex, core.SocketHooks{})
}

func (b *LiveBackend) DiagnoseServer(ctx context.Context, profileID string, serverIndex int, onStep func(step, total int, label string)) (core.DiagnoseResult, error) {
	b.mu.Lock()
	st := b.store
	b.mu.Unlock()
	if st == nil {
		return core.DiagnoseResult{}, profiles.ErrProfileNotFound
	}
	loaded, err := st.Load(profileID)
	if err != nil {
		return core.DiagnoseResult{}, err
	}
	if onStep != nil {
		onStep(1, 4, "handshake")
	}
	stepIdx := 1
	progress := func(line string) {
		if onStep == nil {
			return
		}
		lower := strings.ToLower(line)
		switch {
		case strings.Contains(lower, "handshake") && stepIdx < 2:
			stepIdx = 2
			onStep(2, 4, "handshake")
		case (strings.Contains(lower, "download") || strings.Contains(lower, "throughput") || strings.Contains(lower, "stream")) && stepIdx < 3:
			stepIdx = 3
			onStep(3, 4, "transfer")
		case strings.Contains(lower, "udp") && stepIdx < 4:
			stepIdx = 4
			onStep(4, 4, "udp")
		}
	}
	res, err := b.engine.Diagnose(ctx, loaded.Config, serverIndex, core.SocketHooks{}, progress)
	if onStep != nil && ctx.Err() == nil {
		onStep(4, 4, "complete")
	}
	return res, err
}

func (b *LiveBackend) Close() error {
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return b.StopSession(sctx)
}
