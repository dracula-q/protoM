package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"protom/core"
	"protom/internal/balance"
	"protom/internal/config"
	"protom/internal/mux"
	"protom/internal/platform"
	"protom/internal/profiles"
	"protom/internal/tunnel"
)

const (
	stopTimeoutDefault = 10 * time.Second
	ipcCallTimeout     = 15 * time.Second
)

func collectProfileSecrets(cfg *config.Client) []string {
	if cfg == nil || cfg.SOCKS5Auth == nil {
		return nil
	}
	var out []string
	if cfg.SOCKS5Auth.Password != "" {
		out = append(out, cfg.SOCKS5Auth.Password)
	}
	return out
}

func redactSnapshot(snap core.Snapshot, extraSecrets ...string) core.Snapshot {
	snap.ProfileName = profiles.SanitizeWithSecrets(snap.ProfileName, extraSecrets...)
	snap.LastError = profiles.SanitizeWithSecrets(snap.LastError, extraSecrets...)
	if len(snap.Servers) > 0 {
		cp := make([]core.ServerSnapshot, len(snap.Servers))
		for i, s := range snap.Servers {
			s.Name = profiles.SanitizeWithSecrets(s.Name, extraSecrets...)
			s.Address = profiles.SanitizeWithSecrets(s.Address, extraSecrets...)
			cp[i] = s
		}
		snap.Servers = cp
	}
	return snap
}

type desktopProxyHook struct {
	mgr    *platform.ProxyManager
	notice func(string)
}

func (h *desktopProxyHook) Apply(_ context.Context, httpAddr, socksAddr string) error {
	target, err := platform.ManualProxyState(httpAddr, socksAddr, platform.DefaultProxyBypass)
	if err != nil {
		return err
	}
	return h.mgr.Apply(target)
}

func (h *desktopProxyHook) Restore(_ context.Context) error {
	err := h.mgr.Restore()
	if errors.Is(err, platform.ErrProxyConflict) {
		// User changed OS proxy settings externally while protoM was active;
		// ProxyManager preserved the user's newer choice and removed the journal.
		if h.notice != nil {
			h.notice("system proxy modified externally; preserved user settings")
		}
		return nil
	}
	return err
}

type desktopTunOptions struct {
	Name       string
	CIDR       string
	DNS        string
	WintunPath string
	IPv6Policy tunnel.IPv6Policy
	OpenTun    func(platform.TunConfig) (platform.TunDevice, error)
	Notice     func(string)
	BypassIPs  []netip.Addr
}

type desktopTunHook struct {
	opts desktopTunOptions
}

func normalizeWintunDir(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(filepath.Base(abs), "wintun.dll") {
		return filepath.Dir(abs), nil
	}
	fi, err := os.Stat(abs)
	if err == nil && !fi.IsDir() {
		return filepath.Dir(abs), nil
	}
	return abs, nil
}

func buildTunConfig(opts desktopTunOptions) (platform.TunConfig, netip.Addr, error) {
	cfg := platform.DefaultTunConfig()
	if strings.TrimSpace(opts.Name) != "" {
		cfg.Name = strings.TrimSpace(opts.Name)
	}
	if strings.TrimSpace(opts.CIDR) != "" {
		cfg.IPv4CIDR = strings.TrimSpace(opts.CIDR)
	}
	dnsStr := strings.TrimSpace(opts.DNS)
	if dnsStr == "" {
		dnsStr = platform.DefaultTunDNSIP
	}
	dnsAddr, err := netip.ParseAddr(dnsStr)
	if err != nil {
		return platform.TunConfig{}, netip.Addr{}, fmt.Errorf("invalid --tun-dns IP %q: %w", dnsStr, err)
	}
	cfg.DNSServers = []string{dnsAddr.String()}
	cfg.BypassIPs = opts.BypassIPs

	if strings.TrimSpace(opts.WintunPath) != "" {
		dir, err := normalizeWintunDir(opts.WintunPath)
		if err != nil {
			return platform.TunConfig{}, netip.Addr{}, err
		}
		cfg.WintunDLLDir = dir
	}
	return cfg, dnsAddr, nil
}

func resolveServerBypassIPs(ctx context.Context, servers []config.Link) ([]netip.Addr, map[string]net.IP) {
	var bypass []netip.Addr
	seen := make(map[netip.Addr]bool)
	cache := make(map[string]net.IP)

	addHostPort := func(hp string) {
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
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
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
		addHostPort(s.Server)
		for _, v := range s.Via {
			addHostPort(v)
		}
	}
	return bypass, cache
}

type countingTunDevice struct {
	platform.TunDevice
	onPayload func(tx, rx int64)
}

func (d *countingTunDevice) ReadPacket(buf []byte) (int, error) {
	n, err := d.TunDevice.ReadPacket(buf)
	if n > 0 && d.onPayload != nil {
		d.onPayload(int64(n), 0)
	}
	return n, err
}

func (d *countingTunDevice) WritePacket(pkt []byte) (int, error) {
	n, err := d.TunDevice.WritePacket(pkt)
	if n > 0 && d.onPayload != nil {
		d.onPayload(0, int64(n))
	}
	return n, err
}

type observingTunDialer struct {
	bal   *balance.Balancer
	onErr func(error)
}

func (d *observingTunDialer) Open(a mux.Addr, first []byte) (*mux.Stream, error) {
	st, err := d.bal.Open(a, first)
	if err != nil && d.onErr != nil {
		d.onErr(err)
	}
	return st, err
}

func (d *observingTunDialer) DialUDP(recv func(src mux.Addr, payload []byte)) (balance.Datagrams, error) {
	dg, err := d.bal.DialUDP(recv)
	if err != nil && d.onErr != nil {
		d.onErr(err)
	}
	return dg, err
}

func (h *desktopTunHook) Start(ctx context.Context, req core.TunStartRequest) (core.TunSession, error) {
	// 1. Validate strict domain pins BEFORE touching OS routes/DNS.
	if err := tunnel.ValidateTunnelPolicy(req.Config, req.Servers); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 2. Build and preflight TUN configuration BEFORE opening TUN or changing routes/DNS.
	tunCfg, dnsAddr, err := buildTunConfig(h.opts)
	if err != nil {
		return nil, err
	}
	if err := tunCfg.Validate(); err != nil {
		return nil, err
	}
	if err := platform.PreflightTun(tunCfg); err != nil {
		return nil, err
	}

	opener := h.opts.OpenTun
	if opener == nil {
		opener = platform.OpenTun
	}
	dev, err := opener(tunCfg)
	if err != nil {
		return nil, err
	}

	wrappedDev := &countingTunDevice{
		TunDevice: dev,
		onPayload: req.OnPayload,
	}
	dialer := &observingTunDialer{
		bal:   req.Balancer,
		onErr: req.OnServerErr,
	}

	st, err := tunnel.New(wrappedDev, dialer, tunnel.Config{
		MTU:         dev.MTU(),
		BlockQUIC:   req.Config.QUICBlocked(),
		IPv6Policy:  h.opts.IPv6Policy,
		DNSAddr:     dnsAddr,
		UpstreamDNS: "1.1.1.1:53",
		Notice:      h.opts.Notice,
	})
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	return st, nil
}

func (r *appRunner) cmdStart(ctx context.Context, args []string) int {
	fs := newFlagSet("start")
	profileID := fs.String("profile", "", "stored profile ID to start")
	modeStr := fs.String("mode", string(core.ModeLocal), "session mode: local | system-proxy | tun")
	stateDirFlag := fs.String("state-dir", "", "state directory")
	ipcPath := fs.String("ipc-path", "", "local IPC socket / named pipe path")
	wintunDLL := fs.String("wintun-dll", "", "trusted absolute directory or path to wintun.dll (Windows)")
	tunName := fs.String("tun-name", platform.DefaultTunName, "TUN interface name")
	tunCIDR := fs.String("tun-cidr", platform.DefaultTunIPv4CIDR, "TUN IPv4 CIDR")
	tunDNS := fs.String("tun-dns", platform.DefaultTunDNSIP, "virtual DNS IP inside TUN")
	ipv6Str := fs.String("ipv6", string(tunnel.IPv6Block), "TUN IPv6 policy: block | tunnel")
	allowExternal := fs.Bool("allow-external", false, "allow non-loopback local proxy listen addresses")
	memoryOnly := fs.Bool("memory-only", false, "load profile from volatile in-memory store")

	if err := fs.Parse(args); err != nil {
		r.logf("error: start flags: %s", profiles.RedactError(err))
		return 2
	}
	if fs.NArg() > 0 {
		r.logf("error: unexpected positional arguments for start")
		return 2
	}
	if strings.TrimSpace(*profileID) == "" {
		r.logf("error: start requires --profile ID")
		return 2
	}

	mode := core.Mode(strings.TrimSpace(*modeStr))
	switch mode {
	case core.ModeLocal, core.ModeSystemProxy, core.ModeTUN:
	default:
		r.logf("error: invalid --mode %q (must be local, system-proxy, or tun)", *modeStr)
		return 2
	}

	ipv6Policy := tunnel.IPv6Policy(strings.TrimSpace(*ipv6Str))
	switch ipv6Policy {
	case tunnel.IPv6Block, tunnel.IPv6Tunnel:
	default:
		r.logf("error: invalid --ipv6 %q (must be block or tunnel)", *ipv6Str)
		return 2
	}

	// Determine state directory for crash-recovery proxy journaling and profile loading.
	stateDir, stateErr := resolveStateDir(*stateDirFlag)
	if stateErr != nil {
		if !*memoryOnly {
			r.logf("error: %s", profiles.RedactError(stateErr))
			return 1
		}
		stateDir = filepath.Join(os.TempDir(), fmt.Sprintf("protom-state-%d", os.Getpid()))
	}

	proxyMgr, err := platform.NewProxyManager(stateDir, r.proxyDriver)
	if err != nil {
		r.logf("error: init proxy manager: %s", profiles.RedactError(err))
		return 1
	}
	// Recover any crashed prior session's OS proxy settings safely on startup.
	if recErr := proxyMgr.RecoverStale(); recErr != nil &&
		!errors.Is(recErr, platform.ErrUnsupported) &&
		!errors.Is(recErr, platform.ErrProxyConflict) {
		r.logf("warning: stale system proxy recovery incomplete: %s", profiles.RedactError(recErr))
	}

	store, _, err := r.openStore(*stateDirFlag, *memoryOnly)
	if err != nil {
		r.logf("error: %s", profiles.RedactError(err))
		return 1
	}
	loaded, err := store.Load(strings.TrimSpace(*profileID))
	if err != nil {
		r.logf("error: load profile: %s", profiles.RedactError(err))
		return 1
	}
	extraSecrets := collectProfileSecrets(loaded.Config)

	engine := core.NewEngine()
	var (
		stopOnce sync.Once
		stopErr  error
		exitOnce sync.Once
		exitCh   = make(chan struct{})
	)
	triggerExit := func() {
		exitOnce.Do(func() { close(exitCh) })
	}
	stopEngine := func() error {
		stopOnce.Do(func() {
			sctx, cancel := context.WithTimeout(context.Background(), stopTimeoutDefault)
			defer cancel()
			stopErr = engine.Stop(sctx)
		})
		return stopErr
	}

	// Bind local control IPC BEFORE mutating OS proxy/routes so duplicate owners fail fast.
	ipcSrv, err := platform.NewIPCServer(*ipcPath, func(_ context.Context, _ platform.IPCPeer, req platform.IPCRequest) (any, error) {
		switch req.Op {
		case platform.IPCOpPing:
			return map[string]any{"pong": true, "pid": os.Getpid()}, nil
		case platform.IPCOpStatus:
			return redactSnapshot(engine.Snapshot(), extraSecrets...), nil
		case platform.IPCOpStop:
			err := stopEngine()
			// Schedule exit slightly after handler returns so IPCServer writes the
			// clean JSON acknowledgement before closing the socket.
			time.AfterFunc(5*time.Millisecond, triggerExit)
			if err != nil {
				return nil, errors.New(profiles.SanitizeWithSecrets(err.Error(), extraSecrets...))
			}
			return map[string]any{"stopped": true}, nil
		default:
			return nil, platform.ErrIPCUnknownOp
		}
	})
	if err != nil {
		r.logf("error: bind local control IPC: %s", profiles.RedactError(err))
		return 1
	}
	defer ipcSrv.Close()

	ipcServeErr := make(chan error, 1)
	go func() {
		ipcServeErr <- ipcSrv.Serve()
	}()

	notice := func(msg string) {
		r.logf("notice: %s", profiles.SanitizeWithSecrets(msg, extraSecrets...))
	}

	var hooks core.SocketHooks
	var tunHook core.TunHook
	if mode == core.ModeTUN {
		// Pre-resolve node and via addresses BEFORE switching routes/DNS so service
		// sockets bypass TUN and never loop into tunnel DNS.
		bypassIPs, ipCache := resolveServerBypassIPs(ctx, loaded.Servers)
		if len(ipCache) > 0 {
			hooks.ResolveIP = func(rctx context.Context, host string) (net.IP, error) {
				key := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]"))
				if ip, ok := ipCache[key]; ok {
					cp := make(net.IP, len(ip))
					copy(cp, ip)
					return cp, nil
				}
				addrs, lerr := net.DefaultResolver.LookupIP(rctx, "ip", host)
				if lerr != nil || len(addrs) == 0 {
					if lerr != nil {
						return nil, lerr
					}
					return nil, fmt.Errorf("no IP addresses for host")
				}
				return addrs[0], nil
			}
		}
		tunHook = &desktopTunHook{
			opts: desktopTunOptions{
				Name:       *tunName,
				CIDR:       *tunCIDR,
				DNS:        *tunDNS,
				WintunPath: *wintunDLL,
				IPv6Policy: ipv6Policy,
				OpenTun:    r.tunOpener(),
				Notice:     notice,
				BypassIPs:  bypassIPs,
			},
		}
	}

	sigCtx, sigStop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	startReq := core.StartRequest{
		Mode:                mode,
		ProfileID:           loaded.Meta.ID,
		ProfileName:         loaded.Meta.Name,
		Config:              loaded.Config,
		SkipLocalListeners:  mode == core.ModeTUN,
		AllowExternalListen: *allowExternal || loaded.Meta.ModeDefaults.AllowExternalListen,
		Hooks:               hooks,
		SystemProxy:         &desktopProxyHook{mgr: proxyMgr, notice: notice},
		TunHook:             tunHook,
		Notice:              notice,
	}

	sid, err := engine.Start(sigCtx, startReq)
	if err != nil {
		r.logf("error: start session: %s", profiles.SanitizeWithSecrets(err.Error(), extraSecrets...))
		return 1
	}

	snap := redactSnapshot(engine.Snapshot(), extraSecrets...)
	r.logf("session %d running (mode=%s socks5=%s http=%s ipc=%s)",
		sid, snap.Mode, snap.SOCKS5Addr, snap.HTTPAddr, ipcSrv.Endpoint())
	if r.onIPCReady != nil {
		r.onIPCReady(ipcSrv.Endpoint())
	}

	select {
	case <-sigCtx.Done():
	case <-exitCh:
	case serr := <-ipcServeErr:
		if serr != nil {
			r.logf("error: control IPC server: %s", profiles.RedactError(serr))
		}
	}

	finalErr := stopEngine()
	finalSnap := redactSnapshot(engine.Snapshot(), extraSecrets...)
	if finalErr != nil {
		r.logf("session %d stopped with error (state=%s): %s",
			sid, finalSnap.State, profiles.SanitizeWithSecrets(finalErr.Error(), extraSecrets...))
		return 1
	}
	r.logf("session %d stopped cleanly (state=%s)", sid, finalSnap.State)
	return 0
}

func (r *appRunner) cmdStatus(ctx context.Context, args []string) int {
	fs := newFlagSet("status")
	ipcPath := fs.String("ipc-path", "", "local IPC socket / named pipe path")
	if err := fs.Parse(args); err != nil {
		r.logf("error: status flags: %s", profiles.RedactError(err))
		return 2
	}
	if fs.NArg() > 0 {
		r.logf("error: unexpected positional arguments for status")
		return 2
	}

	cctx, cancel := context.WithTimeout(ctx, ipcCallTimeout)
	defer cancel()

	resp, err := platform.CallIPC(cctx, *ipcPath, platform.IPCRequest{
		ID: "status",
		Op: platform.IPCOpStatus,
	})
	if err != nil {
		r.logf("error: IPC status: %s", profiles.RedactError(err))
		return 1
	}
	if !resp.OK {
		r.logf("error: IPC status rejected: %s", profiles.SanitizeText(resp.Error))
		return 1
	}

	var snap core.Snapshot
	if err := json.Unmarshal(resp.Result, &snap); err != nil {
		_, _ = fmt.Fprintln(r.stdout, prettyCompactJSON(resp.Result))
		return 0
	}
	if err := r.writeJSON(redactSnapshot(snap)); err != nil {
		r.logf("error: %s", profiles.RedactError(err))
		return 1
	}
	return 0
}

func (r *appRunner) cmdStop(ctx context.Context, args []string) int {
	fs := newFlagSet("stop")
	ipcPath := fs.String("ipc-path", "", "local IPC socket / named pipe path")
	if err := fs.Parse(args); err != nil {
		r.logf("error: stop flags: %s", profiles.RedactError(err))
		return 2
	}
	if fs.NArg() > 0 {
		r.logf("error: unexpected positional arguments for stop")
		return 2
	}

	cctx, cancel := context.WithTimeout(ctx, ipcCallTimeout)
	defer cancel()

	resp, err := platform.CallIPC(cctx, *ipcPath, platform.IPCRequest{
		ID: "stop",
		Op: platform.IPCOpStop,
	})
	if err != nil {
		r.logf("error: IPC stop: %s", profiles.RedactError(err))
		return 1
	}
	if !resp.OK {
		r.logf("error: IPC stop failed: %s", profiles.SanitizeText(resp.Error))
		return 1
	}
	if len(resp.Result) > 0 {
		_, _ = fmt.Fprintln(r.stdout, prettyCompactJSON(resp.Result))
	} else {
		_ = r.writeJSON(map[string]any{"stopped": true})
	}
	return 0
}

func (r *appRunner) cmdProbe(ctx context.Context, args []string) int {
	fs := newFlagSet("probe")
	profileID := fs.String("profile", "", "stored profile ID")
	serverIdx := fs.Int("server", 0, "0-based server index")
	timeout := fs.Duration("timeout", 10*time.Second, "probe timeout")
	stateDir := fs.String("state-dir", "", "state directory")
	memoryOnly := fs.Bool("memory-only", false, "load profile from volatile in-memory store")

	if err := fs.Parse(args); err != nil {
		r.logf("error: probe flags: %s", profiles.RedactError(err))
		return 2
	}
	if fs.NArg() > 0 {
		r.logf("error: unexpected positional arguments for probe")
		return 2
	}
	if strings.TrimSpace(*profileID) == "" {
		r.logf("error: probe requires --profile ID")
		return 2
	}

	store, _, err := r.openStore(*stateDir, *memoryOnly)
	if err != nil {
		r.logf("error: %s", profiles.RedactError(err))
		return 1
	}
	loaded, err := store.Load(strings.TrimSpace(*profileID))
	if err != nil {
		r.logf("error: load profile: %s", profiles.RedactError(err))
		return 1
	}
	extraSecrets := collectProfileSecrets(loaded.Config)

	pctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	res, err := core.Probe(pctx, loaded.Config, *serverIdx, core.SocketHooks{})
	res.ServerName = profiles.SanitizeWithSecrets(res.ServerName, extraSecrets...)
	res.Error = profiles.SanitizeWithSecrets(res.Error, extraSecrets...)
	_ = r.writeJSON(res)
	if err != nil || !res.Reachable {
		return 1
	}
	return 0
}

func (r *appRunner) cmdDiagnose(ctx context.Context, args []string) int {
	fs := newFlagSet("diagnose")
	profileID := fs.String("profile", "", "stored profile ID")
	serverIdx := fs.Int("server", 0, "0-based server index")
	stateDir := fs.String("state-dir", "", "state directory")
	memoryOnly := fs.Bool("memory-only", false, "load profile from volatile in-memory store")

	if err := fs.Parse(args); err != nil {
		r.logf("error: diagnose flags: %s", profiles.RedactError(err))
		return 2
	}
	if fs.NArg() > 0 {
		r.logf("error: unexpected positional arguments for diagnose")
		return 2
	}
	if strings.TrimSpace(*profileID) == "" {
		r.logf("error: diagnose requires --profile ID")
		return 2
	}

	store, _, err := r.openStore(*stateDir, *memoryOnly)
	if err != nil {
		r.logf("error: %s", profiles.RedactError(err))
		return 1
	}
	loaded, err := store.Load(strings.TrimSpace(*profileID))
	if err != nil {
		r.logf("error: load profile: %s", profiles.RedactError(err))
		return 1
	}
	extraSecrets := collectProfileSecrets(loaded.Config)

	sigCtx, sigStop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	res, err := core.Diagnose(sigCtx, loaded.Config, *serverIdx, core.SocketHooks{}, nil)
	res.ServerName = profiles.SanitizeWithSecrets(res.ServerName, extraSecrets...)
	res.Report = profiles.SanitizeWithSecrets(res.Report, extraSecrets...)
	res.Error = profiles.SanitizeWithSecrets(res.Error, extraSecrets...)
	if strings.TrimSpace(res.Report) != "" {
		_, _ = fmt.Fprintln(r.stdout, strings.TrimRight(res.Report, "\n"))
	} else {
		_ = r.writeJSON(res)
	}
	if err != nil || !res.Connected {
		return 1
	}
	return 0
}

// helperTunUpParams defines the strict allowlisted JSON schema accepted by
// helper `tun.up`. Any unknown field (such as profile keys, links, or commands)
// is rejected immediately.
type helperTunUpParams struct {
	Name         string   `json:"name,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
	IPv4CIDR     string   `json:"ipv4_cidr,omitempty"`
	IPv6CIDR     string   `json:"ipv6_cidr,omitempty"`
	DNSServers   []string `json:"dns_servers,omitempty"`
	BypassIPs    []string `json:"bypass_ips,omitempty"`
	RouteDefault *bool    `json:"route_default,omitempty"`
	WintunDLLDir string   `json:"wintun_dll_dir,omitempty"`
	WintunSHA256 string   `json:"wintun_sha256,omitempty"`
}

type helperTunStatus struct {
	Active   bool   `json:"active"`
	Name     string `json:"name,omitempty"`
	MTU      int    `json:"mtu,omitempty"`
	IPv4CIDR string `json:"ipv4_cidr,omitempty"`
}

type tunHelperState struct {
	mu     sync.Mutex
	dev    platform.TunDevice
	cfg    platform.TunConfig
	opener func(platform.TunConfig) (platform.TunDevice, error)
}

func (h *tunHelperState) handle(req platform.IPCRequest) (any, error) {
	switch req.Op {
	case platform.IPCOpTunUp:
		return h.tunUp(req.Params)
	case platform.IPCOpTunDown:
		return h.tunDown()
	case platform.IPCOpTunStatus:
		return h.tunStatus(), nil
	default:
		// Minimal privileged helper strictly forbids all operations outside
		// tun.up, tun.down, and tun.status.
		return nil, fmt.Errorf("%w: %q", platform.ErrIPCUnknownOp, req.Op)
	}
}

func (h *tunHelperState) tunUp(rawParams json.RawMessage) (any, error) {
	var p helperTunUpParams
	if len(bytes.TrimSpace(rawParams)) > 0 {
		if looksLikeSecretArg(string(rawParams)) {
			return nil, errors.New("helper refuses secret or link material in tun.up parameters")
		}
		dec := json.NewDecoder(bytes.NewReader(rawParams))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("invalid tun.up parameters: %s", profiles.RedactError(err))
		}
		if dec.More() {
			return nil, errors.New("unexpected trailing JSON in tun.up parameters")
		}
	}

	cfg := platform.DefaultTunConfig()
	if strings.TrimSpace(p.Name) != "" {
		cfg.Name = strings.TrimSpace(p.Name)
	}
	if p.MTU != 0 {
		cfg.MTU = p.MTU
	}
	if strings.TrimSpace(p.IPv4CIDR) != "" {
		cfg.IPv4CIDR = strings.TrimSpace(p.IPv4CIDR)
	}
	if strings.TrimSpace(p.IPv6CIDR) != "" {
		cfg.IPv6CIDR = strings.TrimSpace(p.IPv6CIDR)
	}
	if len(p.DNSServers) > 0 {
		cfg.DNSServers = p.DNSServers
	}
	if p.RouteDefault != nil {
		cfg.RouteDefault = *p.RouteDefault
	}
	cfg.WintunDLLDir = strings.TrimSpace(p.WintunDLLDir)
	cfg.WintunSHA256 = strings.TrimSpace(p.WintunSHA256)

	for _, s := range p.BypassIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("invalid bypass_ips entry %q", profiles.SanitizeText(s))
		}
		cfg.BypassIPs = append(cfg.BypassIPs, ip)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev != nil {
		return nil, errors.New("helper TUN device is already active")
	}
	if err := platform.PreflightTun(cfg); err != nil {
		return nil, err
	}
	dev, err := h.opener(cfg)
	if err != nil {
		return nil, err
	}
	h.dev = dev
	h.cfg = cfg
	return helperTunStatus{
		Active:   true,
		Name:     dev.Name(),
		MTU:      dev.MTU(),
		IPv4CIDR: cfg.IPv4CIDR,
	}, nil
}

func (h *tunHelperState) tunDown() (any, error) {
	h.mu.Lock()
	dev := h.dev
	h.dev = nil
	h.cfg = platform.TunConfig{}
	h.mu.Unlock()

	if dev != nil {
		if err := dev.Close(); err != nil {
			return nil, err
		}
	}
	return helperTunStatus{Active: false}, nil
}

func (h *tunHelperState) tunStatus() helperTunStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dev == nil {
		return helperTunStatus{Active: false}
	}
	return helperTunStatus{
		Active:   true,
		Name:     h.dev.Name(),
		MTU:      h.dev.MTU(),
		IPv4CIDR: h.cfg.IPv4CIDR,
	}
}

func (r *appRunner) cmdHelper(ctx context.Context, args []string) int {
	fs := newFlagSet("helper")
	ipcPath := fs.String("ipc-path", "", "local IPC socket / named pipe path for TUN helper")
	if err := fs.Parse(args); err != nil {
		r.logf("error: helper flags: %s", profiles.RedactError(err))
		return 2
	}
	if fs.NArg() > 0 {
		r.logf("error: unexpected positional arguments for helper")
		return 2
	}

	endpoint := strings.TrimSpace(*ipcPath)
	if endpoint == "" {
		var err error
		endpoint, err = platform.DefaultIPCEndpoint("helper")
		if err != nil {
			r.logf("error: resolve helper IPC path: %s", profiles.RedactError(err))
			return 1
		}
	}

	state := &tunHelperState{opener: r.tunOpener()}
	defer func() {
		_, _ = state.tunDown()
	}()

	srv, err := platform.NewIPCServer(endpoint, func(_ context.Context, _ platform.IPCPeer, req platform.IPCRequest) (any, error) {
		return state.handle(req)
	})
	if err != nil {
		r.logf("error: bind helper IPC: %s", profiles.RedactError(err))
		return 1
	}
	defer srv.Close()

	r.logf("tun helper listening on %s", srv.Endpoint())
	if r.onIPCReady != nil {
		r.onIPCReady(srv.Endpoint())
	}

	sigCtx, sigStop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer sigStop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve()
	}()

	select {
	case <-sigCtx.Done():
		return 0
	case err := <-errCh:
		if err != nil {
			r.logf("error: helper IPC serve: %s", profiles.RedactError(err))
			return 1
		}
		return 0
	}
}
