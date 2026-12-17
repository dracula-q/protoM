// Package mobile provides a narrow, gobind-safe Go facade over protoM's core
// engine, profile store, and userspace TUN stack for Android (via gomobile bind).
//
// Exported signatures strictly use gobind-supported primitive types (string,
// int32, int64, bool, []byte, error) and simple interfaces so Kotlin owns Android
// VpnService/Keystore lifecycle while Go owns packet processing and protocol state.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"protom/core"
	"protom/internal/platform"
	"protom/internal/profiles"
	"protom/internal/tunnel"
)

const (
	// VersionString is the client library version reported in diagnostics/snapshots.
	VersionString = "1.0.0"

	// SchemaVersion is the JSON schema version for mobile events and snapshots.
	SchemaVersion = 1

	defaultAndroidMTU         = 1500
	defaultAndroidDNS         = "198.18.0.2"
	defaultUpstreamDNS        = "1.1.1.1:53"
	defaultNetworkMinInterval = 1500 * time.Millisecond
	defaultStopTimeout        = 8 * time.Second
	defaultProbeTimeout       = 10 * time.Second
	defaultDiagnoseTimeout    = 45 * time.Second
)

// Version returns the protoM mobile library version string.
func Version() string {
	return VersionString
}

// PlatformBridge supplies Android VpnService socket protection and physical
// network DNS resolution callbacks to Go.
type PlatformBridge interface {
	// ProtectFD calls VpnService.protect(fd) BEFORE TCP connect or UDP send.
	// Returning false rejects and immediately closes the outbound socket.
	ProtectFD(fd int32) bool

	// ResolveHost resolves a server/entry hostname over the active underlying
	// physical network, returning a single IP or comma-separated IP literals.
	// Returning an empty string or error cleanly falls back to default resolution.
	ResolveHost(host string) (string, error)
}

// SecretBridge bridges per-profile 32-byte encryption keys into Android Keystore.
type SecretBridge interface {
	Get(ref string) ([]byte, error)
	Set(ref string, data []byte) error
	Delete(ref string) error
	Persistent() bool
}

// EventListener receives versioned JSON lifecycle/health events on state changes.
// Schema: {"version":1,"session":42,"state":"running","server":"unknown","error":""}
type EventListener interface {
	OnEvent(eventJSON string)
}

// ProgressListener optionally receives sanitized progress lines during Diagnose.
type ProgressListener interface {
	OnProgress(step int32, total int32, label string)
}

type secretBridgeAdapter struct {
	bridge SecretBridge
}

func (a *secretBridgeAdapter) Get(ref string) ([]byte, error) {
	b, err := a.bridge.Get(ref)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, profiles.ErrSecretNotFound
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp, nil
}

func (a *secretBridgeAdapter) Set(ref string, secret []byte) error {
	cp := make([]byte, len(secret))
	copy(cp, secret)
	defer clear(cp)
	return a.bridge.Set(ref, cp)
}

func (a *secretBridgeAdapter) Delete(ref string) error {
	return a.bridge.Delete(ref)
}

func (a *secretBridgeAdapter) Name() string {
	if a.bridge.Persistent() {
		return "keystore"
	}
	return "memory"
}

func (a *secretBridgeAdapter) Persistent() bool {
	return a.bridge.Persistent()
}

// Controller is the single gobind-exported entry point owning protoM's profile
// store, core.Engine, active Android TUN session, and network-change handling.
type Controller struct {
	dataDir  string
	bridge   PlatformBridge
	listener EventListener
	engine   *core.Engine

	storeMu sync.RWMutex
	store   *profiles.Store

	mu             sync.Mutex
	closed         bool
	activeTracker  *socketTracker
	activeMTU      int32
	activeDNS      string
	activeIPv6     string
	lastNetChange  time.Time
	netMinInterval time.Duration
	netChangeCount int64
	lastSnap       mobileSnapshot

	diagMu     sync.Mutex
	diagCancel context.CancelFunc

	unsubEvents func()
	quitCh      chan struct{}
	eventDone   chan struct{}
	closeOnce   sync.Once
}

// NewController initializes a Controller backed by dataDir and the supplied
// SecretBridge, PlatformBridge, and EventListener. If secrets is nil or not
// persistent, the controller explicitly starts in volatile memory-only mode
// (never writing plaintext secrets to disk) and surfaces that state in SnapshotJSON.
func NewController(dataDir string, secrets SecretBridge, bridge PlatformBridge, listener EventListener) (*Controller, error) {
	store, err := openProfileStore(dataDir, secrets)
	if err != nil {
		return nil, errors.New(profiles.RedactError(err))
	}

	eng := core.NewEngine()
	evCh, unsub := eng.Subscribe()

	c := &Controller{
		dataDir:        dataDir,
		bridge:         bridge,
		listener:       listener,
		engine:         eng,
		store:          store,
		netMinInterval: defaultNetworkMinInterval,
		unsubEvents:    unsub,
		quitCh:         make(chan struct{}),
		eventDone:      make(chan struct{}),
	}

	go c.forwardEvents(evCh)
	return c, nil
}

func openProfileStore(dataDir string, secrets SecretBridge) (*profiles.Store, error) {
	var backend profiles.SecretBackend
	allowInMem := false
	if secrets == nil || !secrets.Persistent() {
		backend = profiles.NewMemorySecretBackend()
		allowInMem = true
	} else {
		backend = &secretBridgeAdapter{bridge: secrets}
	}
	return profiles.OpenStore(profiles.StoreOptions{
		Dir:               dataDir,
		Backend:           backend,
		AllowInMemoryOnly: allowInMem,
	})
}

// RebindSecrets switches the profile store to a new SecretBridge (for example,
// when retrying Android Keystore after a memory-only fallback). Fails if a
// session is currently active.
func (c *Controller) RebindSecrets(secrets SecretBridge) error {
	if c == nil {
		return errors.New("mobile: nil controller")
	}
	snap := c.engine.Snapshot()
	if snap.State != core.StateIdle && snap.State != core.StateFailed {
		return errors.New("mobile: stop active VPN session before rebinding storage")
	}
	store, err := openProfileStore(c.dataDir, secrets)
	if err != nil {
		return errors.New(profiles.RedactError(err))
	}
	c.storeMu.Lock()
	c.store = store
	c.storeMu.Unlock()
	return nil
}

// InMemoryOnly reports whether profiles are currently kept in memory only.
func (c *Controller) InMemoryOnly() bool {
	if c == nil {
		return true
	}
	c.storeMu.RLock()
	defer c.storeMu.RUnlock()
	return c.store.InMemoryOnly()
}

// StorageMode returns the active storage backend name ("keystore" or "memory").
func (c *Controller) StorageMode() string {
	if c == nil {
		return "memory"
	}
	c.storeMu.RLock()
	defer c.storeMu.RUnlock()
	return c.store.BackendName()
}

type mobileEvent struct {
	Version int    `json:"version"`
	Session int64  `json:"session"`
	State   string `json:"state"`
	Server  string `json:"server"`
	Error   string `json:"error"`
}

func (c *Controller) forwardEvents(ch <-chan core.Event) {
	defer close(c.eventDone)
	for {
		select {
		case <-c.quitCh:
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			c.dispatchEvent(ev)
		}
	}
}

func (c *Controller) dispatchEvent(ev core.Event) {
	if c.listener == nil {
		return
	}
	me := mobileEvent{
		Version: SchemaVersion,
		Session: int64(ev.SessionID),
		State:   string(ev.State),
		Server:  string(ev.ServerState),
		Error:   profiles.SanitizeText(ev.Error),
	}
	b, err := json.Marshal(me)
	if err != nil {
		return
	}
	c.listener.OnEvent(string(b))
}

// ValidateProfile validates raw profile bytes (single protom:// link,
// multi-line links, or client JSON) purely in memory and returns JSON
// ValidationResult with zero secrets.
func (c *Controller) ValidateProfile(raw []byte) string {
	return c.ValidateProfileWithOptions(raw, false)
}

// ValidateProfileWithOptions validates raw profile bytes in memory with an
// explicit opt-in flag for non-loopback proxy listen addresses.
func (c *Controller) ValidateProfileWithOptions(raw []byte, allowExternal bool) string {
	res := core.Validate(raw, core.ValidateOptions{
		DefaultSOCKS5:       profiles.DefaultSOCKS5Listen,
		AllowEmptySOCKS5:    true,
		AllowExternalListen: allowExternal,
	})
	return mustMarshalJSON(res)
}

type profileItem struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	ServerCount         int      `json:"server_count"`
	ServerNames         []string `json:"server_names"`
	BalanceMode         string   `json:"balance_mode"`
	HasAuth             bool     `json:"has_auth"`
	AllowExternalListen bool     `json:"allow_external_listen"`
	CreatedAt           string   `json:"created_at"`
	UpdatedAt           string   `json:"updated_at"`
}

type importResult struct {
	OK      bool         `json:"ok"`
	Profile *profileItem `json:"profile,omitempty"`
	Code    string       `json:"code,omitempty"`
	Field   string       `json:"field,omitempty"`
	Error   string       `json:"error,omitempty"`
}

func toProfileItem(meta profiles.ProfileMeta) profileItem {
	balMode := meta.ModeDefaults.DefaultMode
	if balMode == "" {
		balMode = "site"
	}
	names := make([]string, len(meta.ServerNames))
	for i, n := range meta.ServerNames {
		names[i] = profiles.SanitizeText(n)
	}
	return profileItem{
		ID:                  meta.ID,
		Name:                profiles.SanitizeText(meta.Name),
		ServerCount:         meta.ServerCount,
		ServerNames:         names,
		BalanceMode:         balMode,
		HasAuth:             meta.HasAuth,
		AllowExternalListen: meta.ModeDefaults.AllowExternalListen,
		CreatedAt:           meta.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:           meta.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

// ImportProfile parses, validates, encrypts, and stores a profile using the
// shared internal/profiles pipeline. Returns JSON importResult with zero secrets.
func (c *Controller) ImportProfile(name string, raw []byte) string {
	return c.ImportProfileWithOptions(name, raw, false)
}

// ImportProfileWithOptions imports and stores a profile with an explicit opt-in
// for non-loopback listen addresses.
func (c *Controller) ImportProfileWithOptions(name string, raw []byte, allowExternal bool) string {
	if c == nil {
		return mustMarshalJSON(importResult{OK: false, Code: "closed", Error: "controller is nil"})
	}
	opts := profiles.ImportOptions{
		Name:                strings.TrimSpace(name),
		DefaultSOCKS5:       profiles.DefaultSOCKS5Listen,
		AllowEmptySOCKS5:    true,
		AllowExternalListen: allowExternal,
	}
	// Pre-parse in memory to extract balance mode for non-secret metadata.
	imp, err := profiles.ImportRaw(raw, opts)
	if err != nil {
		return mustMarshalJSON(validationImportError(err))
	}
	balMode := imp.Config.Balance.Mode
	if balMode == "" {
		balMode = "site"
	}

	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	meta, err := store.ImportAndSave(raw, opts, profiles.ModeDefaults{
		DefaultMode:         balMode,
		AllowExternalListen: allowExternal,
		AllowEmptySOCKS5:    true,
	})
	if err != nil {
		return mustMarshalJSON(validationImportError(err))
	}
	item := toProfileItem(meta)
	return mustMarshalJSON(importResult{
		OK:      true,
		Profile: &item,
	})
}

func validationImportError(err error) importResult {
	var ve *profiles.ValidationError
	if errors.As(err, &ve) {
		return importResult{
			OK:    false,
			Code:  string(ve.Code),
			Field: ve.Field,
			Error: profiles.SanitizeText(ve.Message),
		}
	}
	return importResult{
		OK:    false,
		Code:  string(profiles.CodeInvalidConfig),
		Error: profiles.RedactError(err),
	}
}

// ListProfiles returns a JSON array of non-secret profile metadata.
func (c *Controller) ListProfiles() string {
	if c == nil {
		return "[]"
	}
	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	list := store.List()
	items := make([]profileItem, 0, len(list))
	for _, meta := range list {
		items = append(items, toProfileItem(meta))
	}
	return mustMarshalJSON(items)
}

// RenameProfile atomically updates a stored profile's display name.
func (c *Controller) RenameProfile(id string, newName string) error {
	if c == nil {
		return errors.New("mobile: nil controller")
	}
	cleanName := strings.TrimSpace(profiles.SanitizeText(newName))
	if cleanName == "" {
		return errors.New("mobile: profile name cannot be empty")
	}
	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	loaded, err := store.Load(id)
	if err != nil {
		return errors.New(profiles.RedactError(err))
	}
	raw, err := json.Marshal(loaded.Config)
	if err != nil {
		return errors.New(profiles.RedactError(err))
	}
	defer clear(raw)

	_, err = store.Update(id, raw, profiles.ImportOptions{
		Name:                cleanName,
		AllowEmptySOCKS5:    true,
		AllowExternalListen: loaded.Meta.ModeDefaults.AllowExternalListen,
	}, &loaded.Meta.ModeDefaults)
	if err != nil {
		return errors.New(profiles.RedactError(err))
	}
	return nil
}

// DeleteProfile removes a profile and its secret key from storage.
func (c *Controller) DeleteProfile(id string) error {
	if c == nil {
		return errors.New("mobile: nil controller")
	}
	snap := c.engine.Snapshot()
	if snap.ProfileID == id && (snap.State == core.StateStarting || snap.State == core.StateRunning || snap.State == core.StateStopping) {
		return errors.New("mobile: disconnect active session before deleting this profile")
	}
	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	if err := store.Delete(id); err != nil {
		return errors.New(profiles.RedactError(err))
	}
	return nil
}

// StartVPN adopts tunFD with strict single-owner semantics and starts protoM
// in core.ModeTUN backed by gVisor netstack.
//
// Single-owner FD contract:
//   - Once StartVPN is entered with tunFD >= 0, Go immediately takes ownership
//     of tunFD and guarantees it is closed EXACTLY ONCE on any validation/start
//     error or on Stop() (zero leaks, zero double-close).
//   - Kotlin must call ParcelFileDescriptor.detachFd() immediately before
//     invoking StartVPN and never close the detached fd afterward.
func (c *Controller) StartVPN(profileID string, tunFD int32, mtu int32, tunCIDR string, dnsAddr string, ipv6Policy string) error {
	effectiveMTU := int(mtu)
	if effectiveMTU == 0 {
		effectiveMTU = defaultAndroidMTU
	}

	// Step 0: Immediately adopt tunFD so EVERY early error path closes it
	// exactly once without leaking.
	dev, err := adoptTunFD(int(tunFD), effectiveMTU)
	if err != nil {
		return errors.New(profiles.RedactError(err))
	}
	handedOff := false
	defer func() {
		if !handedOff && dev != nil {
			_ = dev.Close()
		}
	}()

	if c == nil {
		return errors.New("mobile: nil controller")
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("mobile: controller is closed")
	}
	c.mu.Unlock()

	if strings.TrimSpace(tunCIDR) != "" {
		if p, perr := netip.ParsePrefix(strings.TrimSpace(tunCIDR)); perr != nil || !p.Addr().Is4() {
			return fmt.Errorf("mobile: invalid TUN CIDR %q", profiles.SanitizeText(tunCIDR))
		}
	}

	dnsText := strings.TrimSpace(dnsAddr)
	if dnsText == "" {
		dnsText = defaultAndroidDNS
	}
	parsedDNS, err := netip.ParseAddr(dnsText)
	if err != nil {
		return fmt.Errorf("mobile: invalid DNS address %q", profiles.SanitizeText(dnsText))
	}

	policyText := strings.ToLower(strings.TrimSpace(ipv6Policy))
	if policyText == "" {
		policyText = string(tunnel.IPv6Block)
	}
	policy := tunnel.IPv6Policy(policyText)
	switch policy {
	case tunnel.IPv6Block, tunnel.IPv6Tunnel:
	default:
		return fmt.Errorf("mobile: unsupported IPv6 policy %q", profiles.SanitizeText(ipv6Policy))
	}

	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	loaded, err := store.Load(profileID)
	if err != nil {
		return errors.New(profiles.RedactError(err))
	}

	// Reject strict domain pins in TUN mode with a clear reason (never fake with rDNS).
	if err := tunnel.ValidateTunnelPolicy(loaded.Config, loaded.Servers); err != nil {
		return errors.New(profiles.RedactError(err))
	}

	tracker := newSocketTracker()
	hooks := buildSocketHooks(c.bridge, tracker)

	tunHook := &mobileTunHook{
		dev:        dev,
		mtu:        effectiveMTU,
		dnsAddr:    parsedDNS,
		ipv6Policy: policy,
		onHandOff: func() {
			handedOff = true
		},
	}

	c.mu.Lock()
	c.activeTracker = tracker
	c.activeMTU = int32(effectiveMTU)
	c.activeDNS = parsedDNS.String()
	c.activeIPv6 = string(policy)
	c.mu.Unlock()

	_, err = c.engine.Start(context.Background(), core.StartRequest{
		Mode:                core.ModeTUN,
		ProfileID:           loaded.Meta.ID,
		ProfileName:         loaded.Meta.Name,
		Config:              loaded.Config,
		SkipLocalListeners:  true,
		AllowExternalListen: true,
		Hooks:               hooks,
		TunHook:             tunHook,
	})
	if err != nil {
		tracker.ResetAll()
		c.mu.Lock()
		if c.activeTracker == tracker {
			c.activeTracker = nil
		}
		c.mu.Unlock()
		return errors.New(profiles.RedactError(err))
	}
	return nil
}

type mobileTunHook struct {
	dev        platform.TunDevice
	mtu        int
	dnsAddr    netip.Addr
	ipv6Policy tunnel.IPv6Policy
	onHandOff  func()
}

func (h *mobileTunHook) Start(_ context.Context, req core.TunStartRequest) (core.TunSession, error) {
	counting := &countingPacketDevice{
		dev:       h.dev,
		onPayload: req.OnPayload,
	}
	st, err := tunnel.New(counting, req.Balancer, tunnel.Config{
		MTU:         h.mtu,
		BlockQUIC:   req.Config.QUICBlocked(),
		IPv6Policy:  h.ipv6Policy,
		DNSAddr:     h.dnsAddr,
		UpstreamDNS: defaultUpstreamDNS,
	})
	if err != nil {
		return nil, err
	}
	// Ownership of h.dev now belongs exclusively to tunnel.Stack (st.Close closes it once).
	if h.onHandOff != nil {
		h.onHandOff()
	}
	return st, nil
}

// Stop stops the active VPN session cleanly. Safe to call repeatedly, when idle,
// or during starting. Closes the TUN stack & adopted FD and cancels active work.
func (c *Controller) Stop() error {
	if c == nil {
		return nil
	}
	// Capture final counters before teardown so UI can show last session totals.
	pre := c.buildSnapshot()
	if pre.SessionID > 0 && pre.State == string(core.StateRunning) {
		c.mu.Lock()
		c.lastSnap = pre
		c.mu.Unlock()
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultStopTimeout)
	defer cancel()

	err := c.engine.Stop(ctx)

	c.mu.Lock()
	tr := c.activeTracker
	c.activeTracker = nil
	c.mu.Unlock()
	if tr != nil {
		tr.ResetAll()
	}

	if err != nil {
		return errors.New(profiles.RedactError(err))
	}
	return nil
}

type mobileServerSnapshot struct {
	Index            int    `json:"index"`
	Name             string `json:"name"`
	State            string `json:"state"`
	LatencyMs        int64  `json:"latency_ms"`
	PoolConns        int    `json:"pool_conns"`
	ActiveStreams    int    `json:"active_streams"`
	CutoffLimit      int    `json:"cutoff_limit"`
	Failures         int    `json:"failures"`
	Cooling          bool   `json:"cooling"`
	TransportTxBytes int64  `json:"transport_tx_bytes"`
	TransportRxBytes int64  `json:"transport_rx_bytes"`
	DirectUDPTxBytes int64  `json:"direct_udp_tx_bytes"`
	DirectUDPRxBytes int64  `json:"direct_udp_rx_bytes"`
}

type mobileSnapshot struct {
	Version      int                    `json:"version"`
	SessionID    int64                  `json:"session_id"`
	State        string                 `json:"state"`
	Mode         string                 `json:"mode"`
	ProfileID    string                 `json:"profile_id"`
	ProfileName  string                 `json:"profile_name"`
	ServerState  string                 `json:"server_state"`
	LastError    string                 `json:"last_error"`
	UptimeSec    int64                  `json:"uptime_sec"`
	MTU          int32                  `json:"mtu"`
	DNSAddr      string                 `json:"dns_addr"`
	IPv6Policy   string                 `json:"ipv6_policy"`
	StorageMode  string                 `json:"storage_mode"`
	InMemoryOnly bool                   `json:"in_memory_only"`
	Counters     core.Counters          `json:"counters"`
	Servers      []mobileServerSnapshot `json:"servers"`
}

func (c *Controller) buildSnapshot() mobileSnapshot {
	snap := c.engine.Snapshot()

	c.storeMu.RLock()
	storageMode := c.store.BackendName()
	inMem := c.store.InMemoryOnly()
	c.storeMu.RUnlock()

	c.mu.Lock()
	mtu := c.activeMTU
	dnsAddr := c.activeDNS
	ipv6 := c.activeIPv6
	prev := c.lastSnap
	c.mu.Unlock()

	if mtu == 0 {
		mtu = defaultAndroidMTU
	}
	if dnsAddr == "" {
		dnsAddr = defaultAndroidDNS
	}
	if ipv6 == "" {
		ipv6 = string(tunnel.IPv6Block)
	}

	out := mobileSnapshot{
		Version:      SchemaVersion,
		SessionID:    int64(snap.SessionID),
		State:        string(snap.State),
		Mode:         string(snap.Mode),
		ProfileID:    snap.ProfileID,
		ProfileName:  profiles.SanitizeText(snap.ProfileName),
		ServerState:  string(snap.ServerState),
		LastError:    profiles.SanitizeText(snap.LastError),
		UptimeSec:    snap.UptimeSec,
		MTU:          mtu,
		DNSAddr:      dnsAddr,
		IPv6Policy:   ipv6,
		StorageMode:  storageMode,
		InMemoryOnly: inMem,
		Counters:     snap.Counters,
		Servers:      make([]mobileServerSnapshot, 0, len(snap.Servers)),
	}

	// Preserve last session's final byte totals after Stop until a new session starts.
	if snap.State == core.StateIdle && prev.SessionID > 0 && prev.SessionID == int64(snap.SessionID) {
		out.Counters.PayloadTxBytes = prev.Counters.PayloadTxBytes
		out.Counters.PayloadRxBytes = prev.Counters.PayloadRxBytes
		out.Counters.TransportTxBytes = prev.Counters.TransportTxBytes
		out.Counters.TransportRxBytes = prev.Counters.TransportRxBytes
		out.Counters.DirectUDPTxBytes = prev.Counters.DirectUDPTxBytes
		out.Counters.DirectUDPRxBytes = prev.Counters.DirectUDPRxBytes
	}

	for _, s := range snap.Servers {
		out.Servers = append(out.Servers, mobileServerSnapshot{
			Index:            s.Index,
			Name:             profiles.SanitizeText(s.Name),
			State:            string(s.State),
			LatencyMs:        s.LatencyMs,
			PoolConns:        s.PoolConns,
			ActiveStreams:    s.ActiveStreams,
			CutoffLimit:      s.CutoffLimit,
			Failures:         s.Failures,
			Cooling:          s.Cooling,
			TransportTxBytes: s.TransportTxBytes,
			TransportRxBytes: s.TransportRxBytes,
			DirectUDPTxBytes: s.DirectUDPTxBytes,
			DirectUDPRxBytes: s.DirectUDPRxBytes,
		})
	}
	return out
}

// SnapshotJSON returns a consistent, versioned, secret-free JSON snapshot.
func (c *Controller) SnapshotJSON() string {
	if c == nil {
		return `{"version":1,"state":"idle","server_state":"unknown"}`
	}
	return mustMarshalJSON(c.buildSnapshot())
}

// Probe performs a short, bounded reachability check against serverIndex of profileID.
// Returns JSON ProbeResult with redacted error messages and zero secrets.
func (c *Controller) Probe(profileID string, serverIndex int32) string {
	if c == nil {
		return mustMarshalJSON(core.ProbeResult{ServerIndex: int(serverIndex), Error: "controller is nil"})
	}
	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	loaded, err := store.Load(profileID)
	if err != nil {
		return mustMarshalJSON(core.ProbeResult{
			ServerIndex: int(serverIndex),
			Error:       profiles.RedactError(err),
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultProbeTimeout)
	defer cancel()

	hooks := buildSocketHooks(c.bridge, nil)
	res, _ := c.engine.Probe(ctx, loaded.Config, int(serverIndex), hooks)
	res.ServerName = profiles.SanitizeText(res.ServerName)
	res.Error = profiles.SanitizeText(res.Error)
	return mustMarshalJSON(res)
}

// Diagnose runs an explicit on-demand full diagnostic check against serverIndex
// of profileID. Cancellable via CancelDiagnose. Returns sanitized JSON DiagnoseResult.
func (c *Controller) Diagnose(profileID string, serverIndex int32) string {
	return c.DiagnoseWithProgress(profileID, serverIndex, nil)
}

// DiagnoseWithProgress runs Diagnose while forwarding sanitized step updates to
// an optional ProgressListener.
func (c *Controller) DiagnoseWithProgress(profileID string, serverIndex int32, progress ProgressListener) string {
	if c == nil {
		return mustMarshalJSON(core.DiagnoseResult{ServerIndex: int(serverIndex), Error: "controller is nil"})
	}
	c.storeMu.RLock()
	store := c.store
	c.storeMu.RUnlock()

	loaded, err := store.Load(profileID)
	if err != nil {
		return mustMarshalJSON(core.DiagnoseResult{
			ServerIndex: int(serverIndex),
			Error:       profiles.RedactError(err),
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), defaultDiagnoseTimeout)
	c.diagMu.Lock()
	if c.diagCancel != nil {
		c.diagCancel()
	}
	c.diagCancel = cancel
	c.diagMu.Unlock()

	defer func() {
		cancel()
		c.diagMu.Lock()
		c.diagCancel = nil
		c.diagMu.Unlock()
	}()

	var step int32
	const totalSteps int32 = 6
	var progressFn func(string)
	if progress != nil {
		progressFn = func(line string) {
			step++
			if step > totalSteps {
				step = totalSteps
			}
			clean := strings.TrimSpace(profiles.SanitizeText(line))
			if len(clean) > 48 {
				clean = clean[:48]
			}
			progress.OnProgress(step, totalSteps, clean)
		}
	}

	hooks := buildSocketHooks(c.bridge, nil)
	res, err := c.engine.Diagnose(ctx, loaded.Config, int(serverIndex), hooks, progressFn)

	// Collect any extra profile secrets for belt-and-suspenders redaction.
	var secrets []string
	if loaded.Config.SOCKS5Auth != nil && loaded.Config.SOCKS5Auth.Password != "" {
		secrets = append(secrets, loaded.Config.SOCKS5Auth.Password)
	}
	res.ServerName = profiles.SanitizeWithSecrets(res.ServerName, secrets...)
	res.Report = profiles.SanitizeWithSecrets(res.Report, secrets...)
	res.Error = profiles.SanitizeWithSecrets(res.Error, secrets...)
	if err != nil && res.Error == "" {
		res.Error = profiles.SanitizeWithSecrets(err.Error(), secrets...)
	}
	return mustMarshalJSON(res)
}

// CancelDiagnose cancels any in-flight Diagnose operation cleanly.
func (c *Controller) CancelDiagnose() {
	if c == nil {
		return
	}
	c.diagMu.Lock()
	cancel := c.diagCancel
	c.diagMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// NotifyNetworkChanged handles Wi-Fi <-> cellular transitions by closing stale
// underlying transport connections so protoM immediately reconnects over the
// new physical network without spawning a duplicate tunnel. Calls are
// rate-limited (debounced with a minimum 1.5s interval).
func (c *Controller) NotifyNetworkChanged() {
	if c == nil {
		return
	}
	snap := c.engine.Snapshot()
	if snap.State != core.StateRunning {
		return
	}

	now := time.Now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if !c.lastNetChange.IsZero() && now.Sub(c.lastNetChange) < c.netMinInterval {
		c.mu.Unlock()
		return
	}
	c.lastNetChange = now
	c.netChangeCount++
	tr := c.activeTracker
	c.mu.Unlock()

	if tr != nil {
		tr.ResetAll()
	}
}

// Close shuts down any active VPN session, cancels diagnostics, and releases
// controller resources cleanly.
func (c *Controller) Close() error {
	if c == nil {
		return nil
	}
	var closeErr error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()

		c.CancelDiagnose()
		closeErr = c.Stop()
		if c.unsubEvents != nil {
			c.unsubEvents()
		}
		close(c.quitCh)
		<-c.eventDone
	})
	return closeErr
}

func mustMarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"marshal failed"}`
	}
	return string(b)
}
