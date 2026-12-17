package gui

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gioui.org/io/input"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/unit"

	"protom/core"
	"protom/internal/config"
	"protom/internal/gui/fonts"
	"protom/internal/gui/theme"
	"protom/internal/logbuf"
	"protom/internal/profiles"
	"protom/internal/settings"
	"protom/internal/subscriptions"
	"protom/internal/updater"
)

type mockBackend struct {
	mu                sync.Mutex
	profiles          []ProfileSummary
	snap              core.Snapshot
	inMemoryOnly      bool
	secureUnavailable bool
	restorePending    bool
	modeAvail         map[core.Mode]ModeAvailability
	subCh             chan core.Event

	prefs        settings.Settings
	latest       *updater.ReleaseInfo
	onAsync      func()
	autostartErr error
	splitCalls   int
	removedSubs  []string

	// Telemetry: sparkline samples, log ring and diagnostic bundle export.
	traffic      []logbuf.TrafficSample
	logs         *logbuf.Ring
	exportDir    string // "" = memory-only (content returned, nothing written)
	exportErr    error
	exportCalls  int
	exportedDiag string
}

func newMockBackend() *mockBackend {
	return &mockBackend{
		snap: core.Snapshot{
			State:       core.StateIdle,
			ServerState: core.ServerUnknown,
		},
		modeAvail: map[core.Mode]ModeAvailability{
			core.ModeLocal:       {Available: true},
			core.ModeSystemProxy: {Available: true},
			core.ModeTUN:         {Available: true},
		},
		subCh: make(chan core.Event, 8),
		logs:  logbuf.NewRing(logbuf.DefaultCapacity),
		prefs: func() settings.Settings {
			s := settings.Default()
			s.Language = LangSettingEN
			return s
		}(),
	}
}

func (m *mockBackend) InvalidateModeCache() {}

func (m *mockBackend) SetOnAsyncUpdate(fn func()) {
	m.mu.Lock()
	m.onAsync = fn
	m.mu.Unlock()
}

func (m *mockBackend) GetSettings() settings.Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.prefs.Clone()
}

func (m *mockBackend) UpdateSettings(fn func(*settings.Settings) error) (settings.Settings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := m.prefs.Clone()
	if err := fn(&next); err != nil {
		return m.prefs.Clone(), err
	}
	m.prefs = next
	return next.Clone(), nil
}

func (m *mockBackend) SetAutostart(enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.autostartErr != nil {
		return m.autostartErr
	}
	m.prefs.Autostart = enabled
	return nil
}

func (m *mockBackend) SetSplitTunnel(cfg settings.SplitTunnelSettings) error {
	if err := core.ValidateSplitTunnel(core.SplitTunnelConfig{
		Mode:    core.SplitTunnelMode(cfg.Mode),
		Domains: cfg.Domains,
		CIDRs:   cfg.CIDRs,
		Apps:    cfg.Apps,
	}); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.splitCalls++
	m.prefs.SplitTunnel = cfg.Clone()
	return nil
}

func (m *mockBackend) DisengageKillSwitch() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.KillSwitchActive = false
	return nil
}

func (m *mockBackend) ListSubscriptions() []settings.SubscriptionMeta {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]settings.SubscriptionMeta(nil), m.prefs.Subscriptions...)
}

func (m *mockBackend) AddSubscription(name, rawURL string, autoUpdate bool, intervalHours int) (settings.SubscriptionMeta, subscriptions.SyncResult, error) {
	if _, err := subscriptions.ValidateURL(rawURL); err != nil {
		return settings.SubscriptionMeta{}, subscriptions.SyncResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sub := settings.SubscriptionMeta{
		ID:            fmt.Sprintf("sub-%d", len(m.prefs.Subscriptions)+1),
		Name:          name,
		URL:           rawURL,
		AutoUpdate:    autoUpdate,
		IntervalHours: intervalHours,
		LastUpdated:   time.Now(),
	}
	m.prefs.Subscriptions = append(m.prefs.Subscriptions, sub)
	return sub, subscriptions.SyncResult{Added: 2, Total: 2}, nil
}

func (m *mockBackend) UpdateSubscription(id string) (subscriptions.SyncResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.prefs.Subscriptions {
		if m.prefs.Subscriptions[i].ID == id {
			m.prefs.Subscriptions[i].LastUpdated = time.Now()
			return subscriptions.SyncResult{Updated: 1, Total: 1}, nil
		}
	}
	return subscriptions.SyncResult{}, subscriptions.ErrSubscriptionNotFound
}

func (m *mockBackend) UpdateAllSubscriptions() error { return nil }

func (m *mockBackend) RemoveSubscription(id string, deleteProfiles bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.prefs.Subscriptions {
		if m.prefs.Subscriptions[i].ID == id {
			m.prefs.Subscriptions = append(m.prefs.Subscriptions[:i], m.prefs.Subscriptions[i+1:]...)
			m.removedSubs = append(m.removedSubs, id)
			return nil
		}
	}
	return subscriptions.ErrSubscriptionNotFound
}

func (m *mockBackend) LatestUpdate() *updater.ReleaseInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.latest == nil {
		return nil
	}
	cp := *m.latest
	return &cp
}

func (m *mockBackend) CheckForUpdate(_ context.Context) (*updater.ReleaseInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.latest == nil {
		return &updater.ReleaseInfo{UpdateAvailable: false, CurrentVersion: "1.0.0", Version: "1.0.0"}, nil
	}
	cp := *m.latest
	return &cp, nil
}

func (m *mockBackend) DownloadAndApplyUpdate(_ context.Context, info *updater.ReleaseInfo, onProgress func(downloaded, total int64)) (string, error) {
	if info == nil {
		return "", errors.New("no release")
	}
	if onProgress != nil {
		onProgress(info.AssetSize/2, info.AssetSize)
		onProgress(info.AssetSize, info.AssetSize)
	}
	return "/tmp/protom-staged", nil
}

func (m *mockBackend) ListProfiles() []ProfileSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ProfileSummary, len(m.profiles))
	copy(out, m.profiles)
	return out
}

func (m *mockBackend) ValidateRaw(raw []byte, allowExternal bool) core.ValidationResult {
	return core.Validate(raw, core.ValidateOptions{AllowExternalListen: allowExternal})
}

func (m *mockBackend) ImportProfile(name string, raw []byte, allowExternal bool, forceMemory bool) (ProfileSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.secureUnavailable && !forceMemory && !m.inMemoryOnly {
		return ProfileSummary{}, ErrStorageUnavailablePrompt
	}
	if forceMemory {
		m.inMemoryOnly = true
	}
	imp, err := profiles.ImportRaw(raw, profiles.ImportOptions{
		Name:                name,
		AllowExternalListen: allowExternal,
	})
	if err != nil {
		return ProfileSummary{}, err
	}
	defer clear(imp.Canonical)
	bm := imp.Config.Balance.Mode
	if bm == "" {
		bm = "site"
	}
	ps := ProfileSummary{
		ID:          "prof-imported",
		Name:        imp.Name,
		ServerCount: len(imp.Servers),
		ServerNames: imp.ServerNames,
		BalanceMode: bm,
		SOCKS5:      imp.Config.SOCKS5,
		HTTP:        imp.Config.HTTP,
		HasAuth:     imp.HasAuth,
		UpdatedAt:   time.Now().UTC(),
	}
	m.profiles = append(m.profiles, ps)
	return ps, nil
}

func (m *mockBackend) RenameProfile(id, newName string) (ProfileSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.profiles {
		if m.profiles[i].ID == id {
			m.profiles[i].Name = profiles.SanitizeText(newName)
			return m.profiles[i], nil
		}
	}
	return ProfileSummary{}, profiles.ErrProfileNotFound
}

func (m *mockBackend) DeleteProfile(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.profiles {
		if m.profiles[i].ID == id {
			m.profiles = append(m.profiles[:i], m.profiles[i+1:]...)
			return nil
		}
	}
	return profiles.ErrProfileNotFound
}

func (m *mockBackend) InMemoryOnly() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inMemoryOnly
}

func (m *mockBackend) SecureStorageUnavailable() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.secureUnavailable
}

func (m *mockBackend) RetrySecureStorage() error { return nil }

func (m *mockBackend) RestorePending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.restorePending
}

func (m *mockBackend) RetryRestore() error {
	m.mu.Lock()
	m.restorePending = false
	m.mu.Unlock()
	return nil
}

func (m *mockBackend) CheckMode(mode core.Mode) ModeAvailability {
	m.mu.Lock()
	defer m.mu.Unlock()
	if av, ok := m.modeAvail[mode]; ok {
		return av
	}
	return ModeAvailability{Available: true}
}

func (m *mockBackend) StartSession(_ context.Context, profileID string, mode core.Mode) (uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.SessionID++
	m.snap.State = core.StateRunning
	m.snap.Mode = mode
	m.snap.ProfileID = profileID
	return m.snap.SessionID, nil
}

func (m *mockBackend) StopSession(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.snap.State = core.StateIdle
	return nil
}

func (m *mockBackend) Snapshot() core.Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snap
}

func (m *mockBackend) Subscribe() (<-chan core.Event, func()) {
	return m.subCh, func() {}
}

func (m *mockBackend) ProbeServer(_ context.Context, _ string, serverIndex int) (core.ProbeResult, error) {
	return core.ProbeResult{
		ServerIndex: serverIndex,
		ServerName:  "nl-ams-1",
		Reachable:   true,
		LatencyMs:   84,
	}, nil
}

func (m *mockBackend) DiagnoseServer(_ context.Context, _ string, serverIndex int, onStep func(int, int, string)) (core.DiagnoseResult, error) {
	if onStep != nil {
		onStep(4, 4, "complete")
	}
	return core.DiagnoseResult{
		ServerIndex: serverIndex,
		ServerName:  "nl-ams-1",
		Connected:   true,
		HandshakeMs: 84,
		Throughput:  8.96,
		UDPDirect:   true,
		UDPAnswered: 4,
		UDPSent:     4,
		UDPRTT:      18 * time.Millisecond,
	}, nil
}

func (m *mockBackend) Close() error { return nil }

func (m *mockBackend) TrafficHistory() []logbuf.TrafficSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]logbuf.TrafficSample(nil), m.traffic...)
}

func (m *mockBackend) Logs(level, query string) []logbuf.Entry {
	return m.logs.List(level, query)
}

func (m *mockBackend) ClearLogs() { m.logs.Clear() }

func (m *mockBackend) ExportDiagnosticBundle(diagText string) (string, string, error) {
	m.mu.Lock()
	m.exportCalls++
	m.exportedDiag = diagText
	snap, dir, failErr := m.snap, m.exportDir, m.exportErr
	m.mu.Unlock()
	if failErr != nil {
		return "", "", failErr
	}
	data, err := logbuf.BuildBundle(logbuf.BundleMeta{}, snap, m.logs.List("", ""), diagText)
	if err != nil {
		return "", "", err
	}
	if dir == "" {
		return "", string(data), nil
	}
	path, err := logbuf.WriteBundleFile(dir, data)
	return path, string(data), err
}

func buildSampleProfiles() []ProfileSummary {
	return []ProfileSummary{
		{
			ID:          "p-home",
			Name:        "Home · Amsterdam",
			ServerCount: 3,
			ServerNames: []string{"nl-ams-1", "de-fra-2", "fi-hel-1"},
			BalanceMode: "site",
			SOCKS5:      "127.0.0.1:1080",
			HTTP:        "127.0.0.1:8080",
			HasAuth:     true,
		},
		{
			ID:          "p-work",
			Name:        "Work",
			ServerCount: 1,
			ServerNames: []string{"ch-zrh-1"},
			BalanceMode: "single",
			SOCKS5:      "127.0.0.1:1080",
			HasAuth:     false,
		},
		{
			ID:          "p-travel",
			Name:        "Travel",
			ServerCount: 5,
			ServerNames: []string{"jp-tyo-1", "sg-sin-1", "us-lax-1", "uk-lon-1", "se-sto-1"},
			BalanceMode: "random",
			SOCKS5:      "127.0.0.1:1080",
			HasAuth:     true,
		},
	}
}

func buildSampleLinksRaw() []byte {
	var uid [8]byte
	var psk, sec [32]byte
	for i := range uid {
		uid[i] = byte(0x10 + i)
	}
	for i := range psk {
		psk[i] = byte(0x30 + i)
		sec[i] = byte(0x70 + i)
	}
	epoch := time.Now().UTC().Format("2006-01")
	l1 := config.Link{Name: "nl-ams-1", Server: "198.51.100.10:443", Epoch: epoch, UserID: uid, PSK: psk, DialectSecret: sec}
	l2 := config.Link{Name: "de-fra-2", Server: "198.51.100.11:443", Epoch: epoch, UserID: uid, PSK: psk, DialectSecret: sec}
	l3 := config.Link{Name: "fi-hel-1", Server: "198.51.100.12:443", Epoch: epoch, UserID: uid, PSK: psk, DialectSecret: sec}
	return []byte(l1.String() + "\n" + l2.String() + "\n" + l3.String() + "\n")
}

func buildIdleScene() (*UI, error) {
	mb := newMockBackend()
	mb.profiles = buildSampleProfiles()
	ui, err := NewUI(mb, nil)
	if err != nil {
		return nil, err
	}
	ui.SetReducedMotion(true)
	return ui, nil
}

func buildConnectedScene() (*UI, error) {
	mb := newMockBackend()
	mb.profiles = buildSampleProfiles()
	mb.snap = core.Snapshot{
		SessionID:   42,
		State:       core.StateRunning,
		Mode:        core.ModeSystemProxy,
		ProfileID:   "p-home",
		ProfileName: "Home · Amsterdam",
		SOCKS5Addr:  "127.0.0.1:1080",
		HTTPAddr:    "127.0.0.1:8080",
		ServerState: core.ServerDegraded,
		UptimeSec:   1*3600 + 24*60 + 7, // 01:24:07
		Counters: core.Counters{
			PayloadTxBytes:   12_400_000,
			PayloadRxBytes:   88_100_000,
			TransportTxBytes: 13_100_000,
			TransportRxBytes: 91_000_000,
			PoolConns:        4,
			ActiveStreams:    12,
			CutoffLimit:      8,
		},
		Servers: []core.ServerSnapshot{
			{Index: 0, Name: "nl-ams-1", State: core.ServerOK, LatencyMs: 84, PoolConns: 2, ActiveStreams: 8, CutoffLimit: 8},
			{Index: 1, Name: "de-fra-2", State: core.ServerOK, LatencyMs: 96, PoolConns: 2, ActiveStreams: 4, CutoffLimit: 8},
			{Index: 2, Name: "fi-hel-1", State: core.ServerUnknown, CutoffLimit: 8},
		},
	}
	ui, err := NewUI(mb, nil)
	if err != nil {
		return nil, err
	}
	ui.SetReducedMotion(true)
	ui.selectedMode = core.ModeSystemProxy
	return ui, nil
}

func buildProfilesSheetScene() (*UI, error) {
	ui, err := buildIdleScene()
	if err != nil {
		return nil, err
	}
	ui.OpenSheet(SheetProfiles, time.Now())
	ui.LoadImportBuffer(buildSampleLinksRaw(), false)
	return ui, nil
}

func buildDiagnosticsSheetScene() (*UI, error) {
	ui, err := buildConnectedScene()
	if err != nil {
		return nil, err
	}
	ui.OpenSheet(SheetDiagnostics, time.Now())
	ui.SeedProbeResult("p-home", 0, true, false, 84)
	ui.SeedProbeResult("p-home", 1, false, true, 0)
	ui.SeedDiagnoseReport(4, 4, "complete", core.DiagnoseResult{
		ServerIndex: 0,
		ServerName:  "nl-ams-1",
		Connected:   true,
		HandshakeMs: 84,
		Throughput:  8.96, // ~9.4 MB/s
		UDPDirect:   true,
		UDPAnswered: 4,
		UDPSent:     4,
		UDPRTT:      18 * time.Millisecond,
	})
	return ui, nil
}

func layoutFrame(ui *UI, widthPx, heightPx int, pxPerDp float32) *op.Ops {
	var ops op.Ops
	var router input.Router
	gtx := layout.Context{
		Ops:    &ops,
		Now:    time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
		Source: router.Source(),
		Metric: unit.Metric{
			PxPerDp: pxPerDp,
			PxPerSp: pxPerDp,
		},
		Constraints: layout.Exact(image.Pt(widthPx, heightPx)),
	}
	dims := ui.Layout(gtx)
	if dims.Size != image.Pt(widthPx, heightPx) {
		panic("unexpected root frame dimensions")
	}
	return &ops
}

func TestEmbeddedFontsAndDesignTokensMatchSpec(t *testing.T) {
	col, err := fonts.Collection()
	if err != nil {
		t.Fatalf("fonts.Collection failed: %v", err)
	}
	if len(col) < 5 {
		t.Fatalf("expected at least 5 embedded font faces + fallbacks, got %d", len(col))
	}

	// Verify design-tokens.json parses and matches our Go token constants.
	rawTokens, err := os.ReadFile(filepath.Join("..", "..", "docs", "design-tokens.json"))
	if err != nil {
		t.Fatalf("read design-tokens.json: %v", err)
	}
	var parsed struct {
		Size struct {
			Window struct {
				DesktopWidth  int    `json:"desktopWidth"`
				DesktopHeight int    `json:"desktopHeight"`
				Title         string `json:"title"`
			} `json:"window"`
			TopBar struct {
				Height int `json:"height"`
			} `json:"topBar"`
			Hero struct {
				Height int `json:"height"`
			} `json:"hero"`
			Telemetry struct {
				Height int `json:"height"`
			} `json:"telemetry"`
			Footer struct {
				Height int `json:"height"`
			} `json:"footer"`
			ConnectKey struct {
				Height int `json:"height"`
				Radius int `json:"radius"`
			} `json:"connectKey"`
		} `json:"size"`
	}
	if err := json.Unmarshal(rawTokens, &parsed); err != nil {
		t.Fatalf("parse design-tokens.json: %v", err)
	}
	if int(theme.WindowWidth) != parsed.Size.Window.DesktopWidth ||
		int(theme.WindowHeight) != parsed.Size.Window.DesktopHeight ||
		theme.WindowTitle != parsed.Size.Window.Title {
		t.Fatalf("window tokens mismatch: %+v", parsed.Size.Window)
	}
	if int(theme.TopBarHeight) != parsed.Size.TopBar.Height ||
		int(theme.HeroHeight) != parsed.Size.Hero.Height ||
		int(theme.TelemetryHeight) != parsed.Size.Telemetry.Height ||
		int(theme.FooterHeight) != parsed.Size.Footer.Height ||
		int(theme.ConnectKeyHeight) != parsed.Size.ConnectKey.Height ||
		int(theme.ConnectKeyRadius) != parsed.Size.ConnectKey.Radius {
		t.Fatalf("layout size tokens mismatch against design-tokens.json")
	}

	// Verify SI 1000 byte, latency, and uptime formatters (§2.3).
	if v, u := theme.FormatBytes(0); v != "0" || u != "B" {
		t.Fatalf("FormatBytes(0) = %s %s", v, u)
	}
	if v, u := theme.FormatBytes(12_400_000); v != "12.4" || u != "MB" {
		t.Fatalf("FormatBytes(12.4MB) = %s %s", v, u)
	}
	if got := theme.FormatLatency(84, true, false); got != "84 ms" {
		t.Fatalf("FormatLatency(84) = %q", got)
	}
	if got := theme.FormatLatency(1240, true, false); got != "1.24 s" {
		t.Fatalf("FormatLatency(1240) = %q", got)
	}
	if got := theme.FormatLatency(0, false, false); got != "—" {
		t.Fatalf("FormatLatency(unknown) = %q", got)
	}
	if got := theme.FormatUptime(5047); got != "01:24:07" {
		t.Fatalf("FormatUptime(5047) = %q", got)
	}
	if got := theme.FormatUptime(90061); got != "1d 01:01:01" {
		t.Fatalf("FormatUptime(90061) = %q", got)
	}
}

func TestAllScreensLayoutAndCounterRetention(t *testing.T) {
	builders := []struct {
		name  string
		build func() (*UI, error)
	}{
		{"Idle", buildIdleScene},
		{"Connected", buildConnectedScene},
		{"ProfilesSheet", buildProfilesSheetScene},
		{"DiagnosticsSheet", buildDiagnosticsSheetScene},
	}

	for _, tc := range builders {
		t.Run(tc.name, func(t *testing.T) {
			ui, err := tc.build()
			if err != nil {
				t.Fatalf("build %s: %v", tc.name, err)
			}
			// Render at default 440x680 (1x), 880x1360 (2x HiDPI), and resized 640x760.
			_ = layoutFrame(ui, 440, 680, 1.0)
			_ = layoutFrame(ui, 880, 1360, 2.0)
			_ = layoutFrame(ui, 640, 760, 1.0)
		})
	}

	// Verify monotonic session counter retention after Stop (§5.1).
	ui, err := buildConnectedScene()
	if err != nil {
		t.Fatal(err)
	}
	_ = layoutFrame(ui, 440, 680, 1.0)
	if ui.retainedCnt.PayloadTxBytes != 12_400_000 || ui.retainedCnt.PayloadRxBytes != 88_100_000 {
		t.Fatalf("retained counters not captured: %+v", ui.retainedCnt)
	}
	_ = ui.backend.StopSession(context.Background())
	_ = layoutFrame(ui, 440, 680, 1.0)
	if ui.retainedCnt.PayloadTxBytes != 12_400_000 || ui.retainedCnt.PayloadRxBytes != 88_100_000 {
		t.Fatalf("retained counters must remain visible after Stop until next Start, got %+v", ui.retainedCnt)
	}
}

func TestWriteOnlyImportRedactionAndMemoryZeroing(t *testing.T) {
	canaryID := "0011223344556677"
	canaryPSK := "8899aabbccddeeff8899aabbccddeeff8899aabbccddeeff8899aabbccddeeff"
	canarySec := "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321"
	canaryPass := "CANARY_GUI_PASS_3399"

	uidB, _ := hex.DecodeString(canaryID)
	pskB, _ := hex.DecodeString(canaryPSK)
	secB, _ := hex.DecodeString(canarySec)
	var uid [8]byte
	var psk, sec [32]byte
	copy(uid[:], uidB)
	copy(psk[:], pskB)
	copy(sec[:], secB)

	link := config.Link{
		Name:          "canary-node",
		Server:        "203.0.113.99:443",
		Epoch:         time.Now().UTC().Format("2006-01"),
		UserID:        uid,
		PSK:           psk,
		DialectSecret: sec,
	}
	rawLink := link.String()
	rawJSON := `{"socks5":"0.0.0.0:1080","socks5_auth":{"username":"admin","password":"` + canaryPass + `"},"links":["` + rawLink + `"]}`

	mb := newMockBackend()
	mb.secureUnavailable = true // must trigger explicit memory-only consent prompt (§6.4)
	ui, err := NewUI(mb, nil)
	if err != nil {
		t.Fatal(err)
	}
	ui.OpenSheet(SheetProfiles, time.Now())
	ui.LoadImportBuffer([]byte(rawJSON), true)

	// Summary & validation strings must NEVER contain any canary secret or raw link.
	for _, s := range []string{ui.importSummaryLabel, ui.importValidation.Message, ui.importValidation.Field} {
		lower := strings.ToLower(s)
		for _, c := range []string{canaryID, canaryPSK, canarySec, canaryPass, rawLink} {
			if strings.Contains(lower, strings.ToLower(c)) {
				t.Fatalf("UI import summary/validation leaked canary %q: %s", c, s)
			}
		}
	}

	// Non-loopback listen 0.0.0.0:1080 must require explicit acknowledgement before Import enables.
	if !ui.importNeedsExternalAck {
		t.Fatalf("expected non-loopback 0.0.0.0:1080 to require explicit acknowledgement")
	}
	if ui.canSubmitImport() {
		t.Fatalf("Import button must remain disabled until external listen checkbox is checked")
	}
	ui.importAckExternal = true
	if !ui.canSubmitImport() {
		t.Fatalf("expected Import button to enable after external listen acknowledgement")
	}

	// Keep reference to internal importRaw backing array to verify zeroing on commit!
	backing := ui.importRaw

	var ops op.Ops
	var router input.Router
	gtx := layout.Context{
		Ops:         &ops,
		Now:         time.Now(),
		Source:      router.Source(),
		Metric:      unit.Metric{PxPerDp: 1, PxPerSp: 1},
		Constraints: layout.Exact(image.Pt(440, 680)),
	}

	// First commit attempt when secure storage is unavailable must NOT silently fall back:
	// it must pause and activate importPromptMemOnly (§6.4).
	ui.commitImport(gtx, mb.Snapshot(), false)
	if !ui.importPromptMemOnly {
		t.Fatalf("expected importPromptMemOnly=true when secure storage is unavailable")
	}
	if mb.InMemoryOnly() {
		t.Fatalf("backend must not silently switch to memory-only before user clicks Keep in memory only")
	}

	// Second commit with explicit forceMemory=true succeeds and zeroes secret buffer immediately.
	ui.commitImport(gtx, mb.Snapshot(), true)
	if !mb.InMemoryOnly() {
		t.Fatalf("expected InMemoryOnly=true after explicit user consent")
	}
	if len(ui.importRaw) != 0 {
		t.Fatalf("expected importRaw to be cleared after import")
	}
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("secret byte at index %d was not zeroed in memory after import", i)
		}
	}

	// Verify Diagnostics formatted report never includes hostnames, IPs, keys, or links.
	_, rawReport := formatDiagnoseLines(core.DiagnoseResult{
		ServerIndex: 0,
		ServerName:  "canary-node",
		Connected:   true,
		HandshakeMs: 42,
		Throughput:  10.0,
	}, false)
	for _, forbidden := range []string{"203.0.113.99", canaryID, canaryPSK, canarySec, canaryPass, "protom://"} {
		if strings.Contains(strings.ToLower(rawReport), strings.ToLower(forbidden)) {
			t.Fatalf("diagnose report leaked %q:\n%s", forbidden, rawReport)
		}
	}
}

type guiTestPersistentBackend struct {
	mu   sync.Mutex
	keys map[string][]byte
}

func (b *guiTestPersistentBackend) Name() string     { return "gui-test-persistent" }
func (b *guiTestPersistentBackend) Persistent() bool { return true }
func (b *guiTestPersistentBackend) Get(ref string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.keys[ref]
	if !ok {
		return nil, profiles.ErrSecretNotFound
	}
	return append([]byte(nil), v...), nil
}
func (b *guiTestPersistentBackend) Set(ref string, secret []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.keys == nil {
		b.keys = make(map[string][]byte)
	}
	b.keys[ref] = append([]byte(nil), secret...)
	return nil
}
func (b *guiTestPersistentBackend) Delete(ref string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.keys, ref)
	return nil
}

type guiUnavailableBackend struct{}

func (guiUnavailableBackend) Name() string     { return "unavailable" }
func (guiUnavailableBackend) Persistent() bool { return true }
func (guiUnavailableBackend) Get(string) ([]byte, error) {
	return nil, profiles.ErrSecretStoreUnavailable
}
func (guiUnavailableBackend) Set(string, []byte) error { return profiles.ErrSecretStoreUnavailable }
func (guiUnavailableBackend) Delete(string) error      { return profiles.ErrSecretStoreUnavailable }

func TestLiveBackendProfileLifecycleAndSessionStartStop(t *testing.T) {
	// 1. Verify LiveBackend prompts before memory-only fallback when OS secret store is unavailable.
	lbUnavail, err := NewLiveBackend(LiveBackendOptions{
		StateDir:      t.TempDir(),
		SecretBackend: guiUnavailableBackend{},
	})
	if err != nil {
		t.Fatalf("NewLiveBackend with unavailable secret store: %v", err)
	}
	raw := buildSampleLinksRaw()
	if _, err := lbUnavail.ImportProfile("Test", raw, false, false); !errors.Is(err, ErrStorageUnavailablePrompt) {
		t.Fatalf("expected ErrStorageUnavailablePrompt, got %v", err)
	}

	// 2. Verify persistent LiveBackend import, rename, start, stop, and delete.
	lb, err := NewLiveBackend(LiveBackendOptions{
		StateDir:      t.TempDir(),
		SecretBackend: &guiTestPersistentBackend{},
	})
	if err != nil {
		t.Fatalf("NewLiveBackend: %v", err)
	}
	defer lb.Close()

	var uid [8]byte
	var psk, sec [32]byte
	l1 := config.Link{
		Name:          "ams",
		Server:        "127.0.0.1:443",
		Epoch:         time.Now().UTC().Format("2006-01"),
		UserID:        uid,
		PSK:           psk,
		DialectSecret: sec,
	}
	ephemeralJSON := []byte(`{"socks5":"127.0.0.1:0","links":["` + l1.String() + `"]}`)

	ps, err := lb.ImportProfile("InitialName", ephemeralJSON, false, false)
	if err != nil {
		t.Fatalf("ImportProfile: %v", err)
	}
	renamed, err := lb.RenameProfile(ps.ID, "Amsterdam HQ")
	if err != nil || renamed.Name != "Amsterdam HQ" {
		t.Fatalf("RenameProfile: %+v, err=%v", renamed, err)
	}

	sid, err := lb.StartSession(context.Background(), ps.ID, core.ModeLocal)
	if err != nil || sid == 0 {
		t.Fatalf("StartSession: sid=%d err=%v", sid, err)
	}
	if snap := lb.Snapshot(); snap.State != core.StateRunning || snap.SOCKS5Addr == "" {
		t.Fatalf("unexpected running snapshot: %+v", snap)
	}
	if err := lb.StopSession(context.Background()); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	if err := lb.DeleteProfile(ps.ID); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	if got := lb.ListProfiles(); len(got) != 0 {
		t.Fatalf("expected 0 profiles after delete, got %d", len(got))
	}
}
