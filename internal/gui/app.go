package gui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"gioui.org/io/clipboard"
	"gioui.org/io/event"
	"gioui.org/io/key"
	"gioui.org/io/transfer"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/text"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"protom/core"
	"protom/internal/gui/fonts"
	"protom/internal/gui/theme"
	"protom/internal/platform"
	"protom/internal/profiles"
	"protom/internal/transport"
)

// SheetID identifies which bottom sheet is open over the main view.
type SheetID uint8

const (
	SheetNone SheetID = iota
	SheetProfiles
	SheetDiagnostics
)

type serverProbeObs struct {
	probing   bool
	known     bool
	reachable bool
	cooling   bool
	timedOut  bool
	latencyMs int64
}

type diagLine struct {
	text  string
	color color.NRGBA
}

// UI owns the state, widgets, animations, and event handlers for one protoM
// desktop Gio window.
type UI struct {
	shaper  *text.Shaper
	mtheme  *material.Theme
	backend Backend

	// Optional callback triggered whenever background operations complete so an
	// OS window can call w.Invalidate().
	onInvalidate func()

	ReducedMotion bool
	TunName       string
	TunMTU        int
	IPv6Blocked   bool

	// Cached profiles and active selection.
	profiles        []ProfileSummary
	activeProfileID string
	selectedMode    core.Mode
	reconnectNeeded bool

	// Monotonic session counter retention (§5.1): preserved in tertiary after
	// Stop until the next session ID starts.
	lastSessionID uint64
	retainedCnt   core.Counters
	hasRetained   bool
	sweepStart    time.Time

	// Async state protected by asyncMu (mutated from background goroutines,
	// copied during Frame layout).
	asyncMu      sync.Mutex
	serverProbes map[string]map[int]serverProbeObs // profileID -> serverIndex -> obs
	diagRunning  bool
	diagCancel   context.CancelFunc
	diagStep     int
	diagTotal    int
	diagStepName string
	diagLines    []diagLine
	diagRawCopy  string
	pendingToast string

	// Sheet state & animation.
	activeSheet   SheetID
	closingSheet  SheetID
	sheetAnimFrom time.Time
	sheetOpening  bool

	// Toast state (§4.4: 3.2s non-blocking).
	toastText  string
	toastUntil time.Time

	// Main screen widgets.
	keyFocusTag     struct{}
	clipboardTag    struct{}
	healthDotBtn    widget.Clickable
	profilesNavBtn  widget.Clickable
	diagNavBtn      widget.Clickable
	bannerActionBtn widget.Clickable
	profileTitleBtn widget.Clickable
	modeSegmentBtns [3]widget.Clickable
	connectBtn      widget.Clickable
	serverRowNavBtn widget.Clickable

	// Profiles sheet widgets & write-only import buffer (§5.5, §6.1-6.4).
	sheetScrimBtn    widget.Clickable
	sheetCloseBtn    widget.Clickable
	profilesList     widget.List
	profileRowClicks []profileRowWidgets
	overflowOpenID   string
	renamingID       string
	renameEditor     widget.Editor
	renameSaveBtn    widget.Clickable
	renameCancelBtn  widget.Clickable
	confirmDeleteID  string
	confirmUntil     time.Time
	confirmDelBtn    widget.Clickable
	confirmCancelBtn widget.Clickable

	pasteFieldBtn          widget.Clickable
	pasteFieldFocused      bool
	pasteClearBtn          widget.Clickable
	pasteClipBtn           widget.Clickable
	openFileBtn            widget.Clickable
	importSubmitBtn        widget.Clickable
	externalAckBtn         widget.Clickable
	memOnlyConfirmBtn      widget.Clickable
	memOnlyCancelBtn       widget.Clickable
	filePathOpen           bool
	filePathEditor         widget.Editor
	filePathLoadBtn        widget.Clickable
	filePathCancelBtn      widget.Clickable
	importRaw              []byte // write-only secret buffer; NEVER rendered!
	importFromClip         bool
	importSummaryLabel     string
	importValidation       core.ValidationResult
	importExternalAddr     string
	importNeedsExternalAck bool
	importExternalHasAuth  bool
	importAckExternal      bool
	importPromptMemOnly    bool

	// Diagnostics sheet widgets.
	diagScrollList   widget.List
	diagReportList   widget.List
	diagSelectedSrv  int
	diagServerClicks []diagServerWidgets
	diagRunCancelBtn widget.Clickable
	diagCopyBtn      widget.Clickable
}

type profileRowWidgets struct {
	selectBtn    widget.Clickable
	overflowBtn  widget.Clickable
	renameActBtn widget.Clickable
	activeActBtn widget.Clickable
	deleteActBtn widget.Clickable
}

type diagServerWidgets struct {
	selectBtn widget.Clickable
	probeBtn  widget.Clickable
}

// NewUI creates a desktop Gio UI instance bound to backend.
func NewUI(backend Backend, onInvalidate func()) (*UI, error) {
	shaper, err := fonts.NewShaper()
	if err != nil {
		return nil, err
	}
	u := &UI{
		shaper:       shaper,
		mtheme:       theme.NewMaterialTheme(shaper),
		backend:      backend,
		onInvalidate: onInvalidate,
		TunName:      platform.DefaultTunName,
		TunMTU:       platform.DefaultTunMTU,
		IPv6Blocked:  true,
		selectedMode: core.ModeLocal,
		serverProbes: make(map[string]map[int]serverProbeObs),
	}
	u.profilesList.Axis = layout.Vertical
	u.diagScrollList.Axis = layout.Vertical
	u.diagReportList.Axis = layout.Vertical
	u.renameEditor.SingleLine = true
	u.renameEditor.Submit = true
	u.renameEditor.MaxLen = 80
	u.filePathEditor.SingleLine = true
	u.filePathEditor.Submit = true
	u.filePathEditor.MaxLen = 512

	u.RefreshProfiles()
	return u, nil
}

// SetSnapshotTimeForTest seeds sweep/animation timestamps for deterministic
// offscreen screenshot tests.
func (u *UI) SetReducedMotion(v bool) {
	u.ReducedMotion = v
}

// OpenSheet opens the specified sheet immediately (or with animation on next frame).
func (u *UI) OpenSheet(id SheetID, now time.Time) {
	if id == u.activeSheet {
		return
	}
	u.closingSheet = SheetNone
	u.activeSheet = id
	u.sheetOpening = true
	if !u.ReducedMotion && !now.IsZero() {
		u.sheetAnimFrom = now
	} else {
		u.sheetAnimFrom = time.Time{}
	}
	if id == SheetProfiles && len(u.profiles) == 0 {
		u.pasteFieldFocused = true
	}
}

// CloseSheet dismisses any open bottom sheet.
func (u *UI) CloseSheet(now time.Time) {
	if u.activeSheet == SheetNone {
		return
	}
	prev := u.activeSheet
	u.activeSheet = SheetNone
	u.pasteFieldFocused = false
	u.overflowOpenID = ""
	u.renamingID = ""
	u.confirmDeleteID = ""
	if !u.ReducedMotion && !now.IsZero() {
		u.closingSheet = prev
		u.sheetOpening = false
		u.sheetAnimFrom = now
	} else {
		u.closingSheet = SheetNone
	}
}

// SelectMode sets the desktop session mode when no session is active.
func (u *UI) SelectMode(m core.Mode) {
	snap := u.backend.Snapshot()
	if isSessionLocked(snap.State) {
		return
	}
	u.selectedMode = m
}

// SetImportBytesForTest loads raw profile bytes into the write-only import
// buffer exactly as a clipboard paste or file load does (never echoing raw text).
func (u *UI) LoadImportBuffer(raw []byte, fromClipboard bool) {
	u.clearImportBuffer()
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return
	}
	cp := make([]byte, len(trimmed))
	copy(cp, trimmed)
	u.importRaw = cp
	u.importFromClip = fromClipboard
	u.importPromptMemOnly = false
	u.importAckExternal = false
	u.evaluateImportBuffer()
}

func (u *UI) clearImportBuffer() {
	if len(u.importRaw) > 0 {
		clear(u.importRaw)
		u.importRaw = nil
	}
	u.importFromClip = false
	u.importSummaryLabel = ""
	u.importValidation = core.ValidationResult{}
	u.importExternalAddr = ""
	u.importNeedsExternalAck = false
	u.importExternalHasAuth = false
	u.importAckExternal = false
	u.importPromptMemOnly = false
}

func (u *UI) evaluateImportBuffer() {
	if len(u.importRaw) == 0 {
		return
	}
	// Derive non-secret format label ("1 link", "N links", or "client JSON").
	if u.importRaw[0] == '{' {
		u.importSummaryLabel = fmt.Sprintf("client JSON · %s", theme.FormatKBHeld(len(u.importRaw)))
	} else {
		n := countNonEmptyLinesBytes(u.importRaw)
		if n == 1 {
			u.importSummaryLabel = fmt.Sprintf("1 link · %s", theme.FormatKBHeld(len(u.importRaw)))
		} else {
			u.importSummaryLabel = fmt.Sprintf("%d links · %s", n, theme.FormatKBHeld(len(u.importRaw)))
		}
	}

	strictRes := u.backend.ValidateRaw(u.importRaw, false)
	if !strictRes.Valid && strictRes.Code == string(profiles.CodeExternalListen) {
		// Check if valid once external listen is acknowledged (§5.5).
		extRes := u.backend.ValidateRaw(u.importRaw, true)
		if extRes.Valid {
			u.importNeedsExternalAck = true
			u.importExternalHasAuth = extRes.Summary.HasAuth
			addr := extRes.Summary.SOCKS5
			if addr == "" || core.IsLoopbackListen(addr) {
				addr = extRes.Summary.HTTP
			}
			u.importExternalAddr = profiles.SanitizeText(addr)
			u.importValidation = extRes
			return
		}
	}
	u.importNeedsExternalAck = false
	u.importExternalAddr = ""
	u.importValidation = strictRes
}

func countNonEmptyLinesBytes(b []byte) int {
	count := 0
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) > 0 {
			count++
		}
	}
	if count == 0 {
		return 1
	}
	return count
}

// RefreshProfiles reloads non-secret profile metadata from Backend.
func (u *UI) RefreshProfiles() {
	u.profiles = u.backend.ListProfiles()
	if len(u.profileRowClicks) < len(u.profiles) {
		extra := make([]profileRowWidgets, len(u.profiles)-len(u.profileRowClicks))
		u.profileRowClicks = append(u.profileRowClicks, extra...)
	}
	if len(u.profiles) == 0 {
		u.activeProfileID = ""
		return
	}
	found := false
	for _, p := range u.profiles {
		if p.ID == u.activeProfileID {
			found = true
			break
		}
	}
	if !found {
		// Prefer currently running session profile if present.
		snap := u.backend.Snapshot()
		for _, p := range u.profiles {
			if p.ID == snap.ProfileID {
				u.activeProfileID = p.ID
				found = true
				break
			}
		}
		if !found {
			u.activeProfileID = u.profiles[0].ID
		}
	}
	u.ensureDiagServerWidgets()
}

func (u *UI) ensureDiagServerWidgets() {
	cnt := 0
	if p, ok := u.activeProfile(); ok {
		cnt = p.ServerCount
	}
	if snap := u.backend.Snapshot(); len(snap.Servers) > cnt {
		cnt = len(snap.Servers)
	}
	if len(u.diagServerClicks) < cnt {
		u.diagServerClicks = append(u.diagServerClicks, make([]diagServerWidgets, cnt-len(u.diagServerClicks))...)
	}
	if u.diagSelectedSrv >= cnt {
		u.diagSelectedSrv = 0
	}
}

func (u *UI) activeProfile() (ProfileSummary, bool) {
	for _, p := range u.profiles {
		if p.ID == u.activeProfileID {
			return p, true
		}
	}
	return ProfileSummary{}, false
}

func (u *UI) invalidate() {
	if u.onInvalidate != nil {
		u.onInvalidate()
	}
}

func (u *UI) showToast(now time.Time, msg string) {
	u.toastText = profiles.SanitizeText(msg)
	if now.IsZero() {
		now = time.Now()
	}
	u.toastUntil = now.Add(theme.DurationToast)
}

func (u *UI) queueToastAsync(msg string) {
	u.asyncMu.Lock()
	u.pendingToast = profiles.SanitizeText(msg)
	u.asyncMu.Unlock()
	u.invalidate()
}

func isSessionLocked(st core.State) bool {
	return st == core.StateStarting || st == core.StateRunning || st == core.StateStopping
}

// Layout renders one complete Gio frame of the protoM desktop client.
func (u *UI) Layout(gtx layout.Context) layout.Dimensions {
	if gtx.Now.IsZero() {
		gtx.Now = time.Now()
	}

	// Drain async toast notifications.
	u.asyncMu.Lock()
	if u.pendingToast != "" {
		u.showToast(gtx.Now, u.pendingToast)
		u.pendingToast = ""
	}
	u.asyncMu.Unlock()

	// Expire inline delete confirmation after 5s (§4.3).
	if u.confirmDeleteID != "" && !u.confirmUntil.IsZero() && !gtx.Now.Before(u.confirmUntil) {
		u.confirmDeleteID = ""
	}

	// Process global keyboard shortcuts & clipboard events.
	u.processGlobalInput(gtx)

	snap := u.backend.Snapshot()
	u.syncCounters(gtx.Now, snap)

	// Fill full window background with obsidian bg.base (#0A0A0A).
	winSize := gtx.Constraints.Max
	fillRect(gtx.Ops, image.Rectangle{Max: winSize}, theme.BgBase)

	// Center content column at max width 440dp when window is resized wider (§5.1).
	maxContentW := gtx.Dp(theme.ContentMaxW)
	contentW := min(winSize.X, maxContentW)
	contentX := (winSize.X - contentW) / 2
	contentRect := image.Rect(contentX, 0, contentX+contentW, winSize.Y)

	colOff := op.Offset(image.Pt(contentX, 0)).Push(gtx.Ops)
	cgtx := gtx
	cgtx.Constraints = layout.Exact(image.Pt(contentW, winSize.Y))

	animating := u.layoutMainColumn(cgtx, snap)
	if u.layoutSheetOverlay(cgtx, snap) {
		animating = true
	}
	if u.layoutToast(cgtx) {
		animating = true
	}
	colOff.Pop()

	// Schedule frame invalidation: 60fps only while animating, 1 Hz while session
	// is running, zero idle redraws otherwise (§7.1).
	if animating {
		gtx.Execute(op.InvalidateCmd{})
	} else if snap.State == core.StateRunning {
		gtx.Execute(op.InvalidateCmd{At: gtx.Now.Add(theme.TelemetryTick)})
	} else if u.confirmDeleteID != "" && !u.confirmUntil.IsZero() {
		gtx.Execute(op.InvalidateCmd{At: u.confirmUntil})
	}
	_ = contentRect
	return layout.Dimensions{Size: winSize}
}

func (u *UI) syncCounters(now time.Time, snap core.Snapshot) {
	if snap.State == core.StateStarting && u.sweepStart.IsZero() {
		u.sweepStart = now
	} else if snap.State != core.StateStarting {
		u.sweepStart = time.Time{}
	}

	if snap.SessionID != 0 && snap.SessionID != u.lastSessionID {
		u.lastSessionID = snap.SessionID
		u.retainedCnt = core.Counters{}
		u.hasRetained = true
	}
	if snap.State == core.StateRunning || snap.State == core.StateStopping {
		u.hasRetained = true
		c := snap.Counters
		if c.PayloadTxBytes > u.retainedCnt.PayloadTxBytes {
			u.retainedCnt.PayloadTxBytes = c.PayloadTxBytes
		}
		if c.PayloadRxBytes > u.retainedCnt.PayloadRxBytes {
			u.retainedCnt.PayloadRxBytes = c.PayloadRxBytes
		}
		if c.TransportTxBytes > u.retainedCnt.TransportTxBytes {
			u.retainedCnt.TransportTxBytes = c.TransportTxBytes
		}
		if c.TransportRxBytes > u.retainedCnt.TransportRxBytes {
			u.retainedCnt.TransportRxBytes = c.TransportRxBytes
		}
		if c.DirectUDPTxBytes > u.retainedCnt.DirectUDPTxBytes {
			u.retainedCnt.DirectUDPTxBytes = c.DirectUDPTxBytes
		}
		if c.DirectUDPRxBytes > u.retainedCnt.DirectUDPRxBytes {
			u.retainedCnt.DirectUDPRxBytes = c.DirectUDPRxBytes
		}
		u.retainedCnt.PoolConns = c.PoolConns
		u.retainedCnt.ActiveStreams = c.ActiveStreams
		u.retainedCnt.CutoffLimit = c.CutoffLimit
		u.retainedCnt.Failures = c.Failures
		u.retainedCnt.Cooling = c.Cooling
	}
}

func (u *UI) processGlobalInput(gtx layout.Context) {
	// Register clipboard target and global key shortcuts across the window.
	area := clip.Rect(image.Rectangle{Max: gtx.Constraints.Max}).Push(gtx.Ops)
	event.Op(gtx.Ops, &u.keyFocusTag)
	event.Op(gtx.Ops, &u.clipboardTag)
	area.Pop()

	for {
		ev, ok := gtx.Event(
			transfer.TargetFilter{Target: &u.clipboardTag, Type: "application/text"},
			transfer.TargetFilter{Target: &u.clipboardTag, Type: "text/plain"},
			key.Filter{Name: key.NameEscape},
			key.Filter{Name: key.NameReturn},
			key.Filter{Name: key.NameEnter},
			key.Filter{Name: key.NameSpace},
			key.Filter{Name: key.NameLeftArrow},
			key.Filter{Name: key.NameRightArrow},
			key.Filter{Name: "P", Required: key.ModCtrl},
			key.Filter{Name: "D", Required: key.ModCtrl},
			key.Filter{Name: "V", Required: key.ModCtrl},
			key.Filter{Name: "1", Required: key.ModCtrl},
			key.Filter{Name: "2", Required: key.ModCtrl},
			key.Filter{Name: "3", Required: key.ModCtrl},
		)
		if !ok {
			break
		}
		switch e := ev.(type) {
		case transfer.DataEvent:
			rc := e.Open()
			if rc != nil {
				data, err := io.ReadAll(io.LimitReader(rc, 4<<20))
				_ = rc.Close()
				if err == nil && len(bytes.TrimSpace(data)) > 0 {
					u.LoadImportBuffer(data, true)
				}
				clear(data)
			}
		case key.Event:
			if e.State != key.Press {
				continue
			}
			u.handleKeyPress(gtx, e)
		}
	}
}

func (u *UI) handleKeyPress(gtx layout.Context, e key.Event) {
	if e.Modifiers.Contain(key.ModCtrl) {
		switch e.Name {
		case "P":
			if u.activeSheet == SheetProfiles {
				u.CloseSheet(gtx.Now)
			} else {
				u.OpenSheet(SheetProfiles, gtx.Now)
			}
			return
		case "D":
			if u.activeSheet == SheetDiagnostics {
				u.CloseSheet(gtx.Now)
			} else {
				u.OpenSheet(SheetDiagnostics, gtx.Now)
			}
			return
		case "V":
			if u.activeSheet == SheetProfiles && u.renamingID == "" && !u.filePathOpen {
				gtx.Execute(clipboard.ReadCmd{Tag: &u.clipboardTag})
			}
			return
		case "1":
			u.SelectMode(core.ModeLocal)
			return
		case "2":
			u.SelectMode(core.ModeSystemProxy)
			return
		case "3":
			u.SelectMode(core.ModeTUN)
			return
		}
	}

	switch e.Name {
	case key.NameEscape:
		if u.confirmDeleteID != "" {
			u.confirmDeleteID = ""
			return
		}
		if u.renamingID != "" {
			u.renamingID = ""
			return
		}
		if u.filePathOpen {
			u.filePathOpen = false
			u.filePathEditor.SetText("")
			return
		}
		if u.overflowOpenID != "" {
			u.overflowOpenID = ""
			return
		}
		if u.activeSheet != SheetNone {
			u.CloseSheet(gtx.Now)
			return
		}
	case key.NameReturn, key.NameEnter, key.NameSpace:
		if u.activeSheet == SheetNone {
			u.triggerConnectAction(gtx.Now)
		}
	case key.NameLeftArrow:
		if u.activeSheet == SheetNone {
			switch u.selectedMode {
			case core.ModeTUN:
				u.SelectMode(core.ModeSystemProxy)
			case core.ModeSystemProxy:
				u.SelectMode(core.ModeLocal)
			}
		}
	case key.NameRightArrow:
		if u.activeSheet == SheetNone {
			switch u.selectedMode {
			case core.ModeLocal:
				u.SelectMode(core.ModeSystemProxy)
			case core.ModeSystemProxy:
				u.SelectMode(core.ModeTUN)
			}
		}
	}
}

func (u *UI) triggerConnectAction(now time.Time) {
	snap := u.backend.Snapshot()
	if len(u.profiles) == 0 {
		u.OpenSheet(SheetProfiles, now)
		u.pasteFieldFocused = true
		return
	}
	switch snap.State {
	case core.StateStarting, core.StateRunning:
		go func() {
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = u.backend.StopSession(sctx)
			u.invalidate()
		}()
	case core.StateStopping:
		// Ignore while disconnecting (§4.1).
	default:
		avail := u.backend.CheckMode(u.selectedMode)
		if !avail.Available {
			return
		}
		prof, ok := u.activeProfile()
		if !ok {
			u.OpenSheet(SheetProfiles, now)
			return
		}
		u.reconnectNeeded = false
		mode := u.selectedMode
		go func() {
			_, err := u.backend.StartSession(context.Background(), prof.ID, mode)
			if errors.Is(err, core.ErrBusy) {
				u.queueToastAsync("Already starting")
			}
			u.invalidate()
		}()
	}
}

func (u *UI) layoutMainColumn(gtx layout.Context, snap core.Snapshot) (animating bool) {
	w := gtx.Constraints.Max.X
	totalH := gtx.Constraints.Max.Y
	hairline := max(1, gtx.Dp(theme.DividerHeight))

	// Handle top bar and main screen button clicks before drawing.
	if u.profilesNavBtn.Clicked(gtx) {
		if u.activeSheet == SheetProfiles {
			u.CloseSheet(gtx.Now)
		} else {
			u.OpenSheet(SheetProfiles, gtx.Now)
		}
	}
	if u.diagNavBtn.Clicked(gtx) {
		if u.activeSheet == SheetDiagnostics {
			u.CloseSheet(gtx.Now)
		} else {
			u.OpenSheet(SheetDiagnostics, gtx.Now)
		}
	}
	if u.profileTitleBtn.Clicked(gtx) && u.activeSheet == SheetNone {
		u.OpenSheet(SheetProfiles, gtx.Now)
	}
	if u.serverRowNavBtn.Clicked(gtx) && u.activeSheet == SheetNone {
		u.OpenSheet(SheetDiagnostics, gtx.Now)
	}
	modes := [3]core.Mode{core.ModeLocal, core.ModeSystemProxy, core.ModeTUN}
	for i := 0; i < 3; i++ {
		if u.modeSegmentBtns[i].Clicked(gtx) && u.activeSheet == SheetNone {
			u.SelectMode(modes[i])
		}
	}
	if u.connectBtn.Clicked(gtx) && u.activeSheet == SheetNone {
		u.triggerConnectAction(gtx.Now)
	}

	// 1. Top bar (y = 0..52)
	topH := gtx.Dp(theme.TopBarHeight)
	topGtx := gtx
	topGtx.Constraints = layout.Exact(image.Pt(w, topH))
	healthTooltip := u.layoutTopBar(topGtx, snap)

	y := topH
	// 2. Top bar divider (1dp line.subtle, full width)
	fillRect(gtx.Ops, image.Rect(0, y, w, y+hairline), theme.LineSubtle)
	y += hairline

	// 3. Optional warning / restore banner slot (§4.4, §6.4-6.6)
	if banner := u.currentBanner(snap); banner.show {
		bOff := op.Offset(image.Pt(0, y)).Push(gtx.Ops)
		bGtx := gtx
		bGtx.Constraints = layout.Constraints{
			Min: image.Pt(w, gtx.Dp(theme.BannerMinHeight)),
			Max: image.Pt(w, gtx.Dp(88)),
		}
		bDims := u.layoutBanner(bGtx, banner)
		bOff.Pop()
		y += bDims.Size.Y
	}

	// 4. Hero surface (384dp)
	heroH := gtx.Dp(theme.HeroHeight)
	hOff := op.Offset(image.Pt(0, y)).Push(gtx.Ops)
	hGtx := gtx
	hGtx.Constraints = layout.Exact(image.Pt(w, heroH))
	if u.layoutHero(hGtx, snap) {
		animating = true
	}
	hOff.Pop()
	y += heroH

	// 5. Bottom-docked Telemetry strip (161dp) + Footer (36dp), separated by flex gap.
	telemH := gtx.Dp(theme.TelemetryHeight)
	footerH := gtx.Dp(theme.FooterHeight)
	bottomStart := max(y, totalH-telemH-footerH)

	tOff := op.Offset(image.Pt(0, bottomStart)).Push(gtx.Ops)
	tGtx := gtx
	tGtx.Constraints = layout.Exact(image.Pt(w, telemH))
	u.layoutTelemetryStrip(tGtx, snap)
	tOff.Pop()

	fOff := op.Offset(image.Pt(0, bottomStart+telemH)).Push(gtx.Ops)
	fGtx := gtx
	fGtx.Constraints = layout.Exact(image.Pt(w, footerH))
	u.layoutFooter(fGtx, snap)
	fOff.Pop()

	// Render health dot tooltip above hero if hovered (§5.1).
	if healthTooltip != "" && u.healthDotBtn.Hovered() && u.activeSheet == SheetNone {
		u.drawHealthTooltip(gtx, healthTooltip)
	}

	return animating
}

func (u *UI) healthStatus(snap core.Snapshot) (DotKind, string) {
	if u.backend.RestorePending() {
		return DotDanger, "Previous network settings not fully restored"
	}
	if snap.State == core.StateFailed {
		return DotDanger, "Last session attempt failed"
	}
	if u.backend.InMemoryOnly() {
		return DotWarning, "Memory-only storage: profiles are lost on exit"
	}
	if u.backend.SecureStorageUnavailable() {
		return DotWarning, "Secure OS storage unavailable"
	}
	return DotOK, "Secure storage active"
}

func (u *UI) layoutTopBar(gtx layout.Context, snap core.Snapshot) (tooltip string) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	gutter := gtx.Dp(theme.GutterDesktop)

	// Left: wordmark `proto` in bone (#F2F0EB) + `M` in cream (#EAE3D2) + 8dp + health dot.
	protoM := measureStyledText(gtx, u.shaper, theme.StyleWordmark, 1, "proto")
	mM := measureStyledText(gtx, u.shaper, theme.StyleWordmark, 1, "M")
	wmY := (h - protoM.Size.Y) / 2

	pOff := op.Offset(image.Pt(gutter, wmY)).Push(gtx.Ops)
	pg := gtx
	pg.Constraints = layout.Exact(protoM.Size.Add(image.Pt(2, 2)))
	layoutStyledText(pg, u.shaper, theme.StyleWordmark, theme.TextPrimary, text.Start, 1, "proto")
	pOff.Pop()

	mOff := op.Offset(image.Pt(gutter+protoM.Size.X, wmY)).Push(gtx.Ops)
	mg := gtx
	mg.Constraints = layout.Exact(mM.Size.Add(image.Pt(4, 2)))
	layoutStyledText(mg, u.shaper, theme.StyleWordmark, theme.AccentBase, text.Start, 1, "M")
	mOff.Pop()

	dotKind, tip := u.healthStatus(snap)
	dotPx := gtx.Dp(theme.StatusDotTopBar)
	dotX := gutter + protoM.Size.X + mM.Size.X + gtx.Dp(theme.Space8)
	dotY := (h - dotPx) / 2
	dOff := op.Offset(image.Pt(dotX-4, dotY-4)).Push(gtx.Ops)
	dg := gtx
	dg.Constraints = layout.Exact(image.Pt(dotPx+8, dotPx+8))
	u.healthDotBtn.Layout(dg, func(gtx layout.Context) layout.Dimensions {
		inOff := op.Offset(image.Pt(4, 4)).Push(gtx.Ops)
		drawStatusDot(gtx, theme.StatusDotTopBar, dotKind, theme.BgBase)
		inOff.Pop()
		return layout.Dimensions{Size: image.Pt(dotPx+8, dotPx+8)}
	})
	dOff.Pop()

	// Right: `Profiles` and `Diagnostics` ghost triggers (§5.1).
	diagM := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Diagnostics")
	profM := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Profiles")
	ghostPad := gtx.Dp(theme.ButtonGhostPadH)
	ghostH := gtx.Dp(theme.ButtonGhostHeight)
	btnY := (h - ghostH) / 2

	diagW := diagM.Size.X + 2*ghostPad
	profW := profM.Size.X + 2*ghostPad
	diagX := w - gutter - diagW
	profX := diagX - gtx.Dp(theme.Space8) - profW

	prOff := op.Offset(image.Pt(profX, btnY)).Push(gtx.Ops)
	prg := gtx
	prg.Constraints = layout.Exact(image.Pt(profW, ghostH))
	drawGhostButton(prg, u.shaper, &u.profilesNavBtn, "Profiles", true, u.activeSheet == SheetProfiles)
	prOff.Pop()

	diOff := op.Offset(image.Pt(diagX, btnY)).Push(gtx.Ops)
	dig := gtx
	dig.Constraints = layout.Exact(image.Pt(diagW, ghostH))
	drawGhostButton(dig, u.shaper, &u.diagNavBtn, "Diagnostics", true, u.activeSheet == SheetDiagnostics)
	diOff.Pop()

	return tip
}

func (u *UI) drawHealthTooltip(gtx layout.Context, tip string) {
	gutter := gtx.Dp(theme.GutterDesktop)
	m := measureStyledText(gtx, u.shaper, theme.StyleCaption, 1, tip)
	padH := gtx.Dp(theme.Space12)
	padV := gtx.Dp(theme.Space8)
	box := image.Rect(0, 0, m.Size.X+2*padH, m.Size.Y+2*padV)
	hairline := max(1, gtx.Dp(theme.BorderHairline))

	off := op.Offset(image.Pt(gutter, gtx.Dp(theme.TopBarHeight)+gtx.Dp(theme.Space4))).Push(gtx.Ops)
	drawBorderedRRect(gtx.Ops, box, gtx.Dp(theme.RadiusMD), hairline, theme.LineDefault, theme.SurfaceS1)
	tOff := op.Offset(image.Pt(padH, padV)).Push(gtx.Ops)
	tg := gtx
	tg.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
	layoutStyledText(tg, u.shaper, theme.StyleCaption, theme.TextPrimary, text.Start, 1, tip)
	tOff.Pop()
	off.Pop()
}

type bannerSpec struct {
	show      bool
	barColor  color.NRGBA
	message   string
	actionLbl string
	kind      string
}

func (u *UI) currentBanner(snap core.Snapshot) bannerSpec {
	if u.backend.RestorePending() {
		return bannerSpec{
			show:      true,
			barColor:  theme.StatusDanger,
			message:   "Previous network settings not fully restored.",
			actionLbl: "Retry restore",
			kind:      "restore",
		}
	}
	if u.backend.InMemoryOnly() {
		return bannerSpec{
			show:      true,
			barColor:  theme.StatusWarning,
			message:   "Secure storage unavailable · profiles are kept in memory and lost on exit.",
			actionLbl: "Retry",
			kind:      "storage",
		}
	}
	if prof, ok := u.activeProfile(); ok && prof.ExternalListen && !prof.HasAuth {
		effMode := u.effectiveMode(snap)
		if effMode != core.ModeTUN {
			return bannerSpec{
				show:      true,
				barColor:  theme.StatusWarning,
				message:   "Proxy reachable from your network without auth.",
				actionLbl: "Details",
				kind:      "exposed",
			}
		}
	}
	return bannerSpec{}
}

func (u *UI) layoutBanner(gtx layout.Context, b bannerSpec) layout.Dimensions {
	if u.bannerActionBtn.Clicked(gtx) && u.activeSheet == SheetNone {
		switch b.kind {
		case "restore":
			if err := u.backend.RetryRestore(); err != nil {
				u.showToast(gtx.Now, "Restore retry failed")
			} else {
				u.showToast(gtx.Now, "Network settings restored")
			}
		case "storage":
			if err := u.backend.RetrySecureStorage(); err != nil {
				u.showToast(gtx.Now, "Secure storage still unavailable")
			} else {
				u.RefreshProfiles()
				u.showToast(gtx.Now, "Secure storage active")
			}
		case "exposed":
			u.OpenSheet(SheetProfiles, gtx.Now)
		}
	}

	w := gtx.Constraints.Max.X
	padH := gtx.Dp(theme.BannerPaddingH)
	barW := max(2, gtx.Dp(theme.BannerBarWidth))
	hairline := max(1, gtx.Dp(theme.DividerHeight))
	ghostH := gtx.Dp(theme.ButtonGhostHeight)
	actM := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, b.actionLbl)
	actW := actM.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)

	txtMaxW := max(80, w-2*padH-actW-gtx.Dp(theme.Space8))
	tg := gtx
	tg.Constraints = layout.Constraints{Max: image.Pt(txtMaxW, 80)}
	rec := op.Record(gtx.Ops)
	tDims := layoutStyledText(tg, u.shaper, theme.StyleCaption, theme.TextPrimary, text.Start, 2, b.message)
	tCall := rec.Stop()

	h := max(gtx.Dp(theme.BannerMinHeight), tDims.Size.Y+gtx.Dp(theme.Space16))
	fillRect(gtx.Ops, image.Rect(0, 0, w, h), theme.SurfaceS1)
	fillRect(gtx.Ops, image.Rect(0, 0, barW, h), b.barColor)
	fillRect(gtx.Ops, image.Rect(0, h-hairline, w, h), theme.LineSubtle)

	tOff := op.Offset(image.Pt(padH, (h-tDims.Size.Y)/2)).Push(gtx.Ops)
	tCall.Add(gtx.Ops)
	tOff.Pop()

	aOff := op.Offset(image.Pt(w-padH-actW, (h-ghostH)/2)).Push(gtx.Ops)
	ag := gtx
	ag.Constraints = layout.Exact(image.Pt(actW, ghostH))
	drawGhostButton(ag, u.shaper, &u.bannerActionBtn, b.actionLbl, true, false)
	aOff.Pop()

	return layout.Dimensions{Size: image.Pt(w, h)}
}

func (u *UI) effectiveMode(snap core.Snapshot) core.Mode {
	if isSessionLocked(snap.State) && snap.Mode != "" {
		return snap.Mode
	}
	return u.selectedMode
}

func (u *UI) layoutHero(gtx layout.Context, snap core.Snapshot) (animating bool) {
	w := gtx.Constraints.Max.X
	gutter := gtx.Dp(theme.GutterDesktop)
	innerW := w - 2*gutter
	prof, hasProf := u.activeProfile()
	effMode := u.effectiveMode(snap)
	avail := u.backend.CheckMode(effMode)

	// 1. Overline `PROFILE` at y = 32..46
	ovOff := op.Offset(image.Pt(gutter, gtx.Dp(theme.HeroOverlineY))).Push(gtx.Ops)
	ovg := gtx
	ovg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(16))}
	layoutStyledText(ovg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, "PROFILE")
	ovOff.Pop()

	// 2. Profile title row at y = 50..76
	titleRowH := gtx.Dp(26)
	trOff := op.Offset(image.Pt(gutter, gtx.Dp(theme.HeroTitleRowY))).Push(gtx.Ops)
	trg := gtx
	trg.Constraints = layout.Exact(image.Pt(innerW, titleRowH))
	u.profileTitleBtn.Layout(trg, func(gtx layout.Context) layout.Dimensions {
		if u.activeSheet == SheetNone && (u.profileTitleBtn.Hovered() || u.profileTitleBtn.Pressed()) {
			bg := theme.SurfaceS2
			if u.profileTitleBtn.Pressed() {
				bg = theme.SurfaceS3
			}
			fillRRect(gtx.Ops, image.Rect(-gtx.Dp(6), -gtx.Dp(2), innerW+gtx.Dp(6), titleRowH+gtx.Dp(2)), gtx.Dp(theme.RadiusSM), bg)
		}

		var rightText string
		rightStyle := theme.StyleMonoSmall
		rightCol := theme.TextTertiary
		if u.reconnectNeeded && isSessionLocked(snap.State) {
			rightText = "Reconnect to apply"
			rightStyle = theme.StyleCaption
			rightCol = theme.AccentBase
		} else if hasProf {
			if prof.ServerCount == 1 {
				rightText = "1 server"
			} else {
				rightText = fmt.Sprintf("%d servers", prof.ServerCount)
			}
		} else {
			rightText = "0 servers"
		}
		rm := measureStyledText(gtx, u.shaper, rightStyle, 1, rightText)

		titleStr := "No profile"
		titleCol := theme.TextSecondary
		if hasProf {
			titleStr = prof.Name
			titleCol = theme.TextPrimary
		}
		chevPx := gtx.Dp(theme.IconSize)
		chevGap := gtx.Dp(6)
		maxTitleW := max(60, innerW-rm.Size.X-chevPx-chevGap-gtx.Dp(theme.Space12))

		tg := gtx
		tg.Constraints = layout.Constraints{Max: image.Pt(maxTitleW, titleRowH+4)}
		tDims := layoutStyledText(tg, u.shaper, theme.StyleTitle, titleCol, text.Start, 1, titleStr)

		cOff := op.Offset(image.Pt(tDims.Size.X+chevGap, (titleRowH-chevPx)/2+1)).Push(gtx.Ops)
		drawChevronDown(gtx, theme.TextSecondary)
		cOff.Pop()

		rY := max(0, (titleRowH-rm.Size.Y)/2+2)
		rOff := op.Offset(image.Pt(innerW-rm.Size.X, rY)).Push(gtx.Ops)
		rg := gtx
		rg.Constraints = layout.Exact(rm.Size.Add(image.Pt(4, 2)))
		layoutStyledText(rg, u.shaper, rightStyle, rightCol, text.Start, 1, rightText)
		rOff.Pop()

		if u.activeSheet == SheetNone {
			cg := gtx
			cg.Constraints.Min = image.Pt(innerW, titleRowH)
			setPointerCursor(cg)
		}
		return layout.Dimensions{Size: image.Pt(innerW, titleRowH)}
	})
	trOff.Pop()

	// 3. Segmented mode selector at y = 96..132
	segOff := op.Offset(image.Pt(gutter, gtx.Dp(theme.HeroSegmentedY))).Push(gtx.Ops)
	segg := gtx
	segg.Constraints = layout.Exact(image.Pt(innerW, gtx.Dp(theme.SegmentedHeight)))
	drawSegmentedModes(segg, u.shaper, &u.modeSegmentBtns, effMode, isSessionLocked(snap.State))
	segOff.Pop()

	// 4. Latching 64dp Connect key at y = 156..220
	ckOff := op.Offset(image.Pt(gutter, gtx.Dp(theme.HeroConnectKeyY))).Push(gtx.Ops)
	ckg := gtx
	ckg.Constraints = layout.Exact(image.Pt(innerW, gtx.Dp(theme.ConnectKeyHeight)))
	_, ckAnim := drawConnectKey(ckg, u.shaper, &u.connectBtn, connectKeySpec{
		State:         snap.State,
		HasProfile:    hasProf,
		ModeAvailable: avail.Available,
		ReducedMotion: u.ReducedMotion,
		SweepStarted:  u.sweepStart,
	})
	if ckAnim {
		animating = true
	}
	ckOff.Pop()

	// 5. State line at y = 244..268 (24dp)
	slOff := op.Offset(image.Pt(gutter, gtx.Dp(theme.HeroStateLineY))).Push(gtx.Ops)
	slg := gtx
	slg.Constraints = layout.Exact(image.Pt(innerW, gtx.Dp(24)))
	u.layoutStateLine(slg, snap, prof, hasProf, effMode, avail)
	slOff.Pop()

	// 6. Monotonic TX / RX payload & wire counters at y = 284..352
	colGap := gtx.Dp(theme.CounterColumnGap)
	colW := (innerW - colGap) / 2
	liveCounters := snap.State == core.StateRunning || snap.State == core.StateStopping
	cnt := u.retainedCnt
	if liveCounters {
		cnt = snap.Counters
	}
	u.layoutCounterColumn(gtx, gutter, colW, "TX", cnt.PayloadTxBytes, cnt.TransportTxBytes+cnt.DirectUDPTxBytes, liveCounters)
	u.layoutCounterColumn(gtx, gutter+colW+colGap, colW, "RX", cnt.PayloadRxBytes, cnt.TransportRxBytes+cnt.DirectUDPRxBytes, liveCounters)

	return animating
}

func (u *UI) layoutStateLine(
	gtx layout.Context,
	snap core.Snapshot,
	prof ProfileSummary,
	hasProf bool,
	effMode core.Mode,
	avail ModeAvailability,
) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	dotPx := gtx.Dp(theme.StatusDotHero)

	var (
		dot        = DotUnknown
		stateWord  = "Idle"
		wordCol    = theme.TextPrimary
		rightText  string
		rightStyle = theme.StyleCaption
		rightCol   = theme.TextSecondary
	)

	switch snap.State {
	case core.StateRunning:
		dot = DotOK
		stateWord = "Connected"
		rightText = theme.FormatUptime(snap.UptimeSec)
		rightStyle = theme.StyleMonoState
		rightCol = theme.TextSecondary
	case core.StateStarting:
		dot = DotOKDim
		stateWord = "Connecting…"
		rightText = "opening listeners"
	case core.StateStopping:
		dot = DotOKDim
		stateWord = "Disconnecting…"
		rightText = "—"
	case core.StateFailed:
		dot = DotDanger
		reason, code := classifyDisplayError(snap.LastError)
		stateWord = "Failed · " + reason
		rightText = code
		rightStyle = theme.StyleMonoSmall
		rightCol = theme.TextTertiary
	default: // Idle
		if !avail.Available {
			dot = DotWarning
			if effMode == core.ModeSystemProxy {
				stateWord = "Proxy unavailable"
			} else {
				stateWord = "TUN unavailable"
			}
			rightText = avail.Reason
		} else if !hasProf {
			dot = DotUnknown
			stateWord = "Idle"
			rightText = "no profile imported"
		} else {
			dot = DotUnknown
			stateWord = "Idle"
			switch effMode {
			case core.ModeLocal:
				addr := prof.SOCKS5
				if addr == "" {
					addr = profiles.DefaultSOCKS5Listen
				}
				rightText = "Local · " + addr
			case core.ModeSystemProxy:
				rightText = "Proxy · system settings"
			case core.ModeTUN:
				rightText = "TUN · " + u.TunName
			}
		}
	}

	dOff := op.Offset(image.Pt(0, (h-dotPx)/2)).Push(gtx.Ops)
	drawStatusDot(gtx, theme.StatusDotHero, dot, theme.BgBase)
	dOff.Pop()

	rm := measureStyledText(gtx, u.shaper, rightStyle, 1, rightText)
	if rightText != "" {
		rOff := op.Offset(image.Pt(w-rm.Size.X, (h-rm.Size.Y)/2)).Push(gtx.Ops)
		rg := gtx
		rg.Constraints = layout.Exact(rm.Size.Add(image.Pt(4, 2)))
		layoutStyledText(rg, u.shaper, rightStyle, rightCol, text.Start, 1, rightText)
		rOff.Pop()
	}

	leftX := dotPx + gtx.Dp(theme.Space8)
	maxLeftW := max(60, w-leftX-rm.Size.X-gtx.Dp(theme.Space8))
	wm := measureStyledText(gtx, u.shaper, theme.StyleState, 1, stateWord)
	lOff := op.Offset(image.Pt(leftX, (h-wm.Size.Y)/2)).Push(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Constraints{Max: image.Pt(maxLeftW, h+4)}
	layoutStyledText(lg, u.shaper, theme.StyleState, wordCol, text.Start, 1, stateWord)
	lOff.Pop()
}

func classifyDisplayError(raw string) (reason, code string) {
	clean := profiles.SanitizeText(strings.TrimSpace(raw))
	lower := strings.ToLower(clean)
	switch {
	case strings.Contains(lower, "address already in use") || strings.Contains(lower, "listen_failed"):
		return "Port in use", "PORT_BUSY"
	case strings.Contains(lower, "external_listen"):
		return "External listen unapproved", "EXTERNAL_LISTEN"
	case strings.Contains(lower, "strict domain pin"):
		return "Domain pin unsupported in TUN", "TUN_DOMAIN_PIN"
	case strings.Contains(lower, "insufficient privileges") || strings.Contains(lower, "permission"):
		return "Insufficient TUN privileges", "TUN_PERMISSION"
	case strings.Contains(lower, "wintun"):
		return "Wintun unavailable", "WINTUN_MISSING"
	case strings.Contains(lower, "system_proxy_failed") || strings.Contains(lower, "unsupported"):
		return "System proxy unavailable", "PROXY_UNSUPPORTED"
	case strings.Contains(lower, "tun_failed") || strings.Contains(lower, "conflict"):
		return "TUN interface conflict", "TUN_CONFLICT"
	default:
		if clean == "" {
			return "Session failed", "FAILED"
		}
		if idx := strings.Index(clean, ":"); idx > 0 && idx < 24 && !strings.Contains(clean[:idx], " ") {
			code = strings.ToUpper(clean[:idx])
			msg := strings.TrimSpace(clean[idx+1:])
			if len(msg) > 28 {
				msg = msg[:28] + "…"
			}
			return msg, code
		}
		if len(clean) > 28 {
			clean = clean[:28] + "…"
		}
		return clean, "FAILED"
	}
}

func (u *UI) layoutCounterColumn(
	gtx layout.Context,
	x, colW int,
	overline string,
	payloadBytes, wireBytes int64,
	live bool,
) {
	// Overline at HeroCounterCapY (284)
	cOff := op.Offset(image.Pt(x, gtx.Dp(theme.HeroCounterCapY))).Push(gtx.Ops)
	cg := gtx
	cg.Constraints = layout.Constraints{Max: image.Pt(colW, gtx.Dp(16))}
	layoutStyledText(cg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, overline)
	cOff.Pop()

	// Payload counter at HeroCounterValY (304): monoDisplay + thin space + monoUnit (§2.3, §5.1)
	numStr, unitStr := theme.FormatBytes(payloadBytes)
	numCol := theme.TextTertiary
	unitCol := theme.TextTertiary
	if live {
		numCol = theme.TextPrimary
		unitCol = theme.TextSecondary
	}
	nm := measureStyledText(gtx, u.shaper, theme.StyleMonoDisplay, 1, numStr)
	um := measureStyledText(gtx, u.shaper, theme.StyleMonoUnit, 1, unitStr)
	thinGap := max(3, gtx.Dp(4))

	vOff := op.Offset(image.Pt(x, gtx.Dp(theme.HeroCounterValY))).Push(gtx.Ops)
	vg := gtx
	vg.Constraints = layout.Exact(nm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(vg, u.shaper, theme.StyleMonoDisplay, numCol, text.Start, 1, numStr)
	vOff.Pop()

	// Align unit suffix cleanly on the monoDisplay baseline.
	numBaseline := nm.Size.Y - nm.Baseline
	unitBaseline := um.Size.Y - um.Baseline
	unitY := gtx.Dp(theme.HeroCounterValY) + max(0, numBaseline-unitBaseline)
	uOff := op.Offset(image.Pt(x+nm.Size.X+thinGap, unitY)).Push(gtx.Ops)
	ug := gtx
	ug.Constraints = layout.Exact(um.Size.Add(image.Pt(4, 2)))
	layoutStyledText(ug, u.shaper, theme.StyleMonoUnit, unitCol, text.Start, 1, unitStr)
	uOff.Pop()

	// Wire bytes at HeroCounterWireY (336): monoSmall `wire 13.1 MB`
	wireStr := "wire " + theme.FormatBytesJoined(wireBytes)
	wOff := op.Offset(image.Pt(x, gtx.Dp(theme.HeroCounterWireY))).Push(gtx.Ops)
	wg := gtx
	wg.Constraints = layout.Constraints{Max: image.Pt(colW, gtx.Dp(18))}
	layoutStyledText(wg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, wireStr)
	wOff.Pop()
}

func (u *UI) layoutTelemetryStrip(gtx layout.Context, snap core.Snapshot) {
	w := gtx.Constraints.Max.X
	hairline := max(1, gtx.Dp(theme.DividerHeight))
	padV := gtx.Dp(theme.TelemetryPaddingV)
	rowH := gtx.Dp(theme.TelemetryRowHeight)
	gutter := gtx.Dp(theme.GutterDesktop)

	fillRect(gtx.Ops, image.Rect(0, 0, w, hairline), theme.LineSubtle)

	live := snap.State == core.StateRunning
	valCol := theme.TextTertiary
	if live {
		valCol = theme.TextPrimary
	}

	prof, hasProf := u.activeProfile()
	effMode := u.effectiveMode(snap)

	var r1Label, r1Val string
	r1Col := valCol
	var r2Label, r2Val string
	r2Col := valCol

	switch effMode {
	case core.ModeLocal:
		r1Label = "SOCKS5"
		addr := snap.SOCKS5Addr
		if !live {
			if hasProf && prof.SOCKS5 != "" {
				addr = prof.SOCKS5
			} else {
				addr = profiles.DefaultSOCKS5Listen
			}
		}
		if addr == "" {
			r1Val = "off"
		} else if !core.IsLoopbackListen(addr) {
			r1Val = addr + "  exposed"
			if live {
				r1Col = theme.StatusWarning
			}
		} else if hasProf && prof.HasAuth {
			r1Val = addr + "  auth"
		} else {
			r1Val = addr + "  no auth"
		}

		r2Label = "HTTP"
		httpAddr := snap.HTTPAddr
		if !live && hasProf {
			httpAddr = prof.HTTP
		}
		if httpAddr == "" {
			r2Val = "off"
		} else if !core.IsLoopbackListen(httpAddr) {
			r2Val = httpAddr + "  exposed"
			if live {
				r2Col = theme.StatusWarning
			}
		} else {
			r2Val = httpAddr
		}

	case core.ModeSystemProxy:
		r1Label = "SYSTEM PROXY"
		switch snap.State {
		case core.StateRunning:
			r1Val = "applied"
		case core.StateStopping:
			r1Val = "restoring"
		default:
			r1Val = "not applied"
		}
		r2Label = "HTTP"
		if live && snap.HTTPAddr != "" {
			r2Val = snap.HTTPAddr
		} else if hasProf && prof.HTTP != "" {
			r2Val = prof.HTTP
		} else {
			r2Val = "127.0.0.1:auto"
		}

	case core.ModeTUN:
		r1Label = "TUN"
		r1Val = fmt.Sprintf("%s · MTU %d", u.TunName, u.TunMTU)
		r2Label = "DNS"
		if u.IPv6Blocked {
			r2Val = "via tunnel · IPv6 blocked"
		} else {
			r2Val = "via tunnel · IPv6 tunnel"
		}
	}

	y := hairline + padV
	u.drawTelemetryTextRow(gtx, gutter, y, w-2*gutter, rowH, r1Label, r1Val, r1Col)
	y += rowH
	u.drawTelemetryTextRow(gtx, gutter, y, w-2*gutter, rowH, r2Label, r2Val, r2Col)
	y += rowH

	// Row 3: SERVER (interactive target opening Diagnostics sheet §5.1)
	sOff := op.Offset(image.Pt(0, y)).Push(gtx.Ops)
	sg := gtx
	sg.Constraints = layout.Exact(image.Pt(w, rowH))
	u.layoutTelemetryServerRow(sg, snap, prof, hasProf, live)
	sOff.Pop()
	y += rowH

	// Row 4: STREAMS
	c := snap.Counters
	limitStr := "—"
	if c.CutoffLimit > 0 {
		limitStr = fmt.Sprintf("%d", c.CutoffLimit)
	} else if live {
		limitStr = "8"
	}
	streamsBase := fmt.Sprintf("%d active · pool %d/%s", c.ActiveStreams, c.PoolConns, limitStr)
	u.drawTelemetryStreamsRow(gtx, gutter, y, w-2*gutter, rowH, streamsBase, c.Failures, valCol, live)
}

func (u *UI) drawTelemetryTextRow(
	gtx layout.Context,
	x, y, w, h int,
	label, val string,
	valCol color.NRGBA,
) {
	off := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	lm := measureStyledText(gtx, u.shaper, theme.StyleOverline, 1, label)
	vm := measureStyledText(gtx, u.shaper, theme.StyleMonoBody, 1, val)

	lOff := op.Offset(image.Pt(0, (h-lm.Size.Y)/2)).Push(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Exact(lm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(lg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, label)
	lOff.Pop()

	vX := max(lm.Size.X+gtx.Dp(theme.Space12), w-vm.Size.X)
	vOff := op.Offset(image.Pt(vX, (h-vm.Size.Y)/2)).Push(gtx.Ops)
	vg := gtx
	vg.Constraints = layout.Constraints{Max: image.Pt(w-vX+4, h)}
	layoutStyledText(vg, u.shaper, theme.StyleMonoBody, valCol, text.Start, 1, val)
	vOff.Pop()
	off.Pop()
}

func (u *UI) layoutTelemetryServerRow(
	gtx layout.Context,
	snap core.Snapshot,
	prof ProfileSummary,
	hasProf bool,
	live bool,
) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	gutter := gtx.Dp(theme.GutterDesktop)
	innerW := w - 2*gutter

	u.serverRowNavBtn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		rowBg := theme.BgBase
		if u.activeSheet == SheetNone && u.serverRowNavBtn.Pressed() {
			rowBg = theme.SurfaceS3
			fillRect(gtx.Ops, image.Rect(0, 0, w, h), rowBg)
		} else if u.activeSheet == SheetNone && u.serverRowNavBtn.Hovered() {
			rowBg = theme.SurfaceS2
			fillRect(gtx.Ops, image.Rect(0, 0, w, h), rowBg)
		}

		lm := measureStyledText(gtx, u.shaper, theme.StyleOverline, 1, "SERVER")
		lOff := op.Offset(image.Pt(gutter, (h-lm.Size.Y)/2)).Push(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Exact(lm.Size.Add(image.Pt(4, 2)))
		layoutStyledText(lg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, "SERVER")
		lOff.Pop()

		srvName, latStr, dotKind, statusWord, multiSummary := u.summarizeServerRow(snap, prof, hasProf)
		valCol := theme.TextTertiary
		if live || dotKind != DotUnknown {
			valCol = theme.TextPrimary
		}
		wordCol := valCol
		if dotKind == DotWarning {
			wordCol = theme.StatusWarning
		} else if dotKind == DotDanger {
			wordCol = theme.StatusDanger
		}

		// Right-aligned segments: [srvName · latStr] [multiSummary] [6dp dot] [statusWord]
		wm := measureStyledText(gtx, u.shaper, theme.StyleMonoBody, 1, statusWord)
		dotPx := gtx.Dp(theme.StatusDotRow)
		curX := w - gutter - wm.Size.X

		wOff := op.Offset(image.Pt(curX, (h-wm.Size.Y)/2)).Push(gtx.Ops)
		wg := gtx
		wg.Constraints = layout.Exact(wm.Size.Add(image.Pt(4, 2)))
		layoutStyledText(wg, u.shaper, theme.StyleMonoBody, wordCol, text.Start, 1, statusWord)
		wOff.Pop()

		curX -= gtx.Dp(6) + dotPx
		dOff := op.Offset(image.Pt(curX, (h-dotPx)/2)).Push(gtx.Ops)
		drawStatusDot(gtx, theme.StatusDotRow, dotKind, rowBg)
		dOff.Pop()

		if multiSummary != "" {
			mm := measureStyledText(gtx, u.shaper, theme.StyleMonoSmall, 1, multiSummary)
			curX -= gtx.Dp(theme.Space8) + mm.Size.X
			mOff := op.Offset(image.Pt(curX, (h-mm.Size.Y)/2)).Push(gtx.Ops)
			mg := gtx
			mg.Constraints = layout.Exact(mm.Size.Add(image.Pt(4, 2)))
			layoutStyledText(mg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, multiSummary)
			mOff.Pop()
		}

		prefix := srvName + " · " + latStr
		pm := measureStyledText(gtx, u.shaper, theme.StyleMonoBody, 1, prefix)
		curX -= gtx.Dp(theme.Space12) + pm.Size.X
		minX := gutter + lm.Size.X + gtx.Dp(theme.Space12)
		if curX < minX {
			curX = minX
		}
		pOff := op.Offset(image.Pt(curX, (h-pm.Size.Y)/2)).Push(gtx.Ops)
		pg := gtx
		pg.Constraints = layout.Constraints{Max: image.Pt(max(40, innerW-lm.Size.X), h)}
		layoutStyledText(pg, u.shaper, theme.StyleMonoBody, valCol, text.Start, 1, prefix)
		pOff.Pop()

		if u.activeSheet == SheetNone {
			cg := gtx
			cg.Constraints.Min = image.Pt(w, h)
			setPointerCursor(cg)
		}
		return layout.Dimensions{Size: image.Pt(w, h)}
	})
}

func (u *UI) summarizeServerRow(snap core.Snapshot, prof ProfileSummary, hasProf bool) (name, lat string, dot DotKind, word, multi string) {
	if !hasProf && len(snap.Servers) == 0 {
		return "none", "—", DotUnknown, "unknown", ""
	}
	if len(snap.Servers) > 0 {
		activeIdx := 0
		okCount := 0
		for i, s := range snap.Servers {
			if s.State == core.ServerOK {
				okCount++
				if snap.Servers[activeIdx].State != core.ServerOK {
					activeIdx = i
				}
			}
		}
		s := snap.Servers[activeIdx]
		name = profiles.SanitizeText(s.Name)
		obs, hasObs := u.getProbeObs(snap.ProfileID, activeIdx)
		latMs := s.LatencyMs
		knownLat := latMs > 0
		timedOut := false
		if hasObs && obs.known {
			latMs = obs.latencyMs
			knownLat = obs.reachable
			timedOut = obs.timedOut
		}
		lat = theme.FormatLatency(latMs, knownLat, timedOut)
		switch {
		case s.Cooling || (hasObs && obs.cooling):
			dot, word = DotWarning, "cooling"
		case s.State == core.ServerOK || (hasObs && obs.known && obs.reachable):
			dot, word = DotOK, "ok"
		case s.State == core.ServerFailed || (hasObs && obs.known && !obs.reachable):
			dot, word = DotDanger, "failed"
		default:
			dot, word = DotUnknown, "unknown"
		}
		if len(snap.Servers) > 1 && (okCount > 0 || s.State != core.ServerUnknown) {
			multi = fmt.Sprintf("%d/%d ok", okCount, len(snap.Servers))
		}
		return
	}

	name = "server-1"
	if len(prof.ServerNames) > 0 && prof.ServerNames[0] != "" {
		name = prof.ServerNames[0]
	}
	obs, hasObs := u.getProbeObs(prof.ID, 0)
	if hasObs && obs.known {
		if obs.cooling {
			return name, theme.FormatLatency(obs.latencyMs, false, false), DotWarning, "cooling", ""
		}
		if obs.reachable {
			return name, theme.FormatLatency(obs.latencyMs, true, false), DotOK, "ok", ""
		}
		return name, theme.FormatLatency(0, false, obs.timedOut), DotDanger, "failed", ""
	}
	return name, "—", DotUnknown, "unknown", ""
}

func (u *UI) drawTelemetryStreamsRow(
	gtx layout.Context,
	x, y, w, h int,
	base string,
	failures int,
	valCol color.NRGBA,
	live bool,
) {
	if failures <= 0 {
		u.drawTelemetryTextRow(gtx, x, y, w, h, "STREAMS", base, valCol)
		return
	}
	off := op.Offset(image.Pt(x, y)).Push(gtx.Ops)
	lm := measureStyledText(gtx, u.shaper, theme.StyleOverline, 1, "STREAMS")
	lOff := op.Offset(image.Pt(0, (h-lm.Size.Y)/2)).Push(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Exact(lm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(lg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, "STREAMS")
	lOff.Pop()

	failStr := fmt.Sprintf(" · %d fail", failures)
	fm := measureStyledText(gtx, u.shaper, theme.StyleMonoBody, 1, failStr)
	bm := measureStyledText(gtx, u.shaper, theme.StyleMonoBody, 1, base)

	fX := w - fm.Size.X
	fCol := theme.StatusWarning
	if !live {
		fCol = theme.WithAlpha(theme.StatusWarning, 0.75)
	}
	fOff := op.Offset(image.Pt(fX, (h-fm.Size.Y)/2)).Push(gtx.Ops)
	fg := gtx
	fg.Constraints = layout.Exact(fm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(fg, u.shaper, theme.StyleMonoBody, fCol, text.Start, 1, failStr)
	fOff.Pop()

	bX := max(lm.Size.X+gtx.Dp(theme.Space12), fX-bm.Size.X)
	bOff := op.Offset(image.Pt(bX, (h-bm.Size.Y)/2)).Push(gtx.Ops)
	bg := gtx
	bg.Constraints = layout.Exact(bm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(bg, u.shaper, theme.StyleMonoBody, valCol, text.Start, 1, base)
	bOff.Pop()
	off.Pop()
}

func (u *UI) layoutFooter(gtx layout.Context, snap core.Snapshot) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	hairline := max(1, gtx.Dp(theme.DividerHeight))
	gutter := gtx.Dp(theme.GutterDesktop)

	fillRect(gtx.Ops, image.Rect(0, 0, w, hairline), theme.LineSubtle)

	ver := transport.Version
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	left := fmt.Sprintf("%s · %s/%s", ver, runtime.GOOS, runtime.GOARCH)
	lm := measureStyledText(gtx, u.shaper, theme.StyleMonoSmall, 1, left)
	lOff := op.Offset(image.Pt(gutter, hairline+(h-hairline-lm.Size.Y)/2)).Push(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Exact(lm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(lg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, left)
	lOff.Pop()

	if snap.SessionID > 0 && isSessionLocked(snap.State) {
		right := fmt.Sprintf("session %d", snap.SessionID)
		rm := measureStyledText(gtx, u.shaper, theme.StyleMonoSmall, 1, right)
		rOff := op.Offset(image.Pt(w-gutter-rm.Size.X, hairline+(h-hairline-rm.Size.Y)/2)).Push(gtx.Ops)
		rg := gtx
		rg.Constraints = layout.Exact(rm.Size.Add(image.Pt(4, 2)))
		layoutStyledText(rg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, right)
		rOff.Pop()
	}
}

func (u *UI) layoutToast(gtx layout.Context) (active bool) {
	if u.toastText == "" || gtx.Now.After(u.toastUntil) {
		u.toastText = ""
		return false
	}
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	m := measureStyledText(gtx, u.shaper, theme.StyleCaption, 1, u.toastText)
	padH := gtx.Dp(theme.Space16)
	padV := gtx.Dp(theme.Space8)
	tw := min(w-2*gtx.Dp(theme.GutterDesktop), m.Size.X+2*padH)
	th := m.Size.Y + 2*padV
	tx := (w - tw) / 2
	ty := h - gtx.Dp(theme.FooterHeight) - gtx.Dp(theme.Space16) - th
	if u.activeSheet != SheetNone {
		ty = h - gtx.Dp(theme.Space16) - th
	}
	hairline := max(1, gtx.Dp(theme.BorderHairline))

	off := op.Offset(image.Pt(tx, ty)).Push(gtx.Ops)
	drawBorderedRRect(gtx.Ops, image.Rect(0, 0, tw, th), gtx.Dp(theme.RadiusMD), hairline, theme.LineDefault, theme.SurfaceS1)
	tOff := op.Offset(image.Pt((tw-m.Size.X)/2, padV)).Push(gtx.Ops)
	tg := gtx
	tg.Constraints = layout.Constraints{Max: image.Pt(tw-2*padH+4, th)}
	layoutStyledText(tg, u.shaper, theme.StyleCaption, theme.TextPrimary, text.Start, 1, u.toastText)
	tOff.Pop()
	off.Pop()

	gtx.Execute(op.InvalidateCmd{At: u.toastUntil})
	return false
}

func (u *UI) getProbeObs(profileID string, idx int) (serverProbeObs, bool) {
	u.asyncMu.Lock()
	defer u.asyncMu.Unlock()
	m, ok := u.serverProbes[profileID]
	if !ok {
		return serverProbeObs{}, false
	}
	obs, ok := m[idx]
	return obs, ok
}

func (u *UI) setProbeObs(profileID string, idx int, obs serverProbeObs) {
	u.asyncMu.Lock()
	if u.serverProbes[profileID] == nil {
		u.serverProbes[profileID] = make(map[int]serverProbeObs)
	}
	u.serverProbes[profileID][idx] = obs
	u.asyncMu.Unlock()
}

// SeedProbeResultForTest populates a server probe observation for deterministic
// visual rendering tests.
func (u *UI) SeedProbeResult(profileID string, serverIndex int, reachable, cooling bool, latencyMs int64) {
	u.setProbeObs(profileID, serverIndex, serverProbeObs{
		known:     true,
		reachable: reachable,
		cooling:   cooling,
		latencyMs: latencyMs,
	})
}

// SeedDiagnoseReportForTest populates formatted diagnose report lines for
// deterministic visual rendering tests.
func (u *UI) SeedDiagnoseReport(step, total int, stepName string, res core.DiagnoseResult) {
	lines, raw := formatDiagnoseLines(res, false)
	u.asyncMu.Lock()
	u.diagStep = step
	u.diagTotal = total
	u.diagStepName = stepName
	u.diagLines = lines
	u.diagRawCopy = raw
	u.asyncMu.Unlock()
}

func readFileBoundedForImport(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("file path is empty")
	}
	if strings.Contains(strings.ToLower(path), "protom://") || strings.HasPrefix(path, "{") {
		return nil, errors.New("enter a file path, not raw profile text")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if len(data) > (4 << 20) {
		clear(data)
		return nil, errors.New("file exceeds 4 MB limit")
	}
	return data, nil
}
