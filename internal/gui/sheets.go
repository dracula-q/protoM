package gui

import (
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"strings"
	"time"

	"gioui.org/io/clipboard"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/text"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"protom/core"
	"protom/internal/gui/theme"
	"protom/internal/profiles"
)

func (u *UI) layoutSheetOverlay(gtx layout.Context, snap core.Snapshot) (animating bool) {
	target := u.activeSheet
	if target == SheetNone && u.closingSheet == SheetNone {
		return false
	}

	w := gtx.Constraints.Max.X
	totalH := gtx.Constraints.Max.Y
	sheetTop := gtx.Dp(theme.SheetDesktopTop)
	if sheetTop >= totalH {
		return false
	}
	sheetH := totalH - sheetTop

	var progress float32 = 1.0
	sheetID := target
	if target != SheetNone {
		if !u.sheetAnimFrom.IsZero() {
			elapsed := gtx.Now.Sub(u.sheetAnimFrom)
			if elapsed < theme.DurationSheetEnter {
				animating = true
				progress = theme.EaseStandard(float32(elapsed) / float32(theme.DurationSheetEnter))
			} else {
				u.sheetAnimFrom = time.Time{}
				progress = 1.0
			}
		}
	} else {
		sheetID = u.closingSheet
		elapsed := gtx.Now.Sub(u.sheetAnimFrom)
		if elapsed < theme.DurationSheetExit {
			animating = true
			progress = 1.0 - theme.EaseExit(float32(elapsed)/float32(theme.DurationSheetExit))
		} else {
			u.closingSheet = SheetNone
			u.sheetAnimFrom = time.Time{}
			return false
		}
	}

	if u.sheetCloseBtn.Clicked(gtx) {
		u.CloseSheet(gtx.Now)
	}
	if u.sheetScrimBtn.Clicked(gtx) {
		u.CloseSheet(gtx.Now)
	}

	// Flat 72% scrim covering y = 52..bottom (never blur, §1.4 & §5.4).
	scrimRect := image.Rect(0, sheetTop, w, totalH)
	scrimCol := theme.WithAlpha(theme.OverlayScrim, progress)
	fillRect(gtx.Ops, scrimRect, scrimCol)

	ySlide := int(float32(sheetH) * (1.0 - progress))
	sheetY := sheetTop + ySlide
	if ySlide > 0 {
		scOff := op.Offset(image.Pt(0, sheetTop)).Push(gtx.Ops)
		scg := gtx
		scg.Constraints = layout.Exact(image.Pt(w, ySlide))
		u.sheetScrimBtn.Layout(scg, func(gtx layout.Context) layout.Dimensions {
			return layout.Dimensions{Size: image.Pt(w, ySlide)}
		})
		scOff.Pop()
	}

	clipStack := clip.Rect(scrimRect).Push(gtx.Ops)
	sOff := op.Offset(image.Pt(0, sheetY)).Push(gtx.Ops)
	sg := gtx
	sg.Constraints = layout.Exact(image.Pt(w, sheetH))

	hairline := max(1, gtx.Dp(theme.BorderHairline))
	drawSheetSurface(sg.Ops, image.Rect(0, 0, w, sheetH), sg.Dp(theme.SheetTopRadius), hairline)

	switch sheetID {
	case SheetProfiles:
		u.layoutProfilesSheet(sg, snap)
	case SheetDiagnostics:
		if u.layoutDiagnosticsSheet(sg, snap) {
			animating = true
		}
	}

	sOff.Pop()
	clipStack.Pop()
	return animating
}

func (u *UI) layoutSheetHeader(gtx layout.Context, title, countBadge string) layout.Dimensions {
	w := gtx.Constraints.Max.X
	h := gtx.Dp(theme.SheetHeaderHeight)
	gutter := gtx.Dp(theme.GutterDesktop)
	hairline := max(1, gtx.Dp(theme.DividerHeight))

	tm := measureStyledText(gtx, u.shaper, theme.StyleHeading, 1, title)
	tOff := op.Offset(image.Pt(gutter, (h-tm.Size.Y)/2)).Push(gtx.Ops)
	tg := gtx
	tg.Constraints = layout.Exact(tm.Size.Add(image.Pt(4, 2)))
	layoutStyledText(tg, u.shaper, theme.StyleHeading, theme.TextPrimary, text.Start, 1, title)
	tOff.Pop()

	if countBadge != "" {
		cm := measureStyledText(gtx, u.shaper, theme.StyleMonoSmall, 1, countBadge)
		cOff := op.Offset(image.Pt(gutter+tm.Size.X+gtx.Dp(theme.Space8), (h-cm.Size.Y)/2+1)).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Exact(cm.Size.Add(image.Pt(4, 2)))
		layoutStyledText(cg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, countBadge)
		cOff.Pop()
	}

	closeM := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Close")
	closeW := closeM.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
	ghostH := gtx.Dp(theme.ButtonGhostHeight)
	clOff := op.Offset(image.Pt(w-gutter-closeW, (h-ghostH)/2)).Push(gtx.Ops)
	clg := gtx
	clg.Constraints = layout.Exact(image.Pt(closeW, ghostH))
	drawGhostButton(clg, u.shaper, &u.sheetCloseBtn, "Close", true, false)
	clOff.Pop()

	fillRect(gtx.Ops, image.Rect(0, h-hairline, w, h), theme.LineSubtle)
	return layout.Dimensions{Size: image.Pt(w, h)}
}

// =============================================================================
// 5.5 Profiles Sheet
// =============================================================================

func (u *UI) layoutProfilesSheet(gtx layout.Context, snap core.Snapshot) {
	w := gtx.Constraints.Max.X
	totalH := gtx.Constraints.Max.Y
	hdrDims := u.layoutSheetHeader(gtx, "Profiles", fmt.Sprintf("%d", len(u.profiles)))

	// Handle docked import panel interactions & measure its height first so the
	// profile list above scrolls cleanly in the remaining space (§5.5).
	u.processImportPanelClicks(gtx, snap)
	panelRec := op.Record(gtx.Ops)
	pg := gtx
	pg.Constraints = layout.Constraints{Max: image.Pt(w, max(200, totalH-hdrDims.Size.Y-72))}
	panelDims := u.layoutImportPanel(pg)
	panelCall := panelRec.Stop()

	listTop := hdrDims.Size.Y
	listH := max(0, totalH-listTop-panelDims.Size.Y)

	// Render scrollable profile rows.
	lOff := op.Offset(image.Pt(0, listTop)).Push(gtx.Ops)
	lg := gtx
	lg.Constraints = layout.Exact(image.Pt(w, listH))
	u.layoutProfilesList(lg, snap)
	lOff.Pop()

	// Render docked bottom Import panel.
	pOff := op.Offset(image.Pt(0, totalH-panelDims.Size.Y)).Push(gtx.Ops)
	panelCall.Add(gtx.Ops)
	pOff.Pop()
}

func (u *UI) layoutProfilesList(gtx layout.Context, snap core.Snapshot) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	gutter := gtx.Dp(theme.GutterDesktop)

	if len(u.profiles) == 0 {
		off := op.Offset(image.Pt(gutter, gtx.Dp(theme.Space24))).Push(gtx.Ops)
		eg := gtx
		eg.Constraints = layout.Constraints{Max: image.Pt(w-2*gutter, h)}
		layoutStyledText(eg, u.shaper, theme.StyleCaption, theme.TextSecondary, text.Start, 1, "No profiles yet")
		off.Pop()
		return
	}

	u.profilesList.Layout(gtx, len(u.profiles), func(gtx layout.Context, i int) layout.Dimensions {
		if i >= len(u.profiles) {
			return layout.Dimensions{}
		}
		p := u.profiles[i]
		rw := &u.profileRowClicks[i]
		return u.layoutOneProfileRow(gtx, p, rw, i < len(u.profiles)-1, snap)
	})
}

func (u *UI) layoutOneProfileRow(
	gtx layout.Context,
	p ProfileSummary,
	rw *profileRowWidgets,
	drawSeparator bool,
	snap core.Snapshot,
) layout.Dimensions {
	w := gtx.Constraints.Max.X
	rowH := gtx.Dp(theme.ProfileRowHeight)
	gutter := gtx.Dp(theme.GutterDesktop)
	hairline := max(1, gtx.Dp(theme.DividerHeight))
	isActive := p.ID == u.activeProfileID
	sessionOnThis := isSessionLocked(snap.State) && snap.ProfileID == p.ID

	// Handle row actions.
	if rw.overflowBtn.Clicked(gtx) {
		u.confirmDeleteID = ""
		u.renamingID = ""
		if u.overflowOpenID == p.ID {
			u.overflowOpenID = ""
		} else {
			u.overflowOpenID = p.ID
		}
	}
	if rw.activeActBtn.Clicked(gtx) {
		u.selectActiveProfile(p.ID, snap)
		u.overflowOpenID = ""
	}
	if rw.renameActBtn.Clicked(gtx) {
		u.overflowOpenID = ""
		u.confirmDeleteID = ""
		u.renamingID = p.ID
		u.renameEditor.SetText(p.Name)
		u.renameEditor.SetCaret(len([]rune(p.Name)), len([]rune(p.Name)))
	}
	if rw.deleteActBtn.Clicked(gtx) {
		u.overflowOpenID = ""
		u.renamingID = ""
		u.confirmDeleteID = p.ID
		u.confirmUntil = gtx.Now.Add(theme.DurationInlineConfirm)
	}

	// Mode A: Inline delete confirmation (§4.3 — no modal dialogs).
	if u.confirmDeleteID == p.ID {
		if u.confirmCancelBtn.Clicked(gtx) {
			u.confirmDeleteID = ""
		}
		if !sessionOnThis && u.confirmDelBtn.Clicked(gtx) {
			u.confirmDeleteID = ""
			if err := u.backend.DeleteProfile(p.ID); err != nil {
				u.showToast(gtx.Now, "Delete failed")
			} else {
				u.RefreshProfiles()
				u.showToast(gtx.Now, fmt.Sprintf("Deleted %q", p.Name))
			}
			return layout.Dimensions{Size: image.Pt(w, rowH)}
		}

		ghostH := gtx.Dp(theme.ButtonGhostHeight)
		btnY := (rowH - ghostH) / 2
		curRight := w - gutter

		if !sessionOnThis {
			dm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Delete")
			dw := dm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
			curRight -= dw
			dOff := op.Offset(image.Pt(curRight, btnY)).Push(gtx.Ops)
			dg := gtx
			dg.Constraints = layout.Exact(image.Pt(dw, ghostH))
			drawDestructiveButton(dg, u.shaper, &u.confirmDelBtn, "Delete", true, theme.SurfaceS1)
			dOff.Pop()
			curRight -= gtx.Dp(theme.Space8)
		}

		cm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Cancel")
		cw := cm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
		curRight -= cw
		cOff := op.Offset(image.Pt(curRight, btnY)).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Exact(image.Pt(cw, ghostH))
		drawGhostButton(cg, u.shaper, &u.confirmCancelBtn, "Cancel", true, false)
		cOff.Pop()

		prompt := fmt.Sprintf("Delete %q?", p.Name)
		promptStyle := theme.StyleBody
		promptCol := theme.TextPrimary
		if sessionOnThis {
			prompt = "Disconnect to delete"
			promptStyle = theme.StyleCaption
			promptCol = theme.TextSecondary
		}
		pm := measureStyledText(gtx, u.shaper, promptStyle, 1, prompt)
		pOff := op.Offset(image.Pt(gutter, (rowH-pm.Size.Y)/2)).Push(gtx.Ops)
		pg := gtx
		pg.Constraints = layout.Constraints{Max: image.Pt(max(60, curRight-gutter-gtx.Dp(8)), rowH)}
		layoutStyledText(pg, u.shaper, promptStyle, promptCol, text.Start, 1, prompt)
		pOff.Pop()

		if drawSeparator {
			fillRect(gtx.Ops, image.Rect(gutter, rowH-hairline, w, rowH), theme.LineSubtle)
		}
		return layout.Dimensions{Size: image.Pt(w, rowH)}
	}

	// Mode B: Inline rename input (40dp input §5.5).
	if u.renamingID == p.ID {
		submitted := false
		for {
			ev, ok := u.renameEditor.Update(gtx)
			if !ok {
				break
			}
			if _, isSub := ev.(widget.SubmitEvent); isSub {
				submitted = true
			}
		}
		if u.renameCancelBtn.Clicked(gtx) {
			u.renamingID = ""
		}
		if submitted || u.renameSaveBtn.Clicked(gtx) {
			newName := strings.TrimSpace(u.renameEditor.Text())
			u.renamingID = ""
			if newName != "" && newName != p.Name {
				if _, err := u.backend.RenameProfile(p.ID, newName); err != nil {
					u.showToast(gtx.Now, "Rename failed")
				} else {
					u.RefreshProfiles()
					u.showToast(gtx.Now, "Profile renamed")
				}
			}
			return layout.Dimensions{Size: image.Pt(w, rowH)}
		}

		ghostH := gtx.Dp(theme.ButtonGhostHeight)
		cm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Cancel")
		cw := cm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
		sm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Save")
		sw := sm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)

		cX := w - gutter - cw
		sX := cX - gtx.Dp(theme.Space4) - sw
		inH := gtx.Dp(theme.InputHeight)
		inW := max(80, sX-gutter-gtx.Dp(theme.Space8))
		inY := (rowH - inH) / 2

		inBox := image.Rect(gutter, inY, gutter+inW, inY+inH)
		drawBorderedRRect(gtx.Ops, inBox, gtx.Dp(theme.RadiusMD), hairline, theme.AccentBase, theme.BgBase)
		ePad := gtx.Dp(theme.InputPadH)
		eOff := op.Offset(image.Pt(gutter+ePad, inY+gtx.Dp(10))).Push(gtx.Ops)
		eg := gtx
		eg.Constraints = layout.Exact(image.Pt(max(40, inW-2*ePad), inH-gtx.Dp(16)))
		ed := material.Editor(u.mtheme, &u.renameEditor, "Profile name")
		ed.Font = theme.SansRegular
		ed.TextSize = 14
		ed.Color = theme.TextPrimary
		ed.HintColor = theme.TextTertiary
		ed.Layout(eg)
		eOff.Pop()

		sOff := op.Offset(image.Pt(sX, (rowH-ghostH)/2)).Push(gtx.Ops)
		sg := gtx
		sg.Constraints = layout.Exact(image.Pt(sw, ghostH))
		drawGhostButton(sg, u.shaper, &u.renameSaveBtn, "Save", true, false)
		sOff.Pop()

		cOff := op.Offset(image.Pt(cX, (rowH-ghostH)/2)).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Exact(image.Pt(cw, ghostH))
		drawGhostButton(cg, u.shaper, &u.renameCancelBtn, "Cancel", true, false)
		cOff.Pop()

		if drawSeparator {
			fillRect(gtx.Ops, image.Rect(gutter, rowH-hairline, w, rowH), theme.LineSubtle)
		}
		return layout.Dimensions{Size: image.Pt(w, rowH)}
	}

	// Mode C: Standard 56dp profile row with 6dp dot + title + meta + overflow `···` (§4.4).
	if rw.selectBtn.Clicked(gtx) {
		u.selectActiveProfile(p.ID, snap)
		u.overflowOpenID = ""
	}

	overflowOpen := u.overflowOpenID == p.ID
	overSz := gtx.Dp(theme.OverflowBtnSize)
	rightReserved := overSz
	if overflowOpen {
		// Measure inline action strip: Rename | Set active | Delete
		rm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Rename")
		dm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Delete")
		pad := 2 * gtx.Dp(theme.ButtonGhostPadH)
		rightReserved = (rm.Size.X + pad) + (dm.Size.X + pad) + overSz + 3*gtx.Dp(theme.Space4)
		if !isActive {
			am := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Set active")
			rightReserved += (am.Size.X + pad) + gtx.Dp(theme.Space4)
		}
	}

	hitW := max(80, w-gutter-rightReserved-gtx.Dp(theme.Space8))
	selGtx := gtx
	selGtx.Constraints = layout.Exact(image.Pt(hitW, rowH))
	rowBg := theme.SurfaceS1
	rw.selectBtn.Layout(selGtx, func(gtx layout.Context) layout.Dimensions {
		if rw.selectBtn.Pressed() {
			rowBg = theme.SurfaceS3
			fillRect(gtx.Ops, image.Rect(0, 0, w, rowH), rowBg)
		} else if rw.selectBtn.Hovered() {
			rowBg = theme.SurfaceS2
			fillRect(gtx.Ops, image.Rect(0, 0, w, rowH), rowBg)
		}

		dotPx := gtx.Dp(theme.ProfileRowDot)
		dotKind := DotInactive
		if isActive {
			dotKind = DotOK
		}
		dOff := op.Offset(image.Pt(gutter, (rowH-dotPx)/2)).Push(gtx.Ops)
		drawStatusDot(gtx, theme.ProfileRowDot, dotKind, rowBg)
		dOff.Pop()

		txtX := gutter + dotPx + gtx.Dp(theme.Space12)
		txtMaxW := max(40, hitW-txtX)

		tOff := op.Offset(image.Pt(txtX, gtx.Dp(9))).Push(gtx.Ops)
		tg := gtx
		tg.Constraints = layout.Constraints{Max: image.Pt(txtMaxW, gtx.Dp(22))}
		layoutStyledText(tg, u.shaper, theme.StyleBody, theme.TextPrimary, text.Start, 1, p.Name)
		tOff.Pop()

		srvWord := "servers"
		if p.ServerCount == 1 {
			srvWord = "server"
		}
		bm := p.BalanceMode
		if bm == "" {
			bm = "site"
		}
		metaStr := fmt.Sprintf("%d %s · %s", p.ServerCount, srvWord, bm)
		mOff := op.Offset(image.Pt(txtX, gtx.Dp(31))).Push(gtx.Ops)
		mg := gtx
		mg.Constraints = layout.Constraints{Max: image.Pt(txtMaxW, gtx.Dp(18))}
		layoutStyledText(mg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, metaStr)
		mOff.Pop()

		cg := gtx
		cg.Constraints.Min = image.Pt(hitW, rowH)
		setPointerCursor(cg)
		return layout.Dimensions{Size: image.Pt(hitW, rowH)}
	})

	// Overflow `···` button + inline expanded actions on the right.
	curRight := w - gutter - overSz
	btnY := (rowH - overSz) / 2
	ovOff := op.Offset(image.Pt(curRight, btnY)).Push(gtx.Ops)
	ovg := gtx
	ovg.Constraints = layout.Exact(image.Pt(overSz, overSz))
	drawOverflowIconButton(ovg, &rw.overflowBtn, true, overflowOpen)
	ovOff.Pop()

	if overflowOpen {
		pad2 := 2 * gtx.Dp(theme.ButtonGhostPadH)
		dm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Delete")
		dw := dm.Size.X + pad2
		curRight -= gtx.Dp(theme.Space4) + dw
		dOff := op.Offset(image.Pt(curRight, btnY)).Push(gtx.Ops)
		dg := gtx
		dg.Constraints = layout.Exact(image.Pt(dw, overSz))
		drawDestructiveButton(dg, u.shaper, &rw.deleteActBtn, "Delete", true, theme.SurfaceS1)
		dOff.Pop()

		if !isActive {
			am := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Set active")
			aw := am.Size.X + pad2
			curRight -= gtx.Dp(theme.Space4) + aw
			aOff := op.Offset(image.Pt(curRight, btnY)).Push(gtx.Ops)
			ag := gtx
			ag.Constraints = layout.Exact(image.Pt(aw, overSz))
			drawGhostButton(ag, u.shaper, &rw.activeActBtn, "Set active", true, false)
			aOff.Pop()
		}

		rm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Rename")
		rwW := rm.Size.X + pad2
		curRight -= gtx.Dp(theme.Space4) + rwW
		rOff := op.Offset(image.Pt(curRight, btnY)).Push(gtx.Ops)
		rg := gtx
		rg.Constraints = layout.Exact(image.Pt(rwW, overSz))
		drawGhostButton(rg, u.shaper, &rw.renameActBtn, "Rename", true, false)
		rOff.Pop()
	}

	if drawSeparator {
		fillRect(gtx.Ops, image.Rect(gutter, rowH-hairline, w, rowH), theme.LineSubtle)
	}
	return layout.Dimensions{Size: image.Pt(w, rowH)}
}

func (u *UI) selectActiveProfile(id string, snap core.Snapshot) {
	if u.activeProfileID == id {
		return
	}
	u.activeProfileID = id
	u.ensureDiagServerWidgets()
	if isSessionLocked(snap.State) && snap.ProfileID != "" && snap.ProfileID != id {
		u.reconnectNeeded = true
	} else {
		u.reconnectNeeded = false
	}
}

func (u *UI) processImportPanelClicks(gtx layout.Context, snap core.Snapshot) {
	if u.pasteFieldBtn.Clicked(gtx) {
		u.pasteFieldFocused = true
	}
	if u.pasteClearBtn.Clicked(gtx) {
		u.clearImportBuffer()
	}
	if u.pasteClipBtn.Clicked(gtx) {
		u.pasteFieldFocused = true
		gtx.Execute(clipboard.ReadCmd{Tag: &u.clipboardTag})
	}
	if u.openFileBtn.Clicked(gtx) {
		u.filePathOpen = !u.filePathOpen
		if !u.filePathOpen {
			u.filePathEditor.SetText("")
		}
	}
	if u.filePathCancelBtn.Clicked(gtx) {
		u.filePathOpen = false
		u.filePathEditor.SetText("")
	}

	loadFileNow := u.filePathLoadBtn.Clicked(gtx)
	if u.filePathOpen {
		for {
			ev, ok := u.filePathEditor.Update(gtx)
			if !ok {
				break
			}
			if _, sub := ev.(widget.SubmitEvent); sub {
				loadFileNow = true
			}
		}
	}
	if loadFileNow {
		p := strings.TrimSpace(u.filePathEditor.Text())
		u.filePathEditor.SetText("")
		raw, err := readFileBoundedForImport(p)
		if err != nil {
			u.clearImportBuffer()
			u.importValidation = core.ValidationResult{
				Valid:   false,
				Code:    "file_error",
				Field:   "file",
				Message: profiles.RedactError(err),
			}
		} else {
			u.filePathOpen = false
			u.LoadImportBuffer(raw, false)
			clear(raw)
		}
	}

	if u.externalAckBtn.Clicked(gtx) {
		u.importAckExternal = !u.importAckExternal
	}
	if u.memOnlyCancelBtn.Clicked(gtx) {
		u.importPromptMemOnly = false
	}
	if u.memOnlyConfirmBtn.Clicked(gtx) {
		u.commitImport(gtx, snap, true)
	}
	if u.importSubmitBtn.Clicked(gtx) && u.canSubmitImport() {
		u.commitImport(gtx, snap, false)
	}
}

func (u *UI) canSubmitImport() bool {
	if len(u.importRaw) == 0 || !u.importValidation.Valid {
		return false
	}
	if u.importNeedsExternalAck && !u.importAckExternal {
		return false
	}
	return true
}

func (u *UI) commitImport(gtx layout.Context, snap core.Snapshot, forceMemory bool) {
	if !u.canSubmitImport() {
		return
	}
	wasClip := u.importFromClip
	prof, err := u.backend.ImportProfile("", u.importRaw, u.importAckExternal, forceMemory)
	if errors.Is(err, ErrStorageUnavailablePrompt) {
		// Pause import and display explicit memory-only consent prompt (§6.4).
		u.importPromptMemOnly = true
		return
	}
	if err != nil {
		u.importValidation = core.ValidationResult{
			Valid:   false,
			Code:    "import_failed",
			Field:   "storage",
			Message: profiles.RedactError(err),
		}
		return
	}

	// Immediately zero & drop the secret byte buffer (§5.5, §6.1).
	u.clearImportBuffer()
	u.RefreshProfiles()
	u.selectActiveProfile(prof.ID, snap)

	if wasClip {
		gtx.Execute(clipboard.WriteCmd{
			Type: "application/text",
			Data: io.NopCloser(strings.NewReader("")),
		})
		u.showToast(gtx.Now, fmt.Sprintf("Imported %q · clipboard cleared", prof.Name))
	} else {
		u.showToast(gtx.Now, fmt.Sprintf("Imported %q", prof.Name))
	}
}

func (u *UI) layoutImportPanel(gtx layout.Context) layout.Dimensions {
	w := gtx.Constraints.Max.X
	pad := gtx.Dp(theme.Space24)
	innerW := w - 2*pad
	hairline := max(1, gtx.Dp(theme.DividerHeight))

	// Top divider of docked Import panel.
	fillRect(gtx.Ops, image.Rect(0, 0, w, hairline), theme.LineSubtle)
	y := hairline + pad

	// 1. `IMPORT` overline
	ovOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
	ovg := gtx
	ovg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(18))}
	ovDims := layoutStyledText(ovg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, "IMPORT")
	ovOff.Pop()
	y += ovDims.Size.Y + gtx.Dp(theme.Space8)

	// Optional file path row when `[Open file…]` is toggled.
	if u.filePathOpen {
		inH := gtx.Dp(theme.InputHeight)
		cm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Cancel")
		cw := cm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
		lm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Load")
		lw := lm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)

		inW := max(80, innerW-lw-cw-2*gtx.Dp(theme.Space4))
		inBox := image.Rect(pad, y, pad+inW, y+inH)
		drawBorderedRRect(gtx.Ops, inBox, gtx.Dp(theme.RadiusMD), hairline, theme.LineDefault, theme.BgBase)

		ePad := gtx.Dp(theme.InputPadH)
		eOff := op.Offset(image.Pt(pad+ePad, y+gtx.Dp(10))).Push(gtx.Ops)
		eg := gtx
		eg.Constraints = layout.Exact(image.Pt(max(40, inW-2*ePad), inH-gtx.Dp(16)))
		ed := material.Editor(u.mtheme, &u.filePathEditor, "/path/to/profile.json")
		ed.Font = theme.MonoRegular
		ed.TextSize = 12
		ed.Color = theme.TextPrimary
		ed.HintColor = theme.TextTertiary
		ed.Layout(eg)
		eOff.Pop()

		ghostH := gtx.Dp(theme.ButtonGhostHeight)
		lOff := op.Offset(image.Pt(pad+inW+gtx.Dp(theme.Space4), y+(inH-ghostH)/2)).Push(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Exact(image.Pt(lw, ghostH))
		drawGhostButton(lg, u.shaper, &u.filePathLoadBtn, "Load", true, false)
		lOff.Pop()

		cOff := op.Offset(image.Pt(pad+innerW-cw, y+(inH-ghostH)/2)).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Exact(image.Pt(cw, ghostH))
		drawGhostButton(cg, u.shaper, &u.filePathCancelBtn, "Cancel", true, false)
		cOff.Pop()

		y += inH + gtx.Dp(theme.Space8)
	}

	// 2. Write-only Paste well (88dp, bg.base, NEVER echoes raw link/JSON §5.5).
	pfH := gtx.Dp(theme.PasteFieldMinH)
	pfPad := gtx.Dp(theme.PasteFieldPad)
	hasRaw := len(u.importRaw) > 0
	hasErr := !u.importValidation.Valid && (hasRaw || u.importValidation.Message != "")

	borderCol := theme.LineDefault
	if hasErr {
		borderCol = theme.StatusDanger
	} else if u.pasteFieldFocused {
		borderCol = theme.AccentBase
	}

	pfOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
	pfg := gtx
	pfg.Constraints = layout.Exact(image.Pt(innerW, pfH))
	u.pasteFieldBtn.Layout(pfg, func(gtx layout.Context) layout.Dimensions {
		drawBorderedRRect(gtx.Ops, image.Rect(0, 0, innerW, pfH), gtx.Dp(theme.RadiusMD), hairline, borderCol, theme.BgBase)
		if !hasRaw {
			ph := "Paste a protom:// link, several links (one per line), or client JSON"
			tOff := op.Offset(image.Pt(pfPad, pfPad)).Push(gtx.Ops)
			tg := gtx
			tg.Constraints = layout.Constraints{Max: image.Pt(innerW-2*pfPad, pfH-2*pfPad)}
			layoutStyledText(tg, u.shaper, theme.StyleBody, theme.TextTertiary, text.Start, 3, ph)
			tOff.Pop()
		} else {
			dotKind := DotOK
			if !u.importValidation.Valid {
				dotKind = DotDanger
			}
			dotPx := gtx.Dp(theme.StatusDotRow)
			dOff := op.Offset(image.Pt(pfPad, pfPad+gtx.Dp(5))).Push(gtx.Ops)
			drawStatusDot(gtx, theme.StatusDotRow, dotKind, theme.BgBase)
			dOff.Pop()

			sOff := op.Offset(image.Pt(pfPad+dotPx+gtx.Dp(theme.Space8), pfPad)).Push(gtx.Ops)
			sg := gtx
			sg.Constraints = layout.Constraints{Max: image.Pt(innerW-2*pfPad-dotPx-gtx.Dp(theme.Space8), gtx.Dp(24))}
			layoutStyledText(sg, u.shaper, theme.StyleMonoBody, theme.TextPrimary, text.Start, 1, u.importSummaryLabel)
			sOff.Pop()
		}
		cg := gtx
		cg.Constraints.Min = image.Pt(innerW, pfH)
		setPointerCursor(cg)
		return layout.Dimensions{Size: image.Pt(innerW, pfH)}
	})
	if hasRaw {
		cm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Clear")
		cw := cm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
		ch := gtx.Dp(theme.ButtonGhostHeight)
		clOff := op.Offset(image.Pt(innerW-gtx.Dp(6)-cw, pfH-gtx.Dp(6)-ch)).Push(gtx.Ops)
		clg := gtx
		clg.Constraints = layout.Exact(image.Pt(cw, ch))
		drawGhostButton(clg, u.shaper, &u.pasteClearBtn, "Clear", true, false)
		clOff.Pop()
	}
	pfOff.Pop()
	y += pfH + gtx.Dp(theme.Space12)

	// 3. Inline offline validation line (20dp, §5.5).
	valH := gtx.Dp(20)
	if hasRaw || u.importValidation.Message != "" {
		vOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
		vg := gtx
		vg.Constraints = layout.Exact(image.Pt(innerW, valH))
		u.layoutImportValidationLine(vg)
		vOff.Pop()
	}
	y += valH + gtx.Dp(theme.Space12)

	// 4. Required non-loopback acknowledgement checkbox (§5.5).
	if hasRaw && u.importNeedsExternalAck {
		cbOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
		cbg := gtx
		cbg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(64))}
		ackLabel := fmt.Sprintf("Allow listening on %s (reachable from your network)", u.importExternalAddr)
		cbDims := drawCheckboxRow(cbg, u.shaper, &u.externalAckBtn, u.importAckExternal, ackLabel, theme.SurfaceS1)
		cbOff.Pop()
		y += cbDims.Size.Y

		if !u.importExternalHasAuth {
			wOff := op.Offset(image.Pt(pad+gtx.Dp(24), y+gtx.Dp(2))).Push(gtx.Ops)
			wg := gtx
			wg.Constraints = layout.Constraints{Max: image.Pt(innerW-gtx.Dp(24), gtx.Dp(36))}
			wDims := layoutStyledText(wg, u.shaper, theme.StyleCaption, theme.StatusWarning, text.Start, 2,
				"No proxy auth: anyone on this network can use it.")
			wOff.Pop()
			y += wDims.Size.Y + gtx.Dp(theme.Space8)
		} else {
			y += gtx.Dp(theme.Space8)
		}
	}

	// 5. Explicit memory-only storage consent prompt (§6.4).
	if u.importPromptMemOnly {
		mOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
		mg := gtx
		mg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(40))}
		mDims := layoutStyledText(mg, u.shaper, theme.StyleCaption, theme.StatusWarning, text.Start, 2,
			"Secure storage unavailable. Keep profile in memory only (lost on exit)?")
		mOff.Pop()
		y += mDims.Size.Y + gtx.Dp(theme.Space8)

		btnH := gtx.Dp(theme.ButtonOutlineHeight)
		kOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
		kg := gtx
		kg.Constraints = layout.Constraints{Max: image.Pt(innerW, btnH)}
		kDims := drawOutlineButtonOnSurface(kg, u.shaper, &u.memOnlyConfirmBtn, "Keep in memory only", true, theme.SurfaceS1)
		kOff.Pop()

		cOff := op.Offset(image.Pt(pad+kDims.Size.X+gtx.Dp(theme.Space8), y+(btnH-gtx.Dp(theme.ButtonGhostHeight))/2)).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(theme.ButtonGhostHeight))}
		drawGhostButton(cg, u.shaper, &u.memOnlyCancelBtn, "Cancel", true, false)
		cOff.Pop()
		y += btnH + gtx.Dp(theme.Space12)
	}

	// 6. Action buttons row (40dp): [Paste] [Open file…] .............. [Import]
	btnRowH := gtx.Dp(theme.ButtonSmallHeight)
	bOff := op.Offset(image.Pt(pad, y)).Push(gtx.Ops)
	bg := gtx
	bg.Constraints = layout.Constraints{Max: image.Pt(innerW, btnRowH)}
	pasteDims := drawOutlineButtonOnSurface(bg, u.shaper, &u.pasteClipBtn, "Paste", true, theme.SurfaceS1)

	ghostH := gtx.Dp(theme.ButtonGhostHeight)
	ofOff := op.Offset(image.Pt(pasteDims.Size.X+gtx.Dp(theme.Space8), (btnRowH-ghostH)/2)).Push(gtx.Ops)
	ofg := gtx
	ofg.Constraints = layout.Constraints{Max: image.Pt(innerW, ghostH)}
	drawGhostButton(ofg, u.shaper, &u.openFileBtn, "Open file…", true, u.filePathOpen)
	ofOff.Pop()

	imM := measureStyledText(gtx, u.shaper, theme.StyleLabel, 1, "Import")
	imW := imM.Size.X + 2*gtx.Dp(theme.ButtonSmallPadH)
	imOff := op.Offset(image.Pt(innerW-imW, 0)).Push(gtx.Ops)
	img := gtx
	img.Constraints = layout.Exact(image.Pt(imW, btnRowH))
	drawSmallPrimaryButton(img, u.shaper, &u.importSubmitBtn, "Import", u.canSubmitImport())
	imOff.Pop()
	bOff.Pop()

	y += btnRowH + pad
	return layout.Dimensions{Size: image.Pt(w, y)}
}

func (u *UI) layoutImportValidationLine(gtx layout.Context) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	dotPx := gtx.Dp(theme.StatusDotRow)

	dotKind := DotDanger
	msgCol := theme.StatusDanger
	var msg string

	if u.importValidation.Valid {
		dotKind = DotOK
		msgCol = theme.TextSecondary
		s := u.importValidation.Summary
		srvWord := "servers"
		if s.ServerCount == 1 {
			srvWord = "server"
		}
		bm := s.BalanceMode
		if bm == "" {
			bm = "site"
		}
		ep := s.SOCKS5
		if ep == "" {
			ep = "TUN only"
		} else if strings.HasPrefix(ep, "127.0.0.1:") {
			ep = "SOCKS5 " + strings.TrimPrefix(ep, "127.0.0.1")
		} else {
			ep = "SOCKS5 " + ep
		}
		msg = fmt.Sprintf("Valid · %d %s · %s · %s", s.ServerCount, srvWord, bm, ep)
	} else {
		prob := humanizeValidationCode(u.importValidation.Code, u.importValidation.Message)
		if u.importValidation.Field != "" {
			msg = fmt.Sprintf("%s · %s", prob, profiles.SanitizeText(u.importValidation.Field))
		} else {
			msg = prob
		}
	}

	dOff := op.Offset(image.Pt(0, (h-dotPx)/2)).Push(gtx.Ops)
	drawStatusDot(gtx, theme.StatusDotRow, dotKind, theme.SurfaceS1)
	dOff.Pop()

	tX := dotPx + gtx.Dp(theme.Space8)
	tm := measureStyledText(gtx, u.shaper, theme.StyleCaption, 1, msg)
	tOff := op.Offset(image.Pt(tX, (h-tm.Size.Y)/2)).Push(gtx.Ops)
	tg := gtx
	tg.Constraints = layout.Constraints{Max: image.Pt(max(40, w-tX), h+4)}
	layoutStyledText(tg, u.shaper, theme.StyleCaption, msgCol, text.Start, 1, msg)
	tOff.Pop()
}

func humanizeValidationCode(code, fallbackMsg string) string {
	switch code {
	case string(profiles.CodeUnknownField):
		return "Unknown field"
	case string(profiles.CodeDuplicateKey):
		return "Duplicate key"
	case string(profiles.CodeInvalidLink):
		return "Invalid link"
	case string(profiles.CodeInvalidJSON):
		return "Invalid JSON"
	case string(profiles.CodeListenConflict):
		return "Listen port conflict"
	case string(profiles.CodeInvalidAuth):
		return "Invalid proxy auth"
	case string(profiles.CodeInvalidBalance):
		return "Invalid balance rule"
	case string(profiles.CodeInvalidRotation):
		return "Invalid rotation setting"
	case string(profiles.CodeEmpty):
		return "Empty input"
	default:
		clean := profiles.SanitizeText(fallbackMsg)
		if clean == "" {
			return "Invalid configuration"
		}
		if len(clean) > 42 {
			clean = clean[:42] + "…"
		}
		return clean
	}
}

// =============================================================================
// 5.6 Diagnostics Sheet
// =============================================================================

type diagRowDisplay struct {
	index   int
	name    string
	probing bool
	dot     DotKind
	latText string
	latCol  color.NRGBA
}

func (u *UI) buildDiagServerRows(snap core.Snapshot) (profileID string, rows []diagRowDisplay) {
	prof, hasProf := u.activeProfile()
	if !hasProf && len(snap.Servers) == 0 {
		return "", nil
	}
	profileID = prof.ID
	if profileID == "" {
		profileID = snap.ProfileID
	}

	count := prof.ServerCount
	if len(snap.Servers) > count {
		count = len(snap.Servers)
	}
	u.ensureDiagServerWidgets()

	rows = make([]diagRowDisplay, count)
	for i := 0; i < count; i++ {
		name := fmt.Sprintf("server-%d", i+1)
		if i < len(prof.ServerNames) && prof.ServerNames[i] != "" {
			name = prof.ServerNames[i]
		}
		var snapSrv *core.ServerSnapshot
		if snap.ProfileID == profileID && i < len(snap.Servers) {
			snapSrv = &snap.Servers[i]
			if snapSrv.Name != "" {
				name = profiles.SanitizeText(snapSrv.Name)
			}
		}

		obs, hasObs := u.getProbeObs(profileID, i)
		row := diagRowDisplay{
			index:   i,
			name:    name,
			probing: obs.probing,
			dot:     DotUnknown,
			latText: "—",
			latCol:  theme.TextTertiary,
		}
		switch {
		case obs.probing:
			row.latText = "···"
			row.latCol = theme.TextTertiary
		case (snapSrv != nil && snapSrv.Cooling) || (hasObs && obs.cooling):
			row.dot = DotWarning
			row.latText = "cooling"
			row.latCol = theme.StatusWarning
		case hasObs && obs.known:
			if obs.reachable {
				row.dot = DotOK
				row.latText = theme.FormatLatency(obs.latencyMs, true, false)
				row.latCol = theme.TextPrimary
			} else {
				row.dot = DotDanger
				row.latText = theme.FormatLatency(0, false, obs.timedOut)
				row.latCol = theme.StatusDanger
			}
		case snapSrv != nil && snapSrv.State == core.ServerOK:
			row.dot = DotOK
			row.latText = theme.FormatLatency(snapSrv.LatencyMs, snapSrv.LatencyMs > 0, false)
			row.latCol = theme.TextPrimary
		case snapSrv != nil && snapSrv.State == core.ServerFailed:
			row.dot = DotDanger
			row.latText = "failed"
			row.latCol = theme.StatusDanger
		}
		rows[i] = row
	}
	return profileID, rows
}

func (u *UI) triggerProbeServer(profileID string, serverIndex int) {
	if profileID == "" {
		return
	}
	prev, _ := u.getProbeObs(profileID, serverIndex)
	if prev.probing {
		return
	}
	prev.probing = true
	u.setProbeObs(profileID, serverIndex, prev)

	go func() {
		pctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		res, err := u.backend.ProbeServer(pctx, profileID, serverIndex)
		timedOut := errors.Is(err, context.DeadlineExceeded)
		u.setProbeObs(profileID, serverIndex, serverProbeObs{
			probing:   false,
			known:     true,
			reachable: err == nil && res.Reachable,
			timedOut:  timedOut,
			latencyMs: res.LatencyMs,
		})
		u.invalidate()
	}()
}

func (u *UI) triggerOrCancelDiagnose(profileID string, serverIndex int) {
	u.asyncMu.Lock()
	if u.diagRunning {
		cancel := u.diagCancel
		u.asyncMu.Unlock()
		if cancel != nil {
			cancel()
		}
		return
	}
	if profileID == "" {
		u.asyncMu.Unlock()
		return
	}
	dctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	u.diagRunning = true
	u.diagCancel = cancel
	u.diagStep = 1
	u.diagTotal = 4
	u.diagStepName = "handshake"
	u.diagLines = nil
	u.diagRawCopy = ""
	u.asyncMu.Unlock()

	go func() {
		defer cancel()
		onStep := func(step, total int, label string) {
			u.asyncMu.Lock()
			u.diagStep = step
			u.diagTotal = total
			u.diagStepName = label
			u.asyncMu.Unlock()
			u.invalidate()
		}
		res, err := u.backend.DiagnoseServer(dctx, profileID, serverIndex, onStep)
		cancelled := errors.Is(err, context.Canceled)
		lines, raw := formatDiagnoseLines(res, cancelled)

		u.asyncMu.Lock()
		u.diagRunning = false
		u.diagCancel = nil
		if cancelled {
			u.diagStepName = "cancelled"
		} else {
			u.diagStep = u.diagTotal
			u.diagStepName = "done"
		}
		u.diagLines = lines
		u.diagRawCopy = raw
		u.asyncMu.Unlock()
		u.invalidate()
	}()
}

// formatDiagnoseLines builds the clean aligned monospace report specified in §5.6
// with zero addresses, hostnames, keys, or raw links.
func formatDiagnoseLines(res core.DiagnoseResult, cancelled bool) ([]diagLine, string) {
	srvName := profiles.SanitizeText(res.ServerName)
	if srvName == "" {
		srvName = fmt.Sprintf("server-%d", res.ServerIndex+1)
	}
	var lines []diagLine
	add := func(col color.NRGBA, k, v string) {
		lines = append(lines, diagLine{
			text:  fmt.Sprintf("%-10s %s", k, v),
			color: col,
		})
	}

	add(theme.TextPrimary, "server", fmt.Sprintf("%s (#%d)", srvName, res.ServerIndex+1))

	if cancelled {
		add(theme.TextSecondary, "result", "CANCELLED")
	} else if !res.Connected {
		add(theme.StatusDanger, "handshake", "fail")
		add(theme.StatusDanger, "result", "FAIL")
	} else {
		add(theme.TextPrimary, "handshake", fmt.Sprintf("ok             %s", theme.FormatLatency(res.HandshakeMs, true, false)))
		if res.Cut {
			add(theme.StatusDanger, "transfer", "cut detected")
		} else if res.Throughput > 0 {
			mbps := res.Throughput * (1048576.0 / 1000000.0)
			add(theme.TextPrimary, "transfer", fmt.Sprintf("ok   1.0 MB    %.1f MB/s", mbps))
		} else {
			add(theme.TextPrimary, "transfer", "ok")
		}
		if res.UDPSent > 0 {
			if res.UDPAnswered > 0 {
				ratio := fmt.Sprintf("%d/%d", res.UDPAnswered, res.UDPSent)
				add(theme.TextPrimary, "udp", fmt.Sprintf("ok   %-9s %s",
					ratio, theme.FormatLatency(res.UDPRTT.Milliseconds(), res.UDPRTT > 0, false)))
			} else {
				add(theme.TextSecondary, "udp", fmt.Sprintf("0/%d answered", res.UDPSent))
			}
		}
		if res.Cut {
			add(theme.StatusDanger, "result", "FAIL")
		} else {
			add(theme.TextPrimary, "result", "PASS")
		}
	}

	var b strings.Builder
	for i, l := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(l.text)
	}
	return lines, b.String()
}

func (u *UI) layoutDiagnosticsSheet(gtx layout.Context, snap core.Snapshot) (animating bool) {
	w := gtx.Constraints.Max.X
	totalH := gtx.Constraints.Max.Y
	hdrDims := u.layoutSheetHeader(gtx, "Diagnostics", "")

	profileID, srvRows := u.buildDiagServerRows(snap)

	u.asyncMu.Lock()
	running := u.diagRunning
	step := u.diagStep
	total := u.diagTotal
	stepName := u.diagStepName
	reportLines := make([]diagLine, len(u.diagLines))
	copy(reportLines, u.diagLines)
	rawCopy := u.diagRawCopy
	u.asyncMu.Unlock()

	if u.diagRunCancelBtn.Clicked(gtx) {
		u.triggerOrCancelDiagnose(profileID, u.diagSelectedSrv)
	}
	if u.diagCopyBtn.Clicked(gtx) && rawCopy != "" {
		gtx.Execute(clipboard.WriteCmd{
			Type: "application/text",
			Data: io.NopCloser(strings.NewReader(rawCopy)),
		})
		u.showToast(gtx.Now, "Report copied")
	}

	bodyTop := hdrDims.Size.Y
	bodyH := max(0, totalH-bodyTop)
	bOff := op.Offset(image.Pt(0, bodyTop)).Push(gtx.Ops)
	bg := gtx
	bg.Constraints = layout.Exact(image.Pt(w, bodyH))

	u.diagScrollList.Layout(bg, 1, func(gtx layout.Context, _ int) layout.Dimensions {
		gutter := gtx.Dp(theme.GutterDesktop)
		innerW := w - 2*gutter
		hairline := max(1, gtx.Dp(theme.DividerHeight))
		y := gtx.Dp(theme.Space24)

		// 1. SERVERS section
		sOv := op.Offset(image.Pt(gutter, y)).Push(gtx.Ops)
		sg := gtx
		sg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(18))}
		ovDims := layoutStyledText(sg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, "SERVERS")
		sOv.Pop()
		y += ovDims.Size.Y + gtx.Dp(theme.Space8)

		if len(srvRows) == 0 {
			eOff := op.Offset(image.Pt(gutter, y)).Push(gtx.Ops)
			eg := gtx
			eg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(24))}
			ed := layoutStyledText(eg, u.shaper, theme.StyleCaption, theme.TextSecondary, text.Start, 1, "Import a profile to probe servers.")
			eOff.Pop()
			y += ed.Size.Y
		} else {
			sRowH := gtx.Dp(theme.ServerRowHeight)
			for i, r := range srvRows {
				dw := &u.diagServerClicks[i]
				if dw.selectBtn.Clicked(gtx) {
					u.diagSelectedSrv = i
				}
				if dw.probeBtn.Clicked(gtx) && !r.probing {
					u.diagSelectedSrv = i
					u.triggerProbeServer(profileID, i)
				}

				rOff := op.Offset(image.Pt(0, y)).Push(gtx.Ops)
				rg := gtx
				rg.Constraints = layout.Exact(image.Pt(w, sRowH))
				u.layoutOneDiagServerRow(rg, r, dw, i == u.diagSelectedSrv, i < len(srvRows)-1)
				rOff.Pop()
				y += sRowH
			}
		}

		// 2. FULL DIAGNOSE section (§5.6)
		y += gtx.Dp(theme.Space24)
		fOv := op.Offset(image.Pt(gutter, y)).Push(gtx.Ops)
		fg := gtx
		fg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(18))}
		fDims := layoutStyledText(fg, u.shaper, theme.StyleOverline, theme.TextTertiary, text.Start, 1, "FULL DIAGNOSE")
		fOv.Pop()
		y += fDims.Size.Y + gtx.Dp(theme.Space8)

		capOff := op.Offset(image.Pt(gutter, y)).Push(gtx.Ops)
		cg := gtx
		cg.Constraints = layout.Constraints{Max: image.Pt(innerW, gtx.Dp(36))}
		cDims := layoutStyledText(cg, u.shaper, theme.StyleCaption, theme.TextSecondary, text.Start, 2,
			"Sends test data through the selected server. Takes up to 30 s.")
		capOff.Pop()
		y += cDims.Size.Y + gtx.Dp(theme.Space12)

		btnLbl := "Run diagnose"
		if running {
			btnLbl = "Cancel"
		}
		btnH := gtx.Dp(theme.ButtonOutlineHeight)
		actOff := op.Offset(image.Pt(gutter, y)).Push(gtx.Ops)
		ag := gtx
		ag.Constraints = layout.Constraints{Max: image.Pt(innerW, btnH)}
		drawOutlineButtonOnSurface(ag, u.shaper, &u.diagRunCancelBtn, btnLbl, len(srvRows) > 0 || running, theme.SurfaceS1)

		if total > 0 && (running || len(reportLines) > 0) {
			stepStr := fmt.Sprintf("%d/%d %s", step, total, stepName)
			sm := measureStyledText(gtx, u.shaper, theme.StyleMonoSmall, 1, stepStr)
			stOff := op.Offset(image.Pt(innerW-sm.Size.X, (btnH-sm.Size.Y)/2)).Push(gtx.Ops)
			stg := gtx
			stg.Constraints = layout.Exact(sm.Size.Add(image.Pt(4, 2)))
			layoutStyledText(stg, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, stepStr)
			stOff.Pop()
		}
		actOff.Pop()
		y += btnH + gtx.Dp(theme.Space8)

		// 2dp determinate progress bar
		progH := max(2, gtx.Dp(theme.ProgressHeight))
		progR := gtx.Dp(theme.RadiusXS)
		trackRect := image.Rect(gutter, y, gutter+innerW, y+progH)
		fillRRect(gtx.Ops, trackRect, progR, theme.LineDefault)
		if total > 0 && step > 0 {
			fillW := (innerW * min(step, total)) / total
			if fillW > 0 {
				fillRRect(gtx.Ops, image.Rect(gutter, y, gutter+fillW, y+progH), progR, theme.AccentBase)
			}
		}
		y += progH + gtx.Dp(theme.Space12)

		// Report well (bg.base, 1dp line.default, radius 8, padding 16H/12V, max 280dp)
		padH := gtx.Dp(theme.ReportWellPadH)
		padV := gtx.Dp(theme.ReportWellPadV)
		lineH := gtx.Sp(theme.StyleMonoReport.LineHeight)
		displayLines := reportLines
		if len(displayLines) == 0 {
			placeholder := "Press Run diagnose for an on-demand transfer report."
			if running {
				placeholder = "Running diagnostic sequence…"
			}
			displayLines = []diagLine{{text: placeholder, color: theme.TextTertiary}}
		}
		contentH := len(displayLines)*max(18, lineH) + 2*padV
		wellH := min(gtx.Dp(theme.ReportWellMaxH), max(gtx.Dp(64), contentH))

		wellBox := image.Rect(gutter, y, gutter+innerW, y+wellH)
		drawBorderedRRect(gtx.Ops, wellBox, gtx.Dp(theme.RadiusMD), hairline, theme.LineDefault, theme.BgBase)

		wOff := op.Offset(image.Pt(gutter+padH, y+padV)).Push(gtx.Ops)
		wg := gtx
		wg.Constraints = layout.Exact(image.Pt(innerW-2*padH, wellH-2*padV))
		u.diagReportList.Layout(wg, len(displayLines), func(gtx layout.Context, i int) layout.Dimensions {
			dl := displayLines[i]
			return layoutStyledText(gtx, u.shaper, theme.StyleMonoReport, dl.color, text.Start, 2, dl.text)
		})
		wOff.Pop()
		y += wellH + gtx.Dp(theme.Space8)

		// Sanitized guarantee caption + Copy ghost button (§5.6)
		ghostH := gtx.Dp(theme.ButtonGhostHeight)
		cm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Copy")
		cw := cm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)

		fCap := "No addresses, keys or links included."
		fcm := measureStyledText(gtx, u.shaper, theme.StyleCaption, 1, fCap)
		fcOff := op.Offset(image.Pt(gutter, y+(ghostH-fcm.Size.Y)/2)).Push(gtx.Ops)
		fcg := gtx
		fcg.Constraints = layout.Constraints{Max: image.Pt(innerW-cw-gtx.Dp(8), ghostH)}
		layoutStyledText(fcg, u.shaper, theme.StyleCaption, theme.TextTertiary, text.Start, 1, fCap)
		fcOff.Pop()

		cpOff := op.Offset(image.Pt(w-gutter-cw, y)).Push(gtx.Ops)
		cpg := gtx
		cpg.Constraints = layout.Exact(image.Pt(cw, ghostH))
		drawGhostButton(cpg, u.shaper, &u.diagCopyBtn, "Copy", rawCopy != "", false)
		cpOff.Pop()

		y += ghostH + gtx.Dp(theme.Space24)
		return layout.Dimensions{Size: image.Pt(w, y)}
	})

	bOff.Pop()
	return false
}

func (u *UI) layoutOneDiagServerRow(
	gtx layout.Context,
	r diagRowDisplay,
	dw *diagServerWidgets,
	selected bool,
	drawSeparator bool,
) {
	w := gtx.Constraints.Max.X
	h := gtx.Constraints.Max.Y
	gutter := gtx.Dp(theme.GutterDesktop)
	hairline := max(1, gtx.Dp(theme.DividerHeight))
	ghostH := gtx.Dp(theme.ButtonGhostHeight)

	pm := measureStyledText(gtx, u.shaper, theme.StyleLabelSmall, 1, "Probe")
	probeW := pm.Size.X + 2*gtx.Dp(theme.ButtonGhostPadH)
	hitW := max(80, w-gutter-probeW-gtx.Dp(theme.Space8))

	sg := gtx
	sg.Constraints = layout.Exact(image.Pt(hitW, h))
	rowBg := theme.SurfaceS1
	dw.selectBtn.Layout(sg, func(gtx layout.Context) layout.Dimensions {
		if dw.selectBtn.Pressed() {
			rowBg = theme.SurfaceS3
			fillRect(gtx.Ops, image.Rect(0, 0, w, h), rowBg)
		} else if dw.selectBtn.Hovered() {
			rowBg = theme.SurfaceS2
			fillRect(gtx.Ops, image.Rect(0, 0, w, h), rowBg)
		}

		// Selected target shows a 2x24dp cream bar on the row's left edge (§4.4, §5.6).
		if selected {
			barW := max(2, gtx.Dp(theme.ActiveBarWidth))
			barH := gtx.Dp(theme.ServerActiveBarH)
			barY := (h - barH) / 2
			fillRect(gtx.Ops, image.Rect(0, barY, barW, barY+barH), theme.AccentBase)
		}

		dotPx := gtx.Dp(theme.ServerRowDot)
		dOff := op.Offset(image.Pt(gutter, (h-dotPx)/2)).Push(gtx.Ops)
		drawStatusDot(gtx, theme.ServerRowDot, r.dot, rowBg)
		dOff.Pop()

		// Right-aligned latency just left of Probe button.
		latM := measureStyledText(gtx, u.shaper, theme.StyleMonoBody, 1, r.latText)
		latX := w - gutter - probeW - gtx.Dp(theme.Space12) - latM.Size.X
		lOff := op.Offset(image.Pt(latX, (h-latM.Size.Y)/2)).Push(gtx.Ops)
		lg := gtx
		lg.Constraints = layout.Exact(latM.Size.Add(image.Pt(4, 2)))
		layoutStyledText(lg, u.shaper, theme.StyleMonoBody, r.latCol, text.Start, 1, r.latText)
		lOff.Pop()

		// Server name (`body`) + `#1` index (`monoSmall`) — never host/port/key!
		idxStr := fmt.Sprintf("#%d", r.index+1)
		im := measureStyledText(gtx, u.shaper, theme.StyleMonoSmall, 1, idxStr)
		nameX := gutter + dotPx + gtx.Dp(theme.Space12)
		maxNameW := max(40, latX-nameX-im.Size.X-gtx.Dp(theme.Space16))

		nm := measureStyledText(gtx, u.shaper, theme.StyleBody, 1, r.name)
		nY := (h - nm.Size.Y) / 2
		nOff := op.Offset(image.Pt(nameX, nY)).Push(gtx.Ops)
		ng := gtx
		ng.Constraints = layout.Constraints{Max: image.Pt(maxNameW, h)}
		nDims := layoutStyledText(ng, u.shaper, theme.StyleBody, theme.TextPrimary, text.Start, 1, r.name)
		nOff.Pop()

		iOff := op.Offset(image.Pt(nameX+nDims.Size.X+gtx.Dp(theme.Space8), (h-im.Size.Y)/2+1)).Push(gtx.Ops)
		ig := gtx
		ig.Constraints = layout.Exact(im.Size.Add(image.Pt(4, 2)))
		layoutStyledText(ig, u.shaper, theme.StyleMonoSmall, theme.TextTertiary, text.Start, 1, idxStr)
		iOff.Pop()

		cg := gtx
		cg.Constraints.Min = image.Pt(hitW, h)
		setPointerCursor(cg)
		return layout.Dimensions{Size: image.Pt(hitW, h)}
	})

	pOff := op.Offset(image.Pt(w-gutter-probeW, (h-ghostH)/2)).Push(gtx.Ops)
	pg := gtx
	pg.Constraints = layout.Exact(image.Pt(probeW, ghostH))
	drawGhostButton(pg, u.shaper, &dw.probeBtn, "Probe", !r.probing, false)
	pOff.Pop()

	if drawSeparator {
		fillRect(gtx.Ops, image.Rect(gutter, h-hairline, w, h), theme.LineSubtle)
	}
}
