package gui

import (
	"image"
	"image/color"
	"time"

	"gioui.org/f32"
	"gioui.org/io/pointer"
	"gioui.org/io/semantic"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/clip"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"

	"protom/core"
	"protom/internal/gui/theme"
)

// DotKind enumerates semantic indicator shapes + colors (§1.4, §4.4, §5.2).
type DotKind uint8

const (
	DotUnknown  DotKind = iota // hollow 1dp ring in status.unknown
	DotInactive                // hollow 1dp ring in text.disabled (inactive profile row)
	DotOK                      // filled cream (#EAE3D2)
	DotOKDim                   // filled cream at 40% (starting / stopping state line)
	DotWarning                 // filled ochre (#C29A55)
	DotDanger                  // filled brick (#C4664F)
)

func recordColorMaterial(ops *op.Ops, col color.NRGBA) op.CallOp {
	m := op.Record(ops)
	paint.ColorOp{Color: col}.Add(ops)
	return m.Stop()
}

func layoutStyledText(
	gtx layout.Context,
	shaper *text.Shaper,
	st theme.TextStyle,
	col color.NRGBA,
	align text.Alignment,
	maxLines int,
	str string,
) layout.Dimensions {
	str = st.ApplyCase(str)
	mat := recordColorMaterial(gtx.Ops, col)
	lbl := widget.Label{
		Alignment:       align,
		MaxLines:        maxLines,
		Truncator:       "…",
		LineHeight:      st.LineHeight,
		LineHeightScale: 1.0,
	}
	return lbl.Layout(gtx, shaper, st.Font, st.Size, str, mat)
}

func measureStyledText(
	gtx layout.Context,
	shaper *text.Shaper,
	st theme.TextStyle,
	maxLines int,
	str string,
) layout.Dimensions {
	m := op.Record(gtx.Ops)
	ngtx := gtx
	ngtx.Constraints.Min = image.Point{}
	dims := layoutStyledText(ngtx, shaper, st, st.Color, text.Start, maxLines, str)
	_ = m.Stop() // discard draw calls
	return dims
}

func fillRect(ops *op.Ops, r image.Rectangle, col color.NRGBA) {
	if r.Empty() || col.A == 0 {
		return
	}
	paint.FillShape(ops, col, clip.Rect(r).Op())
}

func fillRRect(ops *op.Ops, r image.Rectangle, radiusPx int, col color.NRGBA) {
	if r.Empty() || col.A == 0 {
		return
	}
	if radiusPx <= 0 {
		fillRect(ops, r, col)
		return
	}
	paint.FillShape(ops, col, clip.UniformRRect(r, radiusPx).Op(ops))
}

// drawBorderedRRect renders a razor-sharp 1dp hairline rounded rectangle by
// filling the outer shape with borderCol and an inset shape with fillCol (§7.1).
func drawBorderedRRect(ops *op.Ops, r image.Rectangle, radiusPx, hairlinePx int, borderCol, fillCol color.NRGBA) {
	if r.Empty() {
		return
	}
	if hairlinePx <= 0 {
		fillRRect(ops, r, radiusPx, fillCol)
		return
	}
	fillRRect(ops, r, radiusPx, borderCol)
	inner := r.Inset(hairlinePx)
	if !inner.Empty() {
		fillRRect(ops, inner, max(0, radiusPx-hairlinePx), fillCol)
	}
}

// drawSheetSurface draws a bottom sheet surface with rounded top corners (12dp)
// and a 1dp line.default top edge (§5.4).
func drawSheetSurface(ops *op.Ops, r image.Rectangle, topRadiusPx, hairlinePx int) {
	if r.Empty() {
		return
	}
	outer := clip.RRect{Rect: r, NW: topRadiusPx, NE: topRadiusPx}
	paint.FillShape(ops, theme.LineDefault, outer.Op(ops))
	innerRect := image.Rect(r.Min.X, r.Min.Y+hairlinePx, r.Max.X, r.Max.Y)
	if !innerRect.Empty() {
		inR := max(0, topRadiusPx-hairlinePx)
		inner := clip.RRect{Rect: innerRect, NW: inR, NE: inR}
		paint.FillShape(ops, theme.SurfaceS1, inner.Op(ops))
	}
}

// drawFocusRing renders the 1dp accent.base keyboard-focus ring offset 2dp
// outside rect (§3).
func drawFocusRing(gtx layout.Context, r image.Rectangle, controlRadius unit.Dp, bgBehind color.NRGBA) {
	off := gtx.Dp(theme.FocusRingOffset)
	ring := gtx.Dp(theme.FocusRingWidth)
	outer := r.Inset(-off - ring)
	outerR := gtx.Dp(controlRadius) + off + ring
	fillRRect(gtx.Ops, outer, outerR, theme.AccentBase)
	cutout := r.Inset(-off)
	fillRRect(gtx.Ops, cutout, max(0, outerR-ring), bgBehind)
}

// drawStatusDot draws a filled circle for known states or a 1dp hollow ring for
// unknown/inactive states (§1.4, §4.4).
func drawStatusDot(gtx layout.Context, diameter unit.Dp, kind DotKind, bgBehind color.NRGBA) layout.Dimensions {
	d := max(2, gtx.Dp(diameter))
	box := image.Rect(0, 0, d, d)
	ring := max(1, gtx.Dp(theme.StatusRingWidth))

	switch kind {
	case DotOK:
		paint.FillShape(gtx.Ops, theme.StatusOK, clip.Ellipse(box).Op(gtx.Ops))
	case DotOKDim:
		paint.FillShape(gtx.Ops, theme.WithAlpha(theme.StatusOK, 0.40), clip.Ellipse(box).Op(gtx.Ops))
	case DotWarning:
		paint.FillShape(gtx.Ops, theme.StatusWarning, clip.Ellipse(box).Op(gtx.Ops))
	case DotDanger:
		paint.FillShape(gtx.Ops, theme.StatusDanger, clip.Ellipse(box).Op(gtx.Ops))
	case DotInactive:
		paint.FillShape(gtx.Ops, theme.TextDisabled, clip.Ellipse(box).Op(gtx.Ops))
		inner := box.Inset(ring)
		if !inner.Empty() {
			paint.FillShape(gtx.Ops, bgBehind, clip.Ellipse(inner).Op(gtx.Ops))
		}
	case DotUnknown:
		fallthrough
	default:
		paint.FillShape(gtx.Ops, theme.StatusUnknown, clip.Ellipse(box).Op(gtx.Ops))
		inner := box.Inset(ring)
		if !inner.Empty() {
			paint.FillShape(gtx.Ops, bgBehind, clip.Ellipse(inner).Op(gtx.Ops))
		}
	}
	return layout.Dimensions{Size: image.Pt(d, d)}
}

// Allowed 12dp 1.5dp-stroke glyphs (§0, design-tokens.json size.icon).

func strokeSegmentPath(ops *op.Ops, widthPx float32, col color.NRGBA, build func(p *clip.Path)) {
	var p clip.Path
	p.Begin(ops)
	build(&p)
	spec := p.End()
	paint.FillShape(ops, col, clip.Stroke{Path: spec, Width: widthPx}.Op())
}

func drawChevronDown(gtx layout.Context, col color.NRGBA) layout.Dimensions {
	sz := float32(max(8, gtx.Dp(theme.IconSize)))
	strokeW := max(1.0, float32(gtx.Metric.PxPerDp)*theme.IconStrokeWidthDp)
	s := sz / 12.0
	strokeSegmentPath(gtx.Ops, strokeW, col, func(p *clip.Path) {
		p.MoveTo(f32.Pt(2.2*s, 4.4*s))
		p.LineTo(f32.Pt(6.0*s, 8.2*s))
		p.LineTo(f32.Pt(9.8*s, 4.4*s))
	})
	px := int(sz)
	return layout.Dimensions{Size: image.Pt(px, px)}
}

func drawCloseGlyph(gtx layout.Context, col color.NRGBA) layout.Dimensions {
	sz := float32(max(8, gtx.Dp(theme.IconSize)))
	strokeW := max(1.0, float32(gtx.Metric.PxPerDp)*theme.IconStrokeWidthDp)
	s := sz / 12.0
	strokeSegmentPath(gtx.Ops, strokeW, col, func(p *clip.Path) {
		p.MoveTo(f32.Pt(2.5*s, 2.5*s))
		p.LineTo(f32.Pt(9.5*s, 9.5*s))
		p.MoveTo(f32.Pt(9.5*s, 2.5*s))
		p.LineTo(f32.Pt(2.5*s, 9.5*s))
	})
	px := int(sz)
	return layout.Dimensions{Size: image.Pt(px, px)}
}

func drawOverflowDots(gtx layout.Context, col color.NRGBA) layout.Dimensions {
	px := max(8, gtx.Dp(theme.IconSize))
	dotD := max(2, int(float32(px)*0.16+0.5))
	cy := px / 2
	xs := [3]int{px / 5, px / 2, px - px/5}
	for _, cx := range xs {
		r := image.Rect(cx-dotD/2, cy-dotD/2, cx-dotD/2+dotD, cy-dotD/2+dotD)
		paint.FillShape(gtx.Ops, col, clip.Ellipse(r).Op(gtx.Ops))
	}
	return layout.Dimensions{Size: image.Pt(px, px)}
}

func drawCheckGlyph(gtx layout.Context, size unit.Dp, col color.NRGBA) layout.Dimensions {
	sz := float32(max(8, gtx.Dp(size)))
	strokeW := max(1.0, float32(gtx.Metric.PxPerDp)*theme.CheckboxStrokeDp)
	s := sz / 12.0
	strokeSegmentPath(gtx.Ops, strokeW, col, func(p *clip.Path) {
		p.MoveTo(f32.Pt(2.4*s, 6.2*s))
		p.LineTo(f32.Pt(5.0*s, 8.8*s))
		p.LineTo(f32.Pt(9.7*s, 3.5*s))
	})
	px := int(sz)
	return layout.Dimensions{Size: image.Pt(px, px)}
}

func drawReturnGlyph(gtx layout.Context, col color.NRGBA) layout.Dimensions {
	sz := float32(max(8, gtx.Dp(theme.IconSize)))
	strokeW := max(1.0, float32(gtx.Metric.PxPerDp)*theme.IconStrokeWidthDp)
	s := sz / 12.0
	strokeSegmentPath(gtx.Ops, strokeW, col, func(p *clip.Path) {
		p.MoveTo(f32.Pt(9.6*s, 2.8*s))
		p.LineTo(f32.Pt(9.6*s, 7.6*s))
		p.LineTo(f32.Pt(2.6*s, 7.6*s))
		p.MoveTo(f32.Pt(5.0*s, 5.2*s))
		p.LineTo(f32.Pt(2.6*s, 7.6*s))
		p.LineTo(f32.Pt(5.0*s, 10.0*s))
	})
	px := int(sz)
	return layout.Dimensions{Size: image.Pt(px, px)}
}

func setPointerCursor(gtx layout.Context) {
	defer clip.Rect(image.Rectangle{Max: gtx.Constraints.Min}).Push(gtx.Ops).Pop()
	pointer.CursorPointer.Add(gtx.Ops)
}

// connectKeySpec configures the 64dp latching hero Connect key (§4.1).
type connectKeySpec struct {
	State         core.State
	HasProfile    bool
	ModeAvailable bool
	ReducedMotion bool
	SweepStarted  time.Time
}

func drawConnectKey(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	spec connectKeySpec,
) (dims layout.Dimensions, animating bool) {
	w := gtx.Constraints.Max.X
	h := gtx.Dp(theme.ConnectKeyHeight)
	r := gtx.Dp(theme.ConnectKeyRadius)
	hairline := max(1, gtx.Dp(theme.BorderHairline))
	box := image.Rect(0, 0, w, h)

	interactive := true
	var label string
	switch {
	case !spec.HasProfile:
		label = "Import profile"
	case spec.State == core.StateStarting:
		label = "Cancel"
	case spec.State == core.StateRunning:
		label = "Disconnect"
	case spec.State == core.StateStopping:
		label = "Disconnecting…"
		interactive = false
	default: // idle or failed
		label = "Connect"
		if !spec.ModeAvailable {
			interactive = false
		}
	}

	renderBody := func(gtx layout.Context) layout.Dimensions {
		hovered := interactive && btn.Hovered()
		pressed := interactive && btn.Pressed()
		yOff := 0
		if pressed {
			yOff = gtx.Dp(theme.ConnectKeyPressY)
		}

		switch {
		case !interactive && spec.State != core.StateStopping:
			// Disabled key (§4.1): fill surface.s2, border line.subtle, label disabled.
			drawBorderedRRect(gtx.Ops, box, r, hairline, theme.LineSubtle, theme.SurfaceS2)
			drawCenteredButtonLabel(gtx, shaper, box, 0, label, theme.TextDisabled)

		case !spec.HasProfile || spec.State == core.StateIdle || spec.State == core.StateFailed:
			// Raised warm cream key-cap (§4.1).
			fill := theme.AccentBase
			if pressed {
				fill = theme.AccentPressed
			} else if hovered {
				fill = theme.AccentHover
			}
			fillRRect(gtx.Ops, box, r, fill)
			if !pressed {
				st := clip.UniformRRect(box, r).Push(gtx.Ops)
				fillRect(gtx.Ops, image.Rect(0, 0, w, hairline), theme.AccentHighlight)
				fillRect(gtx.Ops, image.Rect(0, h-hairline, w, h), theme.AccentEdge)
				st.Pop()
			}
			drawCenteredButtonLabel(gtx, shaper, box, yOff, label, theme.TextOnAccent)

			// Desktop ↵ return keycap hint 20dp from right at 55% opacity (§4.1).
			iconPx := gtx.Dp(theme.IconSize)
			rightInset := gtx.Dp(theme.ConnectKeyLEDInset)
			gx := w - rightInset - iconPx
			gy := (h-iconPx)/2 + yOff
			off := op.Offset(image.Pt(gx, gy)).Push(gtx.Ops)
			drawReturnGlyph(gtx, theme.WithAlpha(theme.TextOnAccent, theme.OpacityKeyHintGlyph))
			off.Pop()

		case spec.State == core.StateStarting:
			// Engaged pushed-in dark key with 2dp animated cream progress sweep (§4.1).
			border := theme.LineStrong
			fill := theme.SurfaceS2
			if pressed {
				fill = theme.SurfaceS4
			} else if hovered {
				border = theme.LineHover
			}
			drawBorderedRRect(gtx.Ops, box, r, hairline, border, fill)
			inner := box.Inset(hairline)
			inR := max(0, r-hairline)
			st := clip.UniformRRect(inner, inR).Push(gtx.Ops)
			fillRect(gtx.Ops, image.Rect(inner.Min.X, inner.Min.Y, inner.Max.X, inner.Min.Y+hairline), theme.BgSunken)

			progH := max(1, gtx.Dp(theme.ProgressHeight))
			segW := max(16, (inner.Dx()*30)/100)
			var segX int
			if spec.ReducedMotion {
				segX = inner.Min.X
			} else {
				animating = true
				elapsed := gtx.Now.Sub(spec.SweepStarted)
				if elapsed < 0 {
					elapsed = 0
				}
				phase := float64(elapsed%theme.DurationProgressSweep) / float64(theme.DurationProgressSweep)
				travel := inner.Dx() + segW
				segX = inner.Min.X - segW + int(phase*float64(travel))
			}
			fillRect(gtx.Ops, image.Rect(segX, inner.Max.Y-progH, segX+segW, inner.Max.Y), theme.AccentBase)
			st.Pop()

			drawCenteredButtonLabel(gtx, shaper, box, yOff, label, theme.TextSecondary)

		case spec.State == core.StateRunning, spec.State == core.StateStopping:
			// Engaged pushed-in dark key with 6x6dp cream LED square 20dp from left (§4.1).
			border := theme.LineStrong
			fill := theme.SurfaceS2
			if interactive {
				if pressed {
					fill = theme.SurfaceS4
				} else if hovered {
					border = theme.LineHover
				}
			}
			drawBorderedRRect(gtx.Ops, box, r, hairline, border, fill)
			inner := box.Inset(hairline)
			inR := max(0, r-hairline)
			st := clip.UniformRRect(inner, inR).Push(gtx.Ops)
			fillRect(gtx.Ops, image.Rect(inner.Min.X, inner.Min.Y, inner.Max.X, inner.Min.Y+hairline), theme.BgSunken)
			st.Pop()

			ledSz := max(4, gtx.Dp(theme.ConnectKeyLEDSize))
			ledR := max(1, gtx.Dp(theme.RadiusXS))
			ledX := gtx.Dp(theme.ConnectKeyLEDInset)
			ledY := (h-ledSz)/2 + yOff
			ledCol := theme.AccentBase
			lblCol := theme.TextPrimary
			if spec.State == core.StateStopping {
				ledCol = theme.WithAlpha(theme.AccentBase, theme.OpacityLEDStopping)
				lblCol = theme.TextTertiary
			}
			fillRRect(gtx.Ops, image.Rect(ledX, ledY, ledX+ledSz, ledY+ledSz), ledR, ledCol)
			drawCenteredButtonLabel(gtx, shaper, box, yOff, label, lblCol)
		}

		if interactive {
			ngtx := gtx
			ngtx.Constraints.Min = box.Size()
			setPointerCursor(ngtx)
		}
		semantic.Button.Add(gtx.Ops)
		semantic.LabelOp(label).Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}

	if !interactive {
		return renderBody(gtx), animating
	}
	return btn.Layout(gtx, renderBody), animating
}

func drawCenteredButtonLabel(
	gtx layout.Context,
	shaper *text.Shaper,
	box image.Rectangle,
	yOffset int,
	label string,
	col color.NRGBA,
) {
	st := theme.StyleButtonPrimary
	measured := measureStyledText(gtx, shaper, st, 1, label)
	x := (box.Dx() - measured.Size.X) / 2
	y := (box.Dy()-measured.Size.Y)/2 + yOffset
	off := op.Offset(image.Pt(max(0, x), max(0, y))).Push(gtx.Ops)
	ngtx := gtx
	ngtx.Constraints = layout.Exact(measured.Size.Add(image.Pt(4, 2)))
	layoutStyledText(ngtx, shaper, st, col, text.Start, 1, label)
	off.Pop()
}

// Secondary button kinds (§4.3).

func drawSmallPrimaryButton(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	label string,
	enabled bool,
) layout.Dimensions {
	st := theme.StyleLabel
	m := measureStyledText(gtx, shaper, st, 1, label)
	padH := gtx.Dp(theme.ButtonSmallPadH)
	h := gtx.Dp(theme.ButtonSmallHeight)
	w := m.Size.X + 2*padH
	r := gtx.Dp(theme.ButtonSmallRadius)
	hairline := max(1, gtx.Dp(theme.BorderHairline))
	box := image.Rect(0, 0, w, h)

	draw := func(gtx layout.Context) layout.Dimensions {
		pressed := enabled && btn.Pressed()
		hovered := enabled && btn.Hovered()
		yOff := 0
		if !enabled {
			fillRRect(gtx.Ops, box, r, theme.SurfaceS2)
		} else {
			fill := theme.AccentBase
			if pressed {
				fill = theme.AccentPressed
				yOff = gtx.Dp(theme.ConnectKeyPressY)
			} else if hovered {
				fill = theme.AccentHover
			}
			fillRRect(gtx.Ops, box, r, fill)
			if !pressed {
				cs := clip.UniformRRect(box, r).Push(gtx.Ops)
				fillRect(gtx.Ops, image.Rect(0, 0, w, hairline), theme.AccentHighlight)
				fillRect(gtx.Ops, image.Rect(0, h-hairline, w, h), theme.AccentEdge)
				cs.Pop()
			}
		}
		col := theme.TextOnAccent
		if !enabled {
			col = theme.TextDisabled
		}
		off := op.Offset(image.Pt(padH, (h-m.Size.Y)/2+yOff)).Push(gtx.Ops)
		ngtx := gtx
		ngtx.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
		layoutStyledText(ngtx, shaper, st, col, text.Start, 1, label)
		off.Pop()

		if enabled {
			cg := gtx
			cg.Constraints.Min = box.Size()
			setPointerCursor(cg)
		}
		semantic.Button.Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}

	if !enabled {
		return draw(gtx)
	}
	return btn.Layout(gtx, draw)
}

func drawOutlineButton(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	label string,
	enabled bool,
) layout.Dimensions {
	st := theme.StyleLabel
	m := measureStyledText(gtx, shaper, st, 1, label)
	padH := gtx.Dp(theme.ButtonOutlinePadH)
	h := gtx.Dp(theme.ButtonOutlineHeight)
	w := m.Size.X + 2*padH
	r := gtx.Dp(theme.ButtonOutlineRadius)
	hairline := max(1, gtx.Dp(theme.BorderHairline))
	box := image.Rect(0, 0, w, h)

	draw := func(gtx layout.Context) layout.Dimensions {
		border := theme.LineStrong
		fill := theme.BgBase
		col := theme.TextPrimary
		if !enabled {
			border = theme.LineSubtle
			col = theme.TextDisabled
		} else if btn.Pressed() {
			fill = theme.SurfaceS3
		} else if btn.Hovered() {
			border = theme.LineHover
		}
		drawBorderedRRect(gtx.Ops, box, r, hairline, border, fill)
		off := op.Offset(image.Pt(padH, (h-m.Size.Y)/2)).Push(gtx.Ops)
		ngtx := gtx
		ngtx.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
		layoutStyledText(ngtx, shaper, st, col, text.Start, 1, label)
		off.Pop()

		if enabled {
			cg := gtx
			cg.Constraints.Min = box.Size()
			setPointerCursor(cg)
		}
		semantic.Button.Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}

	if !enabled {
		return draw(gtx)
	}
	return btn.Layout(gtx, draw)
}

func drawOutlineButtonOnSurface(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	label string,
	enabled bool,
	surfaceBg color.NRGBA,
) layout.Dimensions {
	st := theme.StyleLabel
	m := measureStyledText(gtx, shaper, st, 1, label)
	padH := gtx.Dp(theme.ButtonOutlinePadH)
	h := gtx.Dp(theme.ButtonOutlineHeight)
	w := m.Size.X + 2*padH
	r := gtx.Dp(theme.ButtonOutlineRadius)
	hairline := max(1, gtx.Dp(theme.BorderHairline))
	box := image.Rect(0, 0, w, h)

	draw := func(gtx layout.Context) layout.Dimensions {
		border := theme.LineStrong
		fill := surfaceBg
		col := theme.TextPrimary
		if !enabled {
			border = theme.LineSubtle
			col = theme.TextDisabled
		} else if btn.Pressed() {
			fill = theme.SurfaceS3
		} else if btn.Hovered() {
			border = theme.LineHover
		}
		drawBorderedRRect(gtx.Ops, box, r, hairline, border, fill)
		off := op.Offset(image.Pt(padH, (h-m.Size.Y)/2)).Push(gtx.Ops)
		ngtx := gtx
		ngtx.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
		layoutStyledText(ngtx, shaper, st, col, text.Start, 1, label)
		off.Pop()

		if enabled {
			cg := gtx
			cg.Constraints.Min = box.Size()
			setPointerCursor(cg)
		}
		semantic.Button.Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}

	if !enabled {
		return draw(gtx)
	}
	return btn.Layout(gtx, draw)
}

func drawGhostButton(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	label string,
	enabled bool,
	activeLatched bool,
) layout.Dimensions {
	st := theme.StyleLabelSmall
	m := measureStyledText(gtx, shaper, st, 1, label)
	padH := gtx.Dp(theme.ButtonGhostPadH)
	h := gtx.Dp(theme.ButtonGhostHeight)
	w := m.Size.X + 2*padH
	r := gtx.Dp(theme.ButtonGhostRadius)
	box := image.Rect(0, 0, w, h)

	draw := func(gtx layout.Context) layout.Dimensions {
		col := theme.TextSecondary
		if !enabled {
			col = theme.TextDisabled
		} else if activeLatched || btn.Pressed() {
			fillRRect(gtx.Ops, box, r, theme.SurfaceS3)
			col = theme.TextPrimary
		} else if btn.Hovered() {
			fillRRect(gtx.Ops, box, r, theme.SurfaceS2)
			col = theme.TextPrimary
		}
		off := op.Offset(image.Pt(padH, (h-m.Size.Y)/2)).Push(gtx.Ops)
		ngtx := gtx
		ngtx.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
		layoutStyledText(ngtx, shaper, st, col, text.Start, 1, label)
		off.Pop()

		if enabled {
			cg := gtx
			cg.Constraints.Min = box.Size()
			setPointerCursor(cg)
		}
		semantic.Button.Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}

	if !enabled {
		return draw(gtx)
	}
	return btn.Layout(gtx, draw)
}

func drawOverflowIconButton(
	gtx layout.Context,
	btn *widget.Clickable,
	enabled bool,
	active bool,
) layout.Dimensions {
	sz := gtx.Dp(theme.OverflowBtnSize)
	r := gtx.Dp(theme.ButtonGhostRadius)
	box := image.Rect(0, 0, sz, sz)

	draw := func(gtx layout.Context) layout.Dimensions {
		col := theme.TextSecondary
		if !enabled {
			col = theme.TextDisabled
		} else if active || btn.Pressed() {
			fillRRect(gtx.Ops, box, r, theme.SurfaceS3)
			col = theme.TextPrimary
		} else if btn.Hovered() {
			fillRRect(gtx.Ops, box, r, theme.SurfaceS2)
			col = theme.TextPrimary
		}
		iconPx := gtx.Dp(theme.IconSize)
		off := op.Offset(image.Pt((sz-iconPx)/2, (sz-iconPx)/2)).Push(gtx.Ops)
		drawOverflowDots(gtx, col)
		off.Pop()
		if enabled {
			cg := gtx
			cg.Constraints.Min = box.Size()
			setPointerCursor(cg)
		}
		semantic.Button.Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}
	if !enabled {
		return draw(gtx)
	}
	return btn.Layout(gtx, draw)
}

func drawDestructiveButton(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	label string,
	enabled bool,
	surfaceBg color.NRGBA,
) layout.Dimensions {
	st := theme.StyleLabelSmall
	m := measureStyledText(gtx, shaper, st, 1, label)
	padH := gtx.Dp(theme.ButtonGhostPadH)
	h := gtx.Dp(theme.ButtonDestructH)
	w := m.Size.X + 2*padH
	r := gtx.Dp(theme.ButtonGhostRadius)
	hairline := max(1, gtx.Dp(theme.BorderHairline))
	box := image.Rect(0, 0, w, h)

	draw := func(gtx layout.Context) layout.Dimensions {
		border := theme.StatusDangerLine
		fill := surfaceBg
		col := theme.StatusDanger
		if !enabled {
			border = theme.LineSubtle
			col = theme.TextDisabled
		} else if btn.Pressed() {
			fill = theme.StatusDangerPressed
		} else if btn.Hovered() {
			fill = theme.StatusDangerHover
		}
		drawBorderedRRect(gtx.Ops, box, r, hairline, border, fill)
		off := op.Offset(image.Pt(padH, (h-m.Size.Y)/2)).Push(gtx.Ops)
		ngtx := gtx
		ngtx.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
		layoutStyledText(ngtx, shaper, st, col, text.Start, 1, label)
		off.Pop()

		if enabled {
			cg := gtx
			cg.Constraints.Min = box.Size()
			setPointerCursor(cg)
		}
		semantic.Button.Add(gtx.Ops)
		return layout.Dimensions{Size: box.Size()}
	}
	if !enabled {
		return draw(gtx)
	}
	return btn.Layout(gtx, draw)
}

// drawSegmentedModes renders the 36dp desktop mode selector (`Local` / `Proxy` / `TUN`)
// with tactile selected dark key-cap and 40% locked state while a session exists (§4.2).
func drawSegmentedModes(
	gtx layout.Context,
	shaper *text.Shaper,
	btns *[3]widget.Clickable,
	selected core.Mode,
	locked bool,
) layout.Dimensions {
	w := gtx.Constraints.Max.X
	h := gtx.Dp(theme.SegmentedHeight)
	r := gtx.Dp(theme.SegmentedRadius)
	pad := gtx.Dp(theme.SegmentedPad)
	segH := gtx.Dp(theme.SegmentHeight)
	segR := gtx.Dp(theme.SegmentRadius)
	hairline := max(1, gtx.Dp(theme.BorderHairline))

	alpha := float32(1.0)
	if locked {
		alpha = theme.OpacityDisabled
	}

	trackBox := image.Rect(0, 0, w, h)
	drawBorderedRRect(
		gtx.Ops,
		trackBox,
		r,
		hairline,
		theme.WithAlpha(theme.LineDefault, alpha),
		theme.WithAlpha(theme.SurfaceS1, alpha),
	)

	modes := [3]core.Mode{core.ModeLocal, core.ModeSystemProxy, core.ModeTUN}
	labels := [3]string{"Local", "Proxy", "TUN"}
	innerW := w - 2*pad
	segW := innerW / 3

	for i := 0; i < 3; i++ {
		sx := pad + i*segW
		sw := segW
		if i == 2 {
			sw = (w - pad) - sx
		}
		segRect := image.Rect(0, 0, sw, segH)
		isSel := selected == modes[i]
		idx := i

		off := op.Offset(image.Pt(sx, pad)).Push(gtx.Ops)
		sgtx := gtx
		sgtx.Constraints = layout.Exact(segRect.Size())

		renderSeg := func(gtx layout.Context) layout.Dimensions {
			hovered := !locked && btns[idx].Hovered()
			pressed := !locked && btns[idx].Pressed()
			lblCol := theme.WithAlpha(theme.TextTertiary, alpha)

			if isSel {
				fill := theme.SurfaceS3
				if pressed {
					fill = theme.SurfaceS4
				}
				fillRRect(gtx.Ops, segRect, segR, theme.WithAlpha(fill, alpha))
				cs := clip.UniformRRect(segRect, segR).Push(gtx.Ops)
				fillRect(gtx.Ops, image.Rect(0, 0, sw, hairline), theme.WithAlpha(theme.LineHighlight, alpha))
				cs.Pop()
				lblCol = theme.WithAlpha(theme.TextPrimary, alpha)
			} else if hovered {
				lblCol = theme.WithAlpha(theme.TextSecondary, alpha)
			}

			m := measureStyledText(gtx, shaper, theme.StyleLabelSmall, 1, labels[idx])
			lx := (sw - m.Size.X) / 2
			ly := (segH - m.Size.Y) / 2
			loff := op.Offset(image.Pt(max(0, lx), max(0, ly))).Push(gtx.Ops)
			lgtx := gtx
			lgtx.Constraints = layout.Exact(m.Size.Add(image.Pt(4, 2)))
			layoutStyledText(lgtx, shaper, theme.StyleLabelSmall, lblCol, text.Start, 1, labels[idx])
			loff.Pop()

			if !locked {
				cg := gtx
				cg.Constraints.Min = segRect.Size()
				setPointerCursor(cg)
			}
			return layout.Dimensions{Size: segRect.Size()}
		}

		if locked {
			renderSeg(sgtx)
		} else {
			btns[idx].Layout(sgtx, renderSeg)
		}
		off.Pop()
	}

	return layout.Dimensions{Size: trackBox.Size()}
}

// drawCheckboxRow renders a 16dp flat checkbox + caption row (§4.4, §5.5).
func drawCheckboxRow(
	gtx layout.Context,
	shaper *text.Shaper,
	btn *widget.Clickable,
	checked bool,
	label string,
	surfaceBg color.NRGBA,
) layout.Dimensions {
	return btn.Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		cbSz := gtx.Dp(theme.CheckboxSize)
		cbR := gtx.Dp(theme.RadiusSM)
		hairline := max(1, gtx.Dp(theme.BorderHairline))
		gap := gtx.Dp(theme.Space8)

		maxW := gtx.Constraints.Max.X
		txtMaxW := max(40, maxW-cbSz-gap)
		tgtx := gtx
		tgtx.Constraints = layout.Constraints{Max: image.Pt(txtMaxW, 200)}

		m := op.Record(gtx.Ops)
		tdims := layoutStyledText(tgtx, shaper, theme.StyleCaption, theme.TextPrimary, text.Start, 2, label)
		tcall := m.Stop()

		rowH := max(cbSz, tdims.Size.Y) + gtx.Dp(theme.Space4)
		cbY := (rowH - cbSz) / 2
		cbBox := image.Rect(0, cbY, cbSz, cbY+cbSz)
		if checked {
			fillRRect(gtx.Ops, cbBox, cbR, theme.AccentBase)
			coff := op.Offset(image.Pt(cbBox.Min.X+gtx.Dp(2), cbBox.Min.Y+gtx.Dp(2))).Push(gtx.Ops)
			drawCheckGlyph(gtx, 12, theme.TextOnAccent)
			coff.Pop()
		} else {
			border := theme.LineStrong
			if btn.Hovered() {
				border = theme.LineHover
			}
			drawBorderedRRect(gtx.Ops, cbBox, cbR, hairline, border, surfaceBg)
		}

		toff := op.Offset(image.Pt(cbSz+gap, (rowH-tdims.Size.Y)/2)).Push(gtx.Ops)
		tcall.Add(gtx.Ops)
		toff.Pop()

		cg := gtx
		cg.Constraints.Min = image.Pt(maxW, rowH)
		setPointerCursor(cg)
		return layout.Dimensions{Size: image.Pt(maxW, rowH)}
	})
}
