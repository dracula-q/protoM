package main

import (
	"context"

	"gioui.org/app"
	"gioui.org/op"

	"protom/internal/gui"
	"protom/internal/gui/theme"
)

// runWindow opens the native 440x680 protoM Gio window, subscribes to Backend
// lifecycle events, and pumps frames until the window closes or ctx cancels.
func runWindow(ctx context.Context, backend gui.Backend) error {
	var w app.Window
	w.Option(
		app.Title(theme.WindowTitle),
		app.Size(theme.WindowWidth, theme.WindowHeight),
		app.MinSize(theme.WindowMinW, theme.WindowMinH),
		app.StatusColor(theme.BgBase),
		app.NavigationColor(theme.BgBase),
	)

	ui, err := gui.NewUI(backend, func() {
		w.Invalidate()
	})
	if err != nil {
		return err
	}

	evCh, unsub := backend.Subscribe()
	defer unsub()

	done := make(chan struct{})
	defer close(done)

	go func() {
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				w.Invalidate()
				return
			case _, ok := <-evCh:
				if !ok {
					return
				}
				w.Invalidate()
			}
		}
	}()

	var ops op.Ops
	for {
		if ctx.Err() != nil {
			_ = backend.Close()
			return nil
		}
		switch e := w.Event().(type) {
		case app.ViewEvent:
			applyPlatformWindowView(e)
		case app.DestroyEvent:
			_ = backend.Close()
			return e.Err
		case app.FrameEvent:
			gtx := app.NewContext(&ops, e)
			ui.Layout(gtx)
			e.Frame(gtx.Ops)
		}
	}
}
