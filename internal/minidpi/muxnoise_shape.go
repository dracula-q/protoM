package minidpi

import (
	"math/rand/v2"

	"protom/internal/dialect"
	"protom/internal/mux"
)

// noiseShape draws the wire shape of one server of the other tunnel in
// CaptureMuxNoise. These ranges are its own, unrelated to protoM's generator.
func noiseShape(srv *rand.Rand) (*dialect.Dialect, *dialect.ConnParams, mux.Params) {
	bulk := dialect.SizeComponent{Range: dialect.Range{Lo: 300 + srv.IntN(900), Hi: 1300 + srv.IntN(2000)}, Weight: 40 + srv.IntN(60)}
	small := dialect.SizeComponent{Range: dialect.Range{Lo: 40 + srv.IntN(200), Hi: 260 + srv.IntN(500)}, Weight: srv.IntN(60) + 1}
	padHi := 8 + srv.IntN(200)
	d := &dialect.Dialect{
		Layout:   dialect.L0,
		LenEnc:   dialect.LenPlainLE,
		LenSize:  2,
		Sizes:    []dialect.SizeComponent{bulk, small},
		JunkSize: dialect.Range{Lo: 40, Hi: 200},
	}
	cp := &dialect.ConnParams{PadLo: 0, PadHi: padHi}
	window := (32 + srv.IntN(480)) << 10
	var batch [2]int // its own gathering of frames into writes
	if srv.IntN(3) != 0 {
		batch[0] = 256 + srv.IntN(8<<10)
		batch[1] = batch[0] + srv.IntN(48<<10)
	}
	return d, cp, mux.Params{
		RotBytes:    1 << 30,
		RotSec:      3600,
		RotStreams:  64,
		HoldMs:      1 + srv.IntN(100),
		IdleJunkSec: 30,
		Window:      window,
		CreditBatch: window / (2 + srv.IntN(6)),
		BulkFlush:   128 + srv.IntN(2000),
		WriteBatch:  batch,
	}
}
