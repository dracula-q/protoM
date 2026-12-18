package netx

import (
	"io"
	"net"
	"sync"
)

// TunnelStream is the stream contract needed by Bridge (satisfied by *mux.Stream).
type TunnelStream interface {
	io.ReadWriteCloser
	Reset()
	ConnDying() <-chan struct{}
}

// CountingStream wraps a TunnelStream and reports payload bytes written (tx)
// and read (rx) through onTraffic.
type CountingStream struct {
	TunnelStream
	OnTraffic func(tx, rx int64)
}

func (c *CountingStream) Read(p []byte) (int, error) {
	n, err := c.TunnelStream.Read(p)
	if n > 0 && c.OnTraffic != nil {
		c.OnTraffic(0, int64(n))
	}
	return n, err
}

func (c *CountingStream) Write(p []byte) (int, error) {
	n, err := c.TunnelStream.Write(p)
	if n > 0 && c.OnTraffic != nil {
		c.OnTraffic(int64(n), 0)
	}
	return n, err
}

// Bridge pumps both directions between a local net.Conn and a TunnelStream,
// propagating half-closes (local EOF -> stream Close/FIN, stream EOF ->
// CloseWrite) and tearing down the local connection if the tunnel dies.
// localR and remoteR may wrap local and stream (for example, a *bufio.Reader
// that already buffered early bytes); nil reads directly from local/stream.
func Bridge(local net.Conn, localR io.Reader, stream TunnelStream, remoteR io.Reader) {
	if localR == nil {
		localR = local
	}
	if remoteR == nil {
		remoteR = stream
	}
	var wg sync.WaitGroup
	wg.Add(2)
	fail := func() {
		stream.Reset()
		local.Close()
	}

	// stream -> local
	go func() {
		defer wg.Done()
		if _, err := io.Copy(local, remoteR); err != nil {
			fail()
			return
		}
		if cw, ok := local.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()

	// local -> stream
	go func() {
		defer wg.Done()
		if _, err := io.Copy(stream, localR); err != nil {
			fail()
			return
		}
		stream.Close()
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-stream.ConnDying():
		local.Close()
		<-done
	}
}
