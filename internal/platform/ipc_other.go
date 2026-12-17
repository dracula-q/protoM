//go:build (!linux || android) && !windows

package platform

import (
	"context"
	"net"
)

// DefaultIPCEndpoint returns ErrUnsupported on platforms without local control IPC.
func DefaultIPCEndpoint(string) (string, error) {
	return "", ErrUnsupported
}

func listenIPC(string) (ipcListener, error) {
	return nil, ErrUnsupported
}

func dialIPC(context.Context, string) (net.Conn, error) {
	return nil, ErrUnsupported
}
