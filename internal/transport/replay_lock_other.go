//go:build !unix

package transport

import "os"

func acquireReplayLock(string) (*os.File, error) { return nil, nil }
