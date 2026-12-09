//go:build !linux

package transport

import (
	"net"
	"time"
)

type rttReader struct{}

func newRTTReader(net.Conn) *rttReader { return nil }

func (*rttReader) read() (time.Duration, bool) { return 0, false }
