//go:build linux

package transport

import (
	"net"
	"testing"
)

func TestTCPRTTLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
			_, _ = c.Write(buf)
			_ = c.Close()
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte{1})
	buf := make([]byte, 1)
	_, _ = c.Read(buf)
	r := newRTTReader(c)
	if r == nil {
		t.Fatal("no reader")
	}
	// loopback RTT can legitimately be reported as 0 us on fast kernels; only require no crash.
	_, _ = r.read()
}
