package transport

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestParseTCPInfoRTT(t *testing.T) {
	b := make([]byte, 104)
	binary.NativeEndian.PutUint32(b[tcpInfoRTTOffset:], 21400)
	d, ok := parseTCPInfoRTT(b)
	if !ok || d != 21400*time.Microsecond {
		t.Fatalf("got %v %v", d, ok)
	}
	if _, ok := parseTCPInfoRTT(b[:60]); ok {
		t.Fatal("short buffer must fail")
	}
	binary.NativeEndian.PutUint32(b[tcpInfoRTTOffset:], 0)
	if _, ok := parseTCPInfoRTT(b); ok {
		t.Fatal("zero rtt must fail")
	}
	if n := testing.AllocsPerRun(100, func() { parseTCPInfoRTT(b) }); n != 0 {
		t.Fatalf("allocs %v", n)
	}
}

func TestTCPRTTDisabled(t *testing.T) {
	var ci *ConnInfo
	if _, ok := ci.TCPRTT(); ok {
		t.Fatal("nil ConnInfo")
	}
	if _, ok := newConnInfo(0).TCPRTT(); ok {
		t.Fatal("disabled must be false")
	}
}
