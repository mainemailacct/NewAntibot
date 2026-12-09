package transport

import (
	"encoding/binary"
	"time"
)

// tcpInfoRTTOffset is the byte offset of tcpi_rtt (microseconds, u32) in the
// Linux struct tcp_info (stable since 2.6; the field list before it is fixed).
const tcpInfoRTTOffset = 68

// parseTCPInfoRTT extracts the smoothed RTT from a raw Linux struct tcp_info.
// A zero RTT (no sample yet) or a short buffer yields false. It never allocates.
func parseTCPInfoRTT(b []byte) (time.Duration, bool) {
	if len(b) < tcpInfoRTTOffset+4 {
		return 0, false
	}
	us := binary.NativeEndian.Uint32(b[tcpInfoRTTOffset:])
	if us == 0 {
		return 0, false
	}
	return time.Duration(us) * time.Microsecond, true
}

// TCPRTT returns the kernel's smoothed TCP round-trip time of this connection
// (Linux TCP_INFO.tcpi_rtt). It returns false on other platforms, when the
// server was built without ServerConfig.RTTEnabled, or when the kernel has no
// sample yet. It is meant for the cold sensor-collect path, not for every request.
func (ci *ConnInfo) TCPRTT() (time.Duration, bool) {
	if ci == nil || ci.rtt == nil {
		return 0, false
	}
	return ci.rtt.read()
}
