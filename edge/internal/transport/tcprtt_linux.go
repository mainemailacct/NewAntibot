//go:build linux

package transport

import (
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// rttReader reads TCP_INFO from the accepted socket. The control closure and
// buffer are created once per connection so reads do not allocate.
type rttReader struct {
	rc  syscall.RawConn
	mu  sync.Mutex
	buf [256]byte
	n   uintptr
	ok  bool
	fn  func(fd uintptr)
}

func newRTTReader(c net.Conn) *rttReader {
	sc, ok := c.(interface {
		SyscallConn() (syscall.RawConn, error)
	})
	if !ok {
		return nil
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil
	}
	r := &rttReader{rc: rc}
	r.fn = func(fd uintptr) {
		n := uint32(len(r.buf))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.IPPROTO_TCP, 11, /* TCP_INFO */
			uintptr(unsafe.Pointer(&r.buf[0])), uintptr(unsafe.Pointer(&n)), 0)
		r.ok = errno == 0
		r.n = uintptr(n)
	}
	return r
}

func (r *rttReader) read() (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ok = false
	if err := r.rc.Control(r.fn); err != nil || !r.ok {
		return 0, false
	}
	return parseTCPInfoRTT(r.buf[:r.n])
}
