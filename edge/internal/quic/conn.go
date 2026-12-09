package quic

import (
	"net"
	"syscall"
)

// PacketConn wraps a UDP socket and feeds every received datagram that could be
// a client Initial to a Store before handing it, unchanged, to the QUIC stack.
//
// It deliberately implements net.PacketConn plus SyscallConn/SetReadBuffer but
// not ReadMsgUDP/WriteMsgUDP: quic-go then reads through ReadFrom (so the capture
// sees each datagram) and still sets the DF bit and socket buffers. The cost is
// that quic-go's batched reads, ECN and GSO are not used on this socket.
type PacketConn struct {
	net.PacketConn
	store *Store
}

// WrapPacketConn returns pc observed by store.
func WrapPacketConn(pc net.PacketConn, store *Store) *PacketConn {
	return &PacketConn{PacketConn: pc, store: store}
}

// ReadFrom implements net.PacketConn.
func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n >= 1200 && p[0]&0x80 != 0 {
		if ap, ok := addrPort(addr); ok {
			c.store.Observe(p[:n], ap)
		}
	}
	return n, addr, err
}

// SyscallConn exposes the underlying socket (DF bit, buffer sizing).
func (c *PacketConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.PacketConn.(interface {
		SyscallConn() (syscall.RawConn, error)
	}); ok {
		return sc.SyscallConn()
	}
	return nil, syscall.EINVAL
}

// SetReadBuffer sizes the socket receive buffer.
func (c *PacketConn) SetReadBuffer(n int) error {
	if s, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return s.SetReadBuffer(n)
	}
	return syscall.EINVAL
}

// SetWriteBuffer sizes the socket send buffer.
func (c *PacketConn) SetWriteBuffer(n int) error {
	if s, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return s.SetWriteBuffer(n)
	}
	return syscall.EINVAL
}
