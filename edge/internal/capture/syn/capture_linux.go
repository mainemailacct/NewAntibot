//go:build linux

package syn

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type platform struct {
	fd     int
	done   chan struct{}
	wg     sync.WaitGroup
	closed sync.Once
}

// htons converts to network byte order (little-endian hosts only matter for
// Linux on x86/arm, but this is correct on any endianness).
func htons(v uint16) uint16 { return v<<8 | v>>8 }

// New opens an AF_PACKET socket with a BPF filter for SYNs to cfg.Port and
// starts the capture goroutine. It requires CAP_NET_RAW; without it the error
// wraps unix.EPERM. With cfg.Enabled=false it returns an inert Capture.
func New(cfg Config) (*Capture, error) {
	c := newCapture(cfg)
	if !cfg.Enabled {
		return c, nil
	}
	prog, err := bpf.Assemble(BuildFilter(c.cfg.Port))
	if err != nil {
		return nil, fmt.Errorf("syn: assemble filter: %w", err)
	}
	// SOCK_DGRAM: the kernel strips the link-layer header, so the filter and
	// the payload start at the IP header regardless of link type / VLAN tags.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("syn: open AF_PACKET socket (needs CAP_NET_RAW): %w", err)
	}
	fail := func(err error) (*Capture, error) {
		_ = unix.Close(fd)
		return nil, err
	}
	filt := make([]unix.SockFilter, len(prog))
	for i, r := range prog {
		filt[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(filt)), Filter: &filt[0]}); err != nil {
		return fail(fmt.Errorf("syn: attach BPF filter: %w", err))
	}
	// A receive timeout lets the loop notice shutdown without extra plumbing.
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO,
		&unix.Timeval{Usec: 200_000}); err != nil {
		return fail(fmt.Errorf("syn: set receive timeout: %w", err))
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)

	ifindex := 0
	if cfg.Interface != "" {
		ifc, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			return fail(fmt.Errorf("syn: interface %q: %w", cfg.Interface, err))
		}
		ifindex = ifc.Index
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: ifindex}); err != nil {
		return fail(fmt.Errorf("syn: bind: %w", err))
	}

	c.plat = platform{fd: fd, done: make(chan struct{})}
	c.live = true
	c.plat.wg.Add(2)
	go c.loop()
	go c.janitor()
	c.cfg.Logger.Info("TCP SYN capture started", "iface", cfg.Interface, "port", c.cfg.Port)
	return c, nil
}

func (c *Capture) loop() {
	defer c.plat.wg.Done()
	buf := make([]byte, 256)
	for {
		select {
		case <-c.plat.done:
			return
		default:
		}
		n, from, err := unix.Recvfrom(c.plat.fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EBADF) {
				return
			}
			c.cfg.Logger.Warn("TCP SYN capture read error", "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue // our own transmissions, not client SYNs
		}
		c.ingest(buf[:n])
	}
}

func (c *Capture) janitor() {
	defer c.plat.wg.Done()
	t := time.NewTicker(c.cfg.TTL)
	defer t.Stop()
	for {
		select {
		case <-c.plat.done:
			return
		case <-t.C:
			c.st.sweep(c.now().UnixNano())
		}
	}
}

// Close stops the capture goroutines and releases the socket. It is safe to
// call more than once.
func (c *Capture) Close() error {
	if c == nil || !c.live {
		return nil
	}
	var err error
	c.plat.closed.Do(func() {
		close(c.plat.done)
		c.plat.wg.Wait() // loops exit within the 200 ms receive timeout
		err = unix.Close(c.plat.fd)
	})
	return err
}
