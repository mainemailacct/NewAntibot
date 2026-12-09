//go:build linux && integration

package syn

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"antibot/decision/fingerprint/tcpfp"
)

// TestCaptureLoopback needs CAP_NET_RAW:
//
//	docker run --rm --cap-add NET_RAW -v "$PWD":/src -w /src golang:1.26 \
//	  go test -tags integration ./edge/internal/capture/syn/...
func TestCaptureLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	c, err := New(Config{Enabled: true, Interface: "lo", Port: port})
	if err != nil {
		t.Fatalf("New (needs CAP_NET_RAW): %v", err)
	}
	defer c.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	remote := netip.MustParseAddrPort(conn.LocalAddr().String())

	var info any
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ti, ok := c.Lookup(remote); ok {
			info = ti
			if !ti.Trusted {
				t.Fatal("expected trusted")
			}
			s, err := tcpfp.ParseSYN(ti.RawSYN)
			if err != nil {
				t.Fatal(err)
			}
			if s.SrcPort != remote.Port() || s.DstPort != port || s.Src != remote.Addr() {
				t.Fatalf("wrong SYN: %+v", s)
			}
			g := tcpfp.GuessOS(s)
			t.Logf("captured SYN sig=%s guess=%s conf=%.2f", tcpfp.Signature(s), g.Family, g.Confidence)
			if g.Family != tcpfp.FamilyLinux {
				t.Errorf("family %s, want linux", g.Family)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if info == nil {
		t.Fatalf("SYN for %v not captured; stats %+v", remote, c.Stats())
	}

	// Clean shutdown, idempotent.
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCaptureUntrustedAndBadInterface(t *testing.T) {
	if _, err := New(Config{Enabled: true, Interface: "does-not-exist0", Port: 1}); err == nil {
		t.Fatal("expected error for unknown interface")
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	c, err := New(Config{Enabled: true, Interface: "lo", Port: port, UntrustedCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	remote := netip.MustParseAddrPort(conn.LocalAddr().String())
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ti, ok := c.Lookup(remote); ok {
			if ti.Trusted {
				t.Fatal("expected Trusted=false for untrusted CIDR")
			}
			return
		}
	}
	t.Fatal("not captured")
}
