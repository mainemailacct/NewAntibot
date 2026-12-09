package server

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"testing"

	"github.com/quic-go/quic-go/http3"
)

// TestHTTP3CaptureSwitch: with capture on the Initial of an h3 client is recorded; with capture off the
// request is still served over HTTP/3, nothing is recorded and Lookup returns nil.
func TestHTTP3CaptureSwitch(t *testing.T) {
	for _, capture := range []bool{true, false} {
		t.Run("capture="+strconv.FormatBool(capture), func(t *testing.T) {
			tlsConf := &tls.Config{Certificates: []tls.Certificate{testCert(t)}, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
			h3s, err := StartHTTP3("127.0.0.1:0", tlsConf, h, log, make(chan error, 1), capture)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h3s.Shutdown(t.Context()) })
			port := strconv.Itoa(h3s.Addr().(*net.UDPAddr).Port)
			c := newH3Client()
			t.Cleanup(func() { _ = c.Close() })
			req, _ := http.NewRequest(http.MethodGet, "https://localhost:"+port+"/", nil)
			resp, err := c.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.ProtoMajor != 3 || resp.StatusCode != 200 {
				t.Fatalf("proto %s status %d", resp.Proto, resp.StatusCode)
			}
			if got := h3s.Store().Len(); capture && got == 0 {
				t.Fatal("capture on: nothing recorded")
			} else if !capture && got != 0 {
				t.Fatalf("capture off: %d entries recorded", got)
			}
			if !capture && h3s.Store().Lookup(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}) != nil {
				t.Fatal("capture off: Lookup returned a result")
			}
		})
	}
}

func newH3Client() *http3.Transport {
	return &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
}
