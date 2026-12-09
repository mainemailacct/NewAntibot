// Command h2capture is a test-only capture tool: it serves TLS (ALPN h2) on an
// ephemeral port, reads the raw client byte stream with the x/net/http2 Framer
// and hpack, and writes the frames sent up to and including the first HEADERS
// frame plus the ordered request headers as JSON fixtures.
//
// The first path segment of the request (https://127.0.0.1:PORT/<label>) names
// the fixture file <out>/<label>.json. Paths containing a dot are ignored
// (favicon.ico etc.).
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Fixture is the JSON document written per captured client.
type Fixture struct {
	Label       string       `json:"label"`
	Client      string       `json:"client"`
	CapturedAt  string       `json:"captured_at"`
	ALPN        string       `json:"alpn"`
	TLSVersion  uint16       `json:"tls_version"`
	Frames      []Frame      `json:"frames"`
	PseudoOrder []string     `json:"pseudo_order"`
	Headers     []HeaderPair `json:"headers"`
}

// Frame is one raw HTTP/2 frame.
type Frame struct {
	Type    uint8  `json:"type"`
	Flags   uint8  `json:"flags"`
	Stream  uint32 `json:"stream"`
	Payload []byte `json:"payload"` // base64 in JSON
}

// HeaderPair is one decoded header in wire order (pseudo-headers excluded).
type HeaderPair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func main() {
	out := flag.String("out", "captures", "output directory")
	addrFlag := flag.String("addr", "127.0.0.1:0", "listen address")
	portFile := flag.String("portfile", "", "write the chosen port to this file")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	ln, err := tls.Listen("tcp", *addrFlag, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		log.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	fmt.Println("listening on port", port)
	if *portFile != "" {
		_ = os.WriteFile(*portFile, []byte(fmt.Sprint(port)), 0o644)
	}
	var mu sync.Mutex
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			if err := serve(c.(*tls.Conn), *out, &mu); err != nil && err != io.EOF {
				log.Println("conn:", err)
			}
		}()
	}
}

func serve(c *tls.Conn, out string, mu *sync.Mutex) error {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := c.Handshake(); err != nil {
		return err
	}
	st := c.ConnectionState()
	br := bufio.NewReader(c)
	if st.NegotiatedProtocol != "h2" {
		return fmt.Errorf("client negotiated %q, not h2", st.NegotiatedProtocol)
	}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(br, preface); err != nil {
		return err
	}
	fr := http2.NewFramer(c, br)
	fr.ReadMetaHeaders = nil
	fr.AllowIllegalWrites = true
	if err := fr.WriteSettings(); err != nil {
		return err
	}
	var frames []Frame
	var captured bool
	dec := hpack.NewDecoder(4096, nil)
	for {
		// raw frame read: header (9 bytes) + payload, via Framer to validate framing
		f, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		raw := rawOf(f)
		if !captured {
			frames = append(frames, raw)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			hdrs, pseudo, err := decode(dec, f.HeaderBlockFragment())
			if err != nil {
				return err
			}
			if !captured {
				captured = true
				label := firstSegment(pathOf(hdrs))
				if label != "" && !strings.Contains(label, ".") {
					fx := Fixture{Label: label, Client: userAgentOf(hdrs), CapturedAt: time.Now().UTC().Format(time.RFC3339),
						ALPN: st.NegotiatedProtocol, TLSVersion: st.Version, Frames: frames, PseudoOrder: pseudo, Headers: nonPseudo(hdrs)}
					mu.Lock()
					werr := writeFixture(out, fx)
					mu.Unlock()
					if werr != nil {
						return werr
					}
					fmt.Println("captured", label)
				}
			}
			// respond 200 with a tiny body
			var hb []byte
			enc := hpack.NewEncoder(&bytesBuf{&hb})
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
			_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, BlockFragment: hb, EndHeaders: true})
			_ = fr.WriteData(f.StreamID, true, []byte("ok"))
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		}
	}
}

type bytesBuf struct{ b *[]byte }

func (w *bytesBuf) Write(p []byte) (int, error) { *w.b = append(*w.b, p...); return len(p), nil }

// rawOf re-serialises the parsed frame payload faithfully for the frame types
// we care about.
func rawOf(f http2.Frame) Frame {
	h := f.Header()
	fr := Frame{Type: uint8(h.Type), Flags: uint8(h.Flags), Stream: h.StreamID}
	switch f := f.(type) {
	case *http2.SettingsFrame:
		f.ForeachSetting(func(s http2.Setting) error {
			fr.Payload = append(fr.Payload, byte(s.ID>>8), byte(s.ID), byte(s.Val>>24), byte(s.Val>>16), byte(s.Val>>8), byte(s.Val))
			return nil
		})
	case *http2.WindowUpdateFrame:
		v := f.Increment
		fr.Payload = []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
	case *http2.PriorityFrame:
		dep := f.StreamDep
		if f.Exclusive {
			dep |= 1 << 31
		}
		fr.Payload = []byte{byte(dep >> 24), byte(dep >> 16), byte(dep >> 8), byte(dep), f.Weight}
	case *http2.HeadersFrame:
		fr.Payload = append([]byte(nil), f.HeaderBlockFragment()...)
		if f.HasPriority() {
			p := f.Priority
			dep := p.StreamDep
			if p.Exclusive {
				dep |= 1 << 31
			}
			fr.Payload = append([]byte{byte(dep >> 24), byte(dep >> 16), byte(dep >> 8), byte(dep), p.Weight}, fr.Payload...)
		}
	}
	return fr
}

func decode(dec *hpack.Decoder, block []byte) (all []hpack.HeaderField, pseudo []string, err error) {
	all, err = dec.DecodeFull(block)
	for _, h := range all {
		if strings.HasPrefix(h.Name, ":") {
			pseudo = append(pseudo, h.Name)
		}
	}
	return
}

func nonPseudo(hs []hpack.HeaderField) []HeaderPair {
	var o []HeaderPair
	for _, h := range hs {
		if !strings.HasPrefix(h.Name, ":") {
			o = append(o, HeaderPair{h.Name, h.Value})
		}
	}
	return o
}

func pathOf(hs []hpack.HeaderField) string {
	for _, h := range hs {
		if h.Name == ":path" {
			return h.Value
		}
	}
	return ""
}

func userAgentOf(hs []hpack.HeaderField) string {
	for _, h := range hs {
		if h.Name == "user-agent" {
			return h.Value
		}
	}
	return ""
}

func firstSegment(p string) string {
	p = strings.TrimPrefix(p, "/")
	if i := strings.IndexAny(p, "/?"); i >= 0 {
		p = p[:i]
	}
	return p
}

func writeFixture(dir string, fx Fixture) error {
	b, err := json.MarshalIndent(fx, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, fx.Label+".json"), append(b, '\n'), 0o644)
}

func selfSigned() (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}
