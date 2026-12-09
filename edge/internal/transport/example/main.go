//go:build ignore

// Command example serves a page that echoes what the transport captured for
// the request: raw ClientHello length, ALPN, wire-order headers and HTTP/2
// frames, as JSON. Use it to verify with real browsers:
//
//	bash scripts/dev-certs.sh
//	go run ./edge/internal/transport/example -addr :8443
//	# open https://localhost:8443/  (trust data/certs/ca.pem first)
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	ossignal "os/signal"
	"time"

	"antibot/decision/signal"
	"antibot/edge/internal/transport"
)

type frameOut struct {
	Type, Flags uint8
	StreamID    uint32
	PayloadHex  string
}

type report struct {
	Proto             string          `json:"proto"`
	ALPN              string          `json:"alpn"`
	TLSVersion        uint16          `json:"tlsVersion"`
	SNI               string          `json:"sni"`
	ClientHelloLen    int             `json:"clientHelloLen"`
	ClientHelloSHA256 string          `json:"clientHelloSha256"`
	Headers           []signal.Header `json:"headers"`
	PseudoHeaderOrder []string        `json:"pseudoHeaderOrder,omitempty"`
	H2Frames          []frameOut      `json:"h2Frames,omitempty"`
}

func main() {
	addr := flag.String("addr", ":8443", "listen address")
	cert := flag.String("cert", "data/certs/edge.pem", "certificate")
	key := flag.String("key", "data/certs/edge-key.pem", "private key")
	flag.Parse()

	kp, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		log.Fatalf("load certs (run scripts/dev-certs.sh): %v", err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		ci, ok := transport.FromContext(r.Context())
		if !ok {
			http.Error(w, "no conn info", 500)
			return
		}
		hdrs, h2 := ci.RequestCapture(r)
		ti := ci.TLS()
		sum := sha256.Sum256(ti.RawClientHello)
		rep := report{
			Proto: r.Proto, ALPN: ti.NegotiatedALPN, TLSVersion: ti.NegotiatedVersion, SNI: ti.ServerName,
			ClientHelloLen: len(ti.RawClientHello), ClientHelloSHA256: hex.EncodeToString(sum[:]), Headers: hdrs,
		}
		if h2 != nil {
			rep.PseudoHeaderOrder = h2.PseudoHeaderOrder
			for _, f := range h2.Frames {
				rep.H2Frames = append(rep.H2Frames, frameOut{f.Type, f.Flags, f.StreamID, hex.EncodeToString(f.Payload)})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	})
	srv := transport.NewServer(transport.ServerConfig{
		Handler:   handler,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{kp}, NextProtos: []string{"h2", "http/1.1"}},
	})
	go func() {
		ctx, stop := ossignal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on https://localhost%s", *addr)
	if err := srv.Serve(ln); err != nil && err != transport.ErrServerClosed {
		log.Fatal(err)
	}
}
