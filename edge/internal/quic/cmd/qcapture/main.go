// Command qcapture is a localhost-only HTTP/3 (and HTTPS) test endpoint that
// prints the QUIC fingerprint (ja4q, qtp) of every client as one JSON line. It is
// the tool used to capture browser and library profiles for
// decision/signals/l1quic/profiles.json (see edge/README.md, "Capturing QUIC profiles").
//
//	qcapture -addr 127.0.0.1:0
//
// It prints a "LISTEN {json}" line with the UDP/TCP port and the certificate's
// SPKI pin, then one "HIT {json}" line per request. Nothing is exposed beyond the
// bind address; use it on loopback only.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	edgequic "antibot/edge/internal/quic"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "bind address (host:port); UDP port; the TCP port is always ephemeral")
	flag.Parse()
	cert, spki := selfSigned()
	tlsConf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}

	host, ps, err := net.SplitHostPort(*addr)
	fatal(err)
	port, _ := strconv.Atoi(ps)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host), Port: port})
	fatal(err)
	// The TCP side has its own ephemeral port: Windows reserves TCP ranges that UDP may use.
	tcp, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	fatal(err)
	upPort := udp.LocalAddr().(*net.UDPAddr).Port
	tcpPort := tcp.Addr().(*net.TCPAddr).Port
	store := edgequic.NewStore(0, 0)

	store.SetOnCapture(func(from netip.AddrPort, r *edgequic.Result) {
		b, _ := json.Marshal(map[string]string{"from": from.String(), "ja4q": r.JA4Q, "qtp": r.QTP, "sni": r.ServerName})
		fmt.Printf("CAPTURE %s\n", b)
	})
	type ctxKey struct{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit := map[string]string{"proto": r.Proto, "ua": r.UserAgent(), "host": r.Host, "path": r.URL.Path}
		if res, _ := r.Context().Value(ctxKey{}).(*edgequic.Result); res != nil {
			hit["ja4q"], hit["qtp"], hit["sni"] = res.JA4Q, res.QTP, res.ServerName
		}
		if hit["ja4q"] == "" {
			hit["note"] = fmt.Sprintf("no capture; store %+v remote %s", store.Stats(), r.RemoteAddr)
		}
		hit["captured"] = strconv.FormatUint(store.Stats().Captured, 10)
		b, _ := json.Marshal(hit)
		fmt.Printf("HIT %s\n", b)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!doctype html><title>qcapture</title><p>ok " + r.Proto))
	})
	h3 := &http3.Server{
		Handler: handler, TLSConfig: tlsConf, QUICConfig: &quic.Config{},
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, ctxKey{}, store.Lookup(c.RemoteAddr()))
		},
	}
	go func() { _ = h3.Serve(edgequic.WrapPacketConn(udp, store)) }()
	// TCP side with Alt-Svc, for clients that discover HTTP/3 that way.
	tcpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=60`, upPort))
		handler.ServeHTTP(w, r)
	}), TLSConfig: tlsConf}
	go func() { _ = tcpSrv.ServeTLS(tcp, "", "") }()

	info, _ := json.Marshal(map[string]any{"port": upPort, "tcpPort": tcpPort, "spki": spki, "host": host})
	fmt.Printf("LISTEN %s\n", info)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()
	_ = h3.Close()
	_ = tcpSrv.Close()
	_ = udp.Close()
}

func fatal(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "qcapture:", err)
		os.Exit(1)
	}
}

// selfSigned returns a throw-away ECDSA certificate for localhost/127.0.0.1 and its SPKI SHA-256 pin (base64).
func selfSigned() (tls.Certificate, string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fatal(err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	fatal(err)
	cert, err := x509.ParseCertificate(der)
	fatal(err)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, base64.StdEncoding.EncodeToString(sum[:])
}
