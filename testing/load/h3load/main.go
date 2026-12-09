// Command h3load is a small HTTP/3 load generator (quic-go http3 client). Every connection is its own
// QUIC transport; each runs -s concurrent request loops. Redirects are never followed. See testing/load/README.md.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// config is the parsed command line.
type config struct {
	URL      string
	Conns    int
	Streams  int
	Duration time.Duration
	Warmup   time.Duration
	CA       string
	Insecure bool
	Addr     string
	Method   string
	JSON     bool
}

// Result is the machine-readable outcome of a run.
type Result struct {
	URL         string         `json:"url"`
	Conns       int            `json:"conns"`
	Streams     int            `json:"streams"`
	DurationSec float64        `json:"durationSec"`
	Requests    int            `json:"requests"`
	ReqPerSec   float64        `json:"reqPerSec"`
	LatencyMs   Latency        `json:"latencyMs"`
	Status      map[string]int `json:"status"`
	Errors      map[string]int `json:"errors"`
}

// Latency holds latency percentiles in milliseconds.
type Latency struct {
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

const (
	errDial    = "dial/handshake"
	errStream  = "stream"
	errTimeout = "timeout"
)

func main() {
	var c config
	fs := flag.NewFlagSet("h3load", flag.ExitOnError)
	fs.StringVar(&c.URL, "url", "", "target URL (https://host[:port]/path)")
	fs.IntVar(&c.Conns, "c", 1, "number of QUIC connections (each its own UDP socket)")
	fs.IntVar(&c.Streams, "s", 1, "concurrent streams (request loops) per connection")
	fs.DurationVar(&c.Duration, "d", 10*time.Second, "measured duration")
	fs.DurationVar(&c.Warmup, "warmup", 0, "warmup before measuring (requests are sent but not counted)")
	fs.StringVar(&c.CA, "ca", "", "PEM file with the CA / server certificate to trust")
	fs.BoolVar(&c.Insecure, "insecure", false, "skip certificate verification (use -ca when possible)")
	fs.StringVar(&c.Addr, "addr", "", "dial this host:port instead of the URL host (the URL host stays the SNI, like curl --resolve)")
	fs.StringVar(&c.Method, "method", "GET", "HTTP method")
	fs.BoolVar(&c.JSON, "json", false, "print the result as JSON")
	_ = fs.Parse(os.Args[1:])
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := run(ctx, c)
	if err != nil {
		fmt.Fprintln(os.Stderr, "h3load:", err)
		os.Exit(2)
	}
	if c.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	printText(os.Stdout, res)
}

func printText(w io.Writer, r *Result) {
	fmt.Fprintf(w, "url        %s\nconns      %d x %d streams, %.1fs\nrequests   %d (%.1f req/s)\n", r.URL, r.Conns, r.Streams, r.DurationSec, r.Requests, r.ReqPerSec)
	fmt.Fprintf(w, "latency ms p50 %.2f  p90 %.2f  p99 %.2f  max %.2f\n", r.LatencyMs.P50, r.LatencyMs.P90, r.LatencyMs.P99, r.LatencyMs.Max)
	fmt.Fprintf(w, "status    ")
	for _, k := range sortedKeys(r.Status) {
		fmt.Fprintf(w, " %s=%d", k, r.Status[k])
	}
	fmt.Fprintf(w, "\nerrors    ")
	if len(r.Errors) == 0 {
		fmt.Fprint(w, " none")
	}
	for _, k := range sortedKeys(r.Errors) {
		fmt.Fprintf(w, " %s=%d", k, r.Errors[k])
	}
	fmt.Fprintln(w)
}

func sortedKeys(m map[string]int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func validate(c *config) (*url.URL, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("-url must be an https:// URL")
	}
	if c.Conns < 1 || c.Streams < 1 {
		return nil, errors.New("-c and -s must be at least 1")
	}
	if c.Duration <= 0 || c.Warmup < 0 {
		return nil, errors.New("-d must be positive and -warmup not negative")
	}
	if c.CA == "" && !c.Insecure {
		return nil, errors.New("set -ca <pem> (preferred) or -insecure")
	}
	return u, nil
}

func tlsConfig(c *config, host string) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}, ServerName: host}
	if c.CA != "" {
		pem, err := os.ReadFile(c.CA)
		if err != nil {
			return nil, fmt.Errorf("-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("-ca: no certificate found")
		}
		tc.RootCAs = pool
	} else {
		tc.InsecureSkipVerify = true
	}
	return tc, nil
}

// sample is one finished request.
type sample struct {
	d      time.Duration
	status int
	err    string
}

// worker accumulates the measured samples of one request loop.
type worker struct {
	lat    []time.Duration
	status map[int]int
	errs   map[string]int
}

// run executes the load test and returns the aggregated result.
func run(ctx context.Context, c config) (*Result, error) {
	u, err := validate(&c)
	if err != nil {
		return nil, err
	}
	tc, err := tlsConfig(&c, u.Hostname())
	if err != nil {
		return nil, err
	}
	dialAddr := c.Addr
	if dialAddr == "" {
		dialAddr = u.Host
		if u.Port() == "" {
			dialAddr = net.JoinHostPort(u.Hostname(), "443")
		}
	}
	raddr, err := net.ResolveUDPAddr("udp", dialAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", dialAddr, err)
	}

	start := time.Now()
	measureFrom := start.Add(c.Warmup)
	end := measureFrom.Add(c.Duration)
	runCtx, cancel := context.WithDeadline(ctx, end)
	defer cancel()

	workers := make([]*worker, 0, c.Conns*c.Streams)
	var wg sync.WaitGroup
	for i := 0; i < c.Conns; i++ {
		cl, err := newConn(raddr, tc)
		if err != nil {
			cancel()
			wg.Wait()
			return nil, err
		}
		var cwg sync.WaitGroup
		for j := 0; j < c.Streams; j++ {
			w := &worker{status: map[int]int{}, errs: map[string]int{}}
			workers = append(workers, w)
			cwg.Add(1)
			go func() {
				defer cwg.Done()
				loop(runCtx, cl.rt, &c, u, measureFrom, w)
			}()
		}
		wg.Add(1)
		go func() { // close the connection and its socket once its loops are done
			defer wg.Done()
			cwg.Wait()
			cl.close()
		}()
	}
	wg.Wait()
	elapsed := time.Since(measureFrom)
	if elapsed > c.Duration {
		elapsed = c.Duration
	}
	return aggregate(&c, workers, elapsed), nil
}

// conn is one QUIC connection: its own UDP socket, quic.Transport and http3 transport.
type conn struct {
	udp *net.UDPConn
	tr  *quic.Transport
	rt  *http3.Transport
}

func newConn(raddr *net.UDPAddr, tc *tls.Config) (*conn, error) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return nil, fmt.Errorf("udp socket: %w", err)
	}
	qt := &quic.Transport{Conn: udp}
	rt := &http3.Transport{
		TLSClientConfig: tc,
		QUICConfig:      &quic.Config{MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second},
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return qt.DialEarly(ctx, raddr, tlsCfg, cfg)
		},
	}
	return &conn{udp: udp, tr: qt, rt: rt}, nil
}

func (c *conn) close() {
	_ = c.rt.Close()
	_ = c.tr.Close()
	_ = c.udp.Close()
}

// loop issues requests back to back until ctx ends; samples that start before measureFrom are dropped.
func loop(ctx context.Context, rt *http3.Transport, c *config, u *url.URL, measureFrom time.Time, w *worker) {
	for ctx.Err() == nil {
		t0 := time.Now()
		s := one(ctx, rt, c, u)
		if ctx.Err() != nil && s.err != "" {
			return // cut off by the end of the run, not a real error
		}
		if t0.Before(measureFrom) {
			continue
		}
		if s.err != "" {
			w.errs[s.err]++
			continue
		}
		w.lat = append(w.lat, s.d)
		w.status[s.status]++
	}
}

func one(ctx context.Context, rt *http3.Transport, c *config, u *url.URL) sample {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, c.Method, u.String(), nil)
	if err != nil {
		return sample{err: errStream}
	}
	t0 := time.Now()
	resp, err := rt.RoundTrip(req) // RoundTrip never follows redirects
	if err != nil {
		return sample{err: classify(err)}
	}
	_, cerr := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if cerr != nil {
		return sample{err: classify(cerr)}
	}
	return sample{d: time.Since(t0), status: resp.StatusCode}
}

func classify(err error) string {
	var te interface{ Timeout() bool }
	var idle *quic.IdleTimeoutError
	var hs *quic.HandshakeTimeoutError
	var tlsErr *tls.CertificateVerificationError
	var tp *quic.TransportError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &idle), errors.As(err, &hs):
		if errors.As(err, &hs) {
			return errDial
		}
		return errTimeout
	case errors.As(err, &tlsErr):
		return errDial
	case errors.As(err, &tp) && tp.ErrorCode.IsCryptoError():
		return errDial
	case errors.As(err, &te) && te.Timeout():
		return errTimeout
	}
	var ae *quic.ApplicationError
	var sr *quic.StreamError
	var op *net.OpError
	switch {
	case errors.As(err, &ae), errors.As(err, &sr):
		return errStream
	case errors.As(err, &op) && op.Op == "dial":
		return errDial
	}
	return errStream
}

func aggregate(c *config, ws []*worker, elapsed time.Duration) *Result {
	r := &Result{URL: c.URL, Conns: c.Conns, Streams: c.Streams, DurationSec: elapsed.Seconds(),
		Status: map[string]int{}, Errors: map[string]int{}}
	var all []time.Duration
	for _, w := range ws {
		all = append(all, w.lat...)
		for k, v := range w.status {
			r.Status[strconv.Itoa(k)] += v
		}
		for k, v := range w.errs {
			r.Errors[k] += v
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	r.Requests = len(all)
	if elapsed > 0 {
		r.ReqPerSec = float64(len(all)) / elapsed.Seconds()
	}
	pct := func(p float64) float64 {
		if len(all) == 0 {
			return 0
		}
		i := int(p*float64(len(all))+0.5) - 1
		if i < 0 {
			i = 0
		}
		if i >= len(all) {
			i = len(all) - 1
		}
		return float64(all[i].Microseconds()) / 1000
	}
	r.LatencyMs = Latency{P50: pct(0.50), P90: pct(0.90), P99: pct(0.99), Max: pct(1)}
	return r
}
