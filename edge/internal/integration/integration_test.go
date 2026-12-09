//go:build integration

// Package integration runs the real edge pipeline in-process: transport
// (TLS + h2/h1 capture), handler, engine, every collector (fixture mmdb),
// miniredis and an embedded JetStream server.
package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	natstest "github.com/nats-io/nats-server/v2/test"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/redis/go-redis/v9"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/net/http2"

	"antibot/decision/engine"
	"antibot/decision/ipintel/ipinteltest"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/edge/internal/server"
	"antibot/edge/internal/transport"
	"antibot/edge/internal/wire"
	"antibot/internal/contract"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// teeSink publishes to the real JetStream publisher and keeps a copy.
type teeSink struct {
	events.Sink
	mu  sync.Mutex
	evs []*contract.DecisionEvent
}

func (s *teeSink) Publish(ev *contract.DecisionEvent) bool {
	s.mu.Lock()
	s.evs = append(s.evs, ev)
	s.mu.Unlock()
	return s.Sink.Publish(ev)
}

func (s *teeSink) waitFor(t *testing.T, slug string) *contract.DecisionEvent {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		for i := len(s.evs) - 1; i >= 0; i-- {
			if s.evs[i].Slug == slug {
				ev := s.evs[i]
				s.mu.Unlock()
				return ev
			}
		}
		s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no event for slug %s", slug)
	return nil
}

// lateReader is a collector that ignores its context and keeps reading rc
// after Decide has returned (fix 1: the edge must never mutate rc then).
type lateReader struct{}

func (lateReader) Name() string        { return "latereader" }
func (lateReader) Layer() signal.Layer { return signal.LayerApplication }
func (lateReader) Defs() []signal.Def {
	return []signal.Def{{ID: "l8.test.late", Layer: signal.LayerApplication, DefaultWeight: 0}}
}
func (lateReader) Collect(_ context.Context, rc *signal.RequestContext) ([]signal.Signal, error) {
	end := time.Now().Add(200 * time.Millisecond)
	n := 0
	for time.Now().Before(end) {
		n += len(rc.Attrs) + len(rc.Headers) + len(rc.Enrich.Country) + len(rc.Cookies)
		for k, v := range rc.Attrs {
			n += len(k) + len(v)
		}
		time.Sleep(time.Millisecond)
	}
	return nil, nil
}

type rig struct {
	t     *testing.T
	addr  string // https host:port
	mr    *miniredis.Miniredis
	rdb   *redis.Client
	sink  *teeSink
	nc    *nats.Conn
	js    jetstream.JetStream
	wl    *config.Whitelist
	cancl context.CancelFunc
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func newRig(t *testing.T) *rig {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })

	opts := natstest.DefaultTestOptions
	opts.Port = -1
	opts.JetStream = true
	opts.StoreDir = t.TempDir()
	ns := natstest.RunServer(&opts)
	t.Cleanup(ns.Shutdown)
	pub, err := events.NewPublisher(events.Options{URL: ns.ClientURL()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c, f := context.WithTimeout(context.Background(), 5*time.Second); defer f(); _ = pub.Close(c) })
	nc, err := nats.Connect(ns.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	sink := &teeSink{Sink: pub}

	dataDir := t.TempDir()
	ipinteltest.WriteDBs(t, dataDir, true)
	ipinteltest.WriteFeeds(t, dataDir)

	cfg := &config.Config{
		Env: "dev", IPHashKey: []byte("it-ip-hash-key"), TokenKey: []byte("it-token-key-0123456789"),
		DefaultHosts: []string{"localhost", "127.0.0.1"}, DefaultDecoyURL: "https://decoy.example/",
		CollectorTimeout: 2 * time.Second, TarpitMax: 2, DataDir: dataDir,
		DevTrustTestHeaders: true, DevDebug: true,
	}
	wired, err := wire.Build(ctx, wire.Deps{Redis: rdb, DataDir: dataDir, Refresh: -1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wired.Close)
	wl := config.NewWhitelist(rdb, config.WhitelistOptions{PollInterval: 50 * time.Millisecond})
	go wl.Run(ctx)
	store := config.NewStore(rdb, config.StoreOptions{RedisTimeout: 5 * time.Second, DefaultHosts: cfg.DefaultHosts, TTL: time.Millisecond, NegTTL: time.Millisecond})
	cols := append(append([]signal.Collector{}, wired.Collectors...), lateReader{})
	eng, err := engine.NewWithOptions(engine.Config{
		CollectorTimeout: cfg.CollectorTimeout, Whitelist: wl, Version: "it",
	}, wired.Enricher, nil, cols...)
	if err != nil {
		t.Fatal(err)
	}
	h := server.NewHandler(server.Options{
		Config: cfg, Engine: eng, Enricher: wired.Enricher, Links: store, Redis: rdb, Events: sink,
		ConnLookup: func(c context.Context) (server.ConnSource, bool) {
			if ci, ok := transport.FromContext(c); ok {
				return ci, true
			}
			return nil, false
		},
	})
	t.Cleanup(h.Close)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts := transport.NewServer(transport.ServerConfig{
		Handler:   h,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"h2", "http/1.1"}},
	})
	go func() { _ = ts.Serve(ln) }()
	t.Cleanup(func() {
		c, f := context.WithTimeout(context.Background(), 5*time.Second)
		defer f()
		_ = ts.Shutdown(c)
	})
	return &rig{t: t, addr: ln.Addr().String(), mr: mr, rdb: rdb, sink: sink, nc: nc, js: js, wl: wl, cancl: cancel}
}

func (r *rig) putLink(slug, org string) {
	l := contract.LinkConfig{
		V: 1, ID: "link-" + slug, OrgID: org, Host: "_default", Slug: slug,
		DestinationURL: "https://shop.example.com/p?aff=123", Status: "active",
		Protection: contract.Protection{Mode: "balanced", ChallengeType: "invisible", BotAction: "decoy"},
		ParamMode:  contract.ParamDestinationWins,
	}
	b, _ := json.Marshal(l)
	r.mr.Set(contract.LinkKey("_default", slug), string(b))
	r.mr.Set(contract.LinkIDKey(l.ID), "_default:"+slug)
}

func (r *rig) client(h2 bool) *http.Client {
	tc := &tls.Config{InsecureSkipVerify: true}
	var rt http.RoundTripper
	if h2 {
		rt = &http2.Transport{TLSClientConfig: tc}
	} else {
		tc.NextProtos = []string{"http/1.1"}
		rt = &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: false}
	}
	return &http.Client{Transport: rt, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (r *rig) get(c *http.Client, slug, ua, testIP string) *http.Response {
	r.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://"+r.addr+"/"+slug, nil)
	req.Host = "localhost"
	req.Header.Set("User-Agent", ua)
	if testIP != "" {
		req.Header.Set("X-AB-Test-Client-IP", testIP)
	}
	resp, err := c.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func ids(ev *contract.DecisionEvent) string {
	var s []string
	for _, x := range ev.Signals {
		s = append(s, x.ID)
	}
	return strings.Join(s, ",")
}

func hasSignal(ev *contract.DecisionEvent, prefix string) bool {
	for _, x := range ev.Signals {
		if strings.HasPrefix(x.ID, prefix) {
			return true
		}
	}
	return false
}

func host(t *testing.T, loc string) string {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func TestGoH2ClientWithChromeUAIsBot(t *testing.T) {
	r := newRig(t)
	r.putLink("a", "orgA")
	resp := r.get(r.client(true), "a", chromeUA, ipinteltest.AWSIP)
	ev := r.sink.waitFor(t, "a")
	t.Logf("action=%s risk=%.1f cat=%s signals=%s ja4=%s h2=%s hdr=%s", ev.Action, ev.Risk, ev.Category, ids(ev), ev.JA4, ev.H2FP, ev.HeaderFP)
	if ev.Action != "DECEIVE" || resp.StatusCode != 302 || host(t, resp.Header.Get("Location")) != "decoy.example" {
		t.Fatalf("want DECEIVE to decoy, got %s status=%d loc=%s", ev.Action, resp.StatusCode, resp.Header.Get("Location"))
	}
	if !hasSignal(ev, "l1.tls.") && !hasSignal(ev, "l2.") {
		t.Fatalf("expected l1.tls.* or l2.* signals, got %s", ids(ev))
	}
	if ev.JA4 == "" || ev.JA3Hash == "" || ev.H2FP == "" || ev.HeaderFP == "" {
		t.Fatalf("missing fingerprints: %+v", ev)
	}
}

func TestCurlUAVetoBot(t *testing.T) {
	r := newRig(t)
	r.putLink("c", "orgA")
	resp := r.get(r.client(false), "c", "curl/8.4.0", ipinteltest.SwisscomIP)
	ev := r.sink.waitFor(t, "c")
	if ev.Action != "DECEIVE" || resp.StatusCode != 302 || !hasSignal(ev, "l2.ua.automation_tool") {
		t.Fatalf("want veto-bot DECEIVE, got %s signals=%s", ev.Action, ids(ev))
	}
	if ev.JA4 == "" || ev.HeaderFP == "" {
		t.Fatalf("h1 fingerprints missing: ja4=%q hdr=%q", ev.JA4, ev.HeaderFP)
	}
}

func TestVerifiedGooglebotGetsDestination(t *testing.T) {
	r := newRig(t)
	r.putLink("g", "orgA")
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	resp := r.get(r.client(false), "g", ua, ipinteltest.GoogleIP)
	ev := r.sink.waitFor(t, "g")
	if ev.Action != "ALLOW" || ev.Category != "verified_agent" || !ev.VerifiedAgent || ev.IsHuman ||
		host(t, resp.Header.Get("Location")) != "shop.example.com" {
		t.Fatalf("got %s cat=%s loc=%s signals=%s", ev.Action, ev.Category, resp.Header.Get("Location"), ids(ev))
	}
}

func TestPerOrgWhitelist(t *testing.T) {
	r := newRig(t)
	r.putLink("wa", "orgA")
	r.putLink("wb", "orgB")
	ip := ipinteltest.AWSIP
	r.mr.SAdd(contract.WhitelistSetKey("orgA"), ip+"/32")
	r.mr.Incr(contract.WhitelistVersionKey, 1)
	deadline := time.Now().Add(10 * time.Second)
	for !r.wl.Contains("orgA", netipMust(ip)) {
		if time.Now().After(deadline) {
			t.Fatal("whitelist not propagated within 10s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.get(r.client(false), "wa", "curl/8.4.0", ip)
	if ev := r.sink.waitFor(t, "wa"); ev.Action != "WHITELIST" || !ev.Whitelisted {
		t.Fatalf("org A link: %s", ev.Action)
	}
	r.get(r.client(false), "wb", "curl/8.4.0", ip)
	if ev := r.sink.waitFor(t, "wb"); ev.Action == "WHITELIST" {
		t.Fatal("org A's whitelisted IP must not be whitelisted on org B's link")
	}
	// _global applies to every org.
	r.mr.SAdd(contract.WhitelistSetKey(contract.GlobalOrgID), ip+"/32")
	r.mr.Incr(contract.WhitelistVersionKey, 1)
	for deadline := time.Now().Add(10 * time.Second); !r.wl.Contains("orgB", netipMust(ip)); {
		if time.Now().After(deadline) {
			t.Fatal("global whitelist not propagated")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.get(r.client(false), "wb", "curl/8.4.0", ip)
	time.Sleep(50 * time.Millisecond)
	r.sink.mu.Lock()
	last := r.sink.evs[len(r.sink.evs)-1]
	r.sink.mu.Unlock()
	if last.Action != "WHITELIST" {
		t.Fatalf("_global whitelist must apply to org B: %s", last.Action)
	}
}

func TestEventsReachJetStreamAndMatchSchema(t *testing.T) {
	r := newRig(t)
	r.putLink("e", "orgA")
	r.get(r.client(true), "e", chromeUA, ipinteltest.AWSIP)
	r.sink.waitFor(t, "e")

	p, _ := filepath.Abs("../../../contracts/schemas/decision-event.schema.json")
	schema, err := jsonschema.NewCompiler().Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	// The publisher creates the stream asynchronously: retry until it exists.
	var cons jetstream.Consumer
	for deadline := time.Now().Add(10 * time.Second); cons == nil; time.Sleep(50 * time.Millisecond) {
		c, err := r.js.CreateOrUpdateConsumer(context.Background(), contract.EventsStream, jetstream.ConsumerConfig{
			Durable: "it-check", FilterSubject: contract.DecisionSubject, AckPolicy: jetstream.AckNonePolicy,
		})
		if err == nil {
			cons = c
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	var msg jetstream.Msg
	for deadline := time.Now().Add(10 * time.Second); msg == nil && time.Now().Before(deadline); {
		batch, err := cons.Fetch(1, jetstream.FetchMaxWait(time.Second))
		if err != nil {
			continue
		}
		for m := range batch.Messages() {
			msg = m
		}
	}
	if msg == nil {
		t.Fatal("no event on JetStream")
	}
	var doc any
	if err := json.Unmarshal(msg.Data(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("event violates schema: %v\n%s", err, msg.Data())
	}
	m := doc.(map[string]any)
	for _, k := range []string{"ja4", "ja3_hash", "h2_fp", "header_fp"} {
		if s, _ := m[k].(string); s == "" {
			t.Fatalf("event field %s empty", k)
		}
	}
}

func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }
