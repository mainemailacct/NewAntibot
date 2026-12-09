// Package ipintel provides IP intelligence: geo/ASN lookup from DB-IP Lite
// mmdb files, datacenter / mobile / residential classification, Tor / known-bad
// / open-proxy lists, and verification of crawler and link-preview agents.
//
// Everything works offline from bundled seed data; downloaded feeds and
// mmdb files (see scripts/fetch-data.sh) improve coverage. Lookups are
// lock-free: all state lives in an immutable snapshot swapped atomically.
package ipintel

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"antibot/decision/signal"
)

// Options configures Load.
type Options struct {
	// DataDir is AB_DATA_DIR. mmdb files are read from it and feeds are
	// cached in DataDir/feeds. Empty means "seed data only".
	DataDir string
	// RefreshInterval is how often to re-scan files and (if HTTPClient is set)
	// re-download feeds. Zero disables the background refresher; call Refresh.
	RefreshInterval time.Duration
	// HTTPClient enables feed downloads. nil keeps Intel fully offline: only
	// feeds already cached on disk are used.
	HTTPClient *http.Client
	// Logger receives structured logs (never raw IPs). nil discards.
	Logger *slog.Logger
	// Resolver overrides the DNS resolver of the rDNS verifier.
	Resolver Resolver
	// Feeds overrides the default feed catalogue (tests, custom mirrors).
	Feeds []Feed
}

// Info is the result of an IP lookup.
type Info struct {
	Country, Region, City, Timezone string
	ASN                             uint32
	ASOrg                           string
	// Private is true for RFC1918, loopback, link-local, CGNAT 100.64/10, ULA
	// and other non-routable addresses. No other field is populated.
	Private bool
	// Class is the ASN class following the resolution order
	// datacenter (ASN list / cloud range) -> mobile -> residential -> name heuristics -> unknown.
	Class signal.ASNClass
	// ClassSource is "asn", "range", "name" or "" (unknown).
	ClassSource string
	Tor         bool
	KnownBad    bool
	OpenProxy   bool
}

// ClassByName reports whether Class came only from AS-org-name heuristics.
func (i Info) ClassByName() bool { return i.ClassSource == "name" }

type snapshot struct {
	geo, asn                   *mmdb
	dcASN, mobileASN, residASN map[uint32]struct{}
	tor, bad, proxy, cloud     *PrefixSet
	agents                     map[string]*PrefixSet
	nameClass                  sync.Map // uint32 ASN -> signal.ASNClass
}

type feedState struct {
	sig      fileSig
	prefixes []netip.Prefix
}

// Intel is the IP intelligence engine. Create with Load; safe for concurrent use.
type Intel struct {
	opts  Options
	log   *slog.Logger
	snap  atomic.Pointer[snapshot]
	rdns  *RDNSVerifier
	feeds []Feed

	mu     sync.Mutex // serialises Refresh
	loaded map[string]feedState
	warned map[string]bool

	stop   chan struct{}
	done   chan struct{}
	closed atomic.Bool
}

// Load builds the initial snapshot (seed + files already on disk) and, when
// RefreshInterval > 0, starts the background refresher. It never touches the
// network synchronously and never fails because data files are missing.
func Load(ctx context.Context, opts Options) (*Intel, error) {
	in := &Intel{
		opts:   opts,
		log:    opts.Logger,
		loaded: map[string]feedState{},
		warned: map[string]bool{},
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	if in.log == nil {
		in.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	in.feeds = opts.Feeds
	if in.feeds == nil {
		in.feeds = Feeds
	}
	in.rdns = NewRDNSVerifier(RDNSOptions{Resolver: opts.Resolver})
	in.rebuild()
	if opts.RefreshInterval > 0 {
		go in.loop()
	} else {
		close(in.done)
	}
	return in, nil
}

func (in *Intel) loop() {
	defer close(in.done)
	t := time.NewTicker(in.opts.RefreshInterval)
	defer t.Stop()
	// Initial refresh shortly after start so a cold cache fills quickly.
	first := time.NewTimer(time.Second)
	defer first.Stop()
	for {
		select {
		case <-in.stop:
			return
		case <-first.C:
			in.refresh(context.Background(), false)
		case <-t.C:
			in.refresh(context.Background(), false)
		}
	}
}

// Close stops the refresher and releases mmdb files.
func (in *Intel) Close() error {
	if in.closed.Swap(true) {
		return nil
	}
	close(in.stop)
	<-in.done
	in.rdns.Wait()
	in.mu.Lock()
	defer in.mu.Unlock()
	if s := in.snap.Load(); s != nil {
		s.geo.close()
		s.asn.close()
	}
	return nil
}

// RDNS exposes the verifier (tests, metrics).
func (in *Intel) RDNS() *RDNSVerifier { return in.rdns }

// Refresh forces a feed download (when an HTTPClient is configured) and a
// reload of changed files, then swaps the snapshot. A failure of any single
// source keeps its last good data.
func (in *Intel) Refresh(ctx context.Context) { in.refresh(ctx, true) }

func (in *Intel) refresh(ctx context.Context, force bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.closed.Load() {
		return
	}
	if in.opts.HTTPClient != nil && in.opts.DataDir != "" {
		in.downloadFeeds(ctx, force)
	}
	in.rebuildLocked()
}

func (in *Intel) rebuild() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.rebuildLocked()
}

// rebuildLocked reloads changed mmdb/feed files and publishes a new snapshot.
func (in *Intel) rebuildLocked() {
	old := in.snap.Load()
	s := &snapshot{
		dcASN:     parseASNList(seedDatacenterASNs),
		mobileASN: parseASNList(seedMobileASNs),
		residASN:  parseASNList(seedResidentialASNs),
	}
	s.geo, s.asn = in.loadMMDBs(old)

	var tor, bad, proxy, cloud PrefixSetBuilder
	agentB := map[string]*PrefixSetBuilder{}
	for name, ps := range seedAgentRanges() {
		b := &PrefixSetBuilder{}
		for _, p := range ps {
			b.Add(p)
		}
		agentB[name] = b
	}
	feedAgent := map[string][]string{} // feed name -> agents
	for i := range Agents {
		for _, f := range Agents[i].Feeds {
			feedAgent[f] = append(feedAgent[f], Agents[i].Name)
		}
	}
	for _, f := range in.feeds {
		prefixes := in.loadFeed(f)
		var b *PrefixSetBuilder
		switch f.Kind {
		case KindTor:
			b = &tor
		case KindBad:
			b = &bad
		case KindProxy:
			b = &proxy
		case KindCloud:
			b = &cloud
		case KindAgent:
			for _, a := range feedAgent[f.Name] {
				ab := agentB[a]
				if ab == nil {
					ab = &PrefixSetBuilder{}
					agentB[a] = ab
				}
				for _, p := range prefixes {
					ab.Add(p)
				}
			}
			continue
		default:
			continue
		}
		for _, p := range prefixes {
			b.Add(p)
		}
	}
	s.tor, s.bad, s.proxy, s.cloud = tor.Build(), bad.Build(), proxy.Build(), cloud.Build()
	s.agents = make(map[string]*PrefixSet, len(agentB))
	for n, b := range agentB {
		s.agents[n] = b.Build()
	}
	in.snap.Store(s)
	if old != nil {
		// In-flight lookups may still hold the old snapshot: close readers
		// that were replaced only after a grace period.
		if old.geo != s.geo {
			time.AfterFunc(30*time.Second, old.geo.close)
		}
		if old.asn != s.asn {
			time.AfterFunc(30*time.Second, old.asn.close)
		}
	}
}

func (in *Intel) warnOnce(key, msg string, args ...any) {
	if in.warned[key] {
		return
	}
	in.warned[key] = true
	in.log.Warn(msg, args...)
}

func (in *Intel) loadMMDBs(old *snapshot) (geo, asn *mmdb) {
	if in.opts.DataDir == "" {
		in.warnOnce("nodir", "ipintel: no data dir; geo/ASN lookups disabled (seed lists only)")
		return nil, nil
	}
	var oldGeo, oldASN *mmdb
	if old != nil {
		oldGeo, oldASN = old.geo, old.asn
	}
	for _, c := range []struct {
		name string
		city bool
	}{{"dbip-city-lite.mmdb", true}, {"dbip-country-lite.mmdb", false}} {
		if geo = in.openMMDB(filepath.Join(in.opts.DataDir, c.name), c.city, oldGeo); geo != nil {
			break
		}
	}
	if geo == nil {
		in.warnOnce("nogeo", "ipintel: no dbip country/city mmdb found; geo lookups return empty", "dir", in.opts.DataDir)
	}
	asn = in.openMMDB(filepath.Join(in.opts.DataDir, "dbip-asn-lite.mmdb"), false, oldASN)
	if asn == nil {
		in.warnOnce("noasn", "ipintel: dbip-asn-lite.mmdb not found; ASN lookups return empty, only IP-range lists apply", "dir", in.opts.DataDir)
	}
	return geo, asn
}

// openMMDB opens path, reusing prev when the file is unchanged. A corrupt new
// file keeps prev (last good data).
func (in *Intel) openMMDB(path string, city bool, prev *mmdb) *mmdb {
	sig, ok := statSig(path)
	if !ok {
		return nil
	}
	if prev != nil && prev.sig == sig {
		return prev
	}
	r, err := maxminddb.Open(path)
	if err != nil {
		in.log.Warn("ipintel: cannot open mmdb; keeping previous data", "file", filepath.Base(path), "err", err)
		if prev != nil && prev.sig.path == path {
			return prev
		}
		return nil
	}
	in.log.Info("ipintel: loaded mmdb", "file", filepath.Base(path), "bytes", sig.size)
	return &mmdb{r: r, sig: sig, city: city}
}

// Lookup returns everything known about ip. It is lock-free and does not
// allocate beyond mmdb string decoding (strings are cached by the reader).
func (in *Intel) Lookup(ip netip.Addr) Info {
	var info Info
	if !ip.IsValid() {
		return info
	}
	ip = ip.Unmap()
	if IsPrivate(ip) {
		info.Private = true
		return info
	}
	s := in.snap.Load()
	if s == nil {
		return info
	}
	s.geo.geo(ip, &info)
	if rec, ok := s.asn.asn(ip); ok {
		info.ASN, info.ASOrg = rec.Number, rec.Org
	}
	info.Tor = s.tor.Contains(ip)
	info.KnownBad = s.bad.Contains(ip)
	info.OpenProxy = s.proxy.Contains(ip)

	info.Class = "unknown"
	if _, ok := s.dcASN[info.ASN]; ok && info.ASN != 0 {
		info.Class, info.ClassSource = "datacenter", "asn"
	} else if s.cloud.Contains(ip) {
		info.Class, info.ClassSource = "datacenter", "range"
	} else if _, ok := s.mobileASN[info.ASN]; ok && info.ASN != 0 {
		info.Class, info.ClassSource = "mobile", "asn"
	} else if _, ok := s.residASN[info.ASN]; ok && info.ASN != 0 {
		info.Class, info.ClassSource = "residential", "asn"
	} else if info.ASN != 0 {
		c, ok := s.nameClass.Load(info.ASN)
		if !ok {
			c, _ = s.nameClass.LoadOrStore(info.ASN, classifyOrg(info.ASOrg))
		}
		if cls := c.(signal.ASNClass); cls != "" {
			info.Class, info.ClassSource = cls, "name"
		}
	}
	return info
}

// VerifyAgent checks whether ip provably belongs to the named agent.
//
// Order: published/seed ranges, owner ASN, cached forward-confirmed rDNS.
// It never blocks: on a miss for an rDNS-capable agent a background lookup
// is scheduled and a later request sees its outcome. The returned verdict is
// AgentUnknown when we lack data to judge the claim (Agent.StrictMiss false,
// or an unknown agent name).
func (in *Intel) VerifyAgent(agent string, ip netip.Addr) (AgentVerdict, AgentMethod) {
	ag := agentByName[agent]
	s := in.snap.Load()
	if ag == nil || s == nil || !ip.IsValid() {
		return AgentUnknown, MethodNone
	}
	ip = ip.Unmap()
	if s.agents[agent].Contains(ip) {
		return AgentVerified, MethodRange
	}
	if len(ag.ASNs) > 0 {
		if rec, ok := s.asn.asn(ip); ok {
			for _, a := range ag.ASNs {
				if a == rec.Number {
					return AgentVerified, MethodASN
				}
			}
		}
	}
	if len(ag.RDNSSuffixes) > 0 {
		if ok, known := in.rdns.Check(agent, ip); known && ok {
			return AgentVerified, MethodRDNS
		}
	}
	if !ag.StrictMiss {
		return AgentUnknown, MethodNone
	}
	// ASN-owned agents need ASN data to claim "provably not theirs".
	if len(ag.ASNs) > 0 && len(ag.Feeds) == 0 && s.asn == nil {
		return AgentUnknown, MethodNone
	}
	return AgentUnverified, MethodNone
}

// IsPrivate reports addresses that must never be penalised by IP signals:
// RFC1918, loopback, link-local, CGNAT 100.64/10, ULA fc00::/7, unspecified,
// multicast.
func IsPrivate(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		ip.IsMulticast() || ip.IsLinkLocalMulticast() {
		return true
	}
	return ip.Is4() && cgnat.Contains(ip)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")
