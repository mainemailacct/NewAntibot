package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/decision/signals/l8trap"
	"antibot/edge/internal/challenge"
	"antibot/edge/internal/config"
	"antibot/edge/internal/decoy"
	"antibot/internal/contract"
)

// Honeypots, canary links and generated decoys (architecture 16.4).

const (
	hpOutcome   = "honeypot"
	trapTimeout = time.Second
	// hpCandidateKey holds the distinct devices seen hitting honeypots from one shared address.
	hpCandidateKey = "ab:hp:cand:"
	// deviceKidKey maps a device cookie id to its latest verified device-key id (24 h), so a later honeypot hit
	// (a plain GET without the key proof) can also flag the key.
	deviceKidKey = "ab:hp:dk:"
	hpBody       = "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\"><title></title></head><body></body></html>"
)

// hpPayload is the signed JSON of a honeypot token: the contract fields plus the link id, which the edge needs
// to attribute the hit (the contract verifier ignores unknown fields; the MAC covers the whole JSON).
type hpPayload struct {
	RID string `json:"rid"`
	IPH string `json:"iph"`
	TS  int64  `json:"ts"`
	LID string `json:"lid,omitempty"`
}

func hmacHP(key []byte, domain, payload string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain + payload))
	return b64.EncodeToString(m.Sum(nil))[:16]
}

// honeypotToken returns b64url(json{rid,iph,ts,lid}) "." b64url(HMAC-SHA256(AB_TOKEN_KEY, "ab-hp-1|"+json))[:16]:
// the contract token (contract.VerifyHoneypotToken accepts it) with the link id added to the JSON.
func (h *Handler) honeypotToken(rid, iph, lid string) string {
	j, err := json.Marshal(hpPayload{RID: rid, IPH: iph, TS: h.now().Unix(), LID: lid})
	if err != nil {
		return ""
	}
	return b64.EncodeToString(j) + "." + hmacHP(h.cfg.TokenKey, "ab-hp-1|", string(j))
}

// anchors returns the hidden honeypot anchor markup for a page (empty when signing fails).
func (h *Handler) anchors(rid, iph, lid string, styled bool) string {
	tok := h.honeypotToken(rid, iph, lid)
	if tok == "" {
		return ""
	}
	return challenge.Anchors(tok, styled)
}

// serveHoneypot handles /__ab/hp/<token>: a plain 200 page whatever the token or method (no tell), then the hit is
// recorded: event_type honeypot with the page's request_id and the device / key / IP flags.
func (h *Handler) serveHoneypot(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Robots-Tag", "noindex")
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, hpBody)
	}
	tokStr := strings.TrimPrefix(r.URL.Path, contract.HoneypotPrefix)
	tok, err := h.verifyHoneypotToken(tokStr)
	if err != nil {
		h.metrics.honeypot.WithLabelValues("invalid").Inc()
		return
	}
	var full hpPayload
	if p, _, ok := strings.Cut(tokStr, "."); ok {
		if raw, derr := b64.DecodeString(p); derr == nil {
			_ = json.Unmarshal(raw, &full)
		}
	}
	h.recordHoneypot(r, tok, full.LID)
}

func (h *Handler) recordHoneypot(r *http.Request, tok contract.HoneypotToken, lid string) {
	start := time.Now()
	rc := h.newRequestContext(r)
	rc.RequestID = tok.RID
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), h.budget+trapTimeout)
	defer cancel()
	t := &hit{r: r, rc: rc, start: start, host: config.NormalizeHost(r.Host), slug: ""}
	if lid != "" {
		if res, err := h.links.ResolveByID(ctx, lid); err == nil {
			t.res, t.slug = res, res.Link.Slug
			rc.OrgID, rc.LinkID = res.Link.OrgID, res.Link.ID
			t.policy = h.policy(res.Link)
		}
	}
	if t.res == nil {
		t.policy = engine.Policy{Mode: engine.ModeBalanced}
	}
	if c, ok := rc.Cookies[deviceCookie]; ok && h.sig.validDeviceID(c) {
		t.devID = c
		rc.Attrs[signal.AttrDeviceID] = c
	}
	h.setFingerprints(rc)
	dctx, dcancel := context.WithTimeout(ctx, h.budget)
	dec := h.eng.Decide(dctx, rc, t.policy)
	dcancel()
	t.dec = &dec

	stale := h.now().Sub(time.Unix(tok.TS, 0)) > contract.HoneypotTokenMaxAge
	// Whitelisted and verified agents are never flagged (anti-cloaking guarantee); the hit is still counted.
	exempt := dec.Action == engine.ActionWhitelist || dec.Category == signal.CatVerifiedAgent
	// The token is bound to the address that fetched the page: a link carrying a token that someone else obtained
	// (a crafted link sent to a visitor) records the hit but never flags the visitor's device or address.
	sameIP := tok.IPH == rc.IPHash
	switch {
	case exempt:
		h.metrics.honeypot.WithLabelValues("exempt").Inc()
	case !sameIP:
		h.metrics.honeypot.WithLabelValues("ip_mismatch").Inc()
	case stale:
		h.metrics.honeypot.WithLabelValues("stale").Inc()
	default:
		h.metrics.honeypot.WithLabelValues("hit").Inc()
	}
	if !exempt && sameIP {
		h.writeTrapFlags(ctx, trapSubject{deviceID: t.devID, ipHash: rc.IPHash, org: rc.OrgID, enrich: rc.Enrich, category: dec.Category})
	}
	if t.res != nil {
		ev := h.buildEvent(t, contract.EventTypeHoneypot, string(dec.Action), hpOutcome, "")
		ev.IsHuman = false
		h.emit(ev)
		if h.ring != nil {
			h.ring.add(devEntry(t, ev))
		}
	}
}

// trapSubject identifies who gets flagged by a honeypot or canary hit.
type trapSubject struct {
	deviceID, kid, ipHash, org string
	enrich                     signal.Enrichment
	category                   signal.Category
}

// writeTrapFlags writes ab:hp:d:{deviceId}, ab:hp:k:{kid} and ab:hp:i:{ipHash} (TTL 24 h), the IP flag following the
// shared-IP rules of architecture 9: never for mobile or private/CGNAT addresses, at once for datacenter / hosting
// ranges, and for other (residential) addresses only after at least two distinct devices hit a trap.
func (h *Handler) writeTrapFlags(ctx context.Context, s trapSubject) {
	ttl := contract.FlagTTL
	kid := s.kid
	if kid == "" && s.deviceID != "" {
		if v, err := h.rdb.Get(ctx, deviceKidKey+s.deviceID).Result(); err == nil {
			kid = v
		}
	}
	if s.deviceID != "" {
		if err := h.rdb.Set(ctx, contract.HPDeviceKey(s.deviceID), "1", ttl).Err(); err != nil {
			h.log.Warn("honeypot device flag failed", "err", err.Error())
		} else {
			h.metrics.trapFlags.WithLabelValues("device").Inc()
		}
	}
	if kid != "" {
		if err := h.rdb.Set(ctx, contract.HPKidKey(kid), "1", ttl).Err(); err != nil {
			h.log.Warn("honeypot key flag failed", "err", err.Error())
		} else {
			h.metrics.trapFlags.WithLabelValues("key").Inc()
		}
	}
	if s.ipHash == "" {
		return
	}
	switch flagKindOf(&s.enrich, s.category) {
	case flagNever:
		h.metrics.trapFlags.WithLabelValues("ip_skipped").Inc()
		return
	case flagShared:
		if s.deviceID == "" {
			h.metrics.trapFlags.WithLabelValues("ip_skipped").Inc()
			return
		}
		key := hpCandidateKey + s.ipHash
		pipe := h.rdb.Pipeline()
		pipe.SAdd(ctx, key, s.deviceID)
		pipe.Expire(ctx, key, ttl)
		card := pipe.SCard(ctx, key)
		if _, err := pipe.Exec(ctx); err != nil {
			h.log.Warn("honeypot ip candidate failed", "err", err.Error())
			return
		}
		if card.Val() < 2 {
			h.metrics.trapFlags.WithLabelValues("ip_skipped").Inc() // one device so far: not enough to condemn a shared address
			return
		}
	}
	if err := h.rdb.Set(ctx, contract.HPIPKey(s.ipHash), "1", ttl).Err(); err != nil {
		h.log.Warn("honeypot ip flag failed", "err", err.Error())
		return
	}
	h.metrics.trapFlags.WithLabelValues("ip").Inc()
}

// flagCanary writes the trap flags after a request-phase decision that carried l8.canary.hit. Whitelisted and
// verified-agent requests never reach this (the engine's VetoAllow / whitelist win first), and the action must be a
// bot action.
func (h *Handler) flagCanary(t *hit) {
	dec := t.dec
	if dec == nil || !t.res.Link.Canary || (dec.Action != engine.ActionDeceive && dec.Action != engine.ActionBlock) {
		return
	}
	hit := false
	for _, c := range dec.Contributions {
		if c.SignalID == l8trap.IDCanary {
			hit = true
			break
		}
	}
	if !hit {
		return
	}
	h.metrics.canaryHits.Inc()
	s := trapSubject{deviceID: t.devID, ipHash: t.rc.IPHash, org: t.rc.OrgID, enrich: t.rc.Enrich, category: dec.Category}
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), trapTimeout)
		defer cancel()
		h.writeTrapFlags(ctx, s)
	})
}

// rememberKid stores the device -> key mapping used by honeypot hits (async, best effort).
func (h *Handler) rememberKid(deviceID, kid string) {
	if deviceID == "" || kid == "" {
		return
	}
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), trapTimeout)
		defer cancel()
		_ = h.rdb.Set(ctx, deviceKidKey+deviceID, kid, contract.FlagTTL).Err()
	})
}

// ---- generated decoys ----

// decoyRefMAC authenticates the link reference carried by a generated decoy seed (link id and the first characters
// of the ipHash it was issued to).
func (h *Handler) decoyRefMAC(lidB64, ip string) string {
	return hmacHP(h.cfg.TokenKey, "ab-decoy-ref-1|", lidB64+"|"+ip)
}

// decoyRefOK checks the reference MAC under the current key and, during a rotation window, the previous one.
func (h *Handler) decoyRefOK(lidB64, ip, mac string) bool {
	for _, k := range h.tokenKeys() {
		if hmac.Equal([]byte(mac), []byte(hmacHP(k, "ab-decoy-ref-1|", lidB64+"|"+ip))) {
			return true
		}
	}
	return false
}

func ipPrefix(iph string) string {
	if len(iph) > 8 {
		return iph[:8]
	}
	return iph
}

// generatedDecoyURL returns a fresh /__ab/d/<seed> URL for a link: seed = random core + "~" + b64url(linkId) + "~" +
// ipHash[:8] + "~" + MAC. Children of the page inherit the suffix. The reference is bound to the address the redirect
// was issued to so a crafted decoy link cannot flag somebody else's device.
func (h *Handler) generatedDecoyURL(l *contract.LinkConfig, iph string) string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	seed := b64.EncodeToString(raw[:])
	if l != nil {
		lid, ip := b64.EncodeToString([]byte(l.ID)), ipPrefix(iph)
		seed += "~" + lid + "~" + ip + "~" + h.decoyRefMAC(lid, ip)
	}
	return decoy.Prefix + seed
}

// decoyLocation resolves where a bot action sends the visitor (architecture 10 + 16.4): protection.decoyUrl ??
// domain.defaultDecoyUrl ?? orgDefaultDecoyUrl; then, with AB_DECOY_GENERATED=1, a generated decoy page; else
// AB_DEFAULT_DECOY_URL. l may be nil (no link context): the global decoy applies.
func (h *Handler) decoyLocation(l *contract.LinkConfig, d *contract.DomainConfig, iph string) string {
	if loc, ok := configuredDecoy(l, d); ok {
		return loc
	}
	if h.cfg.DecoyGenerated && l != nil {
		return h.generatedDecoyURL(l, iph)
	}
	return resolveDecoy(l, d, h.cfg.DefaultDecoyURL)
}

// parseDecoySeed splits "<core>[~<b64 link id>~<ipHash[:8]>~<mac>]" into the core, the suffix children inherit, the link
// id and the address prefix the reference was issued to.
func (h *Handler) parseDecoySeed(seed string) (core, suffix, lid, ip string) {
	i := strings.IndexByte(seed, '~')
	if i < 0 {
		return seed, "", "", ""
	}
	core, rest := seed[:i], seed[i+1:]
	parts := strings.Split(rest, "~")
	if len(parts) != 3 || !h.decoyRefOK(parts[0], parts[1], parts[2]) {
		return core, "", "", "" // forged or malformed reference: still a decoy page, but never attributed to a link
	}
	raw, err := b64.DecodeString(parts[0])
	if err != nil || len(raw) == 0 || len(raw) > 64 {
		return core, "", "", ""
	}
	return core, "~" + rest, string(raw), parts[1]
}

// serveDecoy handles GET /__ab/d/<seed>: a deterministic generated page, an `outcome = decoy` event attributed to the
// link carried by the seed and the ab:decoy:d:{deviceId} flag that makes later requests of that device VetoBot.
func (h *Handler) serveDecoy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	seed := strings.TrimPrefix(r.URL.Path, decoy.Prefix)
	if !decoy.ValidSeed(seed) {
		h.notFound(w)
		return
	}
	core, suffix, lid, issuedTo := h.parseDecoySeed(seed)
	nonce := newNonce()
	page := decoy.Render(core, suffix, nonce)
	hd := w.Header()
	hd.Set("Content-Type", "text/html; charset=utf-8")
	hd.Set("Cache-Control", "no-store")
	hd.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+nonce+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(page)
	}
	h.metrics.decoyPages.WithLabelValues(decoy.TemplateFor(core)).Inc()

	rc := h.newRequestContext(r)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), trapTimeout)
	defer cancel()
	t := &hit{r: r, rc: rc, start: time.Now(), host: config.NormalizeHost(r.Host)}
	if c, ok := rc.Cookies[deviceCookie]; ok && h.sig.validDeviceID(c) {
		t.devID = c
	}
	if lid != "" {
		if res, err := h.links.ResolveByID(ctx, lid); err == nil {
			t.res, t.slug = res, res.Link.Slug
			rc.OrgID, rc.LinkID = res.Link.OrgID, res.Link.ID
			t.policy = h.policy(res.Link)
		}
	}
	if h.wl != nil && h.wl.Contains(rc.OrgID, rc.ClientIP) {
		return // whitelisted addresses are never flagged
	}
	// Only a reference issued by this edge to this very address flags the device (a crafted link must not flag a visitor).
	if t.devID != "" && lid != "" && issuedTo == ipPrefix(rc.IPHash) {
		if err := h.rdb.Set(ctx, contract.DecoyDeviceKey(t.devID), "1", contract.FlagTTL).Err(); err != nil {
			h.log.Warn("decoy flag failed", "err", err.Error())
		}
	}
	if t.res != nil {
		if h.enricher != nil {
			_ = h.enricher.Enrich(ctx, rc)
		}
		ev := h.buildEvent(t, contract.EventTypeDecision, string(engine.ActionDeceive), contract.OutcomeDecoy, "")
		ev.IsHuman = false
		h.metrics.observeRequest(string(engine.ActionDeceive), contract.OutcomeDecoy, rc)
		h.emit(ev)
		if h.ring != nil {
			h.ring.add(devEntry(t, ev))
		}
	}
}
