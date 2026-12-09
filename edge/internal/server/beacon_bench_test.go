package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/edge/internal/events"
	"antibot/internal/contract"
)

// BenchmarkBeaconCollect measures one accepted beacon (cid check, record lookup, origin check, once-only marker,
// Decide in PhaseBeacon with a stubbed engine, event emit) against miniredis. 50,000 distinct click ids are
// seeded up front; iterations beyond that hit the cheaper replay path.
func BenchmarkBeaconCollect(b *testing.B) {
	mr := miniredis.RunT(b)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	cfg := testConfig()
	store := config.NewStore(rdb, config.StoreOptions{DefaultHosts: cfg.DefaultHosts})
	l := baseLink("bench")
	lb, _ := json.Marshal(l)
	mr.Set(contract.LinkKey("_default", "bench"), string(lb))
	mr.Set(contract.LinkIDKey(l.ID), "_default:bench")
	eng := &fakeEngine{fn: func(rc *signal.RequestContext, p engine.Policy) engine.Decision {
		return engine.Decision{RequestID: rc.RequestID, Phase: rc.Phase, Action: engine.ActionAllow, Risk: 5}
	}}
	h := NewHandler(Options{Config: cfg, Engine: eng, Links: store, Redis: rdb, Events: &events.Discard{}, Log: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	defer h.Close()
	const n = 50_000
	bodies := make([]string, n)
	rec, _ := json.Marshal(contract.CIDRecord{LID: l.ID, Org: l.OrgID, DestHost: "shop.example.com", DID: "dev", TS: 1})
	for i := range bodies {
		rid := "rid-" + strings.Repeat("0", 6) + itoaPad(i)
		mr.Set(contract.CIDKey(rid), string(rec))
		bodies[i] = `{"v":1,"cid":"` + contract.SignCID(cfg.TokenKey, rid) + `","l6":{"durMs":900,"events":{"n":5,"trusted":5}},"nav":{"views":1,"dwellMs":4200,"visible":true}}`
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, contract.BeaconCollectPath, strings.NewReader(bodies[i%n]))
		// A distinct client address per iteration keeps the per-ipHash rate limit (120/min) out of the measurement.
		ip := 0x0A000000 + uint32(i)
		req.Host, req.RemoteAddr = "localhost", strconv.Itoa(int(ip>>24))+"."+strconv.Itoa(int(ip>>16&255))+"."+strconv.Itoa(int(ip>>8&255))+"."+strconv.Itoa(int(ip&255))+":4242"
		req.Header.Set("Origin", "https://shop.example.com")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 204 {
			b.Fatal(w.Code)
		}
	}
}

func itoaPad(i int) string {
	s := "000000" + strings.TrimLeft(strings.Repeat("0", 0)+itoa10(i), "")
	return s[len(s)-6:]
}

func itoa10(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}
