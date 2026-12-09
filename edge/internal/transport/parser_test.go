package transport

import (
	"bytes"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func feedChunks(feed func([]byte), data []byte, sizes func() int) {
	for len(data) > 0 {
		n := min(sizes(), len(data))
		feed(data[:n])
		data = data[n:]
	}
}

func TestH1ParserChunkingInvariant(t *testing.T) {
	stream := strings.Join([]string{
		"\r\nGET /a HTTP/1.1\r\nHost: x\r\nB: 2\r\na: 1\r\n\r\n",
		"POST /b HTTP/1.1\r\nContent-Length: 11\r\nHost: x\r\n\r\nhello\r\n\r\nxy",
		"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\nHost: x\r\n\r\nA\r\n0123456789\r\n3;e=1\r\nabc\r\n0\r\nT: 1\r\n\r\n",
		"GET /d HTTP/1.1\r\nX-Fold: a\r\n  b\r\nHost: x\r\n\r\n",
	}, "")
	parse := func(sizes func() int) []capEntry {
		ci := newConnInfo(1 << 16)
		p := newH1Parser(ci, 1<<16)
		feedChunks(p.feed, []byte(stream), sizes)
		if p.state == h1Dead {
			t.Fatal("parser died")
		}
		return ci.queue
	}
	want := parse(func() int { return 1 << 20 })
	if len(want) != 4 || want[0].target != "/a" || want[3].headers[0].Value != "a b" {
		t.Fatalf("baseline wrong: %+v", want)
	}
	for _, n := range []int{1, 2, 3, 5, 7, 13} {
		if got := parse(func() int { return n }); !reflect.DeepEqual(got, want) {
			t.Fatalf("chunk=%d differs:\n%+v\n%+v", n, got, want)
		}
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		if got := parse(func() int { return 1 + rng.Intn(40) }); !reflect.DeepEqual(got, want) {
			t.Fatalf("random chunking differs")
		}
	}
}

func TestH1ParserDeadOnGarbageAndUpgrade(t *testing.T) {
	for name, in := range map[string]string{
		"no colon":     "GET / HTTP/1.1\r\nbadheader\r\n\r\n",
		"bad request":  "GARBAGE\r\n\r\n",
		"bad length":   "POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n",
		"upgrade":      "GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
		"connect":      "CONNECT a:443 HTTP/1.1\r\n\r\n",
		"oversize":     "GET / HTTP/1.1\r\nX: " + strings.Repeat("a", 5000) + "\r\n\r\n",
		"bad chunk":    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
		"oversize hdr": strings.Repeat("a", 5000),
	} {
		ci := newConnInfo(4096)
		p := newH1Parser(ci, 4096)
		p.feed([]byte(in))
		p.feed([]byte("GET /after HTTP/1.1\r\nHost: x\r\n\r\n"))
		for _, e := range ci.queue {
			if e.target == "/after" {
				t.Errorf("%s: parser kept going after giving up", name)
			}
		}
		if name != "upgrade" && name != "connect" && p.state != h1Dead {
			t.Errorf("%s: state %v", name, p.state)
		}
	}
}

func buildH2Stream(t *testing.T) []byte {
	var out bytes.Buffer
	out.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&out, nil)
	_ = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 6291456}, http2.Setting{ID: http2.SettingHeaderTableSize, Val: 65536})
	_ = fr.WriteWindowUpdate(0, 15663105)
	_ = fr.WritePriority(3, http2.PriorityParam{StreamDep: 0, Weight: 200})
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	block := func(fs ...hpack.HeaderField) []byte {
		hb.Reset()
		for _, f := range fs {
			_ = enc.WriteField(f)
		}
		return append([]byte(nil), hb.Bytes()...)
	}
	b1 := block(
		hpack.HeaderField{Name: ":method", Value: "GET"}, hpack.HeaderField{Name: ":authority", Value: "h"},
		hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":path", Value: "/1"},
		hpack.HeaderField{Name: "cookie", Value: strings.Repeat("c", 300)}, hpack.HeaderField{Name: "x-a", Value: "1"})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: b1[:10], EndStream: true})
	_ = fr.WriteContinuation(1, false, b1[10:50])
	_ = fr.WriteContinuation(1, true, b1[50:])
	_ = fr.WriteData(1, true, nil)
	b2 := block(
		hpack.HeaderField{Name: ":method", Value: "POST"}, hpack.HeaderField{Name: ":authority", Value: "h"},
		hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":path", Value: "/2"},
		hpack.HeaderField{Name: "cookie", Value: strings.Repeat("c", 300)}, hpack.HeaderField{Name: "x-a", Value: "2"})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: b2, EndHeaders: true, PadLength: 7, Priority: http2.PriorityParam{Weight: 9}})
	_ = fr.WriteData(3, false, []byte("body"))
	trailers := block(hpack.HeaderField{Name: "x-trailer", Value: "t"})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: trailers, EndHeaders: true, EndStream: true})
	b3 := block(
		hpack.HeaderField{Name: ":method", Value: "GET"}, hpack.HeaderField{Name: ":authority", Value: "h"},
		hpack.HeaderField{Name: ":scheme", Value: "https"}, hpack.HeaderField{Name: ":path", Value: "/3"}, hpack.HeaderField{Name: "x-a", Value: "3"})
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 5, BlockFragment: b3, EndHeaders: true, EndStream: true})
	return out.Bytes()
}

func TestH2ParserChunkingInvariant(t *testing.T) {
	stream := buildH2Stream(t)
	parse := func(sizes func() int) (*ConnInfo, *h2Parser) {
		ci := newConnInfo(1 << 16)
		ci.h2 = newH2Parser(ci, 1<<16)
		feedChunks(ci.h2.feed, stream, sizes)
		if ci.h2.state == h2StDead {
			t.Fatal("parser died")
		}
		return ci, ci.h2
	}
	wci, _ := parse(func() int { return 1 << 20 })
	if len(wci.queue) != 3 || wci.queue[1].method != "POST" || wci.queue[1].target != "/2" || len(wci.queue[1].headers) != 2 || wci.queue[2].headers[0].Value != "3" {
		t.Fatalf("baseline wrong: %+v", wci.queue)
	}
	// frames: SETTINGS, WINDOW_UPDATE, PRIORITY, HEADERS
	if len(wci.frames) != 4 || wci.frames[2].Type != 2 || wci.frames[3].Type != 1 {
		t.Fatalf("frames %+v", wci.frames)
	}
	for _, n := range []int{1, 2, 3, 8, 9, 10, 17, 100} {
		ci, _ := parse(func() int { return n })
		if !reflect.DeepEqual(ci.queue, wci.queue) || !reflect.DeepEqual(ci.frames, wci.frames) {
			t.Fatalf("chunk=%d differs", n)
		}
	}
}

func TestH2ParserBadPrefaceAndLimits(t *testing.T) {
	ci := newConnInfo(1 << 10)
	ci.h2 = newH2Parser(ci, 1<<10)
	ci.h2.feed([]byte("GET / HTTP/1.1\r\n\r\n"))
	if ci.h2.state != h2StDead {
		t.Fatal("bad preface should kill parser")
	}

	// A header block larger than MaxHeaderBytes kills capture instead of buffering.
	ci = newConnInfo(1 << 10)
	ci.h2 = newH2Parser(ci, 1<<10)
	var out bytes.Buffer
	out.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&out, nil)
	_ = fr.WriteSettings()
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: bytes.Repeat([]byte{0x82}, 900)})
	for i := 0; i < 3; i++ {
		_ = fr.WriteContinuation(1, false, bytes.Repeat([]byte{0x82}, 900))
	}
	ci.h2.feed(out.Bytes())
	if ci.h2.state != h2StDead {
		t.Fatal("oversize block should kill parser")
	}
	if len(ci.queue) != 0 {
		t.Fatal("no entry expected")
	}
}
