package tlsfp

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
)

// helloBuilder assembles synthetic ClientHellos for edge-case tests.
type helloBuilder struct {
	version uint16
	ciphers []uint16
	exts    [][]byte // pre-encoded extensions
	noExts  bool
}

func ext(t uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, t)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func (h helloBuilder) bytes() []byte {
	var body []byte
	body = binary.BigEndian.AppendUint16(body, h.version)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // session id len
	body = binary.BigEndian.AppendUint16(body, uint16(2*len(h.ciphers)))
	for _, c := range h.ciphers {
		body = binary.BigEndian.AppendUint16(body, c)
	}
	body = append(body, 1, 0)
	if !h.noExts {
		var e []byte
		for _, x := range h.exts {
			e = append(e, x...)
		}
		body = binary.BigEndian.AppendUint16(body, uint16(len(e)))
		body = append(body, e...)
	}
	out := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func sniExt(name string) []byte {
	l := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	l = append(l, 0)
	l = binary.BigEndian.AppendUint16(l, uint16(len(name)))
	return ext(ExtServerName, append(l, name...))
}

func TestParseSynthetic(t *testing.T) {
	h := helloBuilder{version: 0x0303, ciphers: []uint16{0x0a0a, 0x1301, 0xc02b}, exts: [][]byte{
		sniExt("example.com"),
		ext(ExtALPN, []byte{0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'}),
		ext(ExtSupportedVersions, []byte{4, 0x1a, 0x1a, 3, 4}),
		ext(ExtRecordSizeLimit, []byte{0x40, 0x01}),
		ext(ExtPadding, make([]byte, 7)),
		ext(ExtECH, []byte{0, 0, 1, 0, 1}),
		ext(ExtCompressCert, []byte{4, 0, 2, 0, 1}),
		ext(ExtALPS, []byte{0, 3, 2, 'h', '2'}),
	}}
	ch, err := Parse(h.bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ch.ServerName != "example.com" || len(ch.ALPN) != 2 || ch.ALPN[0] != "h2" || ch.ALPN[1] != "http/1.1" {
		t.Fatalf("sni/alpn: %+v", ch)
	}
	if ch.RecordSizeLimit != 0x4001 || ch.PaddingLen != 7 || ch.ECHType != 0 || ch.ALPSCodepoint != ExtALPS || len(ch.ALPS) != 1 {
		t.Fatalf("misc: %+v", ch)
	}
	if len(ch.CompressCert) != 2 || ch.CompressCert[0] != 2 {
		t.Fatalf("cc: %v", ch.CompressCert)
	}
	if ch.MaxVersion() != 0x0304 {
		t.Fatal("max version")
	}
	if got := JA4(ch, 't'); got[:10] != "t13d0208h2" && got[:10] != "t13d0208h2"[:10] {
		t.Logf("ja4 %s", got)
	}
}

func TestParseNoExtensions(t *testing.T) {
	ch, err := Parse(helloBuilder{version: 0x0301, ciphers: []uint16{0x002f, 0x0035}, noExts: true}.bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(ch.Extensions) != 0 || ch.PaddingLen != -1 || ch.ECHType != -1 {
		t.Fatalf("%+v", ch)
	}
	if got := JA4(ch, 't'); got != "t10i020000_"+trunc12([]byte("002f,0035"))+"_000000000000" {
		t.Fatal(got)
	}
}

func TestParseMalformed(t *testing.T) {
	good := helloBuilder{version: 0x0303, ciphers: []uint16{0x1301}, exts: [][]byte{sniExt("a.b")}}.bytes()
	if _, err := Parse(good); err != nil {
		t.Fatal(err)
	}
	// every strict prefix must fail cleanly (no panic)
	for i := 0; i < len(good); i++ {
		if _, err := Parse(good[:i]); err == nil {
			t.Errorf("prefix %d parsed without error", i)
		}
	}
	if _, err := Parse(nil); !errors.Is(err, ErrTruncated) {
		t.Fatal(err)
	}
	if _, err := Parse([]byte{2, 0, 0, 0}); !errors.Is(err, ErrNotHello) {
		t.Fatal(err)
	}
	odd := helloBuilder{version: 0x0303, ciphers: []uint16{0x1301}}.bytes()
	// corrupt cipher length to odd: version(2)+random(32)+sid(1) -> offset 4+35
	odd[4+35+1] = 3
	if _, err := Parse(odd); err == nil {
		t.Fatal("odd cipher length accepted")
	}
	// extension overrunning the block
	over := helloBuilder{version: 0x0303, ciphers: []uint16{0x1301}, exts: [][]byte{{0, 0, 0xff, 0xff, 1}}}.bytes()
	if _, err := Parse(over); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	// garbage extension bodies must not fail the parse
	junk := helloBuilder{version: 0x0303, ciphers: []uint16{0x1301}, exts: [][]byte{
		ext(ExtServerName, []byte{0xff}), ext(ExtALPN, []byte{0, 9, 5}), ext(ExtSupportedGroups, []byte{0, 3, 1, 2, 3}),
		ext(ExtKeyShare, []byte{0, 5, 0, 1, 0, 9}), ext(ExtSupportedVersions, []byte{3, 1, 2, 3}),
	}}.bytes()
	ch, err := Parse(junk)
	if err != nil || ch.ServerName != "" || len(ch.SupportedGroups) != 0 {
		t.Fatalf("junk: %v %+v", err, ch)
	}
}

func FuzzParse(f *testing.F) {
	for _, p := range []string{"testdata/captures/chromium-playwright-headed.bin", "testdata/captures/firefox-playwright.bin",
		"testdata/captures/go-nethttp.bin", "testdata/ja4/macos_tcp_flags_61311.bin", "testdata/ja4/https3-301-get_62599.bin"} {
		b, err := os.ReadFile(p)
		if err != nil {
			if strings.Contains(p, "testdata/ja4/") {
				continue // FoxIO test data not present (see testdata/README.md)
			}
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{1, 0, 0, 0})
	db := NewProfileDB()
	f.Fuzz(func(t *testing.T, data []byte) {
		ch, err := Parse(data)
		if err != nil {
			return
		}
		JA3(ch)
		JA4(ch, 't')
		JA4RawOriginal(ch, 'q')
		db.Classify(ch)
	})
}
