package tlsfp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ja4Vector struct {
	File  string `json:"file"`
	JA4   string `json:"ja4"`
	JA4R  string `json:"ja4_r"`
	JA4O  string `json:"ja4_o"`
	JA4RO string `json:"ja4_ro"`
}

// TestJA4FoxIOVectors checks JA4/JA4_r/JA4_o/JA4_ro against the FoxIO
// repository's own expected outputs (see testdata/README.md).
func TestJA4FoxIOVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/ja4/vectors.json")
	if err != nil {
		t.Skip("testdata/ja4 (FoxIO test data) not present; run scripts/fetch-ja4-vectors.sh to enable")
	}
	var vs []ja4Vector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) < 50 {
		t.Fatalf("only %d vectors", len(vs))
	}
	for _, v := range vs {
		raw, err := os.ReadFile(filepath.Join("testdata/ja4", v.File))
		if err != nil {
			t.Fatal(err)
		}
		ch, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: parse: %v", v.File, err)
			continue
		}
		if v.File == "tls-non-ascii-alpn_50112.bin" {
			// The legacy FoxIO python reference printed "99" for a non-alphanumeric
			// ALPN; the current spec (and this implementation) uses hex first/last
			// characters ("bd" for 0xBA 0xAD). Compare everything else.
			r := strings.NewReplacer("t13d151699_", "t13d1516bd_")
			v.JA4, v.JA4R, v.JA4O, v.JA4RO = r.Replace(v.JA4), r.Replace(v.JA4R), r.Replace(v.JA4O), r.Replace(v.JA4RO)
		}
		if got := JA4(ch, 't'); got != v.JA4 {
			t.Errorf("%s: JA4 %s want %s", v.File, got, v.JA4)
		}
		if got := JA4Raw(ch, 't'); got != v.JA4R {
			t.Errorf("%s: JA4_r %s want %s", v.File, got, v.JA4R)
		}
		if got := JA4Original(ch, 't'); got != v.JA4O {
			t.Errorf("%s: JA4_o %s want %s", v.File, got, v.JA4O)
		}
		if got := JA4RawOriginal(ch, 't'); got != v.JA4RO {
			t.Errorf("%s: JA4_ro %s want %s", v.File, got, v.JA4RO)
		}
	}
}

func TestJA4QUICTransport(t *testing.T) {
	raw, err0 := os.ReadFile("testdata/ja4/tls-handshake_50112.bin")
	if err0 != nil {
		t.Skip("testdata/ja4 (FoxIO test data) not present; run scripts/fetch-ja4-vectors.sh to enable")
	}
	ch, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := JA4(ch, 'q'); got != "q13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatal(got)
	}
}

func TestGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0x2a2a, 0xfafa} {
		if !IsGREASE(v) {
			t.Errorf("%04x should be GREASE", v)
		}
	}
	for _, v := range []uint16{0x0a1a, 0x1301, 0x0000, 0xff01, 0x4a4b} {
		if IsGREASE(v) {
			t.Errorf("%04x should not be GREASE", v)
		}
	}
}

func TestJA4ALPNRules(t *testing.T) {
	cases := []struct {
		in   []string
		a, b byte
	}{
		{nil, '0', '0'},
		{[]string{"h2"}, 'h', '2'},
		{[]string{"http/1.1"}, 'h', '1'},
		{[]string{"x"}, 'x', 'x'},
		{[]string{"\xab\xcd"}, 'a', 'd'},
		{[]string{"\x01"}, '0', '1'},
		{[]string{"a/"}, '6', 'f'},
	}
	for _, c := range cases {
		a, b := ja4ALPN(c.in)
		if a != c.a || b != c.b {
			t.Errorf("%q: got %c%c want %c%c", c.in, a, b, c.a, c.b)
		}
	}
}

// TestJA3Spec uses the worked example in the Salesforce JA3 README
// (github.com/salesforce/ja3): a hello with these fields hashes to the
// documented MD5 below.
func TestJA3Spec(t *testing.T) {
	ch := &ClientHello{
		LegacyVersion:   769,
		CipherSuites:    []uint16{47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4},
		Extensions:      []Extension{{Type: 0}, {Type: 10}, {Type: 11}},
		SupportedGroups: []uint16{23, 24, 25},
		ECPointFormats:  []uint8{0},
	}
	full, sum := JA3(ch)
	if full != "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0" {
		t.Fatal(full)
	}
	if sum != "ada70206e40642a3e4461f35503241d5" {
		t.Fatal(sum)
	}
}

func TestJA3RemovesGREASE(t *testing.T) {
	ch := &ClientHello{LegacyVersion: 771, CipherSuites: []uint16{0x0a0a, 4865},
		Extensions: []Extension{{Type: 0x1a1a}, {Type: 0}}, SupportedGroups: []uint16{0x2a2a, 29}}
	full, _ := JA3(ch)
	if full != "771,4865,0,29," {
		t.Fatal(full)
	}
}
