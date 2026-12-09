package quic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func readHex(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 9001 A.1: client Initial keys for DCID 8394c8f03e515708.
func TestInitialKeysRFC9001(t *testing.T) {
	key, iv, hp, err := initialKeys(Version1, mustHex("8394c8f03e515708"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name      string
		got, want []byte
	}{
		{"key", key, mustHex("1f369613dd76d5467730efcbe3b1a22d")},
		{"iv", iv, mustHex("fa044b2f42a3fd3b46fb255c")},
		{"hp", hp, mustHex("9f50449e04a0e810283a1e9933adedd2")},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s = %x, want %x", c.name, c.got, c.want)
		}
	}
}

// RFC 9001 A.2 and RFC 9369 A.2: the published protected client Initial packets.
func TestParseInitialRFCVectors(t *testing.T) {
	wantCH := readHex(t, "rfc9001_a2_crypto.hex")[4:] // strip CRYPTO frame type, offset, length
	for _, c := range []struct {
		name    string
		file    string
		version uint32
	}{
		{"v1", "rfc9001_a2_client_initial.hex", Version1},
		{"v2", "rfc9369_a2_client_initial.hex", Version2},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkt := readHex(t, c.file)
			orig := append([]byte(nil), pkt...)
			in, err := ParseInitial(pkt, make([]byte, len(pkt)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pkt, orig) {
				t.Fatal("ParseInitial modified the datagram")
			}
			if in.Version != c.version || hex.EncodeToString(in.DCID) != "8394c8f03e515708" || len(in.SCID) != 0 {
				t.Fatalf("header = %x %x %x", in.Version, in.DCID, in.SCID)
			}
			if len(in.Crypto) != 1 || in.Crypto[0].Offset != 0 || !bytes.Equal(in.Crypto[0].Data, wantCH) {
				t.Fatalf("crypto = %+v", in.Crypto)
			}
			ja4q, qtp := Fingerprints(in.Crypto[0].Data)
			if ja4q != "q13d0211an_62ed6f6ca7ad_4d634acda6c0" {
				t.Errorf("ja4q = %q", ja4q)
			}
			// 0x04 initial_max_data=0x...; values from the RFC's ClientHello transport parameters.
			if !strings.HasSuffix(qtp, "_n") || !strings.Contains(qtp, "_30000_") {
				t.Errorf("qtp = %q", qtp)
			}
		})
	}
}

// encryptInitial builds a protected client Initial datagram (4-byte packet number) padded to 1200 bytes.
func encryptInitial(t testing.TB, version uint32, dcid []byte, pn uint32, frames []byte) []byte {
	t.Helper()
	key, iv, hpKey, err := initialKeys(version, dcid)
	if err != nil {
		t.Fatal(err)
	}
	first := byte(0xc3)
	if version == Version2 {
		first = 0xd3
	}
	hdr := []byte{first, byte(version >> 24), byte(version >> 16), byte(version >> 8), byte(version), byte(len(dcid))}
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0) // SCID len 0, token len 0
	payload := append([]byte(nil), frames...)
	for len(hdr)+2+4+len(payload)+16 < 1200 {
		payload = append(payload, 0)
	}
	length := 4 + len(payload) + 16
	hdr = append(hdr, 0x40|byte(length>>8), byte(length))
	pnOff := len(hdr)
	hdr = append(hdr, byte(pn>>24), byte(pn>>16), byte(pn>>8), byte(pn))
	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	var nonce [12]byte
	copy(nonce[:], iv)
	for i := 0; i < 4; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce[:], payload, hdr)
	hb, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hb.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

func cryptoFrame(off uint64, data []byte) []byte {
	f := []byte{0x06, 0x40 | byte(off>>8), byte(off), 0x40 | byte(len(data)>>8), byte(len(data))}
	return append(f, data...)
}

func TestParseInitialRoundTripAndRejects(t *testing.T) {
	dcid := mustHex("0102030405060708")
	data := bytes.Repeat([]byte{0xab}, 300)
	// ACK frame (type 2, largest 0, delay 0, 1 range, first range 0, one extra gap/len pair) before the CRYPTO frame.
	frames := append([]byte{0x02, 0, 0, 1, 0, 0, 0, 0x01}, cryptoFrame(5, data)...)
	for _, v := range []uint32{Version1, Version2} {
		pkt := encryptInitial(t, v, dcid, 0x01020304, frames)
		in, err := ParseInitial(pkt, make([]byte, len(pkt)))
		if err != nil {
			t.Fatalf("v%x: %v", v, err)
		}
		if len(in.Crypto) != 1 || in.Crypto[0].Offset != 5 || !bytes.Equal(in.Crypto[0].Data, data) {
			t.Fatalf("v%x: crypto %+v", v, in.Crypto)
		}
		bad := append([]byte(nil), pkt...)
		bad[len(bad)-1] ^= 1 // corrupt the tag
		if _, err := ParseInitial(bad, make([]byte, len(bad))); err == nil {
			t.Error("corrupted tag accepted")
		}
	}
	short := encryptInitial(t, Version1, dcid, 1, frames)[:1100]
	if _, err := ParseInitial(short, make([]byte, 1200)); err == nil {
		t.Error("short datagram accepted")
	}
	for _, p := range [][]byte{nil, {0x40}, bytes.Repeat([]byte{0xff}, 1300), make([]byte, 1300)} {
		if _, err := ParseInitial(p, make([]byte, 1400)); err == nil {
			t.Errorf("garbage %x accepted", p[:min(4, len(p))])
		}
	}
}

func FuzzParseInitial(f *testing.F) {
	f.Add(readHex(f, "rfc9001_a2_client_initial.hex"))
	f.Add(readHex(f, "rfc9369_a2_client_initial.hex"))
	f.Add(encryptInitial(f, Version1, []byte{1, 2, 3, 4}, 7, cryptoFrame(0, []byte("x"))))
	f.Fuzz(func(t *testing.T, dg []byte) {
		buf := make([]byte, len(dg)+16)
		in, err := ParseInitial(dg, buf)
		if err == nil {
			for _, fr := range in.Crypto {
				_, _ = Fingerprints(fr.Data)
			}
		}
		// The store must also survive anything.
		NewStore(4, 0).Observe(dg, netip.MustParseAddrPort("127.0.0.1:1"))
	})
}

func FuzzParseFrames(f *testing.F) {
	f.Add([]byte{0x06, 0x00, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0x02, 0, 0, 0, 0, 0x06, 0, 1, 'x'})
	f.Fuzz(func(t *testing.T, b []byte) { _ = parseFrames(b, nil) })
}

func FuzzQTP(f *testing.F) {
	f.Add([]byte{0x01, 0x02, 0x75, 0x30, 0x1b, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = QTP(b) })
}
