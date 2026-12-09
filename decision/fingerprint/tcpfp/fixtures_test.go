package tcpfp

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadHex(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "captured", name))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(strings.Fields(string(b)), "")
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// stackFixture is a hand-built SYN for a stack we could not capture.
type stackFixture struct {
	name   string
	spec   SYNSpec
	family string
}

var stackFixtures = []stackFixture{
	{"windows10", SYNSpec{TTL: 117, DF: true, IPID: 0x1a2b, Seq: 1, Window: 64240, MSS: 1460, WScale: 8, Layout: "mss,nop,ws,nop,nop,sok"}, FamilyWindows},
	{"windows11-ecn", SYNSpec{TTL: 120, DF: true, IPID: 77, Seq: 9, Window: 64240, MSS: 1460, WScale: 8, Layout: "mss,nop,ws,nop,nop,sok", ECN: true}, FamilyWindows},
	{"windows7", SYNSpec{TTL: 110, DF: true, IPID: 5, Seq: 2, Window: 8192, MSS: 1460, WScale: 8, Layout: "mss,nop,ws,nop,nop,sok"}, FamilyWindows},
	{"linux5", SYNSpec{TTL: 55, DF: true, IPID: 0, Seq: 3, Window: 64240, MSS: 1460, WScale: 7, TSVal: 1234567, Layout: "mss,sok,ts,nop,ws"}, FamilyLinux},
	{"android", SYNSpec{TTL: 60, DF: true, IPID: 0, Seq: 4, Window: 65535, MSS: 1400, WScale: 8, TSVal: 99887766, Layout: "mss,sok,ts,nop,ws"}, FamilyLinux},
	{"macos", SYNSpec{TTL: 52, DF: true, IPID: 0x4242, Seq: 5, Window: 65535, MSS: 1460, WScale: 6, TSVal: 777, Layout: "mss,nop,ws,nop,nop,ts,sok,eol"}, FamilyDarwin},
	{"ios", SYNSpec{TTL: 56, DF: true, IPID: 0, Seq: 6, Window: 65535, MSS: 1440, WScale: 6, TSVal: 31337, Layout: "mss,nop,ws,nop,nop,ts,sok,eol"}, FamilyDarwin},
	{"freebsd", SYNSpec{TTL: 50, DF: true, IPID: 0x99, Seq: 7, Window: 65535, MSS: 1460, WScale: 6, TSVal: 5000, Layout: "mss,nop,ws,sok,ts"}, FamilyFreeBSD},
	{"masscan", SYNSpec{TTL: 255, IPID: 0x7777, Seq: 0xdeadbeef, Window: 1024, MSS: 1460, Layout: "mss"}, FamilyScanner},
	{"zmap", SYNSpec{TTL: 250, IPID: 54321, Seq: 0x1234, Window: 65535}, FamilyScanner},
	{"nmap", SYNSpec{TTL: 52, IPID: 0x3333, Seq: 0xabc, Window: 1024, MSS: 1460, Layout: "mss"}, FamilyScanner},
}
