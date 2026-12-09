package ipintel

import (
	"net/netip"
	"os"

	"github.com/oschwald/maxminddb-golang/v2"
)

// DB-IP Lite country/city and ASN schemas (MaxMind-compatible).
type geoRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	City struct {
		Names struct {
			En string `maxminddb:"en"`
		} `maxminddb:"names"`
	} `maxminddb:"city"`
	Subdivisions []struct {
		Names struct {
			En string `maxminddb:"en"`
		} `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	Location struct {
		TimeZone string `maxminddb:"time_zone"`
	} `maxminddb:"location"`
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type asnRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// fileSig identifies a file version so unchanged files are not reloaded.
type fileSig struct {
	path string
	size int64
	mod  int64
}

func statSig(path string) (fileSig, bool) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return fileSig{}, false
	}
	return fileSig{path, st.Size(), st.ModTime().UnixNano()}, true
}

// mmdb wraps an open reader plus the file signature it was opened from.
type mmdb struct {
	r    *maxminddb.Reader
	sig  fileSig
	city bool
}

func (m *mmdb) close() {
	if m != nil && m.r != nil {
		_ = m.r.Close()
	}
}

func (m *mmdb) geo(ip netip.Addr, info *Info) {
	if m == nil {
		return
	}
	res := m.r.Lookup(ip)
	if !res.Found() {
		return
	}
	if m.city {
		var rec geoRecord
		if res.Decode(&rec) != nil {
			return
		}
		info.Country = rec.Country.ISOCode
		info.City = rec.City.Names.En
		if len(rec.Subdivisions) > 0 {
			info.Region = rec.Subdivisions[0].Names.En
		}
		info.Timezone = rec.Location.TimeZone
		return
	}
	var rec countryRecord
	if res.Decode(&rec) == nil {
		info.Country = rec.Country.ISOCode
	}
}

func (m *mmdb) asn(ip netip.Addr) (asnRecord, bool) {
	var rec asnRecord
	if m == nil {
		return rec, false
	}
	res := m.r.Lookup(ip)
	if !res.Found() || res.Decode(&rec) != nil {
		return rec, false
	}
	return rec, true
}
