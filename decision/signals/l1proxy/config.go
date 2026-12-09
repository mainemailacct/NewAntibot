package l1proxy

import "time"

// Config holds every threshold and window of the collector. Zero fields are
// replaced by the documented defaults (see DefaultConfig).
type Config struct {
	// Now is the clock; nil means time.Now.
	Now func() time.Time

	// ip_churn: one device_id seen from many IPs / ASNs / countries.
	ChurnWindow     time.Duration // default 10m
	ChurnIPs        int           // distinct ipHashes that start firing (default 6)
	ChurnIPsFull    int           // distinct ipHashes at full strength (default 12)
	ChurnASNs       int           // distinct ASNs that start firing (default 3; Wi-Fi<->cellular = 2 never fires)
	ChurnASNsFull   int           // default 5
	ChurnCountries  int           // distinct countries that start firing (default 2: impossible travel)
	ChurnCountriesF int           // distinct countries at full strength (default 3)

	// fp_diversity: many client profiles behind one IP.
	FPWindow    time.Duration // default 10m
	FPProfiles  int           // distinct profiles that start firing (default 8)
	FPFull      int           // distinct profiles at full strength (default 40)
	FPMaxConfid float64       // confidence ceiling before dampening (default 0.8)

	// velocity: requests per minute per ipHash (per link and global).
	VelocityWindow time.Duration // bucket size, default 1m
	LinkRate       int           // req/window to one link that starts firing (default 30)
	LinkRateFull   int           // default 120
	GlobalRate     int           // req/window to all links that starts firing (default 60)
	GlobalRateFull int           // default 300

	// session_burst: freshly minted device IDs per ipHash.
	BurstWindow time.Duration // default 5m
	BurstNew    int           // new device IDs that start firing (default 15)
	BurstFull   int           // default 60

	// Dampening multipliers applied to Confidence of IP-aggregate signals
	// (fp_diversity, velocity, session_burst) by ASN class, because many users
	// legitimately share one address there.
	MobileDamp   float64 // default 0.1 (carrier CGNAT)
	BusinessDamp float64 // default 0.4 (corporate NAT)
	EduGovDamp   float64 // default 0.3 (campus / agency NAT)
}

// DefaultConfig returns the documented defaults.
func DefaultConfig() Config {
	return Config{
		ChurnWindow: 10 * time.Minute, ChurnIPs: 6, ChurnIPsFull: 12,
		ChurnASNs: 3, ChurnASNsFull: 5, ChurnCountries: 2, ChurnCountriesF: 3,
		FPWindow: 10 * time.Minute, FPProfiles: 8, FPFull: 40, FPMaxConfid: 0.8,
		VelocityWindow: time.Minute, LinkRate: 30, LinkRateFull: 120, GlobalRate: 60, GlobalRateFull: 300,
		BurstWindow: 5 * time.Minute, BurstNew: 15, BurstFull: 60,
		MobileDamp: 0.1, BusinessDamp: 0.4, EduGovDamp: 0.3,
	}
}

const maxWindow = 25 * time.Minute // keys live 2 windows, so TTL <= 50m < 1h

func (c Config) withDefaults() Config {
	d := DefaultConfig()
	if c.Now == nil {
		c.Now = time.Now
	}
	dur := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
		if *v > maxWindow {
			*v = maxWindow
		}
		if *v < time.Second {
			*v = time.Second
		}
	}
	num := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
	}
	flt := func(v *float64, def float64) {
		if *v <= 0 {
			*v = def
		}
	}
	dur(&c.ChurnWindow, d.ChurnWindow)
	dur(&c.FPWindow, d.FPWindow)
	dur(&c.VelocityWindow, d.VelocityWindow)
	dur(&c.BurstWindow, d.BurstWindow)
	num(&c.ChurnIPs, d.ChurnIPs)
	num(&c.ChurnIPsFull, d.ChurnIPsFull)
	num(&c.ChurnASNs, d.ChurnASNs)
	num(&c.ChurnASNsFull, d.ChurnASNsFull)
	num(&c.ChurnCountries, d.ChurnCountries)
	num(&c.ChurnCountriesF, d.ChurnCountriesF)
	num(&c.FPProfiles, d.FPProfiles)
	num(&c.FPFull, d.FPFull)
	num(&c.LinkRate, d.LinkRate)
	num(&c.LinkRateFull, d.LinkRateFull)
	num(&c.GlobalRate, d.GlobalRate)
	num(&c.GlobalRateFull, d.GlobalRateFull)
	num(&c.BurstNew, d.BurstNew)
	num(&c.BurstFull, d.BurstFull)
	flt(&c.FPMaxConfid, d.FPMaxConfid)
	flt(&c.MobileDamp, d.MobileDamp)
	flt(&c.BusinessDamp, d.BusinessDamp)
	flt(&c.EduGovDamp, d.EduGovDamp)
	return c
}
