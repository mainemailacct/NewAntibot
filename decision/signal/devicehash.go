package signal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// DeviceHashVersion prefixes the canonical device string.
const DeviceHashVersion = "v1"

// DeviceCanonical returns the canonical device string of architecture 15.5:
// "v1|" + join("|", canvas.h, webgl.vendor, webgl.renderer, audio.h, fonts.h,
// hw.cores, hw.mem, hw.platform, screen.w, screen.h, screen.dpr, l5.tz) with
// absent values as empty strings. A nil sd yields all-empty fields.
func DeviceCanonical(sd *SensorData) string {
	var f [12]string
	if sd != nil {
		if l4 := sd.L4; l4 != nil {
			if l4.Canvas != nil {
				f[0] = l4.Canvas.H
			}
			if l4.WebGL != nil {
				f[1], f[2] = l4.WebGL.Vendor, l4.WebGL.Renderer
			}
			if l4.Audio != nil {
				f[3] = l4.Audio.H
			}
			if l4.Fonts != nil {
				f[4] = l4.Fonts.H
			}
			if hw := l4.HW; hw != nil {
				if hw.Cores != nil {
					f[5] = strconv.Itoa(*hw.Cores)
				}
				if hw.Mem != nil {
					f[6] = strconv.FormatFloat(*hw.Mem, 'f', -1, 64)
				}
				f[7] = hw.Platform
			}
			if s := l4.Screen; s != nil {
				if s.W != nil {
					f[8] = strconv.Itoa(*s.W)
				}
				if s.H != nil {
					f[9] = strconv.Itoa(*s.H)
				}
				if s.DPR != nil {
					f[10] = strconv.FormatFloat(*s.DPR, 'f', -1, 64)
				}
			}
		}
		if sd.L5 != nil {
			f[11] = sd.L5.TZ
		}
	}
	return DeviceHashVersion + "|" + strings.Join(f[:], "|")
}

// DeviceComplete reports the architecture 15.5 completeness rule: canvas.h,
// webgl.renderer and fonts.h must all be present (the sensor skips heavy probes
// near its deadline, and a partial hash would make one device look like many).
func DeviceComplete(sd *SensorData) bool {
	if sd == nil || sd.L4 == nil {
		return false
	}
	l4 := sd.L4
	return l4.Canvas != nil && l4.Canvas.H != "" && l4.WebGL != nil && l4.WebGL.Renderer != "" && l4.Fonts != nil && l4.Fonts.H != ""
}

// DeviceHash returns lowercase hex(HMAC-SHA256(key, DeviceCanonical(sd)))[:32],
// or "" when the payload is incomplete (see DeviceComplete): no device identity.
// Raw fingerprint components are never stored or published, only this hash.
func DeviceHash(key []byte, sd *SensorData) string {
	if !DeviceComplete(sd) {
		return ""
	}
	return DeviceHashOfCanonical(key, DeviceCanonical(sd))
}

// DeviceHashOfCanonical hashes an already built canonical string.
func DeviceHashOfCanonical(key []byte, canonical string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(canonical))
	return hex.EncodeToString(m.Sum(nil))[:32]
}
