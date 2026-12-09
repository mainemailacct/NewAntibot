package signal

// SensorData is the decoded sensor payload (architecture 15.3,
// contracts/schemas/sensor-payload.schema.json). Every object and field is
// optional: a nil pointer / zero value means "probe unavailable" and collectors
// must treat it as neutral. Unknown JSON fields are ignored.
type SensorData struct {
	V     int         `json:"v,omitempty"`
	Build string      `json:"build,omitempty"`
	Dur   float64     `json:"dur,omitempty"` // collection duration, ms
	Err   []string    `json:"err,omitzero"`
	Perf  *SensorPerf `json:"perf,omitempty"` // optional timing telemetry (T-027b); never scored
	L3    *SensorL3   `json:"l3,omitempty"`
	L4    *SensorL4   `json:"l4,omitempty"`
	L5    *SensorL5   `json:"l5,omitempty"`
	// M3 additions (architecture 16.2, 16.3); all optional.
	L6  *Behavior  `json:"l6,omitempty"`
	Key *DeviceKey `json:"key,omitempty"`
	VM  *VMToken   `json:"vm,omitempty"`
}

// SensorPerf is the optional sensor timing telemetry (milliseconds).
type SensorPerf struct {
	Boot   float64            `json:"boot,omitempty"`
	Probes map[string]float64 `json:"probes,omitempty"`
	Enc    float64            `json:"enc,omitempty"`
	Post   float64            `json:"post,omitempty"`
}

// SensorL3 holds the browser-integrity probes.
type SensorL3 struct {
	Webdriver    *bool           `json:"webdriver,omitempty"`
	AutoGlobals  []string        `json:"autoGlobals,omitzero"`
	CDP          *bool           `json:"cdp,omitempty"`
	NativeTamper []string        `json:"nativeTamper,omitzero"`
	Headless     *SensorHeadless `json:"headless,omitempty"`
	Iframe       *SensorIframe   `json:"iframe,omitempty"`
	Wasm         *SensorWasm     `json:"wasm,omitempty"`
	WebCrypto    *bool           `json:"webcrypto,omitempty"`
}

// SensorHeadless holds headless-browser artefact probes.
type SensorHeadless struct {
	OuterZero  *bool  `json:"outerZero,omitempty"`
	ChromeObj  *bool  `json:"chromeObj,omitempty"`
	Plugins    *int   `json:"plugins,omitempty"`
	MimeTypes  *int   `json:"mimeTypes,omitempty"`
	PermNotif  string `json:"permNotif,omitempty"`
	PermQuery  string `json:"permQuery,omitempty"`
	HasFocus   *bool  `json:"hasFocus,omitempty"`
	Visibility string `json:"visibility,omitempty"`
}

// SensorIframe is the fresh same-origin iframe consistency probe.
type SensorIframe struct {
	Match *bool    `json:"match,omitempty"`
	Diff  []string `json:"diff,omitzero"`
}

// SensorWasm is the WebAssembly probe.
type SensorWasm struct {
	OK      *bool    `json:"ok,omitempty"`
	T       *float64 `json:"t,omitempty"` // ms
	FPDrift *bool    `json:"fpDrift,omitempty"`
}

// SensorL4 holds the device/hardware probes.
type SensorL4 struct {
	Canvas *SensorCanvas `json:"canvas,omitempty"`
	WebGL  *SensorWebGL  `json:"webgl,omitempty"`
	WebGPU *SensorWebGPU `json:"webgpu,omitempty"`
	Audio  *SensorHash   `json:"audio,omitempty"`
	Fonts  *SensorFonts  `json:"fonts,omitempty"`
	HW     *SensorHW     `json:"hw,omitempty"`
	Screen *SensorScreen `json:"screen,omitempty"`
	MQ     *SensorMQ     `json:"mq,omitempty"`
	WebRTC *SensorWebRTC `json:"webrtc,omitempty"`
}

// SensorCanvas is the 2D canvas probe (H = client-side 64-bit hex hash).
type SensorCanvas struct {
	H     string `json:"h,omitempty"`
	Noise *bool  `json:"noise,omitempty"`
}

// SensorWebGL is the WebGL probe.
type SensorWebGL struct {
	Vendor   string `json:"vendor,omitempty"`
	Renderer string `json:"renderer,omitempty"`
	H        string `json:"h,omitempty"`
	Ext      *int   `json:"ext,omitempty"`
}

// SensorWebGPU is the WebGPU adapter probe.
type SensorWebGPU struct {
	Vendor string `json:"vendor,omitempty"`
	Arch   string `json:"arch,omitempty"`
}

// SensorHash is a probe that only yields a hash.
type SensorHash struct {
	H string `json:"h,omitempty"`
}

// SensorFonts is the font-availability probe.
type SensorFonts struct {
	H     string   `json:"h,omitempty"`
	N     *int     `json:"n,omitempty"`
	Found []string `json:"found,omitzero"`
}

// SensorHW is the hardware probe.
type SensorHW struct {
	Cores    *int         `json:"cores,omitempty"`
	Mem      *float64     `json:"mem,omitempty"`
	Touch    *int         `json:"touch,omitempty"`
	Platform string       `json:"platform,omitempty"`
	Battery  *bool        `json:"battery,omitempty"`
	Media    *SensorMedia `json:"media,omitempty"`
}

// SensorMedia counts media devices.
type SensorMedia struct {
	AudioIn  *int `json:"audioin,omitempty"`
	VideoIn  *int `json:"videoin,omitempty"`
	AudioOut *int `json:"audioout,omitempty"`
}

// SensorScreen is the screen/window geometry probe.
type SensorScreen struct {
	W   *int     `json:"w,omitempty"`
	H   *int     `json:"h,omitempty"`
	AW  *int     `json:"aw,omitempty"`
	AH  *int     `json:"ah,omitempty"`
	DPR *float64 `json:"dpr,omitempty"`
	CD  *int     `json:"cd,omitempty"`
	IW  *int     `json:"iw,omitempty"`
	IH  *int     `json:"ih,omitempty"`
	OW  *int     `json:"ow,omitempty"`
	OH  *int     `json:"oh,omitempty"`
}

// SensorMQ holds media-query probes.
type SensorMQ struct {
	Dark    *bool  `json:"dark,omitempty"`
	Pointer string `json:"pointer,omitempty"`
	Hover   *bool  `json:"hover,omitempty"`
	Gamut   string `json:"gamut,omitempty"`
	Reduced *bool  `json:"reduced,omitempty"`
}

// SensorWebRTC is the WebRTC ICE probe. PublicIPs are srflx addresses; the
// edge uses them in memory only and never logs, stores or publishes them.
type SensorWebRTC struct {
	Done      *bool    `json:"done,omitempty"`
	PublicIPs []string `json:"publicIps,omitzero"`
	HasLocal  *bool    `json:"hasLocal,omitempty"`
}

// SensorL5 holds the consistency probes (locale, UA as seen by JS, RTT).
type SensorL5 struct {
	TZ       string        `json:"tz,omitempty"`
	TZOffset *int          `json:"tzOffset,omitempty"`
	Lang     string        `json:"lang,omitempty"`
	Langs    []string      `json:"langs,omitzero"`
	UA       string        `json:"ua,omitempty"`
	UAData   *SensorUAData `json:"uaData,omitempty"`
	RTT      []float64     `json:"rtt,omitzero"` // ms, three fetches of /__ab/s/ping
}

// SensorUAData is navigator.userAgentData.
type SensorUAData struct {
	Brands   []SensorBrand `json:"brands,omitzero"`
	Mobile   *bool         `json:"mobile,omitempty"`
	Platform string        `json:"platform,omitempty"`
}

// SensorBrand is one UA-CH brand entry.
type SensorBrand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}
