package signal

// Behavior is the L6 behaviour aggregate (architecture 16.2): aggregates only,
// never raw coordinates, key values or target text. Every object is optional;
// absence of input is never suspicious on its own.
type Behavior struct {
	DurMs   float64     `json:"durMs,omitempty"`
	Events  *BehEvents  `json:"events,omitempty"`
	Seq     *BehSeq     `json:"seq,omitempty"`
	Pointer *BehPointer `json:"pointer,omitempty"`
	Clicks  *BehClicks  `json:"clicks,omitempty"`
	Keys    *BehKeys    `json:"keys,omitempty"`
	Scroll  *BehScroll  `json:"scroll,omitempty"`
	Motion  *BehMotion  `json:"motion,omitempty"`
	Touch   *BehTouch   `json:"touch,omitempty"`
	Drag    *BehDrag    `json:"drag,omitempty"`
}

// BehEvents counts input events.
type BehEvents struct {
	N         int      `json:"n,omitempty"`
	Trusted   int      `json:"trusted,omitempty"`
	Untrusted int      `json:"untrusted,omitempty"`
	Types     []string `json:"types,omitzero"`
}

// BehSeq describes event-sequence plausibility.
type BehSeq struct {
	OK         *bool  `json:"ok,omitempty"`
	FirstType  string `json:"firstType,omitempty"`
	Violations int    `json:"violations,omitempty"`
}

// BehPointer holds pointer-trajectory statistics.
type BehPointer struct {
	N                int     `json:"n,omitempty"`
	PathLen          float64 `json:"pathLen,omitempty"`
	Straightness     float64 `json:"straightness,omitempty"`
	SpeedCv          float64 `json:"speedCv,omitempty"`
	AccelCv          float64 `json:"accelCv,omitempty"`
	Jerk             float64 `json:"jerk,omitempty"`
	CurvatureEntropy float64 `json:"curvatureEntropy,omitempty"`
	Overshoots       int     `json:"overshoots,omitempty"`
	Teleports        int     `json:"teleports,omitempty"`
	IdleMs           float64 `json:"idleMs,omitempty"`
	Coalesced        float64 `json:"coalesced,omitempty"` // mean getCoalescedEvents() length
	// StepCv and TurnMax are optional (architecture 18.4; absent from old clients): the coefficient of variation of the
	// distances between consecutive samples and the largest absolute turning angle (rad). nil = not reported.
	StepCv  *float64 `json:"stepCv,omitempty"`
	TurnMax *float64 `json:"turnMax,omitempty"`
}

// BehClicks describes click placement and dwell. CenterDist has at most 10 entries.
type BehClicks struct {
	N          int       `json:"n,omitempty"`
	CenterDist []float64 `json:"centerDist,omitzero"`
	DwellMs    []float64 `json:"dwellMs,omitzero"`
}

// BehKeys holds keystroke-timing statistics (never key values).
type BehKeys struct {
	N           int     `json:"n,omitempty"`
	DwellCv     float64 `json:"dwellCv,omitempty"`
	FlightCv    float64 `json:"flightCv,omitempty"`
	Corrections int     `json:"corrections,omitempty"`
}

// BehScroll holds scroll statistics.
type BehScroll struct {
	N        int     `json:"n,omitempty"`
	DeltaCv  float64 `json:"deltaCv,omitempty"`
	Inertial bool    `json:"inertial,omitempty"`
}

// BehMotion holds device-motion sensor statistics.
type BehMotion struct {
	Available bool    `json:"available,omitempty"`
	Samples   int     `json:"samples,omitempty"`
	Noise     float64 `json:"noise,omitempty"`
}

// BehTouch holds touch statistics.
type BehTouch struct {
	N         int     `json:"n,omitempty"`
	RadiusVar float64 `json:"radiusVar,omitempty"`
	ForceVar  float64 `json:"forceVar,omitempty"`
}

// BehDrag holds puzzle drag-trajectory statistics.
type BehDrag struct {
	N            int     `json:"n,omitempty"`
	PathLen      float64 `json:"pathLen,omitempty"`
	Straightness float64 `json:"straightness,omitempty"`
	SpeedCv      float64 `json:"speedCv,omitempty"`
	Overshoots   int     `json:"overshoots,omitempty"`
	DurMs        float64 `json:"durMs,omitempty"`
}

// DeviceKey is the per-profile ECDSA P-256 key proof (architecture 16.3). Kid is
// the first 22 chars of b64url(SHA-256(RFC 7638 thumbprint input)); Sig is the
// b64url P1363 (r||s) signature over "ab-key-1|" + tid.
type DeviceKey struct {
	Kid string `json:"kid,omitempty"`
	JWK *JWK   `json:"jwk,omitempty"`
	Sig string `json:"sig,omitempty"`
}

// JWK is a public EC P-256 key.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// VMToken is the polymorphic-sensor proof (architecture 16.3): the variant id and
// the bytecode-VM token.
type VMToken struct {
	Var int    `json:"var"`
	Tok string `json:"tok,omitempty"`
}

// BeaconData is the landing-page beacon payload (architecture 16.6), carried in
// RequestContext.Beacon in PhaseBeacon.
type BeaconData struct {
	L6  *Behavior  `json:"l6,omitempty"`
	Nav *BeaconNav `json:"nav,omitempty"`
}

// BeaconNav is the landing-page navigation summary.
type BeaconNav struct {
	Views   int     `json:"views,omitempty"`
	DwellMs float64 `json:"dwellMs,omitempty"`
	Visible *bool   `json:"visible,omitempty"`
}
