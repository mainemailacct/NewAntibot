package signal

// Sensor-phase attribute keys and values (architecture 15.4) set by the edge in
// RequestContext.Attrs before the sensor-phase Decide. Collectors read sensor
// state only from these attrs and RequestContext.Sensor.
const (
	// AttrSensorStatus is one of the SensorStatus* values.
	AttrSensorStatus = "sensor_status"
	// AttrSubresJS is SubresSeen or SubresMissing.
	AttrSubresJS = "subres_js"
	// AttrCookiePersisted is "1" or "0".
	AttrCookiePersisted = "cookie_persisted"
	// AttrIPChanged is "1" when the ticket's ipHash differs from the collect request's, else "0".
	AttrIPChanged = "ip_changed"
	// AttrJA4Sensor is the JA4 of the collect connection.
	AttrJA4Sensor = "ja4_sensor"
	// AttrTCPRTTMs is the kernel TCP RTT in milliseconds (decimal string), when available.
	AttrTCPRTTMs = "tcp_rtt_ms"
	// AttrDeviceHash is the device hash (see DeviceHash), when computable.
	AttrDeviceHash = "device_hash"
)

// Values of AttrSensorStatus.
const (
	SensorStatusOK          = "ok"
	SensorStatusInvalid     = "invalid" // bad/consumed ticket, undecryptable or schema-invalid payload
	SensorStatusNoJS        = "nojs"
	SensorStatusError       = "error" // sensor reported failure (e=1)
	SensorStatusNoWebCrypto = "no_webcrypto"
)

// Values of AttrSubresJS.
const (
	SubresSeen    = "seen"
	SubresMissing = "missing"
)

// Challenge-phase attrs (architecture 16.3, 16.8) set by the edge before the challenge-phase Decide.
const (
	// AttrPowStatus is one of the PowStatus* values.
	AttrPowStatus = "pow_status"
	// AttrPowBits is the difficulty issued (decimal string).
	AttrPowBits = "pow_bits"
	// AttrPowAlg is "sha256" or "argon2id".
	AttrPowAlg = "pow_alg"
	// AttrPowElapsedMs is the server-side time from ticket issue to verify (decimal ms).
	AttrPowElapsedMs = "pow_elapsed_ms"
	// AttrPowClientMs is the client-reported solve time (decimal ms).
	AttrPowClientMs = "pow_client_ms"
	// AttrPuzzleStatus is one of the PuzzleStatus* values.
	AttrPuzzleStatus = "puzzle_status"
	// AttrPuzzleMs is the puzzle solve duration (decimal ms).
	AttrPuzzleMs = "puzzle_ms"
)

// Sensor/challenge-phase attrs (architecture 16.3, 16.8).
const (
	// AttrKeyStatus is one of the KeyStatus* values.
	AttrKeyStatus = "key_status"
	// AttrKid is the device-key id (22 chars) when key_status = ok.
	AttrKid = "kid"
	// AttrPAT is PATValid when a valid Private Access Token was presented.
	AttrPAT = "pat"
	// AttrVariant is the sensor variant id (decimal string).
	AttrVariant = "variant"
)

// Request-phase attrs (architecture 16.4, 16.8).
const (
	// AttrDeviceID is the validated value of the __ab_id device cookie (set by the edge on every request).
	AttrDeviceID = "device_id"
	// AttrCanary is "1" when the link is a canary link. Honeypot/decoy flags are not
	// attrs: signals/l8trap reads ab:hp:* / ab:decoy:d:* from Redis itself.
	AttrCanary = "canary"
)

// Values of AttrPowStatus.
const (
	PowSolved  = "solved"
	PowFailed  = "failed" // wrong nonce, bad/expired/consumed ticket
	PowMissing = "missing"
)

// Values of AttrPuzzleStatus.
const (
	PuzzleSolved  = "solved"
	PuzzleFailed  = "failed"
	PuzzleMissing = "missing"
)

// Values of AttrKeyStatus.
const (
	KeyOK      = "ok"
	KeyInvalid = "invalid" // thumbprint != kid or bad signature
	KeyAbsent  = "absent"
)

// PATValid is the value of AttrPAT for a verified Private Access Token.
const PATValid = "valid"

// Transport attrs (architecture 17.1) set by the edge before Decide.
const (
	// AttrTransport is "h1", "h2" or "h3".
	AttrTransport = "transport"
	// AttrJA4Q is the JA4 (transport "q") of the QUIC ClientHello, HTTP/3 only, when captured.
	AttrJA4Q = "ja4q"
	// AttrQTP is the QUIC transport-parameter fingerprint, HTTP/3 only, when captured.
	AttrQTP = "qtp"
)
