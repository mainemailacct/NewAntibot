package contract

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func readJSON(t *testing.T, p string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../contracts", p))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}

func TestResolveSensorMode(t *testing.T) {
	var tf struct {
		Cases []struct{ Mode, Sensor, ChallengeType, Expected string } `json:"cases"`
	}
	readJSON(t, "test-vectors/sensor-mode.json", &tf)
	if len(tf.Cases) < 10 {
		t.Fatal("too few cases")
	}
	for _, c := range tf.Cases {
		if got := ResolveSensorMode(c.Mode, c.Sensor, c.ChallengeType); got != c.Expected {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}

func TestSensorEnvelopeVectors(t *testing.T) {
	var vf struct {
		Cases []struct {
			Name, TokenKey, TID, DerivedKeyB64, IVB64, Plaintext, CtB64 string
		} `json:"cases"`
		Ticket struct {
			TokenKey, JSON, SignatureB64u, Ticket string
			ValidAt, ExpiredAt                    int64
		} `json:"ticket"`
	}
	readJSON(t, "test-vectors/sensor-envelope.json", &vf)
	if len(vf.Cases) < 3 {
		t.Fatal("need >= 3 cases")
	}
	for _, c := range vf.Cases {
		key := DeriveSensorKey([]byte(c.TokenKey), c.TID)
		if base64.StdEncoding.EncodeToString(key) != c.DerivedKeyB64 {
			t.Errorf("%s: derived key mismatch", c.Name)
		}
		pt, err := OpenEnvelope(key, c.TID, SensorEnvelope{V: 1, IV: c.IVB64, CT: c.CtB64})
		if err != nil || string(pt) != c.Plaintext {
			t.Errorf("%s: open: %v", c.Name, err)
		}
		if _, err := OpenEnvelope(key, c.TID+"x", SensorEnvelope{V: 1, IV: c.IVB64, CT: c.CtB64}); err == nil {
			t.Errorf("%s: wrong AAD must fail", c.Name)
		}
		iv, _ := base64.StdEncoding.DecodeString(c.IVB64)
		env, err := SealEnvelope(key, c.TID, iv, []byte(c.Plaintext))
		if err != nil || env.CT != c.CtB64 {
			t.Errorf("%s: seal differs (%v)", c.Name, err)
		}
	}
	tk := []byte(vf.Ticket.TokenKey)
	if got := SignTicketJSON(tk, []byte(vf.Ticket.JSON)); got != vf.Ticket.Ticket {
		t.Errorf("ticket sign: %s", got)
	}
	tk1, err := VerifyTicket(tk, vf.Ticket.Ticket, time.Unix(vf.Ticket.ValidAt, 0))
	if err != nil || tk1.RID != "req-0001" {
		t.Fatalf("verify: %v", err)
	}
	if _, err := VerifyTicket(tk, vf.Ticket.Ticket, time.Unix(vf.Ticket.ExpiredAt, 0)); err != ErrTicketExpired {
		t.Errorf("expired: %v", err)
	}
	if _, err := VerifyTicket([]byte("other"), vf.Ticket.Ticket, time.Unix(vf.Ticket.ValidAt, 0)); err != ErrTicketSignature {
		t.Errorf("bad sig: %v", err)
	}
	if _, err := VerifyTicket(tk, "garbage", time.Unix(0, 0)); err != ErrTicketFormat {
		t.Errorf("format: %v", err)
	}
}

func TestSensorCSPAndKeys(t *testing.T) {
	csp := SensorCSP("abc")
	if !strings.Contains(csp, "script-src 'nonce-abc' 'wasm-unsafe-eval'") || strings.Contains(csp, "{N}") {
		t.Fatal(csp)
	}
	cases := map[string]string{
		SensorSnapshotKey("t1"): "ab:sensor:t:t1",
		SensorJSKey("d1"):       "ab:sensor:js:d1",
		DeviceKey("h"):          "ab:dh:h",
		DeviceIPsKey("h"):       "ab:dh:ips:h",
		DeviceByIPKey("i"):      "ab:dh:byip:i",
		DeviceFlaggedKey("h"):   "ab:dh:flagged:h",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q want %q", got, want)
		}
	}
}

func TestSnapshotAndClearanceJSON(t *testing.T) {
	s := SensorSnapshot{RID: "r", Prior: []SnapshotSignal{{ID: "l1.asn.datacenter", Layer: 1, Score: 1, Conf: .9}}, TS: time.Unix(1, 0).UTC()}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var back SensorSnapshot
	if err := json.Unmarshal(b, &back); err != nil || back.Prior[0].ID != "l1.asn.datacenter" {
		t.Fatal(err)
	}
	b, _ = json.Marshal(ClearancePayload{IPH: "a", DID: "b", DH: "", Exp: 5})
	if string(b) != `{"iph":"a","did":"b","dh":"","exp":5}` {
		t.Fatal(string(b))
	}
}

func compileSchemas(t *testing.T) *jsonschema.Compiler {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, n := range []string{"sensor-payload", "sensor-envelope", "link-config", "decision-event", "beacon-payload", "pow-verify", "puzzle-verify", "conversion-event", "login-risk-event", "model-registry", "sensor-manifest"} {
		raw, err := os.ReadFile(filepath.Join("../../contracts/schemas", n+".schema.json"))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource("https://antibot.dev/schemas/"+n+".schema.json", doc); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func validateExamples(t *testing.T, schema, glob string, min int) {
	t.Helper()
	sch, err := compileSchemas(t).Compile("https://antibot.dev/schemas/" + schema + ".schema.json")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("../../contracts/schemas/examples/" + glob)
	if len(files) < min {
		t.Fatalf("%s: want >= %d examples, got %d", glob, min, len(files))
	}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if err := sch.Validate(inst); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestSchemasValidateExamples(t *testing.T) {
	validateExamples(t, "sensor-payload", "sensor-payload.*.json", 4)
	validateExamples(t, "link-config", "link-config.*.json", 3)
	validateExamples(t, "decision-event", "decision-event.*.json", 5)
}

func TestEnvelopeSchema(t *testing.T) {
	sch, err := compileSchemas(t).Compile("https://antibot.dev/schemas/sensor-envelope.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	ok := []string{
		`{"v":1,"t":"a.b","iv":"AAECAwQFBgcICQoL","ct":"AAAA"}`,
		`{"v":1,"t":"a.b","enc":"none","p":{"v":1,"dur":3}}`,
	}
	bad := []string{`{"v":1,"t":"a.b"}`, `{"v":1,"t":"a.b","enc":"none"}`, `{"v":2,"t":"a.b","iv":"AAECAwQFBgcICQoL","ct":"AAAA"}`}
	for i, s := range append(ok, bad...) {
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(s))
		err := sch.Validate(inst)
		if (err == nil) != (i < len(ok)) {
			t.Errorf("case %d (%s): err=%v", i, s, err)
		}
	}
}

func TestM2RoundTrips(t *testing.T) {
	roundTrip(t, "../../contracts/schemas/examples/link-config.sensor.json", func() any { return new(LinkConfig) })
	roundTrip(t, "../../contracts/schemas/examples/decision-event.sensor_*.json", func() any { return new(DecisionEvent) })
}
