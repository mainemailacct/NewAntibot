package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/decision/signal"
	"antibot/edge/internal/config"
	"antibot/internal/contract"
)

var (
	e2eOnce sync.Once
	e2eDir  string
	e2eErr  error
)

// e2eBundle builds the real sensor (4 polymorphic variants + challenge + worker) once per test run into a temp dir
// (or uses AB_E2E_SENSOR_DIR when set: a bundle built with `npm run build -w sensor`).
func e2eBundle(t *testing.T) string {
	t.Helper()
	e2eOnce.Do(func() {
		if d := os.Getenv("AB_E2E_SENSOR_DIR"); d != "" {
			e2eDir = d
			return
		}
		node, err := exec.LookPath("node")
		if err != nil {
			e2eErr = err
			return
		}
		dir, err := os.MkdirTemp("", "ab-e2e-sensor-")
		if err != nil {
			e2eErr = err
			return
		}
		e2eDir = dir
		cmd := exec.Command(node, filepath.Join("..", "..", "..", "sensor", "scripts", "build.mjs"))
		cmd.Env = append(os.Environ(), "AB_SENSOR_VARIANTS=4", "AB_SENSOR_OUT="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			e2eErr = &buildErr{string(out)}
		}
	})
	if e2eErr != nil {
		t.Skipf("sensor bundle unavailable: %v", e2eErr)
	}
	return e2eDir
}

type buildErr struct{ out string }

func (b *buildErr) Error() string { return "sensor build failed: " + b.out }

type e2eResult struct {
	OK          bool     `json:"ok"`
	Error       string   `json:"error"`
	FinalURL    string   `json:"finalUrl"`
	Requests    []string `json:"requests"`
	Problems    []string `json:"problems"`
	CollectBody string   `json:"collectBody"`
	VerifyBody  []struct {
		Path string `json:"path"`
		Body string `json:"body"`
	} `json:"verifyBodies"`
	VerifyAnswers []string `json:"verifyAnswers"`
	Ms            int      `json:"ms"`
	Offset        int      `json:"offset"`
	Honeypot      *struct {
		N    int `json:"n"`
		Info []struct {
			W, H, Left float64
			Display    string
			Tabindex   string `json:"tabindex"`
			Rel        string `json:"rel"`
			AriaHidden bool   `json:"ariaHidden"`
			Rendered   *bool  `json:"rendered"`
		} `json:"info"`
		Tabbed int `json:"tabbed"`
	} `json:"honeypot"`
}

func (r *e2eResult) saw(prefix string) bool {
	for _, q := range r.Requests {
		if strings.Contains(q, prefix) {
			return true
		}
	}
	return false
}

// e2eServer serves the handler plus the test-only /__test/offset (the puzzle's gap offset a human would see).
func e2eServer(e *chalEnv) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/__test/offset" {
			tk, err := contract.VerifyPowTicket(e.cfg.TokenKey, r.URL.Query().Get("t"), e.now)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			raw, err := e.mr.Get(contract.PowKey(tk.CID))
			var cs chalSnap
			if err != nil || json.Unmarshal([]byte(raw), &cs) != nil {
				http.Error(w, "no snapshot", 404)
				return
			}
			_, _ = w.Write([]byte(strconv.Itoa(cs.Offset)))
			return
		}
		e.h.ServeHTTP(w, r)
	}))
}

func runE2E(t *testing.T, srvURL, engineName, scenario string) *e2eResult {
	t.Helper()
	pw := findPlaywright()
	node, nerr := exec.LookPath("node")
	if pw == "" || nerr != nil {
		t.Skip("playwright-core or node not available")
	}
	// CommandContext kills the process from inside os/exec when the deadline passes: the test goroutine never touches cmd.Process
	// while Start runs in the same goroutine (the old Kill from the test goroutine was a data race under load). The deadline is generous
	// because the whole machine may be busy (fix-list items 13 and 31).
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join("testdata", "e2e.mjs"), pw, srvURL, engineName, scenario)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("%s/%s timed out", engineName, scenario)
	}
	if err != nil {
		if strings.Contains(string(out), "Executable doesn't exist") {
			t.Skipf("headless %s not installed", engineName)
		}
		t.Fatalf("%s/%s: node: %v\n%s", engineName, scenario, err, out)
	}
	line := strings.TrimSpace(string(out))
	line = line[strings.LastIndex(line, "\n")+1:]
	var res e2eResult
	if jerr := json.Unmarshal([]byte(line), &res); jerr != nil {
		t.Fatalf("bad output: %s", out)
	}
	return &res
}

func newE2EEnv(t *testing.T, ctype string, interactive bool) *chalEnv {
	t.Helper()
	dir := e2eBundle(t)
	e := newChalEnv(t, func(c *config.Config, o *Options) {
		c.SensorDir = dir
		c.InteractiveEnabled = interactive
		c.PowSHAMin, c.PowSHAMax = 12, 14
	})
	l := baseLink("e2e")
	l.Protection.ChallengeType = ctype
	e.putLink(l)
	chal := chalAllow
	if interactive {
		chal = func(rc *signal.RequestContext) engine.Action {
			if rc.Attrs[signal.AttrPuzzleStatus] != "" {
				return engine.ActionAllow
			}
			return engine.ActionChallenge // after the PoW: escalate to the puzzle
		}
	}
	e.script(engine.ActionAllow, engine.ActionChallenge, chal)
	return e
}

// TestE2EPolymorphicSensorAndPoW drives the real browsers (headless): sensor page -> variant script -> collect (renamed keys + VM token,
// decoded by the edge) -> CHALLENGE -> PoW page -> solve (WASM worker, or the main-thread JS fallback) -> verify -> destination.
func TestE2EPolymorphicSensorAndPoW(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	for _, eng := range []string{"chromium", "firefox", "webkit"} {
		for _, sc := range []string{"flow", "noworker"} {
			t.Run(eng+"/"+sc, func(t *testing.T) {
				e := newE2EEnv(t, "pow", false)
				srv := e2eServer(e)
				defer srv.Close()
				res := runE2E(t, srv.URL, eng, sc)
				if !res.OK || !strings.Contains(res.FinalURL, "shop.example.com") {
					t.Fatalf("flow failed: %+v", res)
				}
				if len(res.Problems) > 0 {
					t.Fatalf("CSP/page problems: %v", res.Problems)
				}
				src := e.sensorRC()
				if src == nil || src.Attrs[signal.AttrSensorStatus] != signal.SensorStatusOK || src.Attrs[signal.AttrVariant] == "" {
					t.Fatalf("sensor phase: %+v", src)
				}
				if src.Sensor == nil || src.Sensor.L3 == nil || src.Sensor.L4 == nil || src.Sensor.VM == nil || src.Sensor.VM.Tok == "" {
					t.Fatalf("payload not decoded through the variant map: %+v", src.Sensor)
				}
				if !res.saw("GET /__ab/s/") || !res.saw("."+src.Attrs[signal.AttrVariant]+".js") {
					t.Fatalf("variant script not requested: %v", res.Requests)
				}
				crc := e.lastChal()
				if crc == nil || crc.Attrs[signal.AttrPowStatus] != signal.PowSolved || crc.Attrs[signal.AttrPowAlg] != "sha256" || crc.Behavior == nil {
					t.Fatalf("challenge phase: %+v", crc)
				}
				if sc == "flow" && !res.saw(".worker.js") {
					t.Fatalf("worker not used: %v", res.Requests)
				}
				if sc == "noworker" && res.saw(".worker.js") {
					t.Fatalf("worker used although unavailable: %v", res.Requests)
				}
				t.Logf("%s/%s: %d ms, variant %s, pow bits %s, client %s ms", eng, sc, res.Ms, src.Attrs[signal.AttrVariant], crc.Attrs[signal.AttrPowBits], crc.Attrs[signal.AttrPowClientMs])

				// Replays are rejected: the collect envelope (single-use snapshot) and the verify body (single-use ticket).
				before := e.sensorRC()
				rr := e.rawPost(contract.SensorCollectPath, res.CollectBody)
				if after := e.sensorRC(); after == before || after.Attrs[signal.AttrSensorStatus] != signal.SensorStatusInvalid {
					t.Fatalf("collect replay accepted: %s", rr)
				}
				for _, vb := range res.VerifyBody {
					if ans := e.rawPost(vb.Path, vb.Body); strings.Contains(ans, "shop.example.com") {
						t.Fatalf("verify replay reached the destination: %s", ans)
					}
				}
			})
		}
	}
}

// TestE2EPuzzle drives the interactive puzzle in all three engines: keyboard path (accessible) to the destination, drag path records l6.drag.
func TestE2EPuzzle(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	for _, eng := range []string{"chromium", "firefox", "webkit"} {
		t.Run(eng+"/puzzle-key", func(t *testing.T) {
			e := newE2EEnv(t, "interactive", true)
			srv := e2eServer(e)
			defer srv.Close()
			res := runE2E(t, srv.URL, eng, "puzzle-key")
			if !res.OK || !strings.Contains(res.FinalURL, "shop.example.com") || len(res.Problems) > 0 {
				t.Fatalf("puzzle flow failed: %+v", res)
			}
			rc := e.lastChal()
			if rc == nil || rc.Attrs[signal.AttrPuzzleStatus] != signal.PowSolved {
				t.Fatalf("puzzle status: %+v", rc)
			}
			// Honeypot anchors: present, never rendered or off-screen 1x1, aria-hidden, tabindex -1, nofollow, never reached by Tab.
			hp := res.Honeypot
			if hp == nil || hp.N != 2 || hp.Tabbed != 0 {
				t.Fatalf("honeypot probe: %+v", hp)
			}
			for _, a := range hp.Info {
				offscreen := a.Left < -1000 && a.W <= 1 && a.H <= 1
				if !(a.Display == "none" || (a.W == 0 && a.H == 0) || offscreen) || !a.AriaHidden || a.Tabindex != "-1" || a.Rel != "nofollow" {
					t.Fatalf("honeypot anchor is observable: %+v", a)
				}
			}
		})
		t.Run(eng+"/puzzle-drag", func(t *testing.T) {
			e := newE2EEnv(t, "interactive", true)
			srv := e2eServer(e)
			defer srv.Close()
			res := runE2E(t, srv.URL, eng, "puzzle-drag")
			if len(res.Problems) > 0 {
				t.Fatalf("problems: %v", res.Problems)
			}
			var found bool
			for _, vb := range res.VerifyBody {
				if vb.Path != "/__ab/c/puzzle" {
					continue
				}
				var b struct {
					HP string `json:"hp"`
					L6 *struct {
						Drag struct {
							N       int     `json:"n"`
							PathLen float64 `json:"pathLen"`
						} `json:"drag"`
					} `json:"l6"`
				}
				if json.Unmarshal([]byte(vb.Body), &b) != nil || b.L6 == nil || b.HP != "" {
					t.Fatalf("bad puzzle body %s", vb.Body)
				}
				found = b.L6.Drag.N >= 1 && b.L6.Drag.PathLen > 20
			}
			if !found {
				t.Fatalf("no drag trajectory in l6: %+v", res.VerifyBody)
			}
		})
	}
}

// rawPost posts body to path on the handler and returns the response body.
func (e *chalEnv) rawPost(path, body string) string {
	rec := e.post(path, body)
	return strings.TrimSpace(bodyOf(rec))
}

func bodyOf(r *httptest.ResponseRecorder) string { return body(r) }
