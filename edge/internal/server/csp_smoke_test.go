package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"antibot/decision/engine"
	"antibot/internal/contract"
)

// findPlaywright walks up from the package dir looking for node_modules/playwright-core.
func findPlaywright() string {
	if d := os.Getenv("AB_PLAYWRIGHT_DIR"); d != "" {
		return d
	}
	dir, _ := os.Getwd()
	for i := 0; i < 8; i++ {
		c := filepath.Join(dir, "node_modules", "playwright-core")
		if _, err := os.Stat(filepath.Join(c, "index.mjs")); err == nil {
			return c
		}
		dir = filepath.Dir(dir)
	}
	return ""
}

// TestPowPageHeadlessCSPSmoke renders the real PoW page in headless Chromium (no window)
// with a trivial external script + worker and checks the CSP holds (inline injection blocked).
func TestPowPageHeadlessCSPSmoke(t *testing.T) {
	pw := findPlaywright()
	node, nerr := exec.LookPath("node")
	if pw == "" || nerr != nil {
		t.Skip("playwright-core or node not available")
	}
	if testing.Short() {
		t.Skip("short mode")
	}
	const js = `(function(){var b=JSON.parse(document.getElementById("ab-boot").textContent);` +
		`document.getElementById("ab-status").textContent="ready bits="+b.bits;` +
		`var w=new Worker(b.w);w.onmessage=function(e){document.title="worker-ok "+e.data};w.postMessage(1)})();`
	const worker = `onmessage=function(e){postMessage(e.data+1)}`
	e := newChalEnv(t, nil)
	writeChallengeBundleWith(t, e.dir, "b1a2c3", js, worker)
	e.h.bundle.reload()
	l := baseLink("smoke")
	l.Protection.ChallengeType, l.Protection.Sensor = "pow", "off"
	e.putLink(l)
	e.script(engine.ActionChallenge, engine.ActionAllow, chalAllow)
	srv := httptest.NewServer(e.h) // 127.0.0.1:0, never a standard port
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second) // load-robust, and no Kill from the test goroutine (race with Start)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, filepath.Join("testdata", "csp_smoke.mjs"), pw, srv.URL+"/smoke")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("smoke test timed out")
	}
	if err != nil {
		if strings.Contains(string(out), "Executable doesn't exist") {
			t.Skip("headless Chromium not installed")
		}
		t.Fatalf("node: %v\n%s", err, out)
	}
	var res struct {
		OK       bool     `json:"ok"`
		CSP      string   `json:"csp"`
		Injected bool     `json:"injected"`
		Status   string   `json:"status"`
		Problems []string `json:"problems"`
	}
	line := out[strings.LastIndex(strings.TrimSpace(string(out)), "\n")+1:]
	if jerr := json.Unmarshal(line, &res); jerr != nil || !res.OK {
		t.Fatalf("bad output: %s", out)
	}
	if res.Injected || !strings.Contains(res.CSP, "worker-src 'self'") || !strings.HasPrefix(res.Status, "ready bits=") {
		t.Fatalf("%+v", res)
	}
	for _, p := range res.Problems {
		if !strings.Contains(p, "inline") { // the deliberate injection is reported as a CSP violation
			t.Errorf("unexpected CSP problem: %s", p)
		}
	}
	_ = contract.ChallengeCSPTemplate
}
