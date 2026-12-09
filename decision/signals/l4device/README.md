# l4device - sensor-phase L4 device signals (T-023b)

Runs only in `PhaseSensor` (`signal.PhasedCollector`), reads `rc.Sensor.L4`, `rc.ClientIP`, the HTTP/JS User-Agent. A missing probe is neutral. Signal evidence never contains a raw IP.

Constructor: `l4device.New() signal.Collector`; `l4device.Defs()` feeds the catalogue (`go run ./decision/cmd/catalog > contracts/signal-catalog.json`).
Sub-packages: `claim` (UA -> OS/engine/phone, shared with `l5consistency`), `devtest` (test fixtures: humans, spoofers, the 12 real T-021 payloads in `devtest/testdata/`, an engine-like scorer).

Points = weight x score x confidence; the engine caps each layer at +4.0. Balanced thresholds: Challenge 45 (z = -0.2), Bot 80 (z = 1.39), bias -3, so an L4 contribution below 2.8 points can never cause a Challenge by itself.

| Signal | Weight | Rule | False-positive reasoning |
|---|---|---|---|
| `l4.gpu.software_renderer` | 2.5 | Table `softwareRenderers` (`tables.go`), highest row wins, conf 0.95: SwiftShader/Subzero 1.0, softpipe / Mesa OffScreen 0.9, llvmpipe / swrast / Software Rasterizer 0.85, Apple Software Renderer 0.6, GDI Generic 0.5, Basic Render Driver / QEMU / Cirrus / Bochs 0.3-0.35, VMware SVGA, VirtualBox, Parallels, Hyper-V 0.3. WebGL vendor+renderer (ANGLE wrappers included) and WebGPU adapter vendor/arch. | Real users get SwiftShader when their GPU is blocklisted (2.38 points, below Challenge), GPU-less Linux desktops run llvmpipe, RDP/VDI users get Basic Render Driver/SVGA (VM rows weigh 0.3 so < 1 point). |
| `l4.canvas.noise` | 0.5 | `canvas.noise == true` (two identical renders differ), conf 0.7 | Brave farbling, Firefox RFP, Safari protection and privacy extensions do this for real users: 0.35 points. |
| `l4.hw.implausible` | 2.0 | Score = strongest rule + 0.1 per extra rule (cap 1), conf 0.85. Rules: `touch0_ios` 0.9, `touch0_android_phone` 0.6, `cores_range` (<=0 or >256) 0.7, `cores1_desktop` (Windows/macOS) 0.45, `mem_not_bucket` (not 0.25..64 power of two) 0.6, `mem_on_non_chromium` (deviceMemory under a Firefox/Safari UA) 0.8, `battery_api_on_non_chromium` 0.6, `dpr1_iphone` 0.9, `dpr1_ipad` 0.8, `dpr_range` (<=0 or >8) 0.7, `screen_zero` 0.7, `window_exceeds_screen` (inner > 1.25 x screen) 0.45, `webgpu_apple_on_non_apple` 0.8 | 1-core VMs and page zoom-out are real, hence the low scores (<1.0 point each). Every rule needs a positive claim (UA) and a present probe. |
| `l4.fonts.platform_mismatch` | 2.0 | Using OS-exclusive fonts of the sensor list (`fontOS`): none of the claimed OS and >= 2 of another OS, score 0.9, conf 0.85 | Ambiguous names (Helvetica, Gill Sans, Arial...) are not used: the width probe "finds" substituted fonts (T-021: Helvetica/Gill Sans found on Windows). A protected browser reports few fonts, never foreign ones. Needs 0 native fonts AND >= 2 foreign. |
| `l4.webrtc.ip_mismatch` | 1.5 | No srflx address in the client's address family equals the HTTP client IP (IPv6 compared by /64); private, CGNAT, loopback, link-local, ULA candidates ignored; empty list, private/invalid client IP and `Enrich.IsPrivate` neutral. Score 1.0, conf 0.8 | Split-tunnel VPN and proxy users legitimately differ: 1.2 points, below any threshold even with tz + ip.changed (2.4 in the VPN fixture). |

## Deviation from the brief
`deviceMemory > 8` is **not** a rule: the real Chromium 159 payloads in `sensor/test/fixtures/` report 16, so the old "spec cap 8" would flag real users. Only non-bucket values and Gecko/WebKit claims count.

## Tests
`go test -race -cover ./decision/signals/l4device/...` (99 % coverage). Per-row tables for renderers, hw rules, fonts, WebRTC. `TestGuardrailHumans`: 25 human fixtures (Chrome/Edge/Firefox/Safari macOS, iOS Safari, iPadOS desktop mode, Android Chrome + desktop site, Samsung Internet, Facebook/Instagram WebViews, Brave, Firefox RFP, Safari protection, traveller, multilingual, expat, VPN split/full tunnel, RDP, VMware, blocklisted GPU, GPU-less Linux, zoomed Firefox, mobile handover): no single signal reaches Bot and the combination stays under Challenge. `TestSpoofsCaught`, `TestRealFixtures`: Chromium headless SwiftShader fires; WebKit-on-Windows (Windows fonts under a Mac UA) fires the font mismatch.
Benchmark: `go test -run xxx -bench . ./decision/signals/l4device` (about 3 us, 0 allocs on a clean payload).
