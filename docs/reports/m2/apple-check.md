# Apple-device check, Milestone 2 (fix-list M1-11 and M2-10) - iPhone / iPad / Mac Safari on the LAN

## What is new in M2: the sensor flow (read this first)

The links created by `apple-check.sh run` use `protection.sensor: auto`, so strict and balanced links are **two-phase**:

1. Safari opens `https://<LAN-IP>:8443/<slug>`. The edge answers the **request phase** with a neutral blank page (the sensor page), not a redirect.
2. The sensor script runs for about 0.2-0.35 s (hard cap 350 ms), posts one encrypted payload, and the page navigates to the destination. Expect
   a very short white flash, then the harness destination page - **about 0.3-0.6 s in total** on a warm Wi-Fi iPhone. A page that stays blank for more
   than ~3 s, or a decoy page, is a finding.
3. The **second** tap on the same link (same Safari, within 30 min) skips the sensor (clearance cookie): immediate redirect.
4. Permissive links are *adaptive*: a clean phone is redirected directly (no sensor page) - that is expected.

How to read both phases (dashboard http://localhost:3000, demo user): open the link, **Decision log -> Why?** on the row. The "Why?" panel shows the
request phase (L1/L2 signals, the `outcome = sensor` decision) and the sensor phase (L3/L4/L5 signals, `sensorMs`, device hash). Equivalent on the CLI:
`curl -sk https://<LAN-IP>:8443/__ab/dev/decisions?slug=<slug>` returns two entries with the same `requestId` (`phase: request` and `phase: sensor`).

What to confirm for M2 on **real Safari** (fix-list M2-10; Playwright WebKit showed two automation artifacts that real Safari must NOT show):
* `l5.platform.impossible` must **not** fire (Playwright WebKit reports `platform: Win32` with a Mac UA; Safari reports `MacIntel`/`iPhone`).
* no iframe `screen` mismatch (`l5.*` / `l3.headless.artifacts`); no `l3.auto.*`, no `l3.tamper.native`.
* `l4.device.good_history` is intentionally withheld for iOS/macOS Safari (low-entropy fingerprints, fix-list 12): its absence is expected.
* `l3.sensor.incomplete` must not fire; the sensor status must be `ok`; `deviceHash` should be present. Private Browsing may legitimately lack some probes.
* Expected final risk: < 30 on all three links (the highest human risk seen with Edge/Chrome/Firefox is documented in the M2 report).
* Please also report the sensor `dur` (`sensorMs`) and how long the flash lasted, and the TLS JA4 / H2 header order (the `capture` step below) - the TLS profile DB still has no real Safari JA4 (fix-list 14).

The remaining steps below are unchanged from M1 (certificate trust, firewall rule, the three links, capture).

---

Goal: confirm that real Safari (iOS and macOS) is **not** flagged (`l1.tls.ua_mismatch`, `l1.tls.automation_lib`,
`l2.h2.fingerprint_mismatch`, header-order signals) and reaches the destination on strict, balanced and permissive
links, and capture the ClientHello and HTTP/2 frames as fixtures. Nothing here changes the Windows firewall - the
one rule that is needed is listed in step 1 for the person at the PC.

State prepared on the development PC (host Wi-Fi IPv4 **<LAN-IP>**, e.g. 192.168.1.50; if the Windows network profile is
classified *Public*, inbound rules may be blocked, and an active VPN adapter can hide the LAN - disconnect the VPN if the
phone cannot reach the PC):

* `data/certs/edge-lan.pem` - leaf signed by the **same dev CA** (`data/certs/ca.pem`), SAN = localhost, *.localhost,
  ab.localhost, 127.0.0.1, ::1 **and <LAN-IP>**. The original `edge.pem` is untouched.
* `scripts/apple-check.sh prepare` recreates only the **edge** container with that cert and
  `AB_DEFAULT_HOSTS=localhost,127.0.0.1,<LAN-IP>` (so links resolve when opened by IP).
* `scripts/apple-check.sh run` starts the harness in `--manual` mode: it creates 3 links (strict / balanced /
  permissive, invisible challenge) and a destination/decoy server on `0.0.0.0:7070`, prints the 3 URLs and records
  which of the destination or decoy each one reached.

## Steps (PC)

1. Elevated PowerShell, once (needed for the destination/decoy server `node.exe` on 7070; Docker's published
   ports 8443/8088 are already covered by the "Docker Desktop Backend" inbound rules). Remove afterwards:

   ```powershell
   netsh advfirewall firewall add rule name="ANTIBOT dev (apple check)" dir=in action=allow protocol=TCP localport=7070,8443,9443,9444 profile=any
   # afterwards:
   netsh advfirewall firewall delete rule name="ANTIBOT dev (apple check)"
   ```
2. `bash scripts/apple-check.sh prepare <LAN-IP>` (re-run only if the stack was restarted).
   `scripts/apple-check.sh revert` goes back to the localhost cert).
3. Terminal A: `bash scripts/apple-check.sh run <LAN-IP>`. It prints three lines
   `MANUAL link for strict-invisible|balanced-invisible|permissive-invisible: https://<LAN-IP>:8443/<slug>`.
   Keep it running (waits up to 20 minutes for all three).

## Steps (iPhone / iPad / Mac, same Wi-Fi as the PC)

1. Get `data/certs/ca.pem` onto the device (AirDrop / mail / `python -m http.server` in `data/certs` on the PC and
   open `http://<LAN-IP>:8000/ca.pem` in Safari - needs port 8000 allowed too).
2. iOS: open the file -> "Profile downloaded" -> Settings > General > VPN & Device Management > install
   "ANTIBOT Dev Local CA", then **Settings > General > About > Certificate Trust Settings > enable full trust** for it.
   macOS: double-click `ca.pem` -> Keychain Access -> set "Always Trust" for SSL.
   (Without trust, Safari shows a certificate warning; tapping "Show details > visit this website" also works for one
   page but trusting the CA is the realistic test.)
3. In **Safari** (not Chrome iOS - that is a separate WebKit engine configuration) open each of the three printed
   URLs, one after another. Expected: the browser ends on the harness destination page (a plain
   "destination reached" page on `http://<LAN-IP>:7070/dest/...`), **not** on the `/decoy/` page and not stuck on
   an interstitial. Repeat once from a private tab, and once with Wi-Fi + cellular data off if desired.
4. Terminal A prints the outcome per link and writes `testing/harness/reports/<timestamp>/matrix.md`; the table shows
   ALLOW / CHALLENGE->passed (good) or DECEIVE (false positive) and the signals that fired (`l1.tls.*`, `l2.*`).
5. Fixture capture (optional but wanted, ~2 min): `bash scripts/apple-check.sh capture <LAN-IP>` and, in Safari,
   open `https://<LAN-IP>:9443/iphone-safari` (ClientHello -> `decision/fingerprint/tlsfp/testdata/captures/iphone-safari.bin`)
   and `https://<LAN-IP>:9444/iphone-safari` (H2 frames + header order ->
   `decision/fingerprint/h2fp/testdata/captures/iphone-safari.json`). These endpoints use a self-signed cert: accept
   the warning ("Show details > visit this website"). Use labels `ipad-safari`, `mac-safari` for the other devices.
   Then add the files to the T-005/T-007 profile fixtures (`decision/fingerprint/h2fp/profiles.json`,
   `decision/fingerprint/tlsfp` profile DB) and check `l1.tls.ua_mismatch` does not fire.
6. Dashboard check: http://localhost:3000 (demo user) -> Live feed / decision log -> "Why?" for the three requests.

## What to report back

For each device/OS/Safari version: per link ALLOW / CHALLENGE-passed / DECEIVE, the risk and the signals shown by
"Why?" (or `curl -sk https://<LAN-IP>:8443/__ab/dev/decisions?slug=<slug>`), plus the captured files.

## Clean-up

`netsh advfirewall firewall delete rule name="ANTIBOT dev (apple check)"`, remove the CA profile from the device,
`bash scripts/apple-check.sh revert`.
