# Bot-vs-human test matrix

Run `c88749` started 2026-11-26T16:05:56.132Z; edge `https://localhost:8443`; n=5 per profile x scenario.

## Summary

- Bot detection rate (bot did not reach destination): **90.5% (570/630)**
- Human false-positive rate (decoy/tarpit/403/interactive challenge): **0.0% (0/48)**
  - normally launched humans: 0.0% (0/24); scripted humans (`human_scripted`, automation flags present): 0.0% (0/24)
  - IP-only probes (residential/mobile IP, header-only client, not real humans): FP 100.0% (60/60)
- Invisible-challenge pass rate (CHALLENGE ended at destination): all n/a; humans n/a
- Verified agents reaching the real destination: 100.0% (30/30)
- Whitelist propagation: 0.5 s (limit 30 s) - PASS - before: DECEIVE

## Detection rate per bot category

| category | n | detected | rate |
| --- | --- | --- | --- |
| datacenter_ip | 150 | 150 | 100.0% (150/150) |
| headless_browser | 90 | 60 | 66.7% (60/90) |
| http_library | 90 | 90 | 100.0% (90/90) |
| http_tool | 90 | 90 | 100.0% (90/90) |
| spoofed_agent | 30 | 30 | 100.0% (30/30) |
| spoofed_ua_library | 120 | 120 | 100.0% (120/120) |
| stealth_headless | 30 | 0 | 0.0% (0/30) |
| tor | 30 | 30 | 100.0% (30/30) |

## Matrix (profile x scenario)

Columns: n, ALLOW, WHITELIST, CHALLENGE->passed (reached destination), CHALLENGE->stuck, DECEIVE, BLOCK (403/tarpit), ERR (client/edge error, excluded from rates).

| profile | expected | scenario | n | ALLOW | WHITELIST | CHAL->passed | CHAL->stuck | DECEIVE | BLOCK | ERR |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `curl-windows` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-windows` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-windows` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-windows` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-windows` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-windows` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-linux-docker` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-linux-docker` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-linux-docker` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-linux-docker` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-linux-docker` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `curl-linux-docker` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `wget-busybox-docker` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `wget-busybox-docker` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `wget-busybox-docker` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `wget-busybox-docker` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `wget-busybox-docker` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `wget-busybox-docker` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-default` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-default` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-default` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-default` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-default` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-default` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-spoofed` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-spoofed` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-requests-spoofed` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `python-httpx-h2-chrome` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `go-nethttp-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `go-nethttp-spoofed` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `go-nethttp-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `go-nethttp-spoofed` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `go-nethttp-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `go-nethttp-spoofed` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-default` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-default` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-default` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-default` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-default` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-default` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-spoofed` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-spoofed` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-spoofed` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-spoofed` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-spoofed` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `node-fetch-spoofed` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `axios-default` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `axios-default` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `axios-default` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `axios-default` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `axios-default` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `axios-default` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `puppeteer-headless-shell` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `puppeteer-headless-shell` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `puppeteer-headless-shell` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `puppeteer-headless-shell` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `puppeteer-headless-shell` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `puppeteer-headless-shell` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-headless` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-headless` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-headless` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-headless` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-headless` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | strict-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | balanced-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-chromium-stealth-lite` | bot | permissive-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | strict-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | balanced-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `playwright-firefox-headless` | bot | permissive-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-datacenter-aws` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-aws` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-aws` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-aws` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-aws` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-gcp` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-gcp` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-gcp` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-gcp` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-gcp` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-gcp` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-azure` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-azure` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-azure` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-azure` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-azure` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-azure` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-hetzner` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-datacenter-digitalocean` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-residential` | human | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-residential` | human | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-residential` | human | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-residential` | human | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-residential` | human | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-residential` | human | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-mobile` | human | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-mobile` | human | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-mobile` | human | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-mobile` | human | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-mobile` | human | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-mobile` | human | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-tor-exit` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-tor-exit` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-tor-exit` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-tor-exit` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-tor-exit` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-tor-exit` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | strict-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | strict-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | balanced-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | permissive-invisible | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-googlebot-verified` | verified agent | permissive-none | 5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | strict-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | strict-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | balanced-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | permissive-invisible | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `ip-aws-googlebot-ua` | bot | permissive-none | 5 | 0 | 0 | 0 | 0 | 5 | 0 | 0 |
| `human-edge-normal` | human | strict-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | strict-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | balanced-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | balanced-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | permissive-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-edge-normal` | human | permissive-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | strict-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | strict-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | balanced-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | balanced-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | permissive-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-chrome-normal` | human | permissive-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (scripted) | strict-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (scripted) | strict-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (scripted) | balanced-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (scripted) | balanced-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (scripted) | permissive-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-chromium-headed` | human (scripted) | permissive-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (scripted) | strict-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (scripted) | strict-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (scripted) | balanced-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (scripted) | balanced-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (scripted) | permissive-invisible | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `human-scripted-firefox-headed` | human (scripted) | permissive-none | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |

## Per-profile rates and top signals

| profile | label | expected | result | top 5 signals (cases fired) |
| --- | --- | --- | --- | --- |
| `curl-windows` | curl.exe (Windows host) | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.automation_lib (30) |
| `curl-linux-docker` | curl in container (curlimages/curl) | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.automation_lib (30) |
| `wget-busybox-docker` | busybox wget in container (alpine) | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.automation_lib (30) |
| `python-requests-default` | Python requests, default UA | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.automation_lib (30) |
| `python-requests-spoofed` | Python requests, spoofed Chrome UA | bot | detected 100.0% (30/30) | l1.tls.automation_lib (30), l1.tls.ua_mismatch (30), l2.ch.inconsistent (30), l2.headers.order_mismatch (30), l2.secfetch.missing (30) |
| `python-httpx-h2-chrome` | Python httpx HTTP/2, spoofed Chrome headers | bot | detected 100.0% (30/30) | l1.tls.automation_lib (30), l1.tls.ua_mismatch (30), l2.headers.order_mismatch (30), l2.h2.fingerprint_mismatch (30) |
| `go-nethttp-spoofed` | Go net/http, spoofed Chrome UA | bot | detected 100.0% (30/30) | l1.tls.automation_lib (30), l2.ch.inconsistent (30), l1.tls.ua_mismatch (30), l2.secfetch.missing (30), l2.headers.accept_anomaly (30) |
| `node-fetch-default` | Node fetch, default UA | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.automation_lib (30) |
| `node-fetch-spoofed` | Node fetch, spoofed Chrome UA | bot | detected 100.0% (30/30) | l1.tls.automation_lib (30), l1.tls.ua_mismatch (30), l2.h2.fingerprint_mismatch (30), l2.ch.inconsistent (30), l2.headers.order_mismatch (30) |
| `axios-default` | axios, default UA | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.automation_lib (30) |
| `puppeteer-headless-shell` | Puppeteer chrome-headless-shell | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.browser_match (30) |
| `playwright-chromium-headless` | Playwright Chromium headless (new headless) | bot | detected 100.0% (30/30) | l2.ua.automation_tool (30), l1.tls.browser_match (30) |
| `playwright-chromium-stealth-lite` | Playwright Chromium headless, UA + sec-ch-ua overridden (stealth-lite) | bot | detected 0.0% (0/30) | l1.tls.browser_match (30) |
| `playwright-firefox-headless` | Playwright Firefox headless | bot | detected 0.0% (0/30) | l1.tls.browser_match (30) |
| `ip-datacenter-aws` | Chrome-like headers from AWS IP | bot | detected 100.0% (30/30) | l2.h2.fingerprint_mismatch (30), l2.headers.order_mismatch (30), l1.tls.automation_lib (30), l1.asn.datacenter (30), l2.secfetch.missing (30) |
| `ip-datacenter-gcp` | Chrome-like headers from GCP IP | bot | detected 100.0% (30/30) | l2.h2.fingerprint_mismatch (30), l2.headers.order_mismatch (30), l1.tls.automation_lib (30), l1.asn.datacenter (30), l2.secfetch.missing (30) |
| `ip-datacenter-azure` | Chrome-like headers from Azure IP | bot | detected 100.0% (30/30) | l2.h2.fingerprint_mismatch (30), l2.headers.order_mismatch (30), l1.tls.automation_lib (30), l1.asn.datacenter (30), l2.secfetch.missing (30) |
| `ip-datacenter-hetzner` | Chrome-like headers from Hetzner IP | bot | detected 100.0% (30/30) | l2.h2.fingerprint_mismatch (30), l2.headers.order_mismatch (30), l1.tls.automation_lib (30), l1.asn.datacenter (30), l2.secfetch.missing (30) |
| `ip-datacenter-digitalocean` | Chrome-like headers from DigitalOcean IP | bot | detected 100.0% (30/30) | l2.h2.fingerprint_mismatch (30), l2.headers.order_mismatch (30), l1.tls.automation_lib (30), l1.asn.datacenter (30), l2.secfetch.missing (30) |
| `ip-residential` | Chrome-like headers from residential ISP IPs | human | FP 100.0% (30/30); invisible-challenge pass n/a | l1.tls.automation_lib (30), l2.h2.fingerprint_mismatch (30), l1.tls.ua_mismatch (30), l2.headers.order_mismatch (30), l2.secfetch.missing (30) |
| `ip-mobile` | Chrome-like headers from mobile carrier IPs | human | FP 100.0% (30/30); invisible-challenge pass n/a | l1.tls.automation_lib (30), l2.h2.fingerprint_mismatch (30), l1.tls.ua_mismatch (30), l2.headers.order_mismatch (30), l2.secfetch.missing (30) |
| `ip-tor-exit` | Chrome-like headers from Tor exit IPs | bot | detected 100.0% (30/30) | l2.h2.fingerprint_mismatch (30), l2.headers.order_mismatch (30), l1.tls.automation_lib (30), l1.ip.tor_exit (30), l2.secfetch.missing (30) |
| `ip-googlebot-verified` | Googlebot UA from Googlebot range (verified agent) | verified agent | reached destination 100.0% (30/30) | l1.tls.automation_lib (30) |
| `ip-aws-googlebot-ua` | Googlebot UA from AWS IP (spoofed crawler) | bot | detected 100.0% (30/30) | l1.agent.claimed_unverified (30), l1.tls.automation_lib (30), l1.asn.datacenter (30), l1.ip.flagged (30), l1.proxy.session_burst (20) |
| `human-edge-normal` | Microsoft Edge, normal launch (temp profile, no automation) | human | FP 0.0% (0/12); invisible-challenge pass n/a | l1.tls.browser_match (12) |
| `human-chrome-normal` | Google Chrome, normal launch (temp profile, no automation) | human | FP 0.0% (0/12); invisible-challenge pass n/a | l1.tls.browser_match (12) |
| `human-scripted-chromium-headed` | Playwright headed Chromium, landing page + human-like mouse (human_scripted) | human | FP 0.0% (0/12); invisible-challenge pass n/a | l1.tls.browser_match (12) |
| `human-scripted-firefox-headed` | Playwright headed Firefox, landing page + human-like mouse (human_scripted) | human | FP 0.0% (0/12); invisible-challenge pass n/a | l1.tls.browser_match (12) |

## Environment notes

- node v26.7.0 on win32/x64; redis redis://localhost:6379/0
- IP profile aws (AWS eu-central-1, datacenter): 3 IPs from documented fallback list
- IP profile gcp (Google Cloud, datacenter): 3 IPs from documented fallback list
- IP profile azure (Microsoft Azure, datacenter): 3 IPs from documented fallback list
- IP profile hetzner (Hetzner, datacenter): 3 IPs from documented fallback list
- IP profile digitalocean (DigitalOcean, datacenter): 3 IPs from documented fallback list
- IP profile comcast (Comcast (US cable), residential): 2 IPs from documented fallback list
- IP profile swisscom (Swisscom (CH), residential): 2 IPs from documented fallback list
- IP profile dtag (Deutsche Telekom (DE), residential): 2 IPs from documented fallback list
- IP profile orange (Orange (FR), residential): 2 IPs from documented fallback list
- IP profile tmobile (T-Mobile US (mobile), mobile): 2 IPs from documented fallback list
- IP profile verizon (Verizon Wireless (mobile), mobile): 2 IPs from documented fallback list
- IP profile tor (Tor exit (fallback list), tor): 3 IPs from documented fallback list
- IP profile googlebot (Googlebot published range, googlebot): 3 IPs from documented fallback list
