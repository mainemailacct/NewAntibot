# T-063d: §18.3 escalation fix (commit 6c3f1d2) re-run

Live stack rebuilt (`docker compose build edge`, `up -d edge`), 8/8 healthy. Re-run of T-063c run 2, escalation on (`AB_ESCALATE_INTERACTIVE=1`, `AB_INTERACTIVE_ENABLED=1` temporarily), headless, n = 5, host CPU 5-12 %. Labels posted (20/20). Output: `escalation-fix/` (`matrix.md`, `matrix.json`). Built-in puzzle; the stealth client does not drag, so a served puzzle ends as `stuck_puzzle`.

| profile | mode | T-063c: interactive step / outcome | now: interactive step | reason | final verdict | risk |
|---|---|---|---|---|---|---|
| playwright-stealth-headless | strict | 0/5, destination 5 | **5/5** | escalation | stuck_puzzle 5 | 41 |
| playwright-stealth-headless | balanced | 5/5, stuck_puzzle 5 | 5/5 | escalation | stuck_puzzle 5 | 41 |
| puppeteer-stealth-headless | strict | 0/5, decoy 2 + destination 3 | **5/5** | escalation | stuck_puzzle 5 | 52 |
| puppeteer-stealth-headless | balanced | 1/5, destination 4 + stuck 1 | **5/5** | escalation | stuck_puzzle 5 | 52 |

Stealth headless detected (did not reach the destination): 20/20 (T-063c 8/20; escalation off 0/20). `l3.auto.cdp` fired in 20/20.

## Human-cost check
Not measurable window-free: the matrix has no headless human profile. `human-model` exists only in the L6 `collect.mts` script (not a matrix profile) and every `human-*` profile is headed. Not run (headless-only rule). The fix escalates any PoW-solved visitor with action CHALLENGE or ALLOW, so real humans who solve a PoW with an ambiguous score now see the puzzle too. This needs the headed batch (T-064: `human-*` with `m3-strict-pow` / `m3-balanced-pow`) to quantify.

## Housekeeping
Temporary API key revoked; `.env` restored (cmp identical), edge recreated, 8/8 healthy.
