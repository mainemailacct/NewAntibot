# Model report - 20261208-1623-b177a8d

**Deployable: NO** - human FP rate at balanced challenge threshold 100.00% > 1%

- sha256 (model.json): `b177a8dc9136708ec115ef6ab26a400a96f8b8e15624ab7bb171c2b1bf01fe44`
- created: 2026-12-08T16:23:31.845523Z
- data: 2026-11-28T20:36:59.064695Z .. 2026-12-08T16:19:03.653692Z, 3089 labelled rows (bot 2535, human 554); split train/calibration/test = {'train': 2162, 'calibration': 309, 'test': 618}
- test split: 618 rows (bot 215, human 403)
- features: 88; trees: 150, depth 5

## Discrimination (test split)

| score | ROC-AUC | PR-AUC | bot recall @ 1 % human FP |
|---|---|---|---|
| model | 0.8608 | 0.8569 | 72.09% |
| rule score (event risk) | 0.7369 | 0.6804 | 21.86% |

## Human false positives and bot recall at the mode thresholds

Risk = 100 * P(bot) for the model; `challenge` = risk >= challenge threshold, `bot` = risk >= bot threshold.

| mode | thresholds | score | human FP (challenge) | bot recall (challenge) | human FP (bot) | bot recall (bot) |
|---|---|---|---|---|---|---|
| strict | 30/60 | model | 100.00% | 100.00% | 87.84% | 100.00% |
| strict | 30/60 | ruleScore | 30.52% | 61.40% | 2.23% | 33.02% |
| balanced | 45/80 | model | 100.00% | 100.00% | 87.59% | 100.00% |
| balanced | 45/80 | ruleScore | 11.91% | 41.40% | 0.00% | 17.21% |
| permissive | 70/92 | model | 87.59% | 100.00% | 87.59% | 100.00% |
| permissive | 70/92 | ruleScore | 0.50% | 21.86% | 0.00% | 12.56% |

## Per-category bot recall (balanced challenge threshold)

| category | bots | model | rule score |
|---|---|---|---|
| automation_tool | 52 | 100.00% | 100.00% |
| click_farm | 2 | 100.00% | 0.00% |
| headless | 53 | 100.00% | 18.87% |
| none | 30 | 100.00% | 0.00% |
| unknown_bot | 78 | 100.00% | 34.62% |

## Calibration (ECE 0.6074)

| P(bot) bin | rows | mean predicted | observed bot rate |
|---|---|---|---|
| 0.0-0.1 | 0 | n/a | n/a |
| 0.1-0.2 | 0 | n/a | n/a |
| 0.2-0.3 | 0 | n/a | n/a |
| 0.3-0.4 | 0 | n/a | n/a |
| 0.4-0.5 | 49 | 0.4935 | 0.0000 |
| 0.5-0.6 | 0 | n/a | n/a |
| 0.6-0.7 | 1 | 0.6750 | 0.0000 |
| 0.7-0.8 | 0 | n/a | n/a |
| 0.8-0.9 | 0 | n/a | n/a |
| 0.9-1.0 | 568 | 0.9957 | 0.3785 |

## Feature importance (total gain, top 25)

| feature | gain |
|---|---|
| `l1.tls.plaintext` | 1342.89 |
| `l1.asn.mobile` | 408.21 |
| `l2.headers.order_mismatch` | 220.11 |
| `l3.auto.webdriver` | 179.72 |
| `l6.click.centered` | 162.95 |
| `l2.ua.automation_tool` | 145.06 |
| `l1.tls.automation_lib` | 92.41 |
| `l1.tls.browser_match` | 91.12 |
| `l1.asn.residential` | 77.98 |
| `l1.ip.flagged` | 56.12 |
| `l3.auto.cdp` | 50.06 |
| `l4.device.bad_history` | 40.66 |
| `l1.asn.datacenter` | 34.25 |
| `l6.drag.robotic` | 31.78 |
| `l2.h2.fingerprint_mismatch` | 22.69 |
| `l1.tls.ua_mismatch` | 3.47 |
| `l6.events.untrusted` | 2.11 |
