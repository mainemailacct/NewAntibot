# signals/l7challenge

Turns the edge's challenge-phase attrs into signals (architecture 16.3, 16.9). Phases: challenge, sensor. Inline.

| Signal | Weight | Source |
|---|---|---|
| `l7.pow.solved` | 0 | `pow_status = solved` (informational: real-browser bots solve PoW too) |
| `l7.pow.failed` | 3.0 | `pow_status = failed`; `missing` is neutral |
| `l7.pow.too_fast` | 2.0 | solved, and `pow_elapsed_ms` far below the expected solve time (below) |
| `l7.puzzle.solved` | -1.0 | `puzzle_status = solved` |
| `l7.puzzle.failed` | 2.5 | `puzzle_status = failed` |
| `l7.key.invalid` | VetoBot (4.0) | `key_status = invalid`; `absent` and `ok` are neutral |
| `l7.pat.valid` | -1.5 | `pat = valid` |

## Too-fast model
Expected time = `2^bits / RefHashesPerSec` (`RefHashesPerSec` = 2,000,000/s: a fast single-core WASM/JS solver;
`RefArgonHashesPerSec` = 500/s for Argon2id). Ratio r = `pow_elapsed_ms / expected`. Strength is 0 at r >= 1/50
(`TooFastStart`, a lucky human solve has probability about 2 % at that ratio), grows linearly and is 1 at r <= 1/500
(`TooFastFull`, about 0.2 %). PoW whose expected time is under 200 ms (`MinExpectedMs`, e.g. 17 bits) is ignored
because page load and network dominate the server-measured time. Confidence 0.7, so the maximum is 1.4 points.
The table test `TestTooFastTable` pins the boundaries.
