# Safehop evals: attacks caught vs false alarms (week 5)

Approved in conversation on 2026-12-31 / 2027-01-01: score option A ("attacks caught vs false alarms" from `safehop check`), clean side by a fixed rule ("top 100 packages"), push when done.

## Intent
Back the launch claim with a number anyone can rerun: how many real npm attacks `safehop check` would have stopped at the moment they were live, and how often it wrongly stops a real clean release. The number must survive a skeptical Hacker News reader, so the rules are fixed before the run and every miss and false block is listed by name.

## Goals
- `npm run eval` prints the score offline from committed data, in a few seconds, identically on every machine.
- README publishes that exact output; a test fails if README and output disagree.
- Methodology in `evals/README.md`, every attack detail cited.
- README's broken `docs/demo.gif` replaced by real hook output as text; `docs/demo.md` gives exact steps to record the GIF.

## Non-goals
- Not a test of the malware feed (OSV `MAL-`): feeds catch attacks after someone reports them; the eval measures what Safehop sees before that.
- No scan/triage score (option B), no AI, no network during `npm run eval`.

## Anti-goals
- Hindsight: using data that did not exist when the attack was live.
- Hand-picking clean cases.
- Inventing attack details: anything a source does not establish is copied from the previous version, so missing evidence can only lower the score.

## Rules (fixed before the run)
1. **What counts.** Only `block` (the install hook denies) counts as "blocked". `warn`/`unknown` (the hook asks) is a separate "asked" column on both sides. Every release under 72 h old gets at least a warn, so counting asks as alarms would make the clean side meaningless.
2. **As-of time.** Each case is checked at publish time + 2 h (the window in which real attacks were live: chalk/debug about 2 h, nx about 4 h). The packument is time-travelled: versions and `time` entries published after that clock are removed.
3. **No hindsight OSV.** OSV answers empty for every case (no `MAL-` record, no advisory).
4. **Attack side.** 22 real incidents from npm's history (2018–2025), one version per package. npm still records the real publish time of removed versions, and the earlier versions are real. The malicious version itself was removed from npm, so its manifest is rebuilt: a copy of the real immediately-previous version, plus only the changes a cited source establishes (install scripts, publisher, dependency, provenance). Each case lists its sources and states the expected outcome honestly.
5. **Clean side.** The first 100 names of `npm-high-impact`'s `topDownload` list (commit caacc114, 2026-12-07; ranked by npm downloads), every non-prerelease version each published in [2026-06-01, 2026-12-01) (so each had 30+ days to be reported), minus versions OSV lists as malware at recording time (listed by name). No hand-picking.
6. **Recorded data.** Real registry data, trimmed to the versions the check reads (target, both baselines, the 5-version publisher lookback). The recorder asserts that the trimmed packument gives the same verdict and signals as the full one, so trimming cannot change the score.

## Approaches considered
| | Approach | Outcome |
|---|---|---|
| A | attacks caught vs false alarms from `safehop check` | **picked**: proves the headline promise |
| B | scan top-3 vs human labels | rejected: labels are opinions |
| C | both | rejected: doubles work, week 6 slips |

Clean side: hand-picked 20 (rejected: bias, too small), **top-100 rule (picked)**, rule plus hand-found hard cases (rejected: mixed labeling).

## Shape
- `evals/attacks.json` — cases: name, version, summary, sources, `rebuild` (scripts / dependencies / publisher / dropProvenance), expected.
- `evals/clean.json` — generated: rule parameters, source commit, window, the list of {name, version}, exclusions.
- `evals/registry/*.json` — recorded trimmed packuments.
- `src/eval/run.ts` — pure runner: rebuild, time-travel, empty OSV, `checkPackage`, score. Exported for tests.
- `scripts/record-evals.ts` — network recorder (maintainers only).
- `scripts/eval.ts` + `npm run eval` — prints the report; `--check-readme` mode used by the test.
- `test/eval.test.ts` — rebuild rules, time travel, empty OSV, score math, README block matches.

## Builder calls (mine, correctable)
- 22 attack cases rather than exactly 20: all incidents with a real npm publish time and cited sources were kept; none dropped for scoring badly.
- Fields with unknown exact command text (e.g. rspack's postinstall) store the script name with the value "(command not recorded in sources)"; Safehop reads only which install hooks exist.
- nx 21.5.0 already had a postinstall; the attack replaced it. Safehop flags only added hooks, so this counts only via provenance (the Nx postmortem states the malicious versions lacked provenance).
