# Safehop evals Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (Native, chosen by the user for this project). Steps use checkbox (`- [ ]`) syntax.

**Goal:** `npm run eval` prints "attacks blocked vs clean releases blocked" from committed real data; README publishes it; a test keeps them in sync.
**Architecture:** A pure runner (`scripts/eval-lib.ts`) rebuilds each removed attack version from its real predecessor plus cited changes, time-travels each packument to publish+2h, serves empty OSV, and calls the real `checkPackage`. A network recorder writes trimmed packuments and asserts trimming changes no verdict.
**Tech Stack:** TypeScript, tsx, vitest, semver.
**Spec:** docs/superpowers/specs/2027-01-01-safehop-evals-design.md

## Global Constraints
- Check clock = `time[version]` + 2 h; OSV always empty; only `block` is "blocked"; `warn`/`unknown` is "asked".
- Clean rule: first 100 of npm-high-impact `topDownload` @ caacc114e0b10c566f458bd34812f8a45da8d5db, non-prerelease versions published in [2026-06-01T00:00:00Z, 2026-12-01T00:00:00Z), minus OSV MAL-.
- Attack rebuild: copy of the real immediate-previous version; only cited changes on top.
- No network in `npm run eval` or tests. Never run package code.

## Review Focus
- An attack version that still exists in the registry must not be overwritten by a rebuild (throw).
- A package with only prerelease earlier versions (@duckdb/node-api) must still evaluate (no baseline from previousVersion).
- Versions published after the clock must not be visible as baselines or lookback publishers.
- README block drift must fail the test, not silently pass.
- A packument name with a scope must map to the `__` fixture file.

### Task 1: Runner (`scripts/eval-lib.ts`) + tests
**Files:** Create `scripts/eval-lib.ts`, `test/eval.test.ts`.
**Produces:** `AttackCase`, `rebuildAttack(p, c): Packument`, `asOf(p, version): { p: Packument; now: Date }`, `neededVersions(p, version): string[]`, `trimTo(p, keep: string[]): Packument`, `evalVersion(p, version): Promise<CheckResult>`, `outcomeOf(verdict): "blocked"|"asked"|"quiet"`, `runEval(dir): Promise<EvalReport>`, `formatReport(r): string`.
- [ ] Tests first: rebuild merges scripts/deps/publisher and drops attestations only when told; throws when version is real or has no time; asOf hides later versions/times and sets now = t+2h; neededVersions covers both baselines' 5-version lookback; trimTo keeps verdicts; evalVersion never returns advisory/malware signals; score math on a tiny synthetic dir.
- [ ] Run → FAIL (module missing). Implement. Run → PASS. Commit.

### Task 2: Recorder + data
**Files:** Create `scripts/record-evals.ts`, `evals/attacks.json`, generated `evals/clean.json`, `evals/registry/{attacks,clean}/*.json`.
- [ ] Write the 22 cases with sources. Record. Recorder asserts full-vs-trimmed equality per case. Commit data.

### Task 3: CLI, README, docs
**Files:** Create `scripts/eval.ts`, `evals/README.md`, `docs/demo.md`; modify `package.json` (`"eval": "tsx scripts/eval.ts"`), `README.md`, `fixtures/README.md` if needed.
- [ ] Test: README block between `<!-- eval:start -->`/`<!-- eval:end -->` equals `formatReport(await runEval("evals"))`. FAIL → write README → PASS. Replace broken GIF with real hook output. Commit.

### Task 4: Verify + push
- [ ] tsc, full vitest, push `feat/evals`, open PR, CI green.
