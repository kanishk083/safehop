# Contributing

## Setup

Requires Node 22 or later.

```sh
npm ci --ignore-scripts
npm run typecheck
npm test
npm run build
```

Run the CLI from source with `npm run dev -- check left-pad`. The entry point is `src/bin.ts`; the
commands live in `src/cli.ts`.

Tests replay recorded registry and OSV responses from `fixtures/`, so they run offline and give the same
result every time. To replay them yourself:

```sh
SAFEHOP_FIXTURES=fixtures SAFEHOP_NOW=2026-12-28T12:00:00Z npm run dev -- check safehop-demo-axioslike@1.1.1
```

## Ground rules

- Never run install scripts or package code, in Safehop or in its tests.
- No telemetry, and no network calls other than the npm registry, OSV, CISA's KEV feed and FIRST's EPSS
  API (the last two only for `scan`). Anything new that is sent must be listed in the README.
- Write the failing test first. Tests use recorded real responses, not mocks of Safehop's own code.
- Any text that comes from the registry is attacker-controlled: pass it through `clean()` before it reaches
  a terminal, a hook reason or an MCP response.
- When unsure, fail closed: return `unknown` or ask the user, never `ok`.

## Adding a signal

1. Add the id to `SignalId` in [src/types.ts](src/types.ts).
2. Write the signal as a pure function in [src/fixsafety/signals.ts](src/fixsafety/signals.ts) that
   returns a `Signal` or `null`. Diff signals compare a version against a baseline version.
3. Register it in [src/fixsafety/check.ts](src/fixsafety/check.ts): in `DIFF_SIGNALS` if it compares
   two versions, and in `TAKEOVER` only if it should block a version under 72 hours old.
4. Add tests in `test/signals.test.ts` (unit) and `test/check.test.ts` (against a fixture).
5. Add a row to the signal table in [README.md](README.md).

## Changing how the hook reads commands

The hook parses a command first, then checks what it found:

- [src/hook/shell/bash.ts](src/hook/shell/bash.ts) and
  [src/hook/shell/powershell.ts](src/hook/shell/powershell.ts) turn a command into simple commands made of
  words that are either literal (exactly what the program receives) or dynamic (a variable or substitution).
- [src/hook/analyze.ts](src/hook/analyze.ts) holds the package-manager rules: which subcommands install,
  which flags take values, which wrappers and interpreters pass a command on.
- [src/hook/command.ts](src/hook/command.ts) picks the parser for the shell and applies the length and
  whitespace checks.

The bash parser only reads syntax-tree node types listed in `ALLOWED` in `bash.ts`; any other node asks.
To support a new node type, add a test in `test/shell-bash.test.ts` showing a command that uses it
(including one that hides an install inside it), then move the type from `REJECTED` to `ALLOWED` and make
the walk read it. A test checks that every node type sh-syntax defines is in one of the two lists.

## Recording a fixture

```sh
npx tsx scripts/record-fixture.ts <package> [versions...]
```

This fetches the live packument, keeps only the fields Safehop reads, and records the OSV answer for
each version into `fixtures/registry/` and `fixtures/osv/`. With no versions it keeps the last 6.

For `scan`, record everything a lockfile needs in one go:

```sh
npx tsx scripts/record-scan-fixtures.ts examples/vulnerable-app/package-lock.json
```

It records the OSV answers and advisory records for every package, the KEV entries and EPSS scores for
the CVEs found, and packuments for each suggested fix (the fix plus the 5 releases before it). Packuments
are merged into existing fixtures, and existing versions win, so reconstructed versions are never
overwritten. Live data changes, so re-recording can change test expectations: check
`test/example-app.test.ts` afterwards.

Add a row to [fixtures/README.md](fixtures/README.md) saying whether the fixture is real, reconstructed or
synthetic, where it came from and when it was recorded. A reconstructed fixture must link its public
source.

## Reachability tests

`test/reach-*.test.ts` build small temporary projects (source files, package.json, configs) in the OS
temp folder and delete them afterwards. Reachability only reads files: no test runs project code. When
you add a new way a package can be used, add a temp-project test that shows it counted, and one that
shows a near miss does not.

## Lockfile test data

Lockfile parsers are tested against real lockfiles written by the package managers, in
`test/lockfiles/` (npm v3, pnpm v6/v9 and pnpm 11's two-document form). Generate a new one without
installing anything: `npm install --package-lock-only --ignore-scripts` or
`pnpm install --lockfile-only --ignore-scripts` in an empty folder, then copy the lockfile in. Say in
`test/lockfiles/README.md` how it was made. Never hand-edit one unless the README says which entries
were edited and why.
