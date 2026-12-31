# Safehop week 4: reachability, SARIF and a GitHub Action

Status: approved by the user, 2026-12-30
Plan: plan v2, week 4 ("import reachability, SARIF, GitHub Action"). Proof: "Action shows results on a sample repo".
Builds on: `docs/superpowers/specs/2026-12-29-safehop-scan-and-rank-design.md` (week 3, merged).

## Intent

`safehop scan` already ranks the advisories that matter. Week 4 answers the second question from the plan, "is the
vulnerable code really used?", at the only level that is honest today: **does the project's own code import the
package, or a direct dependency that pulls it in?** npm advisories almost never name the affected function, so
function-level reachability is out of reach; the README already says so and keeps saying so.

It also makes scan usable in CI the way people expect: SARIF for GitHub code scanning, and a GitHub Action that runs
the scan on every pull request.

Who it is for: developers running `safehop scan` by hand, their CI, and AI agents calling `scan_project` over MCP.

## Goals

1. Each finding carries a reachability result: `used` (with the evidence: file and line, npm script, or config file),
   `not-used`, or `unknown` (with the reason).
2. `not-used` lowers a finding's rank. It never hides a finding, and never touches malware or KEV findings.
3. `safehop scan --sarif <file>` writes SARIF 2.1.0 that GitHub code scanning accepts.
4. A GitHub Action (`action.yml` at the repo root) runs the scan, prints the normal output to the log, writes a
   results table to the run's summary page, adds warnings on the pull request, and writes a SARIF file the workflow
   can upload.
5. Safehop's own CI runs the Action on `examples/vulnerable-app` and checks the result. This is the plan's proof.

## Non-goals

- Function-level reachability, or reading the source of packages inside `node_modules`.
- Telling production code from test code. Every source file counts as a use (see Rulings: this errs toward `used`).
- Resolving `tsconfig` path aliases or bundler aliases.
- Reading `.vue`, `.svelte` or `.astro` files. Their presence makes reachability `unknown` for that project.
- yarn and bun lockfiles (issues #10 and #11).
- Uploading SARIF ourselves, publishing to the Actions Marketplace, publishing to npm.

## Anti-goals (failure even if it technically works)

- **Calling a package `not-used` when the project does use it.** Every uncertain case resolves to `used` or
  `unknown`, never `not-used`. A missed real use pushes a real problem down the list, which is the one mistake this
  feature must not make.
- Hiding or downranking a malware or KEV finding for any reachability reason.
- Executing any project code, config file or package code. Reachability only reads files.
- Sending source code anywhere. Reachability is fully local and makes no network calls.
- An Action log or summary that an attacker can control: OSV text and registry text are untrusted (see Security).

## Constraints

- One new runtime dependency: `@babel/parser`, pinned to an exact version. It brings `@babel/types`,
  `@babel/helper-string-parser` and `@babel/helper-validator-identifier`: 4 packages, plain JavaScript, no install
  scripts, no native binaries. No other new runtime dependencies. No new dev dependencies.
- Node ≥ 22, TypeScript strict ESM, vitest, as today.
- Tests are integration tests on real files and recorded responses, not mocks of our own code.
- Scan exit codes stay as they are: 0, 1 (malware or KEV, or any finding with `--strict`), 2 (could not scan).
- Speed: reachability adds at most 5 s on a project with 2,000 source files on a GitHub-hosted runner.

## Approaches (for the import reader)

| | Option | Trade-off |
|---|---|---|
| **A (picked)** | `@babel/parser` | Plain JavaScript, 4 packages, no install scripts or native binaries, 4 maintainers, long track record. Reads TypeScript and JSX exactly. Roughly 2–4 s per 1,000 files |
| B | `oxc-parser` (plan v2's original pick) | About 10x faster, but 19 platform-specific native packages and one maintainer: more packages that could be attacked |
| C | Our own import scanner | Adds no packages, but unusual TypeScript or JSX could be misread, and a misread calls a used package unused |

The user picked A on 2026-12-30: the fewest packages that still read the code exactly, the same reasoning as week 3's
lockfile reader.

## Design

### 1. The dependency tree from the lockfile

Today each installed package keeps one shortest `path`. Reachability needs every direct dependency whose dependency
tree contains the package. Both lockfile readers add to `InstalledPackage`:

```ts
/** Direct dependencies, per importer, whose dependency tree contains this package (itself when direct). */
roots: { importer: string; name: string }[];
```

- `importer` is the importer's directory relative to the lockfile directory, with forward slashes, `.` for the root
  (npm key `""` becomes `.`, npm `packages/a` stays `packages/a`, pnpm importer keys are already this form).
- Computed by walking the resolved graph once per direct dependency (visited set per walk). `dedupe` unions roots
  across copies of the same name@version.
- `path`, `depth`, `direct` and `devOnly` keep their current meaning.

### 2. What counts as a use (src/reach/)

For each importer directory, Safehop collects the set of package names the project uses, with one piece of evidence
each (the first found, in file-walk order):

| Evidence | Rule |
|---|---|
| Import in a source file | Files ending `.js .mjs .cjs .jsx .ts .mts .cts .tsx`. Counts: static `import`, `export … from`, `import x = require()`, `require()`, `require.resolve()`, `import()` and `import.meta.resolve()` with a string literal (a template literal with no expressions counts as a string). `import type` and `export type` do not count: they never run. |
| JSX present | Any `.jsx` or `.tsx` file, or JSX in a `.js` file, makes `react` used, or the package named by `jsxImportSource` in the importer's `tsconfig.json`/`jsconfig.json` when that is readable JSON. |
| npm script | A word in any `package.json` `scripts` value equal to a bin name of a direct dependency (npm lockfiles record `bin` names per entry), or equal to the package name or its unscoped name. pnpm lockfiles record only `hasBin`: under pnpm, every direct dependency with `hasBin: true` counts as used by scripts when the importer has any script. |
| Config file | A quoted string in a config file equal to a direct dependency's name, or to that name with its plugin prefix removed (`eslint-plugin-`, `eslint-config-`, `@babel/plugin-`, `@babel/preset-`, `babel-plugin-`, `babel-preset-`, `prettier-plugin-`, `postcss-`, `@types/` is not a prefix here). Config files: names matching `*.config.*`, `.*rc`, `.*rc.{js,cjs,mjs,json,yaml,yml}`, and in `package.json` every field except `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`, `scripts`. |

Specifier to package name: `lodash/fp` → `lodash`, `@scope/pkg/x` → `@scope/pkg`. Ignored: relative and absolute
paths, `node:` and Node built-in modules, URLs, and anything that is not a valid npm name (so `@/components` and
`~/x` aliases are ignored). An alias that happens to equal a package name counts as a use of it: that errs toward
`used`.

Files walked: everything under the importer directory except `node_modules`, directories whose name starts with `.`,
and directories that are another importer. Symbolic links are not followed. Files over 1 MB are not parsed; Safehop
searches them for each direct dependency name as a quoted string instead, and a hit counts as a use. A file that fails
to parse (Babel's `errorRecovery` still throws) gets the same quoted-string search.

Babel options per extension: `.ts .mts .cts` → `typescript`; `.tsx` → `typescript` + `jsx`; `.js .jsx .mjs .cjs` →
`jsx`. `sourceType: "unambiguous"`, `errorRecovery: true`.

### 3. Reachability result per finding

```ts
type Reach =
  | { status: "used"; via: string; evidence: { kind: "import"; file: string; line: number } | { kind: "script"; script: string } | { kind: "config"; file: string } | { kind: "jsx"; file: string } }
  | { status: "not-used" }
  | { status: "unknown"; reason: string };
```

- A finding is `used` when any of its `roots` is used in that root's importer. `via` is that direct dependency's
  name (the package itself when it is direct). Paths in evidence are relative to the lockfile's directory (the same
  base as `importer`), forward slashes.
- `not-used` when no root is used.
- `unknown` for the whole project, with one note in the output, when: no source file was found; more than 20,000
  source files; any `.vue`, `.svelte` or `.astro` file; any `require()` or `import()` whose argument is not a string
  (the note names the first file and line); reading the project failed. The rest of the scan goes on.
- A finding with no `roots` (should not happen) is `unknown`.

### 4. Ranking

`NOT_USED_PENALTY = 1.5` points, applied like the dev-only penalty: on `points`, inside the finding's tier. Penalties
stack (dev-only and not used is −3). Malware and KEV findings are never penalized; their order is unchanged. `used`
and `unknown` change nothing. The number is tuned by week 5's evals.

### 5. Output

- Terminal: the detail line adds `not used by your code` for `not-used`. A project-level `unknown` adds one line to
  the notes at the bottom: `reachability unknown: <reason>`. `used` shows nothing extra.
- JSON (`--json`, and MCP `scan_project`): every finding gets `reach`. `ScanResult` gets
  `reach: { status: "done" | "unknown"; reason?: string; files: number }`.
- MCP summary line marks a not-used finding: `lodash@4.17.20 (high, not used)`.

### 6. SARIF (`--sarif <file>`)

- Writes SARIF 2.1.0 to the file; the normal terminal or JSON output still goes to stdout. Works with `--json`.
  Writing fails → exit 2 with a clear message.
- Driver: `name: "safehop"`, `version` from package.json, `informationUri: https://github.com/kanishk083/safehop`.
- Six rules, so GitHub can show the right severity (GitHub reads `security-severity` from the rule):

| Rule id | Used for | `security-severity` |
|---|---|---|
| `safehop/malware` | malware findings | 10.0 |
| `safehop/exploited` | KEV findings | 9.5 |
| `safehop/vulnerable-critical` | other CRITICAL | 9.0 |
| `safehop/vulnerable-high` | other HIGH | 7.5 |
| `safehop/vulnerable-moderate` | other MODERATE or UNKNOWN | 5.0 |
| `safehop/vulnerable-low` | other LOW | 2.0 |

- One result per finding (every finding, not only the shown ones). `level`: `error` for malware and KEV, `warning`
  for other shown findings, `note` for the rest. `message.text`: package@version, the advisory ids, the fix and its
  fix-check verdict, the reachability (`not used by your code`, or `used via lodash at src/index.ts:3`). Plain text
  only, cleaned with `clean()`; no `markdown` field.
- Location: the lockfile, `uri` relative to the current working directory with forward slashes, `uriBaseId:
  "%SRCROOT%"`, `startLine` = the line that opens the package's entry (npm: `"node_modules/<name>": {` for an
  installed copy with that version; pnpm: the `packages:` key for name@version, with or without the leading `/`),
  line 1 when not found.
- `partialFingerprints: { "safehop/v1": "<name>@<version>" }`, so an alert stays the same alert until the version
  changes.
- `properties` on each result: `rank`, `tier`, `reach`, `epss`.

### 7. GitHub Action (`action.yml`, composite)

Safehop is not on npm yet, so the Action builds itself from its own checkout (`github.action_path`):

1. Check that `node` on PATH is ≥ 22; otherwise fail with: `safehop needs Node 22 or newer: add actions/setup-node
   with node-version 22 before this step`.
2. `npm ci --ignore-scripts` and `npm run build` in the action directory.
3. `node <action_path>/dist/action.js`, which calls `scanProject` once and:
   - prints the terminal output to the log, between `::stop-commands::<random token>` and `::<token>::`, so no
     scanned text can be read as a workflow command;
   - appends a Markdown table of the shown findings to `$GITHUB_STEP_SUMMARY` (rank, kind, package, via, used,
     action) plus the notes;
   - prints one `::error` (malware, KEV) or `::warning` (other shown) annotation per shown finding, pointing at the
     lockfile line from section 6;
   - writes the SARIF file;
   - sets outputs and exits with scan's exit code.

Inputs: `path` (default `.`), `lockfile` (optional), `strict` (default `false`), `sarif-file` (default
`safehop.sarif`). Outputs: `exit-code`, `findings` (shown count), `sarif-file`.

The Action does not upload SARIF. The README shows the upload step (`github/codeql-action/upload-sarif`, pinned by
SHA, `security-events: write`) and says plainly: code scanning needs a public repo, or GitHub Code Security on a
private one. The summary table and annotations work everywhere.

Using it from another repo while Safehop is private needs the repo's Actions access setting; the README says so.

### 8. Example app and the proof

- `examples/vulnerable-app` gains a small `src/index.js` that requires `lodash`, and a `scripts.build: "next build"`.
  `event-stream` stays imported or not; it is malware either way and never moves.
- Add one production dependency with a known non-KEV advisory that the source never imports, so the demo shows a
  finding marked `not used` and moved down. It must still be on npm, have no install scripts, and its lockfile entry
  must be generated with `--package-lock-only --ignore-scripts` (and pnpm `--lockfile-only --ignore-scripts`). Record
  its fixtures with the existing scripts. If its tier puts it below lodash anyway, that is fine: the proof is the
  `not used` label and the lower points, checked in a unit test where the reorder is constructed directly.
- The example lockfiles were hand-edited (event-stream 3.3.6 and flatmap-stream are no longer on npm). Regenerating
  them for the new dependency means re-applying those two hand-written entries, as `examples/vulnerable-app/README.md`
  describes; the example's README gets the new dependency added to its list.
- CI gets a job `action` that runs `uses: ./` with `path: examples/vulnerable-app` and `continue-on-error: true`,
  then a step that asserts: `exit-code` is `1`, the SARIF file parses and has a `safehop/malware` and a
  `safehop/exploited` result, and the summary file is not empty. It runs against live OSV, KEV and EPSS, like the
  existing dogfood steps.

## Security

- OSV summaries, advisory ids and registry text are untrusted. Everything printed or written passes `clean()`.
- Workflow commands: annotation messages and properties are escaped per GitHub's rules (`%` → `%25`, `\r` → `%0D`,
  `\n` → `%0A`; in properties also `:` → `%3A`, `,` → `%2C`). Terminal output runs inside `stop-commands`.
- Step summary Markdown: untrusted text goes in code spans with backticks removed, or has `\ | < > [ ] ( ) ! * _ #`
  escaped, so it cannot add links, images or HTML.
- Source files are read, never executed. Babel only parses. Config files are searched as text, never loaded.
- File paths shown come from the project's own tree and pass `clean()`.

## What is left to the builder

File layout inside `src/reach/`, `src/report/` and the action entry; the exact walk order; how the npm and pnpm
readers share the roots walk; the test fixtures' contents; the Markdown table's exact wording. Everything above that is
not marked as a rule is open.

## Rulings (my calls; check these)

| Call | Cost if wrong |
|---|---|
| Test files count as uses | A package used only by tests is not downranked |
| `import type` does not count as a use | A package used only for types gets "not used"; those packages ship no runtime code, so the advisory rarely applies |
| Any non-string `require()`/`import()` makes the whole project `unknown` | Projects with one dynamic require get no reachability at all |
| Vue/Svelte/Astro files make the project `unknown` | Those projects get no reachability until someone adds them |
| Under pnpm, every direct dependency with a bin counts as used when any script exists | Less downranking for pnpm projects |
| Penalty 1.5, stacks with dev-only; never moves a finding across tiers | An unused high-EPSS finding still ranks above used low-EPSS ones until week 5 tunes it |
| SARIF: one result per package version, six rules by kind and severity | Four advisories on one package are one alert, not four |
| SARIF includes every finding, not only the top 3 | Code scanning shows the full backlog, with the top ones as warnings or errors |
| The Action builds Safehop from source on every run (about 30 s) | Slower runs until Safehop is on npm |
| The Action does not upload SARIF itself | One extra step for users who want code scanning |
| Script words split on whitespace, `&`, `;`, `(`, `)` and the pipe character; `npx`/`pnpm exec`/`yarn` prefixes are skipped | A bin called through an unusual wrapper isn't matched, so its package may get "not used" |
| `jsxImportSource` is read only from the importer's own tsconfig/jsconfig, not from `extends` | A project that sets it in a shared base config gets `react` instead |
