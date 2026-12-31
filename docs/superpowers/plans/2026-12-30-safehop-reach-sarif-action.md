# Reachability, SARIF and GitHub Action Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `safehop scan` marks each finding used / not-used / unknown from the project's own source, writes SARIF, and ships as a GitHub Action proven in Safehop's own CI.

**Architecture:** The lockfile readers gain the full root map (which direct dependencies lead to each package) and per-importer direct dependency lists. A new `src/reach/` reads source files with `@babel/parser`, npm scripts and config files into a per-importer usage map, and `buildFindings` applies a not-used penalty. New reporters (`sarif.ts`, `markdown.ts`, `annotations.ts`) and an action entry (`src/action.ts`) sit on top of the unchanged `scanProject` result.

**Tech Stack:** TypeScript strict ESM (NodeNext), Node ≥ 22, vitest 5, `@babel/parser` (new, exact pin), existing semver/yaml/zod.

**Spec:** `docs/superpowers/specs/2026-12-30-safehop-reach-sarif-action-design.md`

## Global Constraints

- One new runtime dependency: `@babel/parser`, pinned to an exact version, installed with `--ignore-scripts`. No other new runtime or dev dependencies.
- Uncertain cases resolve to `used` or `unknown`, never `not-used`.
- Malware and KEV findings are never penalized or reordered by reachability.
- Reachability reads files only: never executes project code, never loads config files, makes no network calls.
- Scan exit codes unchanged: 0, 1 (malware/KEV, or any finding with `--strict`), 2 (could not scan).
- Everything printed or written that came from OSV, the registry or the project tree passes `clean()` (`src/fixsafety/signals.ts`).
- Paths in evidence, SARIF and annotations use forward slashes.
- Tests are integration tests on real files and recorded fixtures; tests stay offline (`replayFetchJson("fixtures")`, `SAFEHOP_NOW=2026-12-28T12:00:00Z`).
- Speed: reachability adds at most 5 s on 2,000 source files.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. Source files with a BOM, CRLF line endings or a `#!` line must still yield their imports (Task 2 test `reads a file with BOM, CRLF and a shebang`).
2. On Windows, evidence paths and SARIF `uri` must use `/`, not `\` (Task 3 test `evidence paths use forward slashes`; Task 5 test `uri is relative with forward slashes`).
3. A `.js` file that is binary or not valid UTF-8 must not crash the scan; it falls back to the string search (Task 3 test `a binary .js file falls back to the string search`).
4. A lockfile given with `--lockfile` in another directory walks the source next to that lockfile, not the current directory (Task 4 test `walks source next to the lockfile`).
5. Hostile file names (terminal escapes) must not reach the terminal, SARIF or annotations raw (Task 4 test `cleans a hostile file name in evidence`; Task 6 test `escapes workflow-command characters`).

---

### Task 1: Lockfile roots and importers

**Files:**
- Modify: `src/lockfile/types.ts`, `src/lockfile/npm.ts`, `src/lockfile/pnpm.ts`
- Modify (type fallout only): any test building `InstalledPackage` literals (`test/rank.test.ts`, `test/scan-format.test.ts`, others `tsc` names)
- Test: `test/lockfile-npm.test.ts`, `test/lockfile-pnpm.test.ts`

**Interfaces:**
- Produces:
  ```ts
  export interface Root { importer: string; name: string }          // importer: "." or "packages/a"
  export interface ImporterDep { name: string; bins: string[]; hasBin: boolean }
  export interface LockImporter { path: string; deps: ImporterDep[] }   // all four dep kinds
  // InstalledPackage gains: roots: Root[]
  // LockfileResult gains:   importers: LockImporter[]
  ```
- npm: `bins` = keys of the entry's `bin` field (string `bin` → the unscoped name); `hasBin = bins.length > 0`. pnpm: `bins = []`, `hasBin` from `packages[<id>].hasBin === true`.
- `dedupe` unions `roots` (unique by importer + name).

- [ ] **Step 1: Write the failing tests**

In `test/lockfile-npm.test.ts`, `describe("roots and importers")`, using an inline v3 lockfile with root deps `a` (prod) and `c` (dev), `a → b`, workspace `packages/w` depending on `b`, and `node_modules/a` having `"bin": { "a-cli": "cli.js" }`:
```ts
it("records every direct dependency that leads to a package", () => {
  const r = parseNpmLock(LOCK, "package-lock.json");
  const b = r.packages.find((p) => p.name === "b")!;
  expect(b.roots).toEqual(expect.arrayContaining([{ importer: ".", name: "a" }, { importer: "packages/w", name: "b" }]));
  expect(b.roots).toHaveLength(2);
  expect(r.packages.find((p) => p.name === "a")!.roots).toEqual([{ importer: ".", name: "a" }]);
});
it("lists each importer's direct dependencies with bin names", () => {
  const r = parseNpmLock(LOCK, "package-lock.json");
  expect(r.importers.find((i) => i.path === ".")!.deps).toEqual(
    expect.arrayContaining([{ name: "a", bins: ["a-cli"], hasBin: true }, { name: "c", bins: [], hasBin: false }]),
  );
  expect(r.importers.map((i) => i.path).sort()).toEqual([".", "packages/w"]);
});
```
In `test/lockfile-pnpm.test.ts`, the same two tests against an inline v9 lockfile (importers `.` and `packages/w`, `a` with `hasBin: true` in `packages:`), expecting `{ name: "a", bins: [], hasBin: true }`.

- [ ] **Step 2: Run and watch them fail**

Run: `npx vitest run test/lockfile-npm.test.ts test/lockfile-pnpm.test.ts`
Expected: FAIL (`roots` / `importers` undefined).

- [ ] **Step 3: Implement**

Roots: for each importer and each of its direct dependencies, walk the resolved graph from that dependency (npm: the existing `resolve` lookup over `dependencies`, `optionalDependencies`, `peerDependencies`; pnpm: `target` over node `dependencies`, `optionalDependencies`) with a visited set per walk, adding `{ importer, name }` to every key reached, including the dependency itself. npm importer `""` becomes `"."`. Add `bin?: string | Record<string, string>` to `NpmEntry` and `hasBin?: boolean` to pnpm's package node. Fix type fallout in tests by adding `roots: []` to literals.

- [ ] **Step 4: Run the lockfile tests, then the suite**

Run: `npx vitest run test/lockfile-npm.test.ts test/lockfile-pnpm.test.ts && npx tsc --noEmit && npx vitest run`
Expected: PASS, suite green.

- [ ] **Step 5: Commit** — `feat(lockfile): record roots and importer dependencies for reachability`

---

### Task 2: Import reader

**Files:**
- Modify: `package.json`, `package-lock.json` (`npm install --save-exact --ignore-scripts @babel/parser@<latest 8.x>`)
- Create: `src/reach/specifier.ts`, `src/reach/imports.ts`
- Test: `test/reach-imports.test.ts`

**Interfaces:**
- Produces:
  ```ts
  // specifier.ts
  export function packageOfSpecifier(spec: string): string | null;   // "lodash/fp" → "lodash"; relative, node:, builtins, URLs, invalid names → null
  // imports.ts
  export interface ImportScan { imports: { name: string; line: number }[]; jsx: boolean; dynamic: number | null; failed: boolean }
  export function readImports(code: string, file: string): ImportScan;  // file only picks Babel plugins by extension
  export const SOURCE_EXTENSIONS: readonly string[];                   // [".js",".mjs",".cjs",".jsx",".ts",".mts",".cts",".tsx"]
  ```
  `dynamic` is the line of the first `require()`/`import()` whose argument is not a string (or a template literal with expressions); `failed` is true when Babel throws.

- [ ] **Step 1: Write the failing tests**

```ts
it.each([
  ["lodash", "lodash"], ["lodash/fp", "lodash"], ["@scope/pkg/x", "@scope/pkg"], ["./a", null], ["/abs", null],
  ["node:fs", null], ["fs", null], ["fs/promises", null], ["https://x.dev/a.js", null], ["@/components", null], ["~/x", null],
])("packageOfSpecifier(%j) is %j", (s, want) => expect(packageOfSpecifier(s)).toBe(want));

it("finds every runtime import form with its line", () => {
  const code = [
    'import a from "a";', 'export { b } from "b";', 'const c = require("c");', 'require.resolve("d");',
    'await import("e");', "import f = require('f');", 'import.meta.resolve("g");', "const h = require(`h`);",
  ].join("\n");
  expect(readImports(code, "x.ts").imports).toEqual(
    ["a", "b", "c", "d", "e", "f", "g", "h"].map((name, i) => ({ name, line: i + 1 })),
  );
});
it("ignores type-only imports", () => {
  expect(readImports('import type { X } from "t";\nexport type { Y } from "u";', "x.ts").imports).toEqual([]);
});
it("records the first non-string require or import", () => {
  expect(readImports('const x = 1;\nrequire(name);\nimport(`./${y}`);', "x.js").dynamic).toBe(2);
});
it("notices JSX", () => expect(readImports("export const A = () => <div/>;", "a.tsx").jsx).toBe(true));
it("reads a file with BOM, CRLF and a shebang", () => {
  expect(readImports('\uFEFF#!/usr/bin/env node\r\nconst a = require("a");\r\n', "bin.js").imports).toEqual([{ name: "a", line: 2 }]);
});
it("reports a file it cannot parse as failed instead of throwing", () => {
  expect(readImports("import { from", "x.js").failed).toBe(true);
});
it("parses TypeScript generics in .ts without JSX confusion", () => {
  expect(readImports('const v = <T,>(x: T) => x;\nimport "a";', "x.ts").imports).toEqual([{ name: "a", line: 2 }]);
});
```

- [ ] **Step 2: Run and watch them fail**

Run: `npx vitest run test/reach-imports.test.ts` — Expected: FAIL (module not found).

- [ ] **Step 3: Install `@babel/parser` exactly and implement**

Plugins by extension: `.ts .mts .cts` → `["typescript"]`; `.tsx` → `["typescript", "jsx"]`; others → `["jsx"]`. Options `sourceType: "unambiguous"`, `errorRecovery: true`, `allowReturnOutsideFunction: true`, `allowAwaitOutsideFunction: true`. Strip a leading BOM before parsing. Walk the AST iteratively (no recursion limit issues) looking at `ImportDeclaration` (skip `importKind === "type"`), `ExportNamedDeclaration`/`ExportAllDeclaration` with `source` (skip `exportKind === "type"`), `TSImportEqualsDeclaration` with `TSExternalModuleReference`, `CallExpression` whose callee is `require`, `require.resolve`, `import.meta.resolve`, and `ImportExpression`/`Import` calls. Built-ins via `node:module`'s `builtinModules`. Name validity via the existing npm-name rule in `src/lockfile/types.ts` (export it as `isNpmName`).

- [ ] **Step 4: Run** `npx vitest run test/reach-imports.test.ts && npx tsc --noEmit` — Expected: PASS.

- [ ] **Step 5: Commit** — `feat(reach): read runtime imports with @babel/parser`

---

### Task 3: Usage walker

**Files:**
- Create: `src/reach/usage.ts`
- Test: `test/reach-usage.test.ts` (projects built in `mkdtempSync` dirs per test)

**Interfaces:**
- Consumes: `LockImporter` (Task 1), `readImports`, `SOURCE_EXTENSIONS`, `packageOfSpecifier` (Task 2).
- Produces:
  ```ts
  export type Evidence =
    | { kind: "import"; file: string; line: number }
    | { kind: "jsx"; file: string }
    | { kind: "script"; script: string | null }      // null: pnpm hasBin fallback, script unknown
    | { kind: "config"; file: string };
  export type Usage =
    | { status: "done"; files: number; used: Map<string, Map<string, Evidence>> }   // importer path → package → first evidence
    | { status: "unknown"; files: number; reason: string };
  export function findUsage(root: string, importers: LockImporter[]): Usage;
  export const MAX_SOURCE_FILES = 20_000;
  export const MAX_PARSE_BYTES = 1024 * 1024;
  ```
  `root` is the lockfile's directory; `file` in evidence is relative to `root`, forward slashes.

- [ ] **Step 1: Write the failing tests**

Helper `project(files: Record<string, string>): string` writes files into a temp dir. Importer list helper `imp(path, ...deps)`.
```ts
it("records an import with file and line", () => {
  const u = findUsage(project({ "src/a.ts": '\nimport x from "lodash";' }), [imp(".", "lodash", "qs")]);
  expect(u).toMatchObject({ status: "done", files: 1 });
  expect(u.status === "done" && u.used.get(".")?.get("lodash")).toEqual({ kind: "import", file: "src/a.ts", line: 2 });
  expect(u.status === "done" && u.used.get(".")?.has("qs")).toBe(false);
});
it("skips node_modules, dot directories and nested importers", () => {
  const u = findUsage(project({ "node_modules/x/i.js": 'require("qs")', ".next/i.js": 'require("qs")', "packages/w/i.js": 'require("qs")', "i.js": "" }),
    [imp(".", "qs"), imp("packages/w", "qs")]);
  expect(u.status === "done" && u.used.get(".")?.has("qs")).toBe(false);
  expect(u.status === "done" && u.used.get("packages/w")?.get("qs")).toMatchObject({ kind: "import", file: "packages/w/i.js" });
});
it("counts JSX as a use of react, or of jsxImportSource", () => {
  const a = findUsage(project({ "a.tsx": "export const A = () => <b/>;" }), [imp(".", "react")]);
  expect(a.status === "done" && a.used.get(".")?.get("react")).toEqual({ kind: "jsx", file: "a.tsx" });
  const b = findUsage(project({ "a.tsx": "export const A = () => <b/>;", "tsconfig.json": '{"compilerOptions":{"jsxImportSource":"preact"}}' }), [imp(".", "react", "preact")]);
  expect(b.status === "done" && [...b.used.get(".")!.keys()]).toEqual(["preact"]);
});
it("counts a bin, name or unscoped name in an npm script", () => {
  const u = findUsage(project({ "package.json": '{"scripts":{"build":"next build && npx tsc","x":"cross-env A=1 @s/tool"}}', "i.js": "" }),
    [{ path: ".", deps: [{ name: "next", bins: ["next"], hasBin: true }, { name: "typescript", bins: ["tsc"], hasBin: true }, { name: "@s/tool", bins: [], hasBin: false }, { name: "qs", bins: [], hasBin: false }] }]);
  const used = u.status === "done" ? u.used.get(".")! : new Map();
  expect(used.get("next")).toEqual({ kind: "script", script: "build" });
  expect(used.get("typescript")).toEqual({ kind: "script", script: "build" });
  expect(used.get("@s/tool")).toEqual({ kind: "script", script: "x" });
  expect(used.has("qs")).toBe(false);
});
it("counts every hasBin dependency without bin names when any script exists (pnpm)", () => {
  const u = findUsage(project({ "package.json": '{"scripts":{"t":"vitest"}}', "i.js": "" }), [{ path: ".", deps: [{ name: "json5", bins: [], hasBin: true }] }]);
  expect(u.status === "done" && u.used.get(".")?.get("json5")).toEqual({ kind: "script", script: null });
});
it("counts names in config files, with plugin prefixes removed", () => {
  const u = findUsage(project({ "postcss.config.js": 'module.exports = { plugins: ["tailwindcss", "autoprefixer"] }', ".eslintrc.json": '{"plugins":["react"]}', "package.json": '{"prettier":"prettier-plugin-x","dependencies":{"qs":"1"}}', "i.js": "" }),
    [imp(".", "tailwindcss", "autoprefixer", "eslint-plugin-react", "prettier-plugin-x", "qs")]);
  const used = u.status === "done" ? u.used.get(".")! : new Map();
  expect([...used.keys()].sort()).toEqual(["autoprefixer", "eslint-plugin-react", "prettier-plugin-x", "tailwindcss"]);
  expect(used.get("tailwindcss")).toEqual({ kind: "config", file: "postcss.config.js" });
});
it.each([
  [{ "README.md": "x" }, /no source files/],
  [{ "a.vue": "<script>import 'qs'</script>", "i.js": "" }, /\.vue/],
  [{ "i.js": "\nrequire(name)" }, /i\.js:2/],
])("is unknown for the whole project: %j", (files, reason) => {
  const u = findUsage(project(files), [imp(".", "qs")]);
  expect(u.status).toBe("unknown");
  expect(u.status === "unknown" && u.reason).toMatch(reason);
});
it("a binary .js file falls back to the string search", () => {
  const dir = project({ "ok.js": "" });
  writeFileSync(join(dir, "bin.js"), Buffer.concat([Buffer.from([0xff, 0xfe, 0x00, 0x01]), Buffer.from('"qs"')]));
  const u = findUsage(dir, [imp(".", "qs")]);
  expect(u.status === "done" && u.used.get(".")?.get("qs")).toMatchObject({ kind: "import", file: "bin.js" });
});
it("does not follow symbolic links", () => { /* symlink a dir outside the project containing require("qs"); skip the test where symlink creation throws (Windows without privilege) */ });
it("evidence paths use forward slashes", () => {
  const u = findUsage(project({ "src/deep/a.js": 'require("qs")' }), [imp(".", "qs")]);
  expect(u.status === "done" && u.used.get(".")?.get("qs")).toMatchObject({ file: "src/deep/a.js" });
});
it("handles 2,000 files in under 5 s", () => { /* 2,000 small files of ~20 lines each with 3 imports; assert duration < 5000 ms */ }, 20_000);
```
The string-search fallback reports `{ kind: "import", file, line }` with the line of the first match.

- [ ] **Step 2: Run and watch them fail** — `npx vitest run test/reach-usage.test.ts` — Expected: FAIL (module not found).

- [ ] **Step 3: Implement `findUsage`**

Walk with `readdirSync(dir, { withFileTypes: true })`, skipping `node_modules`, names starting with `.`, symbolic links, and directories that equal another importer's path. Each file belongs to the deepest importer containing it. Rules from spec section 2 verbatim: script words split on whitespace, `&`, `;`, `(`, `)`, `|`; skip leading `npx`, `pnpm exec`, `pnpm`, `yarn`, `npm exec`, and `KEY=value` words. Config files: names matching `*.config.*`, `.*rc`, `.*rc.{js,cjs,mjs,json,yaml,yml}`, plus `package.json` minus `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`, `scripts`; search quoted strings (`"…"`, `'…'`, `` `…` ``) for each dep name or the name minus one of `eslint-plugin-`, `eslint-config-`, `@babel/plugin-`, `@babel/preset-`, `babel-plugin-`, `babel-preset-`, `prettier-plugin-`, `postcss-`. Files over `MAX_PARSE_BYTES`, files `readImports` reports `failed`, and files that are not valid UTF-8 (`new TextDecoder("utf-8", { fatal: true })` throws) use the quoted-string search. Unknown reasons (exact text): `no source files found`, `more than 20000 source files`, `<file> is a .vue/.svelte/.astro file Safehop cannot read yet`, `dynamic require or import at <file>:<line>`, `could not read the project: <message>`.

- [ ] **Step 4: Run** `npx vitest run test/reach-usage.test.ts && npx tsc --noEmit` — Expected: PASS.

- [ ] **Step 5: Commit** — `feat(reach): find package usage from source, scripts and config files`

---

### Task 4: Reach per finding, ranking, scan and output

**Files:**
- Create: `src/reach/reach.ts`
- Modify: `src/rank/score.ts`, `src/scan/scan.ts`, `src/report/scan-format.ts`
- Test: `test/reach.test.ts`, `test/rank.test.ts`, `test/scan.test.ts`, `test/scan-format.test.ts`, `test/mcp.test.ts`

**Interfaces:**
- Consumes: `Usage`, `Evidence`, `findUsage` (Task 3); `Root`, `roots`, `importers` (Task 1).
- Produces:
  ```ts
  // reach.ts
  export type Reach =
    | { status: "used"; via: string; evidence: Evidence }
    | { status: "not-used" }
    | { status: "unknown"; reason: string };
  export function reachOf(pkg: InstalledPackage, usage: Usage): Reach;
  // score.ts
  export const NOT_USED_PENALTY = 1.5;
  // Finding gains: reach: Reach
  // buildFindings(pkgs, records, kev, epss, all = false, reach: (p: InstalledPackage) => Reach = () => NOT_COMPUTED)
  // scan.ts: ScanResult gains reach: { status: "done" | "unknown"; reason?: string; files: number }
  ```
  `reachOf`: usage unknown → `{ status: "unknown", reason: usage.reason }`; no roots → `{ status: "unknown", reason: "no route from the project to this package" }`; first root whose importer's map has the root's name → `used`; else `not-used`.

- [ ] **Step 1: Write the failing tests**

`test/reach.test.ts`: the four `reachOf` cases above, with `via` equal to the root name.

`test/rank.test.ts`:
```ts
it("lowers a not-used finding by 1.5 points inside its tier", () => { /* two "other" findings: CRITICAL not-used (4-1.5=2.5) ranks below HIGH used (3) */ });
it("never moves malware or KEV for reachability", () => { /* malware not-used stays rank 1; KEV not-used keeps points and order */ });
it("stacks the not-used penalty with dev-only", () => { /* devOnly + not-used CRITICAL → points 1 */ });
```
`test/scan.test.ts`:
```ts
it("marks findings used or not used from the project's source", async () => { /* temp copy of test/projects/small plus src/index.js requiring lodash; lodash reach used via lodash, evidence import src/index.js:1; r.reach.status "done" */ });
it("walks source next to the lockfile", async () => { /* scanProject(".", deps, { lockfile: <temp>/package-lock.json }) uses <temp>/src, not the cwd */ });
it("keeps scanning when reachability is unknown and says why", async () => {
  const r = await scanProject("test/projects/small", deps);
  expect(r.reach).toEqual({ status: "unknown", reason: "no source files found", files: 0 });
  expect(r.findings.map((f) => `${f.name}@${f.version}:${f.tier}`)).toEqual(["flatmap-stream@0.1.1:malware", "lodash@4.17.20:epss"]);
});
```
`test/scan-format.test.ts`:
```ts
it("says not used by your code on the detail line", () => { /* scanToTerminal output contains "not used by your code" for a not-used finding */ });
it("adds the unknown reason to the notes", () => { /* contains "reachability unknown: no source files found" */ });
it("cleans a hostile file name in evidence", () => { /* JSON and terminal output contain no \u001b from a file named "a\u001b[31m.js" */ });
```
`test/mcp.test.ts`: summary line contains `lodash@4.17.20 (high, not used)` for a not-used finding.

- [ ] **Step 2: Run and watch them fail** — `npx vitest run test/reach.test.ts test/rank.test.ts test/scan.test.ts test/scan-format.test.ts test/mcp.test.ts` — Expected: FAIL.

- [ ] **Step 3: Implement**

`scanProject` calls `findUsage(dirname(lock.file), lock.importers)` once, after reading the lockfile and before ranking; any throw becomes `{ status: "unknown", reason: "could not read the project: …", files: 0 }`. Penalty applies only when `tier` is `epss` or `other`. Terminal: `not used by your code` joins the detail parts; `reachability unknown: <reason>` joins the notes when `r.reach.status === "unknown"` and there are findings. JSON evidence paths pass `clean()` at output time (format layer), not in `findUsage`.

- [ ] **Step 4: Run** `npx tsc --noEmit && npx vitest run` — Expected: suite green.

- [ ] **Step 5: Commit** — `feat(scan): rank by reachability and show it in terminal, JSON and MCP output`

---

### Task 5: SARIF output

**Files:**
- Create: `src/version.ts`, `src/report/sarif.ts`
- Modify: `src/cli.ts` (`--sarif <file>`, usage text), `src/mcp/server.ts` (use `VERSION`)
- Test: `test/sarif.test.ts`, `test/cli.test.ts`

**Interfaces:**
- Produces:
  ```ts
  // version.ts — read from package.json via createRequire(import.meta.url)("../package.json")
  export const VERSION: string;
  // sarif.ts
  export function entryLine(lockText: string, kind: "npm" | "pnpm", name: string, version: string): number;  // 1 when not found
  export function scanToSarif(r: ScanResult, lockText: string, cwd: string): string;
  export const SARIF_RULES: { id: string; securitySeverity: string }[];  // exact table from spec section 6
  ```

- [ ] **Step 1: Write the failing tests**

```ts
it("VERSION matches package.json", () => expect(VERSION).toBe(JSON.parse(readFileSync("package.json", "utf8")).version));
it("finds the line of an npm entry for that version, and of a pnpm key with or without /", () => {
  expect(entryLine('{\n  "packages": {\n    "node_modules/qs": {\n      "version": "6.5.2"', "npm", "qs", "6.5.2")).toBe(3);
  expect(entryLine("packages:\n\n  qs@6.5.2:\n", "pnpm", "qs", "6.5.2")).toBe(3);
  expect(entryLine("packages:\n\n  /qs@6.5.2:\n", "pnpm", "qs", "6.5.2")).toBe(3);
  expect(entryLine("{}", "npm", "qs", "6.5.2")).toBe(1);
});
it("writes valid SARIF 2.1.0 for the vulnerable app", async () => {
  const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: "examples/vulnerable-app/package-lock.json" });
  const s = JSON.parse(scanToSarif(r, readFileSync("examples/vulnerable-app/package-lock.json", "utf8"), process.cwd()));
  expect(s.version).toBe("2.1.0");
  expect(s.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
  const run = s.runs[0];
  expect(run.tool.driver).toMatchObject({ name: "safehop", version: VERSION, informationUri: "https://github.com/kanishk083/safehop" });
  expect(run.tool.driver.rules.map((x: { id: string }) => x.id)).toEqual(["safehop/malware", "safehop/exploited", "safehop/vulnerable-critical", "safehop/vulnerable-high", "safehop/vulnerable-moderate", "safehop/vulnerable-low"]);
  expect(run.tool.driver.rules[0].properties["security-severity"]).toBe("10.0");
  expect(run.results).toHaveLength(r.findings.length);
  const mal = run.results.find((x: { ruleId: string }) => x.ruleId === "safehop/malware");
  expect(mal.level).toBe("error");
  expect(mal.partialFingerprints).toEqual({ "safehop/v1": "flatmap-stream@0.1.1" });
  expect(mal.locations[0].physicalLocation.region.startLine).toBeGreaterThan(1);
});
it("uri is relative with forward slashes", () => { /* uri === "examples/vulnerable-app/package-lock.json", uriBaseId "%SRCROOT%" */ });
it("levels: error for malware/KEV, warning for other shown, note for the rest", () => { /* built from a ScanResult literal */ });
it("message has no control characters from hostile advisory text", () => { /* advisory id/summary with \u001b and \n → message.text has none */ });
```
`test/cli.test.ts`:
```ts
it("scan --sarif writes the file and still prints the normal output", async () => { /* exit 1, stdout has "safehop scan:", the file parses as SARIF */ });
it("scan --sarif to an unwritable path exits 2 with a message", async () => { /* path inside a non-existent directory; err contains "cannot write" */ });
```

- [ ] **Step 2: Run and watch them fail** — `npx vitest run test/sarif.test.ts test/cli.test.ts` — Expected: FAIL.

- [ ] **Step 3: Implement** per spec section 6: rule ids and `security-severity` exactly as the spec table; `message.text` = `<name>@<version>: <advisory ids>. <fix or "no fix yet" or "remove it">[ (fix-check <VERDICT>)]. <"not used by your code" | "used via <via> at <file>:<line>" | "used via <via>" | "reachability unknown">`, passed through `clean()` except newline-free joining; `properties: { rank, tier, reach: reach.status, epss }`. CLI: the lockfile text is read again from `r.lockfile.file`; write failure → `safehop: cannot write <file>: <message>` and exit 2.

- [ ] **Step 4: Run** `npx tsc --noEmit && npx vitest run` — Expected: suite green.

- [ ] **Step 5: Commit** — `feat(scan): SARIF 2.1.0 output with --sarif`

---

### Task 6: GitHub Action

**Files:**
- Create: `src/report/markdown.ts`, `src/report/annotations.ts`, `src/action.ts`, `action.yml`
- Modify: `README.md` (new "GitHub Action" section), `package.json` `files` stays `["dist"]`
- Test: `test/action.test.ts`

**Interfaces:**
- Consumes: `scanProject`, `scanExitCode`, `scanToTerminal`, `scanToSarif`, `entryLine`, `depsFromEnv`.
- Produces:
  ```ts
  // markdown.ts
  export function scanToMarkdown(r: ScanResult): string;
  export function mdText(s: string): string;            // escapes \ | < > [ ] ( ) ! * _ # ` after clean()
  // annotations.ts
  export function escapeData(s: string): string;        // % → %25, \r → %0D, \n → %0A
  export function escapeProperty(s: string): string;    // escapeData plus : → %3A, , → %2C
  export function annotationLines(r: ScanResult, lockText: string, cwd: string): string[];  // one per shown finding
  // action.ts
  export async function runAction(env: Record<string, string | undefined>, io: { out: (s: string) => void; err: (s: string) => void }, token?: string): Promise<number>;
  ```
  Inputs arrive as env `INPUT_PATH`, `INPUT_LOCKFILE`, `INPUT_STRICT`, `INPUT_SARIF_FILE` (set explicitly in `action.yml`); outputs go to `$GITHUB_OUTPUT` (`exit-code`, `findings`, `sarif-file`), the table to `$GITHUB_STEP_SUMMARY`. Without those env files (local run) it skips writing them.

- [ ] **Step 1: Write the failing tests**

```ts
it("escapes workflow-command characters", () => {
  expect(escapeData("50%\r\nx")).toBe("50%25%0D%0Ax");
  expect(escapeProperty("a:b,c")).toBe("a%3Ab%2Cc");
});
it("makes markdown text inert", () => expect(mdText("[x](http://e) <img> |a| `c` \u001b")).not.toMatch(/[[\]()<>|`\u001b]/));
it("annotates each shown finding at its lockfile line", async () => {
  /* vulnerable-app replay: lines start with "::error file=examples/vulnerable-app/package-lock.json,line=" for malware and KEV, "::warning " for lodash */
});
it("runs end to end: log, summary, outputs, SARIF and exit code", async () => {
  /* temp GITHUB_OUTPUT and GITHUB_STEP_SUMMARY files; env SAFEHOP_FIXTURES=fixtures, SAFEHOP_NOW, INPUT_PATH=examples/vulnerable-app,
     INPUT_SARIF_FILE=<temp>/s.sarif; expect exit 1, summary contains "| 1 |" and "MALWARE", GITHUB_OUTPUT contains "exit-code=1" and "findings=",
     SARIF parses, and io.out wraps the terminal output in "::stop-commands::<token>" … "::<token>::" */
});
it("exits 2 and says why when the scan cannot run", async () => { /* INPUT_PATH pointing at a dir with no lockfile */ });
```

- [ ] **Step 2: Run and watch them fail** — `npx vitest run test/action.test.ts` — Expected: FAIL.

- [ ] **Step 3: Implement** `markdown.ts`, `annotations.ts`, `action.ts` (top-level entry calls `runAction(process.env, stdio, randomUUID())` only when run as the main module, so tests can import it), and `action.yml`:

```yaml
name: Safehop scan
description: Rank the npm vulnerabilities that matter and check whether each fix is safe to install.
branding: { icon: shield, color: green }
inputs:
  path: { description: Project directory, default: "." }
  lockfile: { description: Lockfile path (optional), default: "" }
  strict: { description: Fail on any finding, default: "false" }
  sarif-file: { description: Where to write SARIF, default: safehop.sarif }
outputs:
  exit-code: { description: Scan exit code, value: "${{ steps.scan.outputs.exit-code }}" }
  findings: { description: Number of findings that matter, value: "${{ steps.scan.outputs.findings }}" }
  sarif-file: { description: SARIF file path, value: "${{ steps.scan.outputs.sarif-file }}" }
runs:
  using: composite
  steps:
    - shell: bash
      run: node -e 'const [m]=process.versions.node.split(".").map(Number); if (m < 22) { console.error("safehop needs Node 22 or newer: add actions/setup-node with node-version 22 before this step"); process.exit(2) }'
    - shell: bash
      working-directory: ${{ github.action_path }}
      run: npm ci --ignore-scripts --no-audit --no-fund && npm run build
    - id: scan
      shell: bash
      env:
        INPUT_PATH: ${{ inputs.path }}
        INPUT_LOCKFILE: ${{ inputs.lockfile }}
        INPUT_STRICT: ${{ inputs.strict }}
        INPUT_SARIF_FILE: ${{ inputs.sarif-file }}
      run: node "$GITHUB_ACTION_PATH/dist/action.js"
```
Inputs reach the script only through `env`, never interpolated into `run:`. README section: usage with `actions/setup-node` (pinned SHA as in `ci.yml`, node 22), the optional upload step (`github/codeql-action/upload-sarif` pinned by SHA, `permissions: security-events: write`, `if: always()`), and the two limits (code scanning needs a public repo or GitHub Code Security; while Safehop is private, other repos need its Actions access setting).

- [ ] **Step 4: Run** `npx tsc --noEmit && npm run build && npx vitest run` — Expected: suite green, `dist/action.js` exists.

- [ ] **Step 5: Commit** — `feat(action): GitHub Action with summary, annotations and SARIF`

---

### Task 7: Example app, fixtures, CI proof and docs

**Files:**
- Create: `examples/vulnerable-app/src/index.js`
- Modify: `examples/vulnerable-app/package.json`, `package-lock.json`, `pnpm-lock.yaml`, `README.md` (example's); `fixtures/**` (recorded), `fixtures/README.md`; `test/example-app.test.ts`; `.github/workflows/ci.yml`; `README.md`; `CONTRIBUTING.md`

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Pick and verify the demo dependency**

Candidate `qs@6.5.2` (no dependencies, no bin, no install scripts, advisory GHSA-hrpp-h998-j3pp / CVE-2022-24999). Verify with `npm view qs@6.5.2 scripts bin dependencies` and OSV that it has a non-KEV advisory. If it fails a condition, pick another package meeting the spec's conditions and ledger a ruling.

- [ ] **Step 2: Write the failing test** in `test/example-app.test.ts`:
```ts
it.each(LOCKFILES)("vulnerable-app (%s) knows what the code uses", async (lockfile) => {
  const r = await scanProject("examples/vulnerable-app", replayDeps, { lockfile: `examples/vulnerable-app/${lockfile}` });
  const reach = (n: string) => r.findings.find((f) => f.name === n)?.reach;
  expect(reach("lodash")).toMatchObject({ status: "used", via: "lodash", evidence: { kind: "import", file: "src/index.js" } });
  expect(reach("flatmap-stream")).toMatchObject({ status: "used", via: "event-stream" });
  expect(reach("next")).toMatchObject({ status: "used", evidence: { kind: "script" } });
  expect(reach("qs")).toEqual({ status: "not-used" });
  expect(reach("minimist")).toEqual({ status: "not-used" });
  expect(r.findings.slice(0, 3).map((f) => `${f.name}@${f.version}:${f.tier}`)).toEqual(["flatmap-stream@0.1.1:malware", "next@15.2.2:kev", "lodash@4.17.20:epss"]);
});
```
Run: `npx vitest run test/example-app.test.ts` — Expected: FAIL.

- [ ] **Step 3: Update the example**: `src/index.js` requires `lodash` and `event-stream`; `package.json` adds `"scripts": { "build": "next build" }` and `"qs": "6.5.2"`. Regenerate both lockfiles in a temp copy with `npm install --package-lock-only --ignore-scripts` and `pnpm install --lockfile-only --ignore-scripts` from event-stream 3.3.5, then re-apply the two hand-written entries exactly as `examples/vulnerable-app/README.md` describes. Record fixtures: `npx tsx scripts/record-scan-fixtures.ts examples/vulnerable-app/package-lock.json` (and the pnpm one), and update `fixtures/README.md` rows. Update the example's README dependency list.

- [ ] **Step 4: Run** `npx vitest run test/example-app.test.ts && npx vitest run` — Expected: suite green.

- [ ] **Step 5: CI job** in `.github/workflows/ci.yml`, a second job `action` (ubuntu-latest, `timeout-minutes: 10`, same pinned checkout and setup-node with node 22):
```yaml
      - id: safehop
        uses: ./
        continue-on-error: true
        with:
          path: examples/vulnerable-app
          lockfile: examples/vulnerable-app/package-lock.json
          sarif-file: safehop.sarif
      - name: check the Action's result
        env:
          EXIT_CODE: ${{ steps.safehop.outputs.exit-code }}
        run: |
          test "$EXIT_CODE" = "1"
          node -e 'const s=JSON.parse(require("fs").readFileSync("safehop.sarif","utf8")); const ids=s.runs[0].results.map(r=>r.ruleId); for (const id of ["safehop/malware","safehop/exploited"]) if (!ids.includes(id)) { console.error("missing " + id); process.exit(1) }'
          test -s "$GITHUB_STEP_SUMMARY"
```

- [ ] **Step 6: Docs**: README "Scan a project" gains the reachability explanation (what counts as a use, that "not used" only lowers rank, the honest limit: import level, not function level), the `--sarif` flag in usage and exit-code text, and replaces the "No reachability yet" limit with the real limits (test files count, Vue/Svelte/Astro unknown, dynamic require unknown). Roadmap drops the shipped items. CONTRIBUTING notes `test/reach-*` tests build temp projects.

- [ ] **Step 7: Verify everything** — `npm ci --ignore-scripts && npx tsc --noEmit && npm run build && npx vitest run && node dist/bin.js scan . && node dist/bin.js scan examples/vulnerable-app --sarif D:/tmp/s.sarif; echo $?` — Expected: suite green; own scan exit 0; example exit 1 and SARIF written.

- [ ] **Step 8: Commit** — `feat(example): reachability demo, recorded fixtures, Action CI proof and docs`
